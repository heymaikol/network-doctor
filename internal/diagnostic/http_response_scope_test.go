package diagnostic

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func httpResponseScopeProbe(code int) Probe {
	reply := ""
	if code != 0 {
		reply = fmt.Sprintf("HTTP/1.1 %d Status\r\nContent-Length: 0\r\n\r\n", code)
	}
	read := detailKeyPeer(reply).httpProbe("scope.example", 80, "http", ProbeTargetTCP, nil)
	return Probe{ID: ProbeHTTP, Name: "HTTP", Run: wrapRun(func(ctx context.Context, _ map[ProbeID]ProbeResult) ProbeResult {
		return read(ctx, map[ProbeID]ProbeResult{ProbeTargetTCP: {SelectedIP: net.ParseIP("192.0.2.1")}})
	})}
}

func TestHTTPResponseScopeObservedStatus(t *testing.T) {
	for _, code := range []int{0, 200, 302, 401, 405, 429, 500, 503, 599, 600} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			r := RunAll(context.Background(), []Probe{httpResponseScopeProbe(code)}, time.Second)[ProbeHTTP]
			got, fresh := r.FreshHTTPResponseCode()
			if code == 0 {
				if r.Status != StatusFail || fresh {
					t.Fatalf("no response: status %v, fresh %v", r.Status, fresh)
				}
				return
			}
			if r.Status != StatusPass {
				t.Fatalf("response %d must stay reachable: %v (%s)", code, r.Status, r.Detail)
			}
			if code <= 599 && (!fresh || got != code) || code > 599 && fresh {
				t.Errorf("response %d exposed as (%d, %v)", code, got, fresh)
			}
		})
	}
}

func TestHTTPResponseScopeDoesNotTreatReuseAsFresh(t *testing.T) {
	clock := newWatchClock()
	session := NewWatchSession(clock.Now)
	defer session.Close()
	probe := httpResponseScopeProbe(503)
	first := session.Begin([]Probe{probe}, time.Second)
	r := RunAll(context.Background(), first.Probes(), time.Second)
	if !first.Publish(r) {
		t.Fatal("first pass was not published")
	}
	if got, fresh := r[ProbeHTTP].FreshHTTPResponseCode(); !fresh || got != 503 {
		t.Fatalf("first response = (%d, %v)", got, fresh)
	}
	clock.Advance(time.Second)
	next := session.Begin([]Probe{probe}, time.Second)
	cached := RunAll(context.Background(), next.Probes(), time.Second)[ProbeHTTP]
	if _, reused := cached.ReusedFrom(); !reused || cached.HTTPStatusCode != 503 {
		t.Fatalf("fixture did not reuse the prior 503: %+v", cached)
	}
	if _, fresh := cached.FreshHTTPResponseCode(); fresh {
		t.Fatal("reused 503 was presented as current")
	}
	// Also guard against a reused value accidentally retaining a duration.
	cached.Dur = time.Millisecond
	if _, fresh := cached.FreshHTTPResponseCode(); fresh {
		t.Fatal("a reused row with a duration was presented as current")
	}
}

func TestHTTPResponseScopeDoesNotInferFromSnapshot(t *testing.T) {
	tg := mustTarget(t, "http://scope.example")
	probe := httpResponseScopeProbe(503)
	observed := RunAll(context.Background(), []Probe{probe}, time.Second)
	s := BuildSnapshot(tg, []Probe{probe}, observed)
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "HTTPStatusCode") || strings.Contains(string(b), "http_status_code") ||
		!strings.Contains(string(b), "HTTP 503") {
		t.Fatalf("expected only the existing historical detail, got %s", b)
	}
	restored, err := replayResult(ProbeHTTP, StatusPass, s.Checks[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, fresh := restored.FreshHTTPResponseCode(); fresh {
		t.Fatal("replay treated historical response text as fresh")
	}
	d, err := ReplaySnapshot(s)
	want := Interpret(tg, []ProbeID{ProbeHTTP}, observed)
	if err != nil || d.Verdict != want.Verdict || d.Summary != want.Summary {
		t.Fatalf("replay changed verdict or summary: %+v, %v", d, err)
	}
}

func TestHTTPResponseScopeHTTPSHeadDoesNotFollowRedirect(t *testing.T) {
	const host = "scope.example"
	for _, code := range []int{302, 503} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			cert, roots := selfSignedCert(t, host)
			p := newPipeNet(t)
			var mu sync.Mutex
			var requests []string
			srv := &http.Server{
				TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}},
				ReadHeaderTimeout: time.Second,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					requests = append(requests, r.Method+" "+r.URL.Path)
					mu.Unlock()
					if code == 302 {
						w.Header().Set("Location", "/other")
					}
					w.WriteHeader(code)
				}),
			}
			p.serve(t, srv, func() error { return srv.ServeTLS(p, "", "") })
			ops := &netops{dialContext: p.dial, tlsRootCAs: roots}
			run := ops.httpProbe(host, 443, "https", ProbeTLS, nil)
			probe := Probe{ID: ProbeHTTPS, Run: wrapRun(func(ctx context.Context, _ map[ProbeID]ProbeResult) ProbeResult {
				return run(ctx, map[ProbeID]ProbeResult{ProbeTLS: {SelectedIP: net.ParseIP("192.0.2.10")}})
			})}
			r := RunAll(context.Background(), []Probe{probe}, time.Second)[ProbeHTTPS]
			got, fresh := r.FreshHTTPResponseCode()
			if !fresh || got != code || r.Status != StatusPass {
				t.Fatalf("response %d: got %d, fresh=%v, status=%v", code, got, fresh, r.Status)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(requests) != 1 || requests[0] != "HEAD /" {
				t.Fatalf("HTTPS requests = %v, want one HEAD /", requests)
			}
		})
	}
}
