package diagnostic

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

// detailKeyPeer is a netops whose one dial reaches a peer that reads the request
// headers, writes reply, and hangs up. net.Pipe keeps the exchange in memory, so
// the test needs neither a socket nor root.
func detailKeyPeer(reply string) *netops {
	return &netops{dialContext: func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			br := bufio.NewReader(server)
			for {
				line, err := br.ReadString('\n')
				if err != nil || line == "\r\n" {
					break
				}
			}
			_, _ = server.Write([]byte(reply))
		}()
		return client, nil
	}}
}

// runDetailKeyProbe runs the plain HTTP row against a peer built by detailKeyPeer.
func runDetailKeyProbe(t *testing.T, ops *netops) ProbeResult {
	t.Helper()
	deps := map[ProbeID]ProbeResult{ProbeTargetTCP: {SelectedIP: net.ParseIP("192.0.2.1")}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return ops.httpProbe("example.com", 80, "http", ProbeTargetTCP, nil)(ctx, deps)
}

// A responding row records the status it answered with, and nothing else in
// its key: the timing in a row's duration and the sentence in Detail stay out.
func TestDetailKeyIsTheHTTPStatusOfAResponse(t *testing.T) {
	for _, code := range []string{"503", "200"} {
		reply := "HTTP/1.1 " + code + " Status\r\nContent-Length: 0\r\n\r\n"
		r := runDetailKeyProbe(t, detailKeyPeer(reply))
		if r.Status != StatusPass {
			t.Fatalf("%s: status = %v, want PASS: any response passes this row", code, r.Status)
		}
		if r.DetailKey != code {
			t.Errorf("%s: DetailKey = %q, want %q", code, r.DetailKey, code)
		}
		if !strings.Contains(r.Detail, code+" (responded)") {
			t.Errorf("%s: Detail = %q, want the same status in the sentence", code, r.Detail)
		}
	}
}

// A row that never got a response has no status to key on, so its key stays
// empty and a comparison sees no detail to compare.
func TestDetailKeyEmptyWithoutAResponse(t *testing.T) {
	r := runDetailKeyProbe(t, detailKeyPeer(""))
	if r.Status != StatusFail {
		t.Fatalf("status = %v, want FAIL for a peer that hangs up silently", r.Status)
	}
	if r.DetailKey != "" {
		t.Errorf("DetailKey = %q on a row with no response, want empty", r.DetailKey)
	}
}

// The key is runtime only: a snapshot built from the row never carries it, so
// the artifact and everything read from it see the same rows as before.
func TestDetailKeyStaysOutOfTheSnapshot(t *testing.T) {
	const sentinel = "zz-detail-key-zz"
	probes := []Probe{{ID: ProbeHTTP, Name: "HTTP example.com"}}
	results := map[ProbeID]ProbeResult{ProbeHTTP: {Status: StatusPass, Detail: "HTTP 200 (responded)", DetailKey: sentinel}}

	b, err := json.Marshal(BuildSnapshot(nil, probes, results))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), sentinel) {
		t.Errorf("the snapshot carries the runtime detail key: %s", b)
	}
}
