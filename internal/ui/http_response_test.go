package ui

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func TestHTTPResponseScopeVisibleWithChecksCollapsed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target string
		id     diagnostic.ProbeID
		label  string
	}{
		{"https", "https://scope.example", diagnostic.ProbeHTTPS, "HTTPS"},
		{"http", "http://scope.example", diagnostic.ProbeHTTP, "HTTP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := answerScenario{
				target: tc.target,
				over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
					tc.id: {Status: diagnostic.StatusPass, Dur: time.Millisecond, HTTPStatusCode: 503,
						Detail: tc.label + " 503 (responded)"},
				},
			}.build(t)
			m, view := renderAt(t, m)
			if collapsedRow(view) == "" {
				t.Fatalf("fixture lacks a collapsed check list:\n%s", ansi.Strip(view))
			}
			lines := viewLines(view)
			anchor := lineWith(lines, tc.label+" answered with status 503")
			if anchor < 0 || anchor >= firstBodyLine(lines) {
				t.Fatalf("5xx clue did not appear above collapsed checks:\n%s", ansi.Strip(view))
			}
			for _, want := range []string{"did not test whether the app works", "Compare the app's error",
				"application health was not tested"} {
				if !strings.Contains(ansi.Strip(view), want) {
					t.Errorf("missing %q in %s", want, ansi.Strip(view))
				}
			}
			if strings.Contains(ansi.Strip(view), "looks healthy") {
				t.Error("banner still asserts health")
			}
			t.Logf("collapsed %s answer:\n%s", tc.label, strings.Join(lines[:firstBodyLine(lines)], "\n"))
			if !strings.Contains(ansi.Strip(m.bannerFor(false)), "answered with status 503") {
				t.Error("compact banner lost the observation")
			}
			summary, verdict := m.diagnose()
			if verdict != diagnostic.VerdictOK || ExitCode(m) != 0 || !strings.Contains(summary, "looks healthy") {
				t.Fatalf("presentation altered the original result: %q %q exit %d", summary, verdict, ExitCode(m))
			}
		})
	}
}

func TestHTTPResponseScopeControlsAndSelectedChecks(t *testing.T) {
	for _, tc := range []struct {
		name         string
		responseCode int
		duration     time.Duration
		detail       string
	}{
		{"healthy", 200, time.Millisecond, "HTTPS 200 (responded)"},
		{"redirect", 302, time.Millisecond, "HTTPS 302 (responded)"},
		{"authentication", 401, time.Millisecond, "HTTPS 401 (responded)"},
		{"method not allowed", 405, time.Millisecond, "HTTPS 405 (responded)"},
		{"rate limit", 429, time.Millisecond, "HTTPS 429 (responded)"},
		{"historical text", 0, time.Millisecond, "HTTPS 503 (responded)"},
		{"reused", 503, 0, "HTTPS 503 (responded)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := answerScenario{target: "https://scope.example", over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
				diagnostic.ProbeHTTPS: {Status: diagnostic.StatusPass, Dur: tc.duration, HTTPStatusCode: tc.responseCode,
					Detail: tc.detail, DetailKey: "503"},
			}}.build(t)
			_, view := renderAt(t, m)
			if !strings.Contains(ansi.Strip(view), "No obvious problem found") ||
				strings.Contains(ansi.Strip(view), "answered with status") {
				t.Fatalf("ordinary answer changed:\n%s", ansi.Strip(view))
			}
		})
	}
	target := mustTarget(t, "https://scope.example")
	m := newModel(target, false)
	m.probes = []diagnostic.Probe{{ID: diagnostic.ProbeHTTPS, Name: "HTTPS"}}
	m.results = map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbeHTTPS: {Status: diagnostic.StatusPass, Dur: time.Millisecond, HTTPStatusCode: 503},
	}
	m.refreshAnalysis()
	summary, verdict := m.diagnose()
	_, view := renderAt(t, m)
	if summary != "Selected checks passed." || verdict != diagnostic.VerdictOK || ExitCode(m) != 0 ||
		!strings.Contains(ansi.Strip(view), "HTTPS answered with status 503") {
		t.Fatalf("selected behavior changed: %q %s %d\n%s", summary, verdict, ExitCode(m), ansi.Strip(view))
	}
	m.probes = []diagnostic.Probe{{ID: diagnostic.ProbeTLS, Name: "TLS"}}
	m.results[diagnostic.ProbeTLS] = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: time.Millisecond}
	// A stale result edge case: an unselected row must never qualify a banner.
	m.refreshAnalysis()
	if label, code, _ := m.httpAnswer(diagnostic.VerdictOK); label != "" || code != 0 {
		t.Fatalf("unselected result leaked: %s:%d", label, code)
	}
}

func TestHTTPResponseScopePausedAndCompanion(t *testing.T) {
	pass := func(code int) diagnostic.ProbeResult {
		return diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: time.Millisecond, HTTPStatusCode: code}
	}
	m := answerScenario{target: "https://scope.example:8443", over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbeHTTPS: pass(200), diagnostic.ProbeHTTP: pass(503),
	}}.build(t)
	if label, _, _ := m.httpAnswer(diagnostic.VerdictOK); label != "" {
		t.Fatalf("HTTP port 80 contaminated the HTTPS result: %q", label)
	}

	// If explicitly checking only the port-80 companion, name that scope.
	selected := m
	selected.probes = []diagnostic.Probe{{ID: diagnostic.ProbeHTTP, Name: "HTTP"}}
	selected.results = map[diagnostic.ProbeID]diagnostic.ProbeResult{diagnostic.ProbeHTTP: pass(503)}
	selected.refreshAnalysis()
	if label, code, _ := selected.httpAnswer(diagnostic.VerdictOK); label != "HTTP on port 80" || code != 503 {
		t.Fatalf("HTTP-only result = %q %d", label, code)
	}

	m.results[diagnostic.ProbeHTTPS] = pass(504)
	m.refreshAnalysis()
	if label, code, _ := m.httpAnswer(diagnostic.VerdictOK); label != "HTTPS" || code != 504 {
		t.Fatalf("with two web responses got %q %d", label, code)
	}
	m.watch, m.paused = true, true
	m.lastPassAt = time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)
	m.pausedAt = m.lastPassAt.Add(time.Second)
	for _, elaborate := range []bool{false, true} {
		answer := ansi.Strip(m.bannerFor(elaborate))
		for _, want := range []string{"Last completed pass: HTTPS answered with status 504",
			"nothing is observed now"} {
			if !strings.Contains(answer, want) {
				t.Errorf("paused banner lacks %q:\n%s", want, answer)
			}
		}
		if strings.Contains(answer, "looks healthy") || strings.Contains(answer, "Next step:") {
			t.Errorf("paused banner appears live:\n%s", answer)
		}
	}
	m.paused = false
	m.results[diagnostic.ProbeHTTPS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail,
		Dur: time.Millisecond, Cause: diagnostic.ConnectionCauseClosed}
	m.refreshAnalysis()
	if _, v := m.diagnose(); v != diagnostic.VerdictService || ExitCode(m) != 1 ||
		strings.Contains(ansi.Strip(m.bannerFor(true)), "answered with status") {
		t.Fatal("the actual no-response failure was not preserved")
	}
}

// httpsWatch drives the real TUI Watch scheduler and cache, with no network
// traffic. The site answers with code, and requests counts what it was asked.
func httpsWatch(t *testing.T, code, requests *atomic.Int32) (model, *fakeWatchClock) {
	t.Helper()
	clock := newFakeWatchClock()
	target := mustTarget(t, "https://scope.example")
	m := NewWithSelection(target, nil, false, true, "", "test",
		diagnostic.DefaultPublicDNS, true, diagnostic.ProbeSelection{},
		func(m *model) { m.now = clock.Now }).(model)
	prevEvery := WatchEvery
	WatchEvery = time.Millisecond
	t.Cleanup(func() { WatchEvery = prevEvery })
	m.graph = func(*diagnostic.Target) []diagnostic.Probe {
		probes := tuiFakeProbes(target, &tuiLink{})
		for i := range probes {
			if probes[i].ID == diagnostic.ProbeHTTPS {
				probes[i].Run = func(context.Context, map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
					requests.Add(1)
					return diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: time.Millisecond, HTTPStatusCode: int(code.Load())}
				}
			}
		}
		return probes
	}
	return m, clock
}

// A site that never answered with a server error gets the ordinary answer in
// Watch too, whether a pass asked it or reused what it said.
func TestWatchKeepsTheOrdinaryAnswerWithoutAServerError(t *testing.T) {
	var code, requests atomic.Int32
	code.Store(200)
	m, clock := httpsWatch(t, &code, &requests)
	m.buildPass()
	m = settleWatch(t, m, m.Init())
	for pass := range 3 {
		if pass > 0 {
			clock.advance(5 * time.Second)
			m = startWatchPass(t, m)
		}
		if answer := ansi.Strip(m.bannerFor(false)); !strings.Contains(answer, "No obvious problem found") || strings.Contains(answer, "status 200") {
			t.Errorf("pass %d: ordinary answer changed:\n%s", pass+1, answer)
		}
	}
	if _, reused := m.results[diagnostic.ProbeHTTPS].ReusedFrom(); !reused || requests.Load() != 1 {
		t.Fatalf("the last pass reused nothing: %d requests", requests.Load())
	}
	// A new question starts without the server error of the last one.
	code.Store(503)
	clock.advance(time.Minute)
	m = startWatchPass(t, m)
	if !m.serverErrorSeen {
		t.Fatal("the server error was not noticed")
	}
	if m.applyTarget(m.target, true); m.serverErrorSeen {
		t.Error("a new question kept the server error of the last one")
	}
}

// A change in the responder while HTTPS is reused must not read as recovery.
func TestHTTPResponseScopeWatchDoesNotClaimRecovery(t *testing.T) {
	var code, requests atomic.Int32
	code.Store(503)
	m, clock := httpsWatch(t, &code, &requests)
	check := func(pass model, headline, technical string, wantRequests int32, wantReuse bool) {
		t.Helper()
		row := pass.results[diagnostic.ProbeHTTPS]
		if _, reused := row.ReusedFrom(); reused != wantReuse || requests.Load() != wantRequests {
			t.Fatalf("cache or request count: reused=%v, requests=%d, want %v/%d", reused, requests.Load(), wantReuse, wantRequests)
		}
		_, view := renderAt(t, pass)
		if collapsedRow(view) == "" {
			t.Fatalf("fixture lacks collapsed checks:\n%s", ansi.Strip(view))
		}
		for _, answer := range []string{ansi.Strip(view), ansi.Strip(pass.bannerFor(false))} {
			if !strings.Contains(answer, headline) || !strings.Contains(answer, technical) {
				t.Errorf("missing observation in:\n%s", answer)
			}
			lower := strings.ToLower(answer)
			for _, forbidden := range []string{"recover", "restored", "looks healthy", "no obvious problem found"} {
				if strings.Contains(lower, forbidden) {
					t.Errorf("unsubstantiated %q in:\n%s", forbidden, answer)
				}
			}
		}
		if _, verdict := pass.diagnose(); verdict != diagnostic.VerdictOK || ExitCode(pass) != 0 ||
			len(pass.incidents.Incidents()) != 0 {
			t.Fatal("a response change affected the reachability verdict, exit code, or incident history")
		}
	}

	m.buildPass()
	m = settleWatch(t, m, m.Init())
	check(m, "HTTPS answered with status 503", "application health was not tested", 1, false)
	code.Store(200)
	clock.advance(5 * time.Second)
	m = startWatchPass(t, m)
	check(m, "Earlier HTTPS answer: status 503", "No new HTTPS response was measured", 1, true)
	paused := m
	paused.paused, paused.pausedAt = true, clock.Now()
	for _, elaborate := range []bool{false, true} {
		answer := ansi.Strip(paused.bannerFor(elaborate))
		for _, want := range []string{"Earlier HTTPS answer: status 503", "No new HTTPS response", "nothing is observed now"} {
			if !strings.Contains(answer, want) {
				t.Errorf("paused reuse lacks %q:\n%s", want, answer)
			}
		}
	}
	clock.advance(time.Minute)
	m = startWatchPass(t, m)
	check(m, "HTTPS answered with status 200", "application health was not tested", 2, false)
	clock.advance(5 * time.Second)
	m = startWatchPass(t, m)
	check(m, "Earlier HTTPS answer: status 200", "No new HTTPS response was measured", 2, true)
}
