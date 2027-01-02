package ui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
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
			anchor := lineWith(lines, "! Connected, but "+map[bool]string{true: "port 80 answered with", false: "got"}[tc.label == "HTTP on port 80"]+" an error (503)")
			if anchor < 0 || anchor >= firstBodyLine(lines) {
				t.Fatalf("5xx clue did not appear above collapsed checks:\n%s", ansi.Strip(view))
			}
			for _, want := range []string{"Your connection reached a server", "Open it in your browser",
				"application health was not tested"} {
				if !strings.Contains(ansi.Strip(view), want) {
					t.Errorf("missing %q in %s", want, ansi.Strip(view))
				}
			}
			if strings.Contains(ansi.Strip(view), "This HEAD request") {
				t.Error("the plain sentences name a request method")
			}
			if strings.Contains(ansi.Strip(view), "looks healthy") {
				t.Error("banner still asserts health")
			}
			t.Logf("collapsed %s answer:\n%s", tc.label, strings.Join(lines[:firstBodyLine(lines)], "\n"))
			if !strings.Contains(ansi.Strip(m.bannerFor(false)), "got an error (503)") {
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
		!strings.Contains(ansi.Strip(view), "got an error (503)") {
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
		for _, want := range []string{"Last completed pass: Connected, but got an error (504)",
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

// Drive the real TUI Watch scheduler and cache, with no network traffic. A
// change in the responder while HTTPS is reused must not read as recovery.
func TestHTTPResponseScopeWatchDoesNotClaimRecovery(t *testing.T) {
	clock := newFakeWatchClock()
	target := mustTarget(t, "https://scope.example")
	m := NewWithSelection(target, nil, false, true, "", "test",
		diagnostic.DefaultPublicDNS, true, diagnostic.ProbeSelection{},
		func(m *model) { m.now = clock.Now }).(model)
	prevEvery := WatchEvery
	WatchEvery = time.Millisecond
	t.Cleanup(func() { WatchEvery = prevEvery })
	var code, requests atomic.Int32
	code.Store(503)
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
		if got, want := pass.shownStatus(diagnostic.ProbeHTTPS), pass.answerStatus(diagnostic.VerdictOK); got != want {
			t.Errorf("row = %v, headline = %v", got, want)
		}
		if wantReuse && strings.Contains(pass.report(), "next action: Open ") {
			t.Errorf("reused answer offers a fresh step:\n%s", pass.report())
		}
		if _, verdict := pass.diagnose(); verdict != diagnostic.VerdictOK || ExitCode(pass) != 0 ||
			len(pass.incidents.Incidents()) != 0 {
			t.Fatal("a response change affected the reachability verdict, exit code, or incident history")
		}
	}

	m.buildPass()
	m = settleWatch(t, m, m.Init())
	check(m, "Connected, but got an error (503)", "application health was not tested", 1, false)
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

// Only replies that turn the visitor away are amber, and the verdict and the
// recorded check stay what was measured.
func TestHTTPReplyWarnsOnlyWhenTurnedAway(t *testing.T) {
	for code, want := range map[int]diagnostic.Status{
		200: diagnostic.StatusPass, 301: diagnostic.StatusPass, 401: diagnostic.StatusPass,
		403: diagnostic.StatusPass, 404: diagnostic.StatusPass, 405: diagnostic.StatusPass,
		429: diagnostic.StatusPass, 500: diagnostic.StatusWarn, 502: diagnostic.StatusWarn,
		503: diagnostic.StatusWarn, 504: diagnostic.StatusWarn,
		511: diagnostic.StatusWarn,
	} {
		m := answerScenario{
			target: "https://example.com",
			over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
				diagnostic.ProbeHTTPS: {Status: diagnostic.StatusPass, Dur: time.Millisecond, HTTPStatusCode: code},
			},
		}.build(t)
		_, verdict := m.diagnose()
		if verdict != diagnostic.VerdictOK || m.results[diagnostic.ProbeHTTPS].Status != diagnostic.StatusPass {
			t.Fatalf("%d changed the measurement: %s", code, verdict)
		}
		if got := m.answerStatus(verdict); got != want {
			t.Errorf("%d answer = %v, want %v", code, got, want)
		}
		if got := m.shownStatus(diagnostic.ProbeHTTPS); got != want {
			t.Errorf("%d row = %v, want %v", code, got, want)
		}
		if rows, _ := m.compactRows(); want == diagnostic.StatusWarn && !slices.ContainsFunc(rows, func(i int) bool {
			return m.probes[i].ID == diagnostic.ProbeHTTPS
		}) {
			t.Errorf("%d row is folded away with the passing ones", code)
		}
		if want == diagnostic.StatusWarn {
			// A narrow screen wraps the sentence, so compare without the breaks.
			head := fmt.Sprintf("got an error (%d)", code)
			if code == 511 {
				head = "may need you to sign in (511)"
			}
			for _, width := range []int{40, 100} {
				u, _ := m.Update(tea.WindowSizeMsg{Width: width, Height: 40})
				view := ansi.Strip(asModel(t, u).View())
				if !strings.Contains(strings.Join(strings.Fields(view), " "), head) ||
					strings.Contains(view, "website problem") {
					t.Errorf("%d at %d columns:\n%s", code, width, view)
				}
			}
			_, view := renderAt(t, m)
			note := "error reply"
			if code == 511 {
				note = "may need sign-in"
			}
			if !strings.Contains(ansi.Strip(view), note) {
				t.Errorf("%d map lacks %q:\n%s", code, note, ansi.Strip(view))
			}
		}
		if line := m.verdictLine(); !strings.HasPrefix(line, want.String()+": ") {
			t.Errorf("%d report line = %q", code, line)
		}
		// The saved report marks the row as the screen does and keeps its step.
		report := m.report()
		for _, probe := range m.probes {
			if probe.ID == diagnostic.ProbeHTTPS && !strings.Contains(report, fmt.Sprintf("[%s] %s: ", want, probe.Name)) {
				t.Errorf("%d report row is not %v:\n%s", code, want, report)
			}
		}
		if got := strings.Contains(report, "next action: Open "); got != (want == diagnostic.StatusWarn) {
			t.Errorf("%d report next step = %v:\n%s", code, got, report)
		}
	}
}

// The port 80 companion says nothing about a selected HTTPS endpoint, so it
// must not turn a row or a map box amber under a green answer.
func TestHTTPCompanionErrorStaysQuiet(t *testing.T) {
	m := answerScenario{
		target: "https://example.com",
		over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
			diagnostic.ProbeHTTPS: {Status: diagnostic.StatusPass, Dur: time.Millisecond, HTTPStatusCode: 200},
			diagnostic.ProbeHTTP:  {Status: diagnostic.StatusPass, Dur: time.Millisecond, HTTPStatusCode: 503},
		},
	}.build(t)
	if _, ok := m.results[diagnostic.ProbeHTTP]; !ok {
		t.Fatal("fixture has no companion check")
	}
	if got := m.shownStatus(diagnostic.ProbeHTTP); got != diagnostic.StatusPass {
		t.Errorf("companion row = %v", got)
	}
	if report := m.report(); strings.Contains(report, "[WARN]") || strings.Contains(report, "next action: Open ") {
		t.Errorf("report blames the companion:\n%s", report)
	}
	_, view := renderAt(t, m)
	if strings.Contains(ansi.Strip(view), "website problem") {
		t.Errorf("map blames the site:\n%s", ansi.Strip(view))
	}
}
