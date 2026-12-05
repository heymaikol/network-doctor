package ui

import (
	"strings"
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
	if label, code := m.freshHTTPServerError(diagnostic.VerdictOK); label != "" || code != 0 {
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
	if label, _ := m.freshHTTPServerError(diagnostic.VerdictOK); label != "" {
		t.Fatalf("HTTP port 80 contaminated the HTTPS result: %q", label)
	}

	// If explicitly checking only the port-80 companion, name that scope.
	selected := m
	selected.probes = []diagnostic.Probe{{ID: diagnostic.ProbeHTTP, Name: "HTTP"}}
	selected.results = map[diagnostic.ProbeID]diagnostic.ProbeResult{diagnostic.ProbeHTTP: pass(503)}
	selected.refreshAnalysis()
	if label, code := selected.freshHTTPServerError(diagnostic.VerdictOK); label != "HTTP on port 80" || code != 503 {
		t.Fatalf("HTTP-only result = %q %d", label, code)
	}

	m.results[diagnostic.ProbeHTTPS] = pass(504)
	m.refreshAnalysis()
	if label, code := m.freshHTTPServerError(diagnostic.VerdictOK); label != "HTTPS" || code != 504 {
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
		if strings.Contains(answer, "looks healthy") || strings.Contains(answer, "Try first:") {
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
