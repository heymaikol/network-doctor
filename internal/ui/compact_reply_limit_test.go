package ui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func TestCompactReplyLimitShowsScopeWithoutLosingEvidence(t *testing.T) {
	const scope = "The page and sign-in were not tested."
	for _, tc := range []struct {
		name          string
		width, height int
		http, https   int
		job           bool
		want          bool
	}{
		{"minimum", 60, 7, 200, 204, false, true},
		{"short", 80, 8, 200, 204, false, true},
		{"narrow", 59, 8, 200, 204, false, false},
		{"shorter", 80, 6, 200, 204, false, false},
		{"taller", 80, 9, 200, 204, false, false},
		{"normal", 80, 24, 200, 204, false, false},
		{"missing-https", 80, 8, 200, 0, false, false},
		{"auth", 80, 8, 200, 401, false, false},
		{"companion-error", 80, 8, 503, 204, false, false},
		{"job", 80, 8, 200, 204, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := (answerScenario{target: "https://site.example", over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
				diagnostic.ProbeHTTP:  {Status: diagnostic.StatusPass, Dur: time.Millisecond, HTTPStatusCode: tc.http},
				diagnostic.ProbeHTTPS: {Status: diagnostic.StatusPass, Dur: time.Millisecond, HTTPStatusCode: tc.https, Detail: "Synthetic raw HTTPS reply"},
			}}).build(t)
			if tc.job {
				m.cur = jobState{name: "test fixture", display: "test fixture", status: JobRunning}
			}
			next, cmd := m.Update(tea.WindowSizeMsg{Width: tc.width, Height: tc.height})
			if cmd != nil {
				t.Fatal("resize requested unexpected work")
			}
			m = asModel(t, next)
			overview := ansi.Strip(m.View())
			if strings.Contains(overview, scope) != tc.want {
				t.Fatal(overview)
			}
			if !tc.want {
				return
			}
			if !strings.Contains(overview, "No obvious problem found") || !strings.Contains(overview, "site.example:443") ||
				!strings.Contains(overview, "details") || !strings.Contains(overview, "actions") ||
				strings.Contains(overview, "looks healthy") {
				t.Fatalf("lost target, verdict, or controls in scoped view:\n%s", overview)
			}
			m.selected = probeIndex(t, m, diagnostic.ProbeHTTPS)
			before := m.View()
			next, cmd = m.Update(keyPress("D"))
			if cmd != nil || !strings.Contains(ansi.Strip(next.View()), "Synthetic raw HTTPS reply") {
				t.Fatal("lost live check detail")
			}
			next, cmd = next.Update(tea.KeyMsg{Type: tea.KeyEsc})
			if cmd != nil || before != next.View() {
				t.Fatal("did not return to exact selection")
			}
		})
	}
}
