package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func TestPortalAdviceKeepsTrustAheadOfSignIn(t *testing.T) {
	for _, target := range []string{"", "fixture.example:443"} {
		t.Run("target="+target, func(t *testing.T) {
			const observation = "synthetic reference observation"
			const redirect = "https://recorded-portal.example/receipt"
			over := map[diagnostic.ProbeID]diagnostic.ProbeResult{
				diagnostic.ProbeInternet: {Status: diagnostic.StatusFail, Dur: time.Millisecond, Detail: observation, Portal: &diagnostic.Portal{RedirectURL: redirect}},
			}
			for _, id := range []diagnostic.ProbeID{diagnostic.ProbeTargetTCP, diagnostic.ProbePMTU, diagnostic.ProbeTLS, diagnostic.ProbeHTTP, diagnostic.ProbeHTTPS} {
				over[id] = diagnostic.SkipPrereq(id)
			}
			m := (answerScenario{target: target, over: over}).build(t)
			for _, size := range [][2]int{{40, 8}, {40, 20}, {80, 24}} {
				m.width, m.height = size[0], size[1]
				visible := strings.Join(strings.Fields(ansi.Strip(m.View())), " ")
				for _, want := range []string{"On a known, trusted network", "your device's network sign-in prompt.", "Unsure? Verify with the operator."} {
					if !strings.Contains(visible, want) {
						t.Fatalf("%v missing %q: %s", size, want, visible)
					}
				}
				for _, unwanted := range []string{"Then press", "press p for ping", "visit any website", redirect} {
					if strings.Contains(visible, unwanted) {
						t.Fatalf("%v unexpected %q: %s", size, unwanted, visible)
					}
				}
			}
			if got := m.results[diagnostic.ProbeInternet]; got.Portal == nil || got.Portal.RedirectURL != redirect || got.Detail != observation {
				t.Fatalf("raw reference evidence changed: %+v", got)
			}
			at := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
			paused := m.verdictBanner(true, watchPause{paused: true, lastPassAt: at, pausedAt: at.Add(time.Minute)}, "", accountBeside)
			if !strings.Contains(paused, "Verdict from the pass at") || !strings.Contains(paused, "nothing is observed now.") {
				t.Fatalf("paused context was lost: %s", paused)
			}
		})
	}
}

func TestPortalAdviceDoesNotTreatOrdinaryEgressFailureAsPortal(t *testing.T) {
	const observation = "synthetic reference connection failure"
	model := (answerScenario{over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbeInternet: {Status: diagnostic.StatusFail, Dur: time.Millisecond, Detail: observation},
	}}).build(t)
	model.width, model.height = 80, 24
	model.reasons = true
	text := ansi.Strip(model.View())
	if strings.Contains(text, "trusted network") || strings.Contains(text, "sign-in prompt") ||
		!strings.Contains(text, observation) {
		t.Fatalf("ordinary reference failure received portal guidance or lost evidence:\n%s", text)
	}
}

// TestAnAnswerWithoutAFirstStepKeepsItsAdvice: a sign-in page has no "Try
// first" line, so its technical account is open at once, beside the checks too.
func TestAnAnswerWithoutAFirstStepKeepsItsAdvice(t *testing.T) {
	m := (answerScenario{over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbeInternet: {Status: diagnostic.StatusFail, Dur: time.Millisecond, Detail: "synthetic reference observation", Portal: &diagnostic.Portal{RedirectURL: "https://recorded-portal.example/receipt"}},
	}}).build(t)
	m.width, m.height = 100, 40
	rem, ok := m.remediation()
	if !ok || m.account() != accountClosed || !strings.Contains(m.banner(), "Technical: ") {
		t.Fatalf("remedy %v, account %v, banner:\n%s", ok, m.account(), ansi.Strip(m.banner()))
	}
	text := func(rows []string) string {
		return strings.Join(strings.Fields(ansi.Strip(strings.Join(rows, " "))), " ")
	}
	beside := text(m.detailRows(false, 100))
	for _, want := range append([]string{rem.Why, rem.Expect}, rem.Steps...) {
		if want != "" && !strings.Contains(beside, strings.Join(strings.Fields(want), " ")) {
			t.Errorf("missing beside the checks: %q in\n%s", want, beside)
		}
	}
}
