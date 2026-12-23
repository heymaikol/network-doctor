package ui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// TestAHealthyGeneralRunSaysHowToCheckOneSite holds that a clean result with
// no target names the key that asks for one, only while that key works, and
// that no other result does.
func TestAHealthyGeneralRunSaysHowToCheckOneSite(t *testing.T) {
	const offer = "\n  [r] check one website  ·  [R] retest"
	m := (answerScenario{}).build(t)
	if got := ansi.Strip(m.answerBlock()); !strings.Contains(got, offer) {
		t.Fatalf("no way on from a healthy result:\n%s", got)
	}
	if next := asModel(t, must(m.Update(keyPress("r")))); !next.entering {
		t.Error("the key does not ask for a target")
	}
	paused := m
	paused.paused = true
	unbound := m
	keys := clonePreset(defaultPreset)
	delete(keys[ctxList], actRestart)
	unbound.keys = newKeymap(keys)
	for name, other := range map[string]model{
		"short": m, "paused": paused, "unbound": unbound,
		"target": (answerScenario{target: "example.com:443"}).build(t),
		"failed": (answerScenario{over: map[diagnostic.ProbeID]diagnostic.ProbeResult{diagnostic.ProbeDNS: {Status: diagnostic.StatusFail}}}).build(t),
	} {
		if got := ansi.Strip(other.answerBlockFor(name != "short")); strings.Contains(got, "one website") || name != "target" && strings.Contains(got, "[r]") {
			t.Errorf("%s: offered as well:\n%s", name, got)
		}
	}
}
