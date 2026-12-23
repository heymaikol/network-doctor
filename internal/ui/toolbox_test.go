// Toolbox mode: the exit code.

package ui

import (
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// Toolbox mode with no chain run exits 0.
func TestToolboxExitZero(t *testing.T) {
	m := newModel(nil, true)
	if ExitCode(m) != 0 {
		t.Error("toolbox mode, no chain run, must exit 0")
	}
	// Once the chain runs and a probe fails, normal rules apply.
	m.started[diagnostic.ProbeIface] = true
	for _, probe := range m.probes {
		m.results[probe.ID] = diagnostic.ProbeResult{Status: diagnostic.StatusPass}
	}
	m.results[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail}
	if ExitCode(m) != 1 {
		t.Error("toolbox mode after a failed chain must exit 1")
	}
}

func TestToolboxBannerOffersOnlyBoundKeys(t *testing.T) {
	for _, tc := range []struct {
		name   string
		preset keyPreset
		drop   []keyAction
		remap  map[keyAction]string
		want   string
	}{
		{name: "default", preset: defaultPreset, want: "r check connection · space browse tools"},
		{name: "vim", preset: vimPreset, want: "r check connection · space browse tools"},
		{name: "actions only", preset: defaultPreset, drop: []keyAction{actRestart}, want: "space browse tools"},
		{name: "restart only", preset: defaultPreset, drop: []keyAction{actActions}, want: "r check connection"},
		{name: "remapped", preset: defaultPreset, remap: map[keyAction]string{actRestart: "f10", actActions: "f11"}, want: "f10 check connection · f11 browse tools"},
		{name: "neither", preset: defaultPreset, drop: []keyAction{actRestart, actActions}, want: "Network toolbox"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newModel(nil, true)
			preset := clonePreset(tc.preset)
			for _, act := range tc.drop {
				delete(preset[ctxList], act)
			}
			for act, key := range tc.remap {
				preset[ctxList][act] = []string{key}
			}
			m.keys = newKeymap(preset)
			if got := ansi.Strip(m.banner()); got != tc.want {
				t.Fatalf("toolbox banner = %q, want %q", got, tc.want)
			}
			// After a synthetic completed chain, Toolbox uses the ordinary
			// diagnostic banner with exactly the same results and bindings.
			m.started[diagnostic.ProbeIface] = true
			doneResults(&m, diagnostic.ProbeDNS)
			if !m.chainRan() || !m.allDone() {
				t.Fatal("fixture did not complete the synthetic chain")
			}
			ordinary := m
			ordinary.toolbox = false
			if got, want := m.banner(), ordinary.banner(); got != want || ansi.Strip(got) == tc.want {
				t.Fatalf("completed Toolbox banner = %q, ordinary banner = %q", got, want)
			}
		})
	}
}
