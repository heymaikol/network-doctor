// Toolbox mode: the exit code.

package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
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
		{name: "default", preset: defaultPreset, want: "space browse tools · r start checks"},
		{name: "vim", preset: vimPreset, want: "space browse tools · r start checks"},
		{name: "actions only", preset: defaultPreset, drop: []keyAction{actRestart}, want: "space browse tools"},
		{name: "restart only", preset: defaultPreset, drop: []keyAction{actActions}, want: "r start checks"},
		{name: "remapped", preset: defaultPreset, remap: map[keyAction]string{actRestart: "f10", actActions: "f11"}, want: "f11 browse tools · f10 start checks"},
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

// A banner describes the effective dispatcher, not just advertised bindings.
func TestDeferredToolboxOffersOnlyReachableKeys(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		restart, actions, top          []string
		want                           string
		restartVisible, actionsVisible bool
	}{
		{"shadowed restart", []string{"g g"}, []string{" "}, []string{"g"}, "space browse tools", false, true},
		{"shadowed alias", []string{"g g", "r"}, []string{" "}, []string{"g"}, "space browse tools · r start checks", true, true},
		{"duplicate exact key", []string{"r"}, []string{"r"}, []string{"home"}, "r browse tools", false, true},
		{"reserved interrupt", []string{"ctrl+c"}, nil, []string{"home"}, "Network toolbox", false, false},
		{"reachable chord", []string{"r"}, []string{"g x"}, []string{"home"}, "gx browse tools · r start checks", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newModel(nil, true)
			m.tools = nil
			m.width, m.height = 80, 24
			p := clonePreset(defaultPreset)
			p[ctxList][actRestart], p[ctxList][actActions], p[ctxList][actTop] = tc.restart, tc.actions, tc.top
			m.keys = newKeymap(p)
			if got := ansi.Strip(m.banner()); got != tc.want {
				t.Errorf("banner %q, want %q", got, tc.want)
			}
			for _, help := range []string{m.renderHelpView(true), m.compactHelpView(true)} {
				plain := ansi.Strip(help)
				if strings.Contains(plain, "run the checks") != tc.restartVisible || strings.Contains(plain, "actions") != tc.actionsVisible {
					t.Errorf("phantom or missing deferred footer %q", plain)
				}
			}
			if tc.name == "reachable chord" {
				n, cmd := m.Update(keyPress("g"))
				if cmd != nil {
					t.Fatal("chord prefix unexpectedly dispatched")
				}
				got := asModel(t, n)
				n, cmd = got.Update(keyPress("x"))
				if cmd != nil || !asModel(t, n).actionsOpen {
					t.Fatal("advertised Actions chord did not open")
				}
				opened := asModel(t, n)
				n, cmd = opened.Update(tea.KeyMsg{Type: tea.KeyEsc})
				if cmd != nil || asModel(t, n).actionsOpen {
					t.Fatal("Esc failed to close Actions")
				}
			}
		})
	}
}
