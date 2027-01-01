package ui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	saved "github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// Fill the actual stock graph without starting probe commands or opening
// sockets. Accept through stock's completed probe event in the caller.
func caseHTTPSFirstPromptResults(m *model, auxiliaryNA bool) probeDoneMsg {
	m.starting = false
	for _, probe := range m.probes {
		r := diagnostic.ProbeResult{ID: probe.ID, Status: diagnostic.StatusPass, Dur: time.Millisecond, Detail: "fixture pass"}
		switch probe.ID {
		case diagnostic.ProbeProxy:
			if auxiliaryNA {
				r.Status, r.Detail = diagnostic.StatusNA, "no environment proxy applies to the HTTPS reference request"
			}
		case diagnostic.ProbeSSID:
			if auxiliaryNA {
				r.Status, r.Detail = diagnostic.StatusNA, "Wi-Fi network unavailable"
			}
		case diagnostic.ProbeHTTP:
			r.HTTPStatusCode, r.DetailKey = 200, "200"
		case diagnostic.ProbeHTTPS:
			r.HTTPStatusCode, r.DetailKey = 204, "204"
		}
		m.started[probe.ID], m.results[probe.ID] = true, r
	}
	m.analysisReady = false
	last := m.probes[len(m.probes)-1].ID
	return probeDoneMsg{id: last, gen: m.generation, res: m.results[last]}
}

func TestPrivateCaseHTTPSMeasuredAuxiliaryNA(t *testing.T) {
	for _, tc := range []struct {
		name           string
		id             diagnostic.ProbeID
		mutate         func(*diagnostic.ProbeResult)
		mutateAccepted func(*saved.Check)
	}{
		{name: "matching measured auxiliary N/A"},
		{name: "only live N/A", id: diagnostic.ProbeProxy, mutateAccepted: func(c *saved.Check) { c.Status = saved.StatusPass }},
		{name: "only accepted N/A", id: diagnostic.ProbeSSID, mutate: func(r *diagnostic.ProbeResult) { r.Status = diagnostic.StatusPass }},
		{name: "auxiliary did not run in accepted result", id: diagnostic.ProbeProxy, mutateAccepted: func(c *saved.Check) { c.Ran = false }},
		{name: "auxiliary live evidence has no timing", id: diagnostic.ProbeSSID, mutate: func(r *diagnostic.ProbeResult) { r.Dur = 0 }},
		{name: "auxiliary skip", id: diagnostic.ProbeProxy, mutate: func(r *diagnostic.ProbeResult) { r.Status = diagnostic.StatusSkip }, mutateAccepted: func(c *saved.Check) { c.Status = saved.StatusSkip }},
		{name: "auxiliary warning", id: diagnostic.ProbeSSID, mutate: func(r *diagnostic.ProbeResult) { r.Status = diagnostic.StatusWarn }, mutateAccepted: func(c *saved.Check) { c.Status = saved.StatusWarn }},
		{name: "auxiliary portal", id: diagnostic.ProbeProxy, mutate: func(r *diagnostic.ProbeResult) { r.Portal = &diagnostic.Portal{} }},
		{name: "non-auxiliary N/A", id: diagnostic.ProbePMTU, mutate: func(r *diagnostic.ProbeResult) { r.Status = diagnostic.StatusNA }, mutateAccepted: func(c *saved.Check) { c.Status = saved.StatusNA }},
		{name: "required HTTP is N/A", id: diagnostic.ProbeHTTP, mutate: func(r *diagnostic.ProbeResult) { r.Status = diagnostic.StatusNA }, mutateAccepted: func(c *saved.Check) { c.Status = saved.StatusNA }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := caseHTTPSReceiptFixture(t, "https://site.example")
			msg := caseHTTPSFirstPromptResults(&m, true)
			next, _ := m.Update(msg)
			m = next.(model)
			if m.accepted == nil || m.results[diagnostic.ProbeProxy].Status != diagnostic.StatusNA || m.results[diagnostic.ProbeSSID].Status != diagnostic.StatusNA {
				t.Fatal("fixture did not accept both real default auxiliary rows")
			}
			for i, probe := range m.probes {
				if probe.ID != tc.id {
					continue
				}
				if tc.mutate != nil {
					r := m.results[tc.id]
					tc.mutate(&r)
					m.results[tc.id] = r
				}
				if tc.mutateAccepted != nil {
					tc.mutateAccepted(&m.accepted.snap.Checks[i])
				}
				break
			}
			p := WithCasePreviewModel(m).(casePreview)
			want := tc.id == ""
			if p.entryAvailable() != want || strings.Contains(p.View(), casePreviewCue) != want {
				t.Fatalf("Case admits the wrong live/accepted evidence:\n%s", p.View())
			}
			got, cmd := p.Update(keyPress("C"))
			active := got.(casePreview)
			if cmd != nil || (active.panel == 1) != want || (!want && active.View() != active.inner.View()) {
				t.Fatal("wrong entry or stock fallback")
			}
		})
	}
}

func TestPrivateCaseHTTPSDirectFirstPromptOnly(t *testing.T) {
	for _, acceptedGeneral := range []bool{false, true} {
		for _, later := range []string{"new target", "retest"} {
			name := later + "/before-general-completes"
			if acceptedGeneral {
				name = later + "/after-general-accepted"
			}
			t.Run(name, func(t *testing.T) {
				m := newModel(nil, false)
				m.width, m.height = 80, 24
				if acceptedGeneral {
					msg := caseHTTPSFirstPromptResults(&m, true)
					next, _ := m.Update(msg)
					m = next.(model)
					if m.accepted == nil {
						t.Fatal("expected accepted general run")
					}
				}
				p := WithCasePreviewModel(m).(casePreview)
				update := func(msg tea.Msg) tea.Cmd {
					t.Helper()
					next, cmd := p.Update(msg)
					p = next.(casePreview)
					return cmd
				}
				prompt := func(raw string) tea.Cmd {
					t.Helper()
					update(keyPress("r"))
					if !p.inner.entering {
						t.Fatal("stock prompt did not open")
					}
					p.inner.input.SetValue(raw)
					return update(tea.KeyMsg{Type: tea.KeyEnter})
				}
				// A rejected draft and Escape are not committed runs.
				prompt("not a target")
				if !p.inner.entering || p.inner.generation != 0 || p.firstHTTPSPrompt != nil {
					t.Fatal("invalid draft minted provenance")
				}
				update(tea.KeyMsg{Type: tea.KeyEsc})
				if prompt("https://site.example") == nil || p.inner.generation != 1 || p.inner.accepted != nil || p.firstHTTPSPrompt != p.inner.target || p.firstHTTPSPrompt == nil {
					t.Fatal("first committed stock website prompt not observed")
				}
				if strings.Contains(p.View(), casePreviewCue) {
					t.Fatal("in-flight question was admitted")
				}
				old := p.inner.probes[len(p.inner.probes)-1].ID
				update(probeDoneMsg{id: old, gen: 0, res: diagnostic.ProbeResult{Status: diagnostic.StatusPass}})
				if p.inner.accepted != nil {
					t.Fatal("stale completion was accepted")
				}
				update(caseHTTPSFirstPromptResults(&p.inner, true))
				if p.inner.accepted == nil || !strings.HasSuffix(p.View(), casePreviewCue) {
					t.Fatal("accepted website result did not offer Case")
				}
				update(keyPress("C"))
				if p.panel != 1 || !strings.Contains(p.View(), "Website reply recorded") {
					t.Fatal("website receipt did not open")
				}
				update(tea.KeyMsg{Type: tea.KeyEsc})
				if later == "retest" {
					update(keyPress("R"))
				} else if prompt("https://another.example") == nil {
					t.Fatal("second target did not start")
				}
				if p.inner.generation != 2 || p.firstHTTPSPrompt != nil {
					t.Fatal("first-target provenance leaked to a later generation")
				}
				update(caseHTTPSFirstPromptResults(&p.inner, true))
				if p.inner.accepted == nil || p.entryAvailable() || p.View() != p.inner.View() {
					t.Fatal("later accepted run must stay exact stock")
				}
				update(keyPress("C"))
				if p.panel != 0 || p.View() != p.inner.View() {
					t.Fatal("later run opened a receipt")
				}
			})
		}
	}
}
