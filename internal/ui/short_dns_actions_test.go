package ui

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func shortDNSFixture(t *testing.T, target string) model {
	over := map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbeDNS:       {Status: diagnostic.StatusFail, Dur: time.Millisecond, Detail: "Synthetic no A or AAAA record"},
		diagnostic.ProbeInternet:  {Status: diagnostic.StatusPass, Dur: time.Millisecond, Families: &diagnostic.FamilyConnectivity{IPv4: diagnostic.FamilyReachable}, Detail: "Synthetic direct test connection"},
		diagnostic.ProbeDNSPublic: {Status: diagnostic.StatusNA, Detail: "No comparison"},
	}
	for _, id := range []diagnostic.ProbeID{diagnostic.ProbeTargetTCP, diagnostic.ProbePMTU, diagnostic.ProbeTLS, diagnostic.ProbeHTTP, diagnostic.ProbeHTTPS} {
		over[id] = diagnostic.ProbeResult{Status: diagnostic.StatusSkip, Detail: "Prerequisite not met"}
	}
	return (answerScenario{target: target, over: over}).build(t)
}

func TestShortDNSKeepsEndpointAcrossResize(t *testing.T) {
	for _, tc := range []struct{ input, endpoint string }{
		{"example.com", "example.com:443"},
		{"https://example.com", "example.com:443"},
		{"example.com:8443", "example.com:8443"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			m := shortDNSFixture(t, tc.input)
			for _, size := range []tea.WindowSizeMsg{{Width: 120, Height: 12}, {Width: 80, Height: 24}, {Width: 40, Height: 8}} {
				next, _ := m.Update(size)
				m = asModel(t, next)
				lines := viewLines(m.View())
				if lineWith(lines, tc.endpoint) < 0 || (size.Height <= 12 && lines[1] != "Target: "+tc.endpoint) {
					t.Fatalf("%dx%d: want %q\n%s", size.Width, size.Height, tc.endpoint, strings.Join(lines, "\n"))
				}
				assertViewFits(t, m)
			}
		})
	}
}

func TestShortDNSFitsEffectivePort(t *testing.T) {
	name := strings.Repeat("a", 33) + ".com"
	endpoint := name + ":443"
	m := shortDNSFixture(t, name)
	m.height = 8
	for _, tc := range []struct {
		width int
		row   string
	}{
		{len("Target: " + endpoint), "Target: " + endpoint},
		{len(endpoint), endpoint},
		{len(endpoint) - 1, ""},
	} {
		m.width = tc.width
		out, ok := m.shortDNSActions()
		if ok != (tc.row != "") || (ok && viewLines(out)[1] != tc.row) {
			t.Errorf("width %d: want target row %q\n%s", tc.width, tc.row, out)
		}
	}
}

func TestShortDNSKeepsItsExitAndFullEvidence(t *testing.T) {
	for _, preset := range KeyPresets() {
		for _, dim := range [][2]int{{40, 8}, {41, 8}, {59, 8}, {60, 8}, {39, 8}, {40, 7}, {40, 9}, {40, 10}, {80, 11}, {120, 12}, {40, 13}, {80, 24}} {
			id := fmt.Sprintf("%s-%dx%d", preset, dim[0], dim[1])
			t.Run(id, func(t *testing.T) {
				m := shortDNSFixture(t, "example.com:443")
				m.width, m.height = dim[0], dim[1]
				m.keys, _ = PresetKeymap(preset)
				m.reasons = true
				base := m.View()
				expect := dim[0] >= 40 && dim[1] >= 8 && dim[1] <= 12
				if strings.Contains(ansi.Strip(base), "Website connection not tested.") != expect {
					t.Fatalf("scope changed unexpectedly\n%s", base)
				}
				if !expect {
					return
				}
				assertViewFits(t, m)
				lines := viewLines(base)
				if lineWith(lines, "Couldn't look up this site's name") != 0 || lineWith(lines, "Target: example.com:443") != 1 || lineWith(lines, "Next step: Check the site name.") != 2 {
					t.Fatal("result, target and first action must lead", lines)
				}
				if m.width >= 55 && lineWith(lines, "↑/↓ checks") < 0 {
					t.Fatal("lost check navigation", lines)
				}
				for _, want := range []string{"A separate test connection worked.", "Keep required VPN and DNS settings.", "R retest", "D details", "space actions"} {
					if !strings.Contains(ansi.Strip(base), want) {
						t.Fatal(want, base)
					}
				}
				caseOpen, cmd := m.Update(keyPress(" "))
				if cmd != nil || !asModel(t, caseOpen).actionsOpen {
					t.Fatal("Actions did not open without invoking a tool")
				}
				back, cmd := caseOpen.Update(tea.KeyMsg{Type: tea.KeyEsc})
				if cmd != nil || back.View() != base {
					t.Fatal("Actions Back lost prior result")
				}
				detail, cmd := m.Update(keyPress("D"))
				if cmd != nil || !asModel(t, detail).detailsViewing {
					t.Fatal("Details did not open")
				}
				// Compare with the existing platform-specific inspection advice.
				// It remains available verbatim, but it does not run.
				rem, advised := m.remediation()
				if !advised {
					t.Fatal("fixture did not select the stock remediation")
				}
				inspection := rem.CommandLine()
				v := asModel(t, detail)
				content := ansi.Strip(v.detailsContent())
				if !strings.Contains(content, "Synthetic no A or AAAA record") ||
					(inspection != "" && !strings.Contains(content, inspection)) {
					t.Fatal(content)
				}
				bigger, cmd := detail.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
				if cmd != nil {
					t.Fatal("Details resize scheduled an effect")
				}
				wideBack, cmd := bigger.Update(tea.KeyMsg{Type: tea.KeyEsc})
				if cmd != nil || (inspection != "" && !strings.Contains(ansi.Strip(wideBack.View()), inspection)) {
					t.Fatal("full stock result lost the inspection when resizing")
				}
				ret, cmd := detail.Update(tea.KeyMsg{Type: tea.KeyEsc})
				if cmd != nil || ret.View() != base {
					t.Fatal("Details Back lost prior result")
				}
			})
		}
	}
}

func TestShortDNSYieldsInsteadOfDroppingMandatoryChrome(t *testing.T) {
	for _, tc := range []string{"notice", "chord", "watch", "prompt", "expanded", "explaining", "unbound-actions", "unmeasured-target", "different-selection", "missing-reference", "warning-other", "contradictory-skipped"} {
		t.Run(tc, func(t *testing.T) {
			m := shortDNSFixture(t, "example.com:443")
			m.width, m.height = 40, 8
			switch tc {
			case "notice":
				m.notice = ctrlCNotice
			case "chord":
				m.pendingKeys = []string{"g"}
			case "watch":
				m.watch = true
			case "prompt":
				m.entering = true
			case "expanded":
				m.expanded = true
			case "explaining":
				m.explaining = true
			case "unbound-actions":
				keys := clonePreset(defaultPreset)
				delete(keys[ctxList], actActions)
				m.keys = newKeymap(keys)
			case "unmeasured-target":
				r := m.results[diagnostic.ProbeHTTPS]
				r.Status = diagnostic.StatusNA
				m.results[diagnostic.ProbeHTTPS] = r
			case "missing-reference":
				r := m.results[diagnostic.ProbeInternet]
				r.Families = nil
				m.results[diagnostic.ProbeInternet] = r
			case "warning-other":
				r := m.results[diagnostic.ProbeQUIC]
				r.Status = diagnostic.StatusWarn
				m.results[diagnostic.ProbeQUIC] = r
			case "contradictory-skipped":
				r := m.results[diagnostic.ProbeHTTPS]
				r.SelectedIP = net.ParseIP("192.0.2.89")
				m.results[diagnostic.ProbeHTTPS] = r
			case "different-selection":
				m.selected = 0
			}
			if _, ok := m.shortDNSActions(); ok {
				t.Fatal("did not preserve stock ownership")
			}
		})
	}
}

// TestAHiddenListStillNamesItsCheck: where the list has no room, one line says
// which check is selected. Alone in its row it has room for the name, and
// beside the keys it never pushes them to a second row.
func TestAHiddenListStillNamesItsCheck(t *testing.T) {
	m := pathRun(t, "example.com:443", map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail})
	name := m.probes[m.selected].Name
	alone := 0
	for width := 34; width <= 100; width++ {
		m.width = width
		lines := viewLines(m.hiddenRegionHelp(false))
		for _, line := range lines {
			if textWidth(line) > width {
				t.Errorf("%d columns: %q is too wide", width, line)
			}
		}
		if strings.Contains(lines[0], "actions") {
			continue
		}
		alone++
		if !strings.Contains(lines[0], ": "+name) {
			t.Errorf("%d columns: %q does not name the check %q", width, lines[0], name)
		}
		if width >= 8+textWidth("  ·  ↑/↓ move  ·  D details  ·  space actions") {
			t.Errorf("%d columns: the keys fit beside it, but went to the next row:\n%s", width, strings.Join(lines, "\n"))
		}
	}
	if alone == 0 {
		t.Error("the line never had a row of its own")
	}
}
