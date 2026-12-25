package ui

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

type answerScenario struct {
	name    string
	target  string
	over    map[diagnostic.ProbeID]diagnostic.ProbeResult
	blamed  diagnostic.ProbeID
	verdict string
}

func answerScenarios(t *testing.T) []answerScenario {
	t.Helper()
	fail := func(detail, fix string) diagnostic.ProbeResult {
		return diagnostic.ProbeResult{Status: diagnostic.StatusFail, Detail: detail, Fix: fix}
	}
	skip := func() diagnostic.ProbeResult {
		return diagnostic.ProbeResult{Status: diagnostic.StatusSkip, Detail: "not run: a check it depends on failed"}
	}
	return []answerScenario{
		{
			name:    "healthy target",
			target:  "example.com:443",
			verdict: diagnostic.VerdictOK,
		},
		{
			name:   "root failure with the chain skipped behind it",
			target: "printer.local:443",
			over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
				diagnostic.ProbeDNS:       fail("no A or AAAA record for printer.local", "check the device name, or use the address it was given"),
				diagnostic.ProbeDNSPublic: {Status: diagnostic.StatusNA, Detail: "nothing to compare"},
				diagnostic.ProbeTargetTCP: skip(),
				diagnostic.ProbePMTU:      skip(),
				diagnostic.ProbeTLS:       skip(),
				diagnostic.ProbeHTTP:      skip(),
				diagnostic.ProbeHTTPS:     skip(),
			},
			blamed:  diagnostic.ProbeDNS,
			verdict: diagnostic.VerdictDNS,
		},
		{
			name:   "root failure with the chain failing behind it",
			target: "example.com:443",
			over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
				diagnostic.ProbeInternet:     fail("no direct TCP egress to 1.1.1.1 (port 443)", "no default route: check DHCP, the VPN, or a static route"),
				diagnostic.ProbeQUIC:         fail("no UDP/443 handshake", ""),
				diagnostic.ProbeProxy:        fail("cannot reach proxy 10.0.0.9:3128", "check the proxy host"),
				diagnostic.ProbeDNS:          fail("resolver did not answer", "check the configured resolver"),
				diagnostic.ProbeDNSPublic:    fail("public resolver unreachable", ""),
				diagnostic.ProbeDNSEncrypted: fail("no verified exchange", ""),
				diagnostic.ProbeTargetTCP:    fail("port 443 unreachable on all addresses", "check the firewall"),
				diagnostic.ProbePMTU:         skip(),
				diagnostic.ProbeTLS:          fail("handshake timed out", ""),
				diagnostic.ProbeHTTP:         fail("no HTTP response", ""),
				diagnostic.ProbeHTTPS:        fail("no HTTPS response", ""),
			},
			blamed:  diagnostic.ProbeInternet,
			verdict: diagnostic.VerdictNetwork,
		},
		{
			name:   "degraded with nothing failed",
			target: "example.com:443",
			over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
				diagnostic.ProbeInternet: {
					Status: diagnostic.StatusWarn,
					Detail: "IPv6 egress unavailable, IPv4 egress in 41ms",
					Fix:    "IPv6 is advertised but not carrying traffic; check the router advertisement",
				},
			},
			blamed:  diagnostic.ProbeInternet,
			verdict: diagnostic.VerdictDegraded,
		},
		{
			name:   "several independent failures",
			target: "example.com:443",
			over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
				diagnostic.ProbeProxy: fail("cannot reach proxy 10.0.0.9:3128", "check the proxy host"),
				diagnostic.ProbeQUIC:  fail("no UDP/443 handshake", "UDP/443 is blocked; applications fall back to TCP"),
			},
			blamed:  diagnostic.ProbeProxy,
			verdict: diagnostic.VerdictDegraded,
		},
		{
			name:   "resolver down while the internet works",
			target: "example.com:443",
			over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
				diagnostic.ProbeQUIC:      fail("no UDP/443 handshake", "UDP/443 is blocked"),
				diagnostic.ProbeDNS:       fail("resolver did not answer", "check the configured resolver, VPN, or DNS filter"),
				diagnostic.ProbeDNSPublic: {Status: diagnostic.StatusNA, Detail: "nothing to compare"},
				diagnostic.ProbeTargetTCP: skip(),
				diagnostic.ProbePMTU:      skip(),
				diagnostic.ProbeTLS:       skip(),
				diagnostic.ProbeHTTP:      skip(),
				diagnostic.ProbeHTTPS:     skip(),
			},
			blamed:  diagnostic.ProbeDNS,
			verdict: diagnostic.VerdictDNS,
		},
		{
			name:   "service failure over a healthy path",
			target: "example.com:443",
			over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
				diagnostic.ProbeTargetTCP: {
					Status: diagnostic.StatusFail,
					Cause:  diagnostic.ConnectionCauseRefused,
					Detail: "connection to port 443 was refused on all 2 attempted address(es)",
					Fix:    "port 443 refused: the service may not be listening",
				},
				diagnostic.ProbePMTU:  skip(),
				diagnostic.ProbeTLS:   skip(),
				diagnostic.ProbeHTTP:  skip(),
				diagnostic.ProbeHTTPS: skip(),
			},
			blamed:  diagnostic.ProbeTargetTCP,
			verdict: diagnostic.VerdictService,
		},
	}
}

func (s answerScenario) build(t *testing.T) model {
	t.Helper()
	oldLookPath := toolLookPath
	toolLookPath = func(bin string) (string, error) { return bin, nil }
	t.Cleanup(func() { toolLookPath = oldLookPath })

	var target *diagnostic.Target
	if s.target != "" {
		target = mustTarget(t, s.target)
	}
	m := newModel(target, false)
	m.tools = toolsFor(target, "linux", toolBind{})
	for _, p := range m.probes {
		r, ok := s.over[p.ID]
		if !ok {
			r = diagnostic.ProbeResult{Status: diagnostic.StatusPass, Detail: "ok"}
		}
		r.ID = p.ID
		m.started[p.ID], m.results[p.ID] = true, r
	}
	diagnostic.Finalize(m.results)
	last := m.probes[len(m.probes)-1]
	u, _ := m.Update(probeDoneMsg{id: last.ID, gen: m.generation, res: m.results[last.ID]})
	return asModel(t, u)
}

func viewLines(v string) []string {
	lines := strings.Split(ansi.Strip(v), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " ")
	}
	return lines
}

func lineWith(lines []string, want string) int {
	for i, line := range lines {
		if strings.Contains(line, want) {
			return i
		}
	}
	return -1
}

func firstBodyLine(lines []string) int { return lineWith(lines, "Checks") }

func answerLead(line string) string {
	line = strings.TrimSpace(ansi.Strip(line))
	if len(line) > 24 {
		return line[:24]
	}
	return line
}

func reflowed(s string) string { return strings.Join(strings.Fields(s), " ") }

func sized(t *testing.T, m model, w, h int) (model, []string) {
	t.Helper()
	u, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	nm := asModel(t, u)
	return nm, viewLines(nm.View())
}

func plainHeadline(m model) string {
	return diagnostic.Explain(m.target, m.probeOrder(), m.results).Headline
}

func answerRowDetails(m model) string {
	m.selected = m.answerRow()
	return ansi.Strip(strings.Join(m.detailRows(false, 200), "\n"))
}

const (
	blackHolePMTUFix = "bulk TCP stalled after the handshake; if lowering MTU makes it drain, lower the interface MTU"
	blackHoleTLSFix  = "TLS check timed out; read the Path MTU row: it says whether full-size packets are reaching the far end (VPN, PPPoE, or tunnel)"
	blackHoleHTTPFix = "HTTP blocked: proxy or firewall?"
)

func blackHoleModel(t *testing.T) model {
	t.Helper()
	oldLookPath := toolLookPath
	toolLookPath = func(bin string) (string, error) { return bin, nil }
	t.Cleanup(func() { toolLookPath = oldLookPath })

	tgt := mustTarget(t, "example.com:443")
	m := newModel(tgt, false)
	m.tools = toolsFor(tgt, "linux", toolBind{})
	stalls := map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbePMTU:  {Status: diagnostic.StatusWarn, Fix: blackHolePMTUFix},
		diagnostic.ProbeTLS:   {Status: diagnostic.StatusFail, Fix: blackHoleTLSFix, Cause: diagnostic.TLSCauseTimeout},
		diagnostic.ProbeHTTP:  {Status: diagnostic.StatusFail, Fix: blackHoleHTTPFix},
		diagnostic.ProbeHTTPS: {Status: diagnostic.StatusFail, Fix: blackHoleHTTPFix},
	}
	for _, p := range m.probes {
		r, ok := stalls[p.ID]
		if !ok {
			r = diagnostic.ProbeResult{Status: diagnostic.StatusPass}
		}
		r.SetProtocolTimeout(p.ID == diagnostic.ProbeTLS)
		r.ID = p.ID
		m.results[p.ID] = r
	}
	m.reasons = true // the tests on it read the technical account
	return m
}

func blackHoleFocused(t *testing.T) model {
	t.Helper()
	m := blackHoleModel(t)
	m.selected = m.focusTarget()
	return m
}

func TestRefusedConnectionLeadsWithOneStep(t *testing.T) {
	for _, preset := range KeyPresets() {
		t.Run(preset, func(t *testing.T) {
			scenario := answerScenarios(t)[6]
			r := scenario.over[diagnostic.ProbeTargetTCP]
			r.Attempts = []diagnostic.Attempt{{IP: net.ParseIP("192.0.2.17"), Cause: diagnostic.ConnectionCauseRefused}}
			scenario.over[diagnostic.ProbeTargetTCP] = r
			m := scenario.build(t)
			m.setTheme(resolveTheme("monochrome"))
			m.keys, _ = PresetKeymap(preset)
			for _, size := range [][2]int{{40, 10}, {60, 12}, {80, 24}, {120, 40}} {
				m, lines := sized(t, m, size[0], size[1])
				assertViewFits(t, m)
				base := m.View()
				if lineWith(lines, "refused") != 0 || lineWith(lines, "Next step:") != 1 ||
					!strings.Contains(reflowed(ansi.Strip(base)), "which device refused") ||
					lineWith(lines, "example.com:443") < 0 || lineWith(lines, "[e] why  ·  [R] retest") < 0 ||
					lineWith(lines, "Technical:") >= 0 || lineWith(lines, "Next: press") >= 0 {
					t.Fatal(base)
				}
				if size[1] >= 24 && (firstBodyLine(lines) < 0 || firstBodyLine(lines) > 9+4) { // four rows are the path picture
					t.Fatal("checks displaced by repeated advice", lines)
				}
				details := openCheckDetails(t, m)
				rem, _ := m.remediation()
				content := reflowed(ansi.Strip(details.detailsContent()))
				if strings.Contains(ansi.Strip(base), "Fix:") || strings.Contains(base, "192.0.2.17") || !strings.Contains(content, rem.Why) || !strings.Contains(content, "192.0.2.17") ||
					!strings.Contains(content, m.results[diagnostic.ProbeTargetTCP].Fix) {
					t.Fatal("advice must be available in Details", content)
				}
				if closed, cmd := details.Update(tea.KeyMsg{Type: tea.KeyEsc}); cmd != nil || closed.View() != base {
					t.Fatal("closing Details lost the overview")
				}
				full, cmd := m.Update(keyPress("a"))
				if cmd != nil || !strings.Contains(ansi.Strip(full.View()), "Technical:") {
					t.Fatal("expanded result lost the technical answer", full.View())
				}
				back, cmd := full.Update(keyPress("a"))
				if cmd != nil || back.View() != base {
					t.Fatal("collapse did not restore the exact overview")
				}
			}
		})
	}
}

func TestRefusedConnectionKeepsFullAnswerWithoutDisclosureKeys(t *testing.T) {
	m := answerScenarios(t)[6].build(t)
	m.width, m.height = 80, 24
	for _, act := range []keyAction{actExpand, actCheckDetails} {
		keys := clonePreset(defaultPreset)
		delete(keys[ctxList], act)
		m.keys = newKeymap(keys)
		if text := ansi.Strip(m.View()); !strings.Contains(text, "[e] why") {
			t.Fatal(text)
		}
		if text := ansi.Strip(press(t, m, "e").View()); !strings.Contains(text, "Technical:") {
			t.Fatal("the explain key did not open the technical answer", text)
		}
	}
}

func TestPingIsNotSuggestedForANameWithoutAnAddress(t *testing.T) {
	for _, c := range []struct {
		target string
		dns    diagnostic.Status
		want   bool
	}{
		{"example.com:443", diagnostic.StatusFail, false},
		{"example.com:443", diagnostic.StatusPass, true},
		{"192.0.2.7:443", diagnostic.StatusNA, true},
	} {
		m := newModel(mustTarget(t, c.target), false)
		for i := range m.tools {
			m.tools[i].Available = true
		}
		m.results[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: c.dns}
		if got := m.nextStep(diagnostic.ProbeInternet) != ""; got != c.want {
			t.Errorf("%s with DNS %v: ping suggested = %v", c.target, c.dns, got)
		}
	}
}

func TestAnswerHierarchySingleRemedyAndCollapsing(t *testing.T) {
	for _, s := range answerScenarios(t) {
		t.Run(s.name, func(t *testing.T) {
			m := s.build(t)
			m.reasons = true
			summary, verdict := m.diagnose()
			if verdict != s.verdict {
				t.Fatalf("verdict = %q, want %q (%q)", verdict, s.verdict, summary)
			}
			nm, v := renderAt(t, m)
			lines := viewLines(v)
			panel := firstBodyLine(lines)
			if panel < 0 {
				t.Fatalf("no Checks section on screen:\n%s", v)
			}
			// Refusals and good results put the full technical answer behind Expand.
			full, shown := v, m
			if s.blamed == "" || s.blamed == diagnostic.ProbeTargetTCP && s.over[s.blamed].Cause == diagnostic.ConnectionCauseRefused {
				shown = press(t, nm, "a")
				full = shown.View()
				lines = viewLines(full)
				panel = firstBodyLine(lines)
			}
			// Every full banner line reaches the screen in order above Checks.
			banner := ansi.Strip(shown.banner())
			prev := -1
			for _, bl := range strings.Split(banner, "\n") {
				if bl == "" {
					continue // The gap after the first step. See TestTheFirstStepHasItsKeysNextToIt.
				}
				lead := answerLead(bl)
				at := lineWith(lines, lead)
				if at < 0 || at >= panel || at <= prev {
					t.Errorf("banner line %q at row %d (prev=%d panel=%d)", lead, at, prev, panel)
				}
				prev = at
			}
			if !strings.HasPrefix(lines[0], probeGlyph(verdictStatus(s.verdict))+" ") {
				t.Errorf("row 0 = %q, want verdict glyph", lines[0])
			}
			if !strings.Contains(banner, summary) {
				t.Errorf("banner missing diagnosis %q", summary)
			}

			// Blamed row, cursor parking, and single-remedy rule (never duplicated in answer and Details).
			i := m.answerRow()
			if s.blamed == "" {
				if i >= 0 || strings.Contains(banner, "Fix:") || strings.Contains(banner, "Evidence:") {
					t.Fatalf("healthy run blamed=%d or leaked guidance:\n%s", i, banner)
				}
				panel := firstBodyLine(viewLines(v))                                                   // before Expand
				if collapsedRow(v) == "" || len(strings.Split(m.banner(), "\n")) != 3 || panel > 7+3 { // three rows are the path picture
					t.Errorf("healthy completion not concise (panel=%d)", panel)
				}
			} else {
				if i < 0 || m.probes[i].ID != s.blamed || m.selected != i {
					t.Fatalf("blamed=%d selected=%d, want %s", i, m.selected, s.blamed)
				}
				r := m.results[s.blamed]
				rem, advised := m.remediation()
				if advised {
					if strings.Contains(banner, "Fix: ") || !strings.Contains(ansi.Strip(strings.Join(m.answerRemediation(true), "\n")), "Do: "+rem.Action) {
						t.Errorf("advised answer wrong:\n%s", banner)
					}
				} else if r.Fix != "" && !strings.Contains(banner, "Fix: "+r.Fix) {
					t.Errorf("unadvised answer lost Fix %q", r.Fix)
				}
				if r.Fix != "" {
					inAns := strings.Count(reflowed(ansi.Strip(m.answerBlock())), reflowed(r.Fix))
					inDet := strings.Count(reflowed(strings.Join(detailsRows(full), " ")), reflowed(r.Fix))
					if inAns+inDet != 1 {
						t.Errorf("remedy for %s appeared %d in answer + %d in Details, want 1", s.blamed, inAns, inDet)
					}
				}
				if r.Detail != "" && !strings.Contains(banner, "Evidence: ") {
					t.Errorf("answer lost Evidence for %s", s.blamed)
				}
				if m.nextStep(s.blamed) != "" && !strings.Contains(banner, "Next: press") {
					t.Errorf("answer lost Next: hint for %s", s.blamed)
				}
			}

			// Findings stay visible while routine PASS/N/A collapse. So does a check that
			// another failure stopped, which the failure's own row explains and the
			// summary counts. 'a' expands all rows.
			stopped := 0
			for _, p := range rowProbes(nm) {
				st := nm.results[p.ID].Status
				shown := hasRow(v, p.Name)
				if (st == diagnostic.StatusPass || st == diagnostic.StatusNA) && shown && nm.probes[nm.selected].ID != p.ID {
					t.Errorf("routine %s row not collapsed", p.ID)
				}
				needs := slices.IndexFunc(p.Deps, func(id diagnostic.ProbeID) bool {
					return nm.results[id].Status == diagnostic.StatusFail || nm.results[id].Status == diagnostic.StatusSkip
				})
				if st == diagnostic.StatusSkip && needs >= 0 && !shown {
					stopped++
				} else if st != diagnostic.StatusPass && st != diagnostic.StatusNA && !shown {
					t.Errorf("finding %s (%s) hidden", p.ID, st)
				}
			}
			if stopped > 0 && !strings.Contains(collapsedRow(v), fmt.Sprintf("· %d skipped", stopped)) && !strings.Contains(collapsedRow(v), fmt.Sprintf("· %d other checks skipped", stopped)) {
				t.Errorf("%d checks could not run, and the summary does not say so: %q", stopped, collapsedRow(v))
			}
			_, expView := renderAt(t, press(t, nm, "a"))
			for _, p := range rowProbes(nm) {
				if !hasRow(expView, p.Name) {
					t.Errorf("expand dropped %s", p.ID)
				}
			}
		})
	}

	// Non-blamed independent failure still displays its own Fix in Details.
	indep := answerScenarios(t)[4].build(t)
	indep.selected, indep.selMoved = probeIndex(t, indep, diagnostic.ProbeProxy), true
	_, v := renderAt(t, indep)
	if !containsRow(detailsRows(v), "Fix: "+indep.results[diagnostic.ProbeProxy].Fix) {
		t.Error("independent failure lost its own Fix in Details")
	}

	// Long detail clips to one Evidence line within width while full detail remains in Details.
	long := strings.Repeat("stalled after 64KiB without draining the send buffer; ", 8)
	lm := answerScenario{
		target: "example.com:443",
		over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
			diagnostic.ProbeTargetTCP: {Status: diagnostic.StatusFail, Detail: long, Fix: "lower the interface MTU"},
			diagnostic.ProbePMTU:      {Status: diagnostic.StatusSkip},
			diagnostic.ProbeTLS:       {Status: diagnostic.StatusSkip},
			diagnostic.ProbeHTTP:      {Status: diagnostic.StatusSkip},
			diagnostic.ProbeHTTPS:     {Status: diagnostic.StatusSkip},
		},
	}.build(t)
	lm.width = 100
	line, whole := lm.evidenceLine(long)
	if whole || ansi.StringWidth(line) > lm.width {
		t.Fatalf("evidenceLine whole=%v width=%d", whole, ansi.StringWidth(line))
	}
	_, lv := renderAt(t, lm)
	if !strings.Contains(reflowed(strings.Join(detailsRows(lv), " ")), strings.TrimSpace(long)) {
		t.Error("clipped evidence missing from Details")
	}
}

func TestAnswerVerdictSeverityAndBlamedRowFocus(t *testing.T) {
	oldLookPath := toolLookPath
	toolLookPath = func(bin string) (string, error) { return bin, nil }
	t.Cleanup(func() { toolLookPath = oldLookPath })

	for _, tc := range []struct {
		name        string
		results     map[diagnostic.ProbeID]diagnostic.ProbeResult
		wantVerdict string
		wantGlyph   string
		wantPrefix  string
		wantExit    int
	}{
		{"all pass", nil, diagnostic.VerdictOK, "✓", "PASS: ", 0},
		{"QUIC blocked", map[diagnostic.ProbeID]diagnostic.ProbeResult{diagnostic.ProbeQUIC: {Status: diagnostic.StatusFail, Fix: "UDP/443 blocked"}}, diagnostic.VerdictDegraded, "!", "WARN: ", 1},
		{"encrypted DNS blocked", map[diagnostic.ProbeID]diagnostic.ProbeResult{diagnostic.ProbeDNSEncrypted: {Status: diagnostic.StatusFail}}, diagnostic.VerdictDegraded, "!", "WARN: ", 1},
		{"DNS fail", map[diagnostic.ProbeID]diagnostic.ProbeResult{diagnostic.ProbeDNS: {Status: diagnostic.StatusFail}}, diagnostic.VerdictDNS, "✗", "FAIL: ", 1},
	} {
		tgt := mustTarget(t, "example.com:443")
		m := newModel(tgt, false)
		m.tools = toolsFor(tgt, "linux", toolBind{})
		for _, p := range m.probes {
			r, ok := tc.results[p.ID]
			if !ok {
				r = diagnostic.ProbeResult{Status: diagnostic.StatusPass}
			}
			r.ID = p.ID
			m.results[p.ID] = r
		}
		summary, verdict := m.diagnose()
		if verdict != tc.wantVerdict || m.verdictLine() != tc.wantPrefix+summary || ExitCode(m) != tc.wantExit {
			t.Errorf("%s: verdict=%q line=%q exit=%d", tc.name, verdict, m.verdictLine(), ExitCode(m))
		}
		m.reasons = true
		if tc.wantVerdict == diagnostic.VerdictOK {
			if strings.Contains(m.banner(), summary) {
				t.Errorf("%s: a good result says it twice before Expand:\n%s", tc.name, m.banner())
			}
			m.expanded = true
		}
		banner := m.banner()
		if !strings.HasPrefix(banner, tc.wantGlyph+" "+plainHeadline(m)) || !strings.Contains(banner, "\n  Technical: "+summary) {
			t.Errorf("%s banner format wrong:\n%s", tc.name, banner)
		}
	}

	// Black hole: TLS is first FAIL, but diagnosis blames Path MTU (WARN); Fix and Next must follow PMTU, not TLS.
	bh := blackHoleModel(t)
	if bh.diagnosis().Focus() != diagnostic.ProbePMTU {
		t.Fatalf("diagnosis blamed %q, want PMTU", bh.diagnosis().Focus())
	}
	banner, details := bh.banner(), answerRowDetails(bh)
	if !strings.Contains(details, "Fix: "+blackHolePMTUFix) || strings.Contains(banner+details, blackHoleTLSFix) {
		t.Errorf("Fix did not follow blamed PMTU row:\n%s\n%s", banner, details)
	}
	if !strings.Contains(banner, "Next: press t for trace the path (traceroute)") {
		t.Errorf("Next hint did not follow blamed PMTU row:\n%s", banner)
	}
}

func TestAnswerRemediationSplitAndTextReport(t *testing.T) {
	m := pinnedRun(t, nil)
	rem, ok := m.remediation()
	if !ok || rem.ID != diagnostic.RemedyRestoreDefaultRoute || m.probes[m.answerRow()].ID != diagnostic.ProbeInternet {
		t.Fatalf("remediation = %q (ok=%v) row=%q", rem.ID, ok, m.probes[m.answerRow()].ID)
	}

	answer := ansi.Strip(strings.Join(m.answerRemediation(true), "\n"))
	for _, want := range []string{"Do: " + rem.Action, "Run: " + rem.CommandLine(), "Then press R to retest"} {
		if !strings.Contains(answer, want) {
			t.Errorf("answer missing %q:\n%s", want, answer)
		}
	}
	beside := ansi.Strip(strings.Join(m.detailRows(false, max(m.width, 1)), "\n"))
	m.detailsViewing = true
	details := ansi.Strip(strings.Join(m.detailRows(false, max(m.width, 1)), "\n"))
	m.detailsViewing = false
	for _, want := range []string{rem.Why, rem.Steps[0], rem.Expect} {
		if strings.Contains(beside, want) {
			t.Errorf("the closed technical account shows beside the checks: %q", want)
		}
		if !strings.Contains(details, want) {
			t.Errorf("Details missing %q", want)
		}
	}
	for _, dup := range []string{"Do: ", "Run: ", "Then press R to retest"} {
		if strings.Contains(details, dup) {
			t.Errorf("Details repeated %q from answer", dup)
		}
	}

	// Non-blamed row does not carry the diagnosis's remediation.
	m.selected = slices.IndexFunc(m.probes, func(p diagnostic.Probe) bool { return p.ID == diagnostic.ProbeDNS })
	if strings.Contains(ansi.Strip(strings.Join(m.detailRows(false, max(m.width, 1)), "\n")), rem.Expect) {
		t.Error("non-blamed DNS row carried diagnosis remediation")
	}

	// Text report carries remediation with "(suggested, not executed)" and preserves per-check fix lines.
	rep := m.report()
	for _, want := range []string{
		"next action: " + rem.Action,
		"  why: " + rem.Why,
		"  step: " + rem.Steps[0],
		"  run (suggested, not executed): " + rem.CommandLine(),
		"  expect: " + rem.Expect,
		"        fix: fix",
	} {
		if !strings.Contains(rep, want) {
			t.Errorf("report missing %q", want)
		}
	}

	// Healthy and unfinished runs have no remediation in UI or report.
	healthy := newModel(nil, false)
	finishedRun(&healthy, nil)
	if _, ok := healthy.remediation(); ok || healthy.remediationBlock() != "" || len(healthy.answerRemediation(true)) != 0 || strings.Contains(healthy.report(), "next action:") {
		t.Error("healthy run produced remediation")
	}
	running := newModel(nil, false)
	running.results[diagnostic.ProbeIface] = diagnostic.ProbeResult{Status: diagnostic.StatusFail}
	if _, ok := running.remediation(); ok {
		t.Error("unfinished run produced remediation")
	}
}

func TestAnswerPlainLanguageWrapYieldAndModes(t *testing.T) {
	t.Run("plain answer order, healthy honesty, separation, watch strip, and hanging indent", func(t *testing.T) {
		m := answerScenarios(t)[1].build(t)
		_, v := renderAt(t, m)
		lines := viewLines(v)
		plain := diagnostic.Explain(m.target, m.probeOrder(), m.results)
		prev := -1
		for _, w := range []string{"✗ " + plain.Headline, "Next step: ", answerLead(plain.Meaning), "[e] why  ·  [R] retest  ·  [w] save a report", "│ This computer "} {
			at := lineWith(lines, w)
			if at < 0 || at <= prev || at >= firstBodyLine(lines) {
				t.Errorf("plain answer line %q at %d (prev=%d body=%d)", w, at, prev, firstBodyLine(lines))
			}
			prev = at
		}

		// Healthy run states limits without offering a first step or a report.
		_, hv := renderAt(t, answerScenarios(t)[0].build(t))
		htext := ansi.Strip(hv)
		if !strings.Contains(htext, "✓ No obvious problem found") || !strings.Contains(htext, "does not guarantee") ||
			strings.Contains(htext, "Next step:") || strings.Contains(htext, "save a report") {
			t.Errorf("healthy plain answer unexpected:\n%s", htext)
		}

		// Multi-line answer has blank separator below, and one inside that parts the first step from the
		// technical account; Watch context sits below answer.
		bh := blackHoleFocused(t)
		bh.watch = true
		for _, p := range bh.probes {
			bh.runHistory[p.ID] = []diagnostic.Status{diagnostic.StatusPass, bh.results[p.ID].Status}
		}
		bm, blines := sized(t, bh, 100, 40)
		ah := len(viewLines(bm.answerBlock()))
		gap := slices.IndexFunc(blines, func(l string) bool { return strings.TrimSpace(l) == "" })
		if strings.TrimSpace(blines[ah]) != "" || !strings.HasPrefix(blines[gap+1], "  Technical: ") ||
			slices.ContainsFunc(blines[gap+1:ah], func(l string) bool { return strings.TrimSpace(l) == "" }) {
			t.Error("answer separation blank row violated")
		}
		if wRow := lineWith(blines, "watch"); wRow <= ah {
			t.Errorf("watch context row %d inside %d-row answer", wRow, ah)
		}

		// Hanging 2-space indent survives narrow wrap and answerWrap never overflows width.
		logical := append(strings.Split(bh.banner(), "\n"), bh.answerRemediation(true)...)
		indented := 0
		for _, w := range []int{40, 60, 80} {
			nm, _ := sized(t, bh, w, 40)
			for _, line := range logical {
				plainLine := ansi.Strip(line)
				rows := viewLines(nm.answerWrap(line))
				for _, row := range rows {
					if ansi.StringWidth(row) > w {
						t.Errorf("w=%d overflow: %q", w, row)
					}
					if strings.HasPrefix(plainLine, "  ") && !strings.HasPrefix(row, "  ") {
						t.Errorf("w=%d lost hanging indent: %q", w, row)
					}
				}
				if strings.HasPrefix(plainLine, "  ") && len(rows) > 1 {
					indented++
				}
			}
		}
		if indented == 0 {
			t.Error("no indented line wrapped")
		}
		tiny := blackHoleModel(t)
		tiny.width, tiny.height = 10, 80
		for _, row := range strings.Split(tiny.answerWrap(tiny.banner()+"\n  "+tiny.st.faint.Render("Run: ")+"ifconfig -a"), "\n") {
			if lipgloss.Width(row) > 10 {
				t.Errorf("tiny wrap overflow: %q", ansi.Strip(row))
			}
		}
	})

	t.Run("elaboration yields before checks, answer survives short terminals and job output", func(t *testing.T) {
		// Nothing on the way to the site failed, so no picture stands in for the meaning.
		m := pathRun(t, "example.com:443", map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeQUIC: diagnostic.StatusFail})
		plain := diagnostic.Explain(m.target, m.probeOrder(), m.results)
		if m.pathView() != "" || plain.TryFirst == "" {
			t.Fatalf("not a failure without a picture: %+v", plain)
		}
		sawYield := false
		for h := 40; h >= 8; h-- {
			sm, lines := sized(t, m, 100, h)
			if len(lines) > h || lineWith(lines, plain.Headline) != 0 {
				t.Errorf("100x%d: len=%d headlineRow=%d", h, len(lines), lineWith(lines, plain.Headline))
			}
			if lineWith(lines, answerLead(plain.Meaning)) < 0 && firstBodyLine(lines) >= 0 {
				sawYield = true
				if lineWith(lines, "Next step:") < 0 || lineWith(lines, "Technical:") >= 0 {
					t.Errorf("100x%d: the first step did not outlast the meaning", h)
				}
				full, _ := sm.layout(true)
				if len(viewLines(full)) <= h && firstBodyLine(viewLines(full)) >= 0 {
					t.Errorf("100x%d dropped elaboration even though it fit", h)
				}
			}
		}
		if !sawYield {
			t.Error("elaboration never yielded across short heights")
		}

		// Answer outranks 200 lines of job output and keeps remedy at constrained sizes.
		bh := blackHoleFocused(t)
		rem, _ := bh.remediation()
		bh.cur = jobState{status: JobRunning, name: "traceroute", display: "traceroute example.com"}
		for i := range 200 {
			bh.cur.lines = append(bh.cur.lines, fmt.Sprintf("%2d  10.0.0.%d  1.2 ms", i+1, i+1))
		}
		_, roomy := sized(t, bh, 120, 40)
		if checks, job := firstBodyLine(roomy), lineWith(roomy, bh.cur.display); checks < 0 || job <= checks {
			t.Error("roomy terminal did not show the tool below Checks")
		}
		for _, sz := range [][2]int{{40, 40}, {60, 10}, {80, 24}, {100, 12}} {
			nm, lines := sized(t, bh, sz[0], sz[1])
			if len(lines) > sz[1] || lineWith(lines, answerLead(rem.Action)) < 0 || strings.Contains(ansi.Strip(nm.answerBlock()), "Fix: ") {
				t.Errorf("%dx%d answer/remedy violated", sz[0], sz[1])
			}
			if jobRow := lineWith(lines, "10.0.0."); jobRow >= 0 && lineWith(lines, answerLead(rem.Action)) > jobRow {
				t.Errorf("%dx%d job output appeared above answer", sz[0], sz[1])
			}
		}
	})

	t.Run("unfinished, toolbox, and recovered Watch pass never leak stale or premature answers", func(t *testing.T) {
		s := answerScenarios(t)[1]
		running := s.build(t)
		delete(running.results, s.blamed)
		_, rv := renderAt(t, running)
		rplain := ansi.Strip(rv)
		if !strings.Contains(rplain, "Checking your connection") || running.answerRow() >= 0 {
			t.Error("unfinished run missing progress or blamed a row")
		}
		for _, bad := range []string{"Fix:", "Next: press", "Evidence:", "Next step:", "Technical:", "Need help?"} {
			if strings.Contains(rplain, bad) {
				t.Errorf("unfinished run leaked %q", bad)
			}
		}

		tb := newModel(mustTarget(t, "example.com:443"), true)
		_, tv := renderAt(t, tb)
		tplain := ansi.Strip(tv)
		want := tb.keys.label(ctxList, actActions) + " browse tools · " + tb.keys.label(ctxList, actRestart) + " start checks"
		if !strings.Contains(tplain, want) || tb.answerRow() >= 0 {
			t.Error("toolbox does not present the idle prompt")
		}
		for _, premature := range []string{"Fix:", "Evidence:", "Next: press"} {
			if strings.Contains(tplain, premature) {
				t.Errorf("toolbox mode leaked %q before running", premature)
			}
		}

		// Watch recovery pass clears prior failing answer.
		w := s.build(t)
		w.watch, w.reasons = true, true // the open technical account has the remedy
		for _, p := range w.probes {
			w.runHistory[p.ID] = []diagnostic.Status{w.results[p.ID].Status}
		}
		broken := w.results[s.blamed]
		_, failing := renderAt(t, w)
		if broken.Fix == "" || !strings.Contains(ansi.Strip(failing), broken.Fix) {
			t.Fatal("failed Watch pass did not show its remedy")
		}
		w = watchRun(t, w, nil)
		_, wv := renderAt(t, w)
		wplain := ansi.Strip(wv)
		for _, stale := range []string{broken.Fix, broken.Detail, "Evidence:", "Next: press"} {
			if strings.Contains(wplain, stale) {
				t.Errorf("Watch recovery kept stale %q", stale)
			}
		}
	})
}
