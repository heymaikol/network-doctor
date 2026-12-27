package ui

import (
	"net"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func casePilotFixture(t *testing.T, address string) model {
	t.Helper()
	ts := mustTarget(t, address)
	_, scope := diagnostic.PublicDNSQueryName(ts.Host)
	skip := diagnostic.ProbeResult{Status: diagnostic.StatusSkip, Detail: "not run: a check it depends on failed"}
	m := (answerScenario{target: address, over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbeDNS:       {Status: diagnostic.StatusFail, Cause: diagnostic.DNSCauseTemporaryFailure, Detail: "the configured resolver returned SERVFAIL"},
		diagnostic.ProbeDNSPublic: {Status: diagnostic.StatusPass, DNSNameScope: scope, Detail: "independent DNS returned an address", Addrs: []net.IP{net.ParseIP("192.0.2.1")}},
		diagnostic.ProbeTargetTCP: skip, diagnostic.ProbePMTU: skip,
		diagnostic.ProbeTLS: skip, diagnostic.ProbeHTTP: skip, diagnostic.ProbeHTTPS: skip,
	}}).build(t)
	return m
}

func TestDirectCasePreviewRebuiltRoute(t *testing.T) {
	for _, preset := range []string{"default", "vim"} {
		t.Run(preset, func(t *testing.T) {
			m := casePilotFixture(t, "example.com.:443")
			m.width, m.height = 80, 24
			m.keys, _ = PresetKeymap(preset)
			p := WithCasePreviewModel(m).(casePreview)
			first := p.View()
			if strings.TrimSuffix(strings.TrimSuffix(first, casePreviewCue), "\n") != strings.TrimSuffix(m.View(), "\n") || !strings.HasSuffix(first, casePreviewCue) {
				t.Fatal("direct entry must not replace stock rows", ansi.Strip(first))
			}
			next, cmd := p.Update(keyPress("C"))
			active := next.(casePreview)
			if cmd != nil || active.panel != 1 || !strings.Contains(active.View(), "Website connection not tested") {
				t.Fatal("missing checked scope")
			}
			next, cmd = active.Update(tea.KeyMsg{Type: tea.KeyRight})
			stats := next.(casePreview)
			if cmd != nil || stats.panel != 3 || stats.inner.probes[stats.statIndex].ID != diagnostic.ProbeDNS {
				t.Fatal("Stats did not open directly on diagnosed check")
			}
			next, cmd = stats.Update(tea.KeyMsg{Type: tea.KeyEsc})
			if cmd != nil || next.View() != active.View() {
				t.Fatal("Stats Back lost case context")
			}
			next, cmd = next.Update(tea.KeyMsg{Type: tea.KeyEsc})
			if cmd != nil || next.View() != first {
				t.Fatal("Case Back lost stock context")
			}
			next, cmd = active.Update(tea.WindowSizeMsg{Width: 80, Height: 8})
			small := next.(casePreview)
			plain, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 8})
			if cmd != nil || small.panel != 0 || small.View() != plain.View() {
				t.Fatal("compact resize diverged from stock")
			}
			next, cmd = small.Update(keyPress(" "))
			want, plainCmd := plain.Update(keyPress(" "))
			if cmd != nil || plainCmd != nil || next.View() != want.View() {
				t.Fatal("ordinary compact Actions changed")
			}
			if ExitCode(CasePreviewStockModel(active)) != ExitCode(m) {
				t.Fatal("flag-on changed exit policy")
			}
		})
	}
}

func TestDirectCasePreviewRebuiltGuards(t *testing.T) {
	m := casePilotFixture(t, "example.com.:443")
	m.width, m.height = 80, 24
	p := WithCasePreviewModel(m).(casePreview)
	if p.canAppendEntry(strings.Repeat("abc\n", 23)+"full") ||
		p.canAppendEntry("\x1b[35m"+strings.Repeat("界", 41)+"\x1b[0m") ||
		!p.canAppendEntry("\x1b[35m"+strings.Repeat("界", 40)+"\x1b[0m") {
		t.Fatal("bounded affordance failed")
	}
	for _, binding := range []string{"C", "C h"} {
		rebind := m
		keys := clonePreset(defaultPreset)
		keys[ctxList][actHelp] = []string{binding}
		rebind.keys = newKeymap(keys)
		p := WithCasePreviewModel(rebind).(casePreview)
		if p.View() != rebind.View() {
			t.Fatal("Case appeared with custom key conflict")
		}
		n, c := p.Update(keyPress("C"))
		w, wc := rebind.Update(keyPress("C"))
		if n.View() != w.View() || (c == nil) != (wc == nil) {
			t.Fatal("key conflict intercepted")
		}
	}
	next, cmd := p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("C"), Paste: true})
	if cmd != nil || next.(casePreview).panel != 0 {
		t.Fatal("paste activated a private view")
	}
	next, cmd = p.Update(keyPress("C"))
	active := next.(casePreview)
	active.stamp.gen++
	for _, k := range []tea.KeyMsg{keyPress("q"), keyPress(" "), {Type: tea.KeyCtrlC}, {Type: tea.KeyEsc}} {
		next, c := active.Update(k)
		w, wc := m.Update(k)
		if (c == nil) != (wc == nil) || next.(casePreview).panel != 0 || next.(casePreview).inner.View() != w.View() {
			t.Fatal("stale preview swallowed a visible stock key", k.String())
		}
	}
	if cmd != nil {
		t.Fatal("entering view scheduled work")
	}
}

func TestDirectCasePreviewHandlesRapidBatchedKeys(t *testing.T) {
	m := casePilotFixture(t, "example.com.:443")
	m.width, m.height = 80, 24
	p := WithCasePreviewModel(m).(casePreview)
	batched := func(s string, paste bool) tea.KeyMsg {
		return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s), Paste: paste}
	}
	next, cmd := p.Update(batched("jC", false))
	caseM := next.(casePreview)
	if cmd != nil || caseM.panel != 1 {
		t.Fatal("ordinary movement plus a rapidly typed Case key did not open Case")
	}
	next, cmd = caseM.Update(batched("qq", false))
	if cmd == nil || next.(casePreview).panel != 0 {
		t.Fatal("rapidly repeating the stock quit key did not leave Case and request quit")
	}
	next, cmd = p.Update(batched("jC", true))
	if cmd != nil || next.(casePreview).panel != 0 {
		t.Fatal("pasted input opened Case as if typed")
	}
}

func TestDirectCasePreviewPreservesStockHelpAndBatchedCustomQuit(t *testing.T) {
	m := casePilotFixture(t, "https://example.com.:443")
	m.width, m.height = 80, 24
	keys := clonePreset(defaultPreset)
	keys[ctxList][actQuit] = []string{"g q"}
	m.keys = newKeymap(keys)
	p := WithCasePreviewModel(m).(casePreview)
	n, c := p.Update(keyPress("C"))
	if c != nil || n.(casePreview).panel != 1 {
		t.Fatal("fixture did not enter Case")
	}
	n, c = n.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("gq")})
	if c == nil || n.(casePreview).panel != 0 {
		t.Fatal("rapid custom quit chord was swallowed")
	}
	opened, _ := m.Update(keyPress("?"))
	before := asModel(t, opened)
	if !before.helping {
		t.Fatal("fixture did not enter Help")
	}
	msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("jC")}
	want, wc := before.Update(msg)
	got, gc := WithCasePreviewModel(before).Update(msg)
	if (wc == nil) != (gc == nil) || got.(casePreview).inner.View() != want.View() || got.(casePreview).panel != 0 {
		t.Fatal("preview wrapper took a batched key away from stock Help")
	}
}

func TestCaseNavigationCancelsIncompleteShortcut(t *testing.T) {
	m := casePilotFixture(t, "example.com.:443")
	m.width, m.height = 80, 24
	keys := clonePreset(vimPreset)
	keys[ctxList][actQuit] = []string{"g q"}
	m.keys = newKeymap(keys)
	panel, _ := WithCasePreviewModel(m).Update(keyPress("C"))
	evidence, _ := panel.Update(keyPress("enter"))
	stats, _ := evidence.Update(tea.KeyMsg{Type: tea.KeyRight})
	for _, tc := range []struct {
		from tea.Model
		key  tea.KeyType
	}{
		{panel, tea.KeyEnter}, {evidence, tea.KeyRight}, {evidence, tea.KeyEsc},
		{stats, tea.KeyEsc}, {stats, tea.KeyRight}, {stats, tea.KeyDown},
	} {
		move := tea.KeyMsg{Type: tc.key}
		want, _ := tc.from.Update(move)
		armed, _ := tc.from.Update(keyPress("g"))
		moved, _ := armed.Update(move)
		got, cmd := moved.Update(keyPress("q"))
		if cmd != nil || got.View() != want.View() {
			t.Errorf("panel %d: g %s q completed a shortcut across navigation", tc.from.(casePreview).panel, move)
		}
	}
}

func TestCaseEvidenceDetailsShortcutNamesDestination(t *testing.T) {
	m := casePilotFixture(t, "case-workbench.invalid.:443")
	m.width, m.height = 80, 34
	m.keys, _ = PresetKeymap("default")
	for i, probe := range m.probes {
		if probe.ID == diagnostic.ProbeIface {
			m.selected = i
			break
		}
	}
	if m.probes[m.selected].ID != diagnostic.ProbeIface {
		t.Fatal("fixture lacks Interface")
	}
	for _, tc := range []struct {
		name string
		sel  int
		want string
	}{
		{"interface", m.selected, "[D] Open Interface in Check Details"},
		{"invalid", -1, ""},
		{"exact width", m.selected, "D: Open " + strings.Repeat("X", m.width-len("D: Open  in Check Details")) + " in Check Details"},
		{"too long", m.selected, ""},
		{"unsafe", m.selected, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := m
			n.selected = tc.sel
			n.probes = append([]diagnostic.Probe(nil), m.probes...)
			if tc.name == "exact width" {
				n.probes[n.selected].Name = strings.Repeat("X", m.width-len("D: Open  in Check Details"))
			}
			if tc.name == "too long" {
				n.probes[n.selected].Name = strings.Repeat("X", 84)
			}
			if tc.name == "unsafe" {
				n.probes[n.selected].Name = "Interface\x1b[0m"
			}
			p := WithCasePreviewModel(n).(casePreview)
			stamp, ok := p.makeStamp()
			if !ok {
				t.Fatal("failed to seed unchanged receipt")
			}
			p.panel, p.stamp = 2, stamp
			text := ansi.Strip(p.View())
			if (tc.want != "" && (!strings.Contains(text, tc.want) || !strings.Contains(text, "Esc may return here if this Case is unchanged."))) ||
				(tc.want == "" && (strings.Contains(text, " in Check Details") || strings.Contains(text, "Esc may return here"))) ||
				!strings.Contains(text, "[Right] Stats for Nerds") || !strings.HasSuffix(text, "[Esc] Back to case") {
				t.Fatal(text)
			}
		})
	}
}

func TestCaseEvidenceStockDetailsBackBridge(t *testing.T) {
	for _, preset := range []string{"default", "vim"} {
		t.Run(preset, func(t *testing.T) {
			m := casePilotFixture(t, "case-workbench.invalid.:443")
			m.width, m.height = 80, 34
			m.expanded = true
			m.keys, _ = PresetKeymap(preset)
			for i, p := range m.probes {
				if p.ID == diagnostic.ProbeIface {
					m.selected = i
					break
				}
			}
			if m.probes[m.selected].ID != diagnostic.ProbeIface {
				t.Fatal("missing selected Interface check")
			}
			stockStep := func(m model, msg tea.Msg) model {
				t.Helper()
				next, cmd := m.Update(msg)
				if cmd != nil {
					t.Fatalf("unexpected stock command from %T", msg)
				}
				return next.(model)
			}
			caseStep := func(m casePreview, msg tea.Msg) casePreview {
				t.Helper()
				next, cmd := m.Update(msg)
				if cmd != nil {
					t.Fatalf("unexpected Case command from %T", msg)
				}
				return next.(casePreview)
			}
			parity := func(p casePreview, stock model) {
				t.Helper()
				if p.inner.View() != stock.View() || p.inner.selected != stock.selected ||
					p.inner.detailsViewing != stock.detailsViewing || p.inner.detailsVP.YOffset != stock.detailsVP.YOffset ||
					p.inner.notice != stock.notice || !slices.Equal(p.inner.pendingKeys, stock.pendingKeys) {
					t.Fatal("Case wrapper changed the stock Details state, cursor, or visible key")
				}
			}
			open := func(m model) (casePreview, casePreview, model) {
				t.Helper()
				preview := WithCasePreviewModel(m).(casePreview)
				p := caseStep(caseStep(preview, keyPress("C")), tea.KeyMsg{Type: tea.KeyEnter})
				s := stockStep(m, keyPress("D"))
				o := caseStep(p, keyPress("D"))
				if p.panel != 2 || !s.detailsViewing || !o.inner.detailsViewing {
					t.Fatal("did not reach real Case evidence and stock Details")
				}
				parity(o, s)
				return p, o, s
			}
			esc := tea.KeyMsg{Type: tea.KeyEsc}
			figure, borrowed, ordinary := open(m)
			if borrowed.detailsReturn == nil {
				t.Fatal("no return despite a successful stock Details and stock Esc back")
			}
			back := caseStep(borrowed, esc)
			if back.panel != 2 || back.View() != figure.View() {
				t.Fatal("successful stock Esc did not restore the exact Case figure")
			}
			parity(back, stockStep(ordinary, esc))
			standalone := caseStep(WithCasePreviewModel(m).(casePreview), keyPress("D"))
			parity(standalone, ordinary)
			standalone = caseStep(standalone, esc)
			if standalone.panel != 0 || standalone.detailsReturn != nil {
				t.Fatal("ordinary stock Details acquired a Case return")
			}
			parity(standalone, stockStep(ordinary, esc))

			// Changing checks or refreshing the viewport expires the Case return.
			for _, msg := range []tea.Msg{
				tea.KeyMsg{Type: tea.KeyRight},
				tea.WindowSizeMsg{Width: m.width, Height: m.height},
				tea.WindowSizeMsg{Width: m.width, Height: 24},
				noticeDoneMsg{},
			} {
				o, s := caseStep(borrowed, msg), stockStep(ordinary, msg)
				if o.detailsReturn != nil || !o.inner.detailsViewing {
					t.Fatalf("after %T expected stock Details and an expired return", msg)
				}
				parity(o, s)
				o, s = caseStep(o, esc), stockStep(s, esc)
				if o.panel != 0 || o.inner.detailsViewing {
					t.Fatalf("after %T expected stock back, not Case or hidden Details", msg)
				}
				parity(o, s)
			}

			custom := m
			keys := clonePreset(defaultPreset)
			if preset == "vim" {
				keys = clonePreset(vimPreset)
			}
			keys[ctxViewer][actBack] = []string{"g q"}
			custom.keys = newKeymap(keys)
			_, o, s := open(custom)
			for _, key := range []string{"g", "q"} {
				o, s = caseStep(o, keyPress(key)), stockStep(s, keyPress(key))
				parity(o, s)
			}
			if o.panel != 0 || o.inner.detailsViewing || o.detailsReturn != nil {
				t.Fatal("custom stock Back chord did not return to stock")
			}
			keys[ctxViewer][actClearFilter] = []string{"b"}
			custom.keys = newKeymap(keys)
			f, o, s := open(custom)
			if o.detailsReturn != nil || strings.Contains(ansi.Strip(f.View()), "Esc may return here") {
				t.Fatal("remapped Esc still advertised or armed a Case return")
			}
			o, s = caseStep(o, keyPress("b")), stockStep(s, keyPress("b"))
			if o.panel != 0 || o.inner.detailsViewing {
				t.Fatal("remapped stock Back did not leave Details")
			}
			parity(o, s)
		})
	}
}

func TestCaseReadOnlyActionsKeepStatsAdjacentAndRestoreCaller(t *testing.T) {
	for _, preset := range []string{"default", "vim"} {
		t.Run(preset, func(t *testing.T) {
			m := casePilotFixture(t, "case-workbench.invalid.:443")
			m.width, m.height = 80, 24
			m.keys, _ = PresetKeymap(preset)
			m.selected = slices.IndexFunc(m.probes, func(p diagnostic.Probe) bool { return p.ID == diagnostic.ProbeIface })
			if m.selected < 0 {
				t.Fatal("fixture must distinguish the stock selection from the diagnosis")
			}
			click := func(in tea.Model, msg tea.Msg) tea.Model {
				t.Helper()
				next, cmd := in.Update(msg)
				if cmd != nil {
					t.Fatal("read-only action returned a command")
				}
				return next
			}
			stock := WithCasePreviewModel(m)
			casePanel := click(stock, keyPress("C"))
			summary := ansi.Strip(casePanel.View())
			const statsAction = "[Right] Stats for Nerds"
			if !strings.Contains(summary, "[Enter] Case evidence   "+statsAction+"\n[Esc] Back to results") ||
				strings.Contains(summary, "> Enter") || !strings.Contains(summary, "Next step: Check the site name.") {
				t.Fatalf("summary did not group read-only actions below the diagnosis: %s", summary)
			}
			evidence := click(casePanel, tea.KeyMsg{Type: tea.KeyEnter})
			figure := ansi.Strip(evidence.View())
			if !strings.Contains(figure, statsAction+"\n[D] Open Interface in Check Details") ||
				!strings.HasSuffix(figure, "[Esc] Back to case") {
				t.Fatalf("Figure lost scoped details or the Stats rail: %s", figure)
			}
			for _, from := range []struct {
				caller tea.Model
				back   string
			}{{casePanel, "case"}, {evidence, "evidence"}} {
				caller := from.caller
				opened := click(caller, tea.KeyMsg{Type: tea.KeyRight}).(casePreview)
				if opened.panel != 3 || opened.inner.probes[opened.statIndex].ID != diagnostic.ProbeDNS {
					t.Fatal("Stats used the underlying stock cursor instead of the diagnosis")
				}
				frame := ansi.Strip(opened.View())
				if !strings.Contains(frame, "Target: "+m.target.Raw) || !strings.Contains(frame, "Not a shareable report.") ||
					!strings.Contains(frame, "[Left/Right] change check") || strings.Contains(frame, "scroll") ||
					strings.Contains(frame, "Lines ") || !strings.HasSuffix(frame, "[Esc] Back to "+from.back) {
					t.Fatal(frame)
				}
				scanned := click(opened, tea.KeyMsg{Type: tea.KeyRight}).(casePreview)
				if scanned.panel != 3 || scanned.statIndex != opened.statIndex+1 {
					t.Fatal("second Right did not move one Stats check")
				}
				if after := click(scanned, keyPress("D")); after.View() != scanned.View() {
					t.Fatal("Stats jumped to the unrelated stock selection")
				}
				returned := click(scanned, tea.KeyMsg{Type: tea.KeyEsc})
				if returned.View() != caller.View() {
					t.Fatal("Esc did not restore the exact caller")
				}
			}
			for _, size := range []tea.WindowSizeMsg{{Width: 79, Height: 24}, {Width: 80, Height: 23}} {
				plain := click(m, size)
				if after := click(casePanel, size); after.View() != plain.View() {
					t.Fatalf("fallback changed at %dx%d", size.Width, size.Height)
				}
			}
		})
	}
}

func TestCaseStatsScrollKeepsTargetAndBack(t *testing.T) {
	m := casePilotFixture(t, "case-workbench.invalid.:443")
	m.width, m.height = 80, 24
	m.setTheme(resolveTheme("monochrome"))
	r := m.results[diagnostic.ProbeDNS]
	r.Detail = strings.Repeat("long observation ", 180) + "last observation"
	m.results[diagnostic.ProbeDNS] = r
	p, _ := WithCasePreviewModel(m).Update(keyPress("C"))
	stats, _ := p.Update(tea.KeyMsg{Type: tea.KeyRight})
	end, cmd := stats.Update(keyPress("end"))
	frame := ansi.Strip(end.View())
	assertFitsWidth(t, frame, m.width)
	if cmd != nil || len(viewLines(frame)) > m.height || !strings.Contains(frame, "last observation") ||
		!strings.Contains(frame, "Target: "+m.target.Raw) || !strings.Contains(frame, "Lines ") ||
		!strings.Contains(frame, "[Left/Right] change check") || !strings.Contains(frame, "[Up/Down] scroll") ||
		!strings.HasSuffix(frame, "[Esc] Back to case") {
		t.Fatal(frame)
	}
}
