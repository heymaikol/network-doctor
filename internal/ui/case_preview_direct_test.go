package ui

import (
	"net"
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
		{"interface", m.selected, "D: Open Interface details and leave Case"},
		{"invalid", -1, ""},
		{"too long", m.selected, ""},
		{"unsafe", m.selected, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := m
			n.selected = tc.sel
			n.probes = append([]diagnostic.Probe(nil), m.probes...)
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
			if (tc.want != "" && !strings.Contains(text, tc.want)) || (tc.want == "" && strings.Contains(text, "and leave Case")) ||
				!strings.Contains(text, "Right: Stats for Nerds   Esc: Back to case") {
				t.Fatal(text)
			}
		})
	}
}
