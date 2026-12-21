package ui

import (
	"net"
	"reflect"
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

func TestCasePilotActualActionsStatsAndBack(t *testing.T) {
	for _, keymap := range []string{"default", "vim"} {
		t.Run(keymap, func(t *testing.T) {
			m := casePilotFixture(t, "example.com.:443")
			m.width, m.height = 80, 24
			keys, err := PresetKeymap(keymap)
			if err != nil {
				t.Fatal(err)
			}
			m.keys = keys
			stock := m.View()
			original := diagnostic.BuildSnapshot(m.target, m.probes, m.results)
			m.casePilotEnabled = true
			if got := m.View(); got != stock {
				t.Fatal("ordinary entry changed while pilot inactive")
			}
			next, cmd := m.Update(keyPress(" "))
			menu := asModel(t, next)
			if cmd != nil || !menu.actionsOpen || !menu.casePilotEntryAvailable() {
				t.Fatal("no eligible Actions", cmd != nil)
			}
			chosen := -1
			for i, item := range menu.actionItems() {
				if item.id() == casePilotID() {
					if chosen >= 0 {
						t.Fatal("duplicate Case")
					}
					chosen = i
				}
			}
			if chosen < 0 {
				t.Fatal("no Case row")
			}
			for i := 0; i < chosen; i++ {
				next, cmd = menu.Update(tea.KeyMsg{Type: tea.KeyDown})
				if cmd != nil {
					t.Fatal("arrow emitted effect")
				}
				menu = asModel(t, next)
			}
			before := menu.View()
			if menu.actionsSelID != casePilotID() || !strings.Contains(before, "View as a case") {
				t.Fatal("selected Case not visible")
			}
			next, cmd = menu.Update(tea.KeyMsg{Type: tea.KeyEnter})
			caseM := asModel(t, next)
			caseBefore := caseM.View()
			if cmd != nil || caseM.casePilotPanel != 1 || !strings.Contains(caseBefore, "Enter: Case evidence") {
				t.Fatal("read-only case not entered")
			}
			next, cmd = caseM.Update(tea.KeyMsg{Type: tea.KeyEnter})
			detail := asModel(t, next)
			if cmd != nil || detail.casePilotPanel != 2 || !strings.Contains(detail.View(), "Does not test website access") {
				t.Fatal("scoped Stats not visible")
			}
			next, cmd = detail.Update(tea.KeyMsg{Type: tea.KeyEsc})
			caseBack := asModel(t, next)
			if cmd != nil || caseBack.casePilotPanel != 1 || caseBack.View() != caseBefore {
				t.Fatal("Stats Back did not exactly restore case")
			}
			next, cmd = caseBack.Update(tea.KeyMsg{Type: tea.KeyEsc})
			menuBack := asModel(t, next)
			if cmd != nil || menuBack.casePilotPanel != 0 || menuBack.View() != before || menuBack.actionsSelID != casePilotID() {
				t.Fatal("Case Back lost exact caller")
			}
			if !reflect.DeepEqual(original, diagnostic.BuildSnapshot(menuBack.target, menuBack.probes, menuBack.results)) {
				t.Fatal("case changed diagnostic snapshot")
			}
			staleScope := menuBack
			staleScope.target = mustTarget(t, "example.com:443")
			next, cmd = staleScope.Update(tea.KeyMsg{Type: tea.KeyEnter})
			staleScopeBack := asModel(t, next)
			if cmd != nil || staleScopeBack.casePilotPanel != 0 || !staleScopeBack.actionsOpen {
				t.Fatal("nonrooted stale selection dispatched other tool")
			}
			next, _ = menuBack.Update(tea.WindowSizeMsg{Width: 39, Height: 8})
			narrow := asModel(t, next)
			next, _ = narrow.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
			restored := asModel(t, next)
			next, cmd = restored.Update(tea.KeyMsg{Type: tea.KeyEnter})
			stale := asModel(t, next)
			if cmd != nil || stale.casePilotPanel != 0 || !stale.casePilotRetired || !stale.actionsOpen {
				t.Fatal("retired selection dispatched another tool")
			}
		})
	}
}

func TestCasePilotEntryAbsentForStockAndRelative(t *testing.T) {
	for _, a := range []string{"example.com.:443", "example.com:443"} {
		m := casePilotFixture(t, a)
		m.width, m.height = 80, 24
		m.casePilotEnabled = a == "example.com:443"
		next, cmd := m.Update(keyPress(" "))
		menu := asModel(t, next)
		if cmd != nil || strings.Contains(menu.View(), "View as a case") {
			t.Fatal("invalid state exposed optional Case", a)
		}
	}
}

func selectedCasePilot(t *testing.T) model {
	t.Helper()
	m := casePilotFixture(t, "example.com.:443")
	m.width, m.height, m.casePilotEnabled = 80, 24, true
	next, _ := m.Update(keyPress(" "))
	m = asModel(t, next)
	for i := 0; i < len(m.actionItems()); i++ {
		if m.actionsSelID == casePilotID() {
			return m
		}
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyDown})
		m = asModel(t, next)
	}
	t.Fatal("missing reachable case")
	return m
}

func TestCasePilotRetiresAStillEligibleB(t *testing.T) {
	a := selectedCasePilot(t)
	b := a
	b.target = mustTarget(t, "different.example.:443")
	if !b.casePilotEntryAvailable() || b.casePilotReceiptCurrent() {
		t.Fatal("B must independently qualify but not match A")
	}
	if v := b.View(); !strings.Contains(v, "Case changed.") || strings.Contains(v, "View as a case") {
		t.Fatal("stale selection advertised as a runnable row")
	}
	next, cmd := b.Update(tea.KeyMsg{Type: tea.KeyEnter})
	stale := asModel(t, next)
	if cmd != nil || stale.casePilotPanel != 0 || !stale.casePilotRetired || !stale.actionsOpen {
		t.Fatal("stale selection dispatched")
	}
	stale.target = a.target
	next, cmd = stale.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil || asModel(t, next).casePilotPanel != 0 {
		t.Fatal("A → B → A revived stale state")
	}
}

func TestCasePilotInvalidPanelCannotSwallowStockBindings(t *testing.T) {
	m := selectedCasePilot(t)
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	c := asModel(t, next)
	for _, staled := range []bool{false, true} {
		fixture := c
		if staled {
			fixture.target = mustTarget(t, "different.example.:443")
			if strings.Contains(fixture.View(), "Case Workbench\n") {
				t.Fatal("stale case visible")
			}
		}
		n, cmd := fixture.Update(keyPress("q"))
		if cmd == nil || asModel(t, n).casePilotPanel != 0 {
			t.Fatal("q lost stock quit")
		}
		n, cmd = fixture.Update(keyPress("?"))
		help := asModel(t, n)
		if cmd != nil || !help.helping || help.casePilotPanel != 0 {
			t.Fatal("help lost stock binding")
		}
		n, cmd = fixture.Update(keyPress("D"))
		all := asModel(t, n)
		if cmd != nil || !all.detailsViewing || all.casePilotPanel != 0 {
			t.Fatal("D lost native complete Check Details")
		}
		n, cmd = fixture.Update(keyPress(" "))
		back := asModel(t, n)
		if cmd != nil || back.actionsOpen || back.casePilotPanel != 0 {
			t.Fatal("space lost stock toggle")
		}
	}
}

func TestCasePilotNoRunAndComparisonEvidence(t *testing.T) {
	m := selectedCasePilot(t)
	r := m.results[diagnostic.ProbeHTTPS]
	orig := r
	r.Dur = 1
	m.results[diagnostic.ProbeHTTPS] = r
	if m.casePilotEntryAvailable() {
		t.Fatal("timed SKIP is not proof of no run")
	}
	r = orig
	r.HTTPStatusCode = 204
	m.results[diagnostic.ProbeHTTPS] = r
	if m.casePilotEntryAvailable() {
		t.Fatal("SKIP with a response code contradicted no-run")
	}
	m.results[diagnostic.ProbeHTTPS] = orig
	d := m.results[diagnostic.ProbeDNSPublic]
	d.Addrs = []net.IP{nil}
	m.results[diagnostic.ProbeDNSPublic] = d
	if m.casePilotEntryAvailable() {
		t.Fatal("nil answer is not address evidence")
	}
	d.Addrs = []net.IP{net.ParseIP("0.0.0.0")}
	m.results[diagnostic.ProbeDNSPublic] = d
	if m.casePilotEntryAvailable() {
		t.Fatal("unspecified answer is not address evidence")
	}
	d.Addrs = []net.IP{net.ParseIP("192.0.2.55")}
	m.results[diagnostic.ProbeDNSPublic] = d
	if !m.casePilotEntryAvailable() || m.casePilotReceiptCurrent() {
		t.Fatal("comparative address changed without revoking selection")
	}
}

func TestCasePilotAuthoritativeReceiptInvalidation(t *testing.T) {
	m := selectedCasePilot(t)
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	c := asModel(t, next)
	tag := diagnostic.ProbeDNS
	next, _ = c.Update(probeDoneMsg{id: tag, gen: c.generation - 1, res: c.results[tag]})
	if asModel(t, next).casePilotPanel != 1 {
		t.Fatal("ignored stale event unexpectedly revoked visible receipt")
	}
	next, _ = c.Update(probeDoneMsg{id: tag, gen: c.generation, res: c.results[tag]})
	newer := asModel(t, next)
	if newer.casePilotPanel != 0 || !newer.casePilotRetired {
		t.Fatal("authoritative event did not revoke the receipt")
	}
}

func TestCasePilotFigureScopePrecedesOtherReplies(t *testing.T) {
	a := selectedCasePilot(t)
	n, _ := a.Update(tea.KeyMsg{Type: tea.KeyEnter})
	found := asModel(t, n)
	for _, panel := range []uint8{1, 2} {
		found.casePilotPanel = panel
		frame := ansi.Strip(found.View())
		limit := strings.Index(frame, "NAME LOOKUP ONLY")
		unmeasured := strings.Index(frame, "Website connection not tested")
		reply := strings.Index(frame, "Returned an address")
		if !strings.Contains(frame, "WEBSITE YOU ENTERED") || limit < 0 || unmeasured < limit || reply < unmeasured || strings.Contains(frame, "checks for this target") {
			t.Fatal("scope must precede independent evidence", frame)
		}
		for _, row := range strings.Split(frame, "\n") {
			if textWidth(row) > found.width {
				t.Fatal("frame overflow", row)
			}
		}
		if strings.Count(frame, "\n") >= found.height {
			t.Fatal("frame overflow by height")
		}
	}
}

func TestCasePilotEvidenceAddsTypedCluesAndLeavesRawInDetails(t *testing.T) {
	m := casePilotFixture(t, "example.com.:443")
	m.width, m.height, m.casePilotEnabled = 80, 24, true
	d := m.results[diagnostic.ProbeDNS]
	d.Detail = "source sentinel private.example"
	m.results[diagnostic.ProbeDNS] = d
	n, _ := m.Update(keyPress(" "))
	m = asModel(t, n)
	for i, row := range m.actionItems() {
		if row.id() == casePilotID() {
			m.selectRow(m.actionItems(), i)
			break
		}
	}
	n, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	c := asModel(t, n)
	n, _ = c.Update(tea.KeyMsg{Type: tea.KeyEnter})
	e := asModel(t, n)
	plain := ansi.Strip(e.View())
	for _, cue := range []string{"Separate lookup: same name", "temporary lookup error reported", "Did not run: target TCP, path MTU, TLS, HTTP and HTTPS.", "D: Selected check details"} {
		if !strings.Contains(plain, cue) {
			t.Fatal("missing evidence", cue, plain)
		}
	}
	if strings.Contains(plain, "source sentinel") || strings.Contains(plain, "192.0.2.1") || strings.Contains(plain, "SERVFAIL") {
		t.Fatal("safe scoped evidence exposed raw detail/address or inferred a DNS code")
	}
	if strings.Contains(c.View(), "temporary lookup error reported") {
		t.Fatal("evidence panel merely repeats case")
	}
}

func TestCasePilotShowsEveryStockCheckAndReturnsExactly(t *testing.T) {
	m := selectedCasePilot(t)
	n, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	c := asModel(t, n)
	if cmd != nil {
		t.Fatal("case started work")
	}
	originalSelected := c.selected
	caseView := c.View()
	n, cmd = c.Update(tea.KeyMsg{Type: tea.KeyRight})
	stats := asModel(t, n)
	if cmd != nil || stats.casePilotPanel != 3 || c.probes[stats.casePilotStatIndex].ID != diagnostic.ProbeDNS {
		t.Fatal("direct Stats must start on the diagnosed check")
	}
	for i := stats.casePilotStatIndex; i > 0; i-- {
		n, cmd = stats.Update(tea.KeyMsg{Type: tea.KeyLeft})
		stats = asModel(t, n)
		if cmd != nil {
			t.Fatal("selecting the previous check emitted work")
		}
	}
	for i, probe := range c.probes {
		if stats.selected != originalSelected || stats.casePilotStatIndex != i || !strings.Contains(ansi.Strip(stats.View()), probe.Name) {
			t.Fatal("wrong selected evidence or caller changed", i)
		}
		expected := c
		expected.selected = i
		expected.explaining = false
		wanted := wrapText(expected.detailsContent(), expected.width)
		native := newTextViewport(expected.width, stats.casePilotEvidenceVP.Height)
		native.SetContent(wanted)
		if !reflect.DeepEqual(stats.casePilotEvidenceVP.lines, native.lines) {
			t.Fatal("Stats does not preserve exact native details rows", probe.ID)
		}
		for _, row := range strings.Split(ansi.Strip(stats.View()), "\n") {
			if textWidth(row) > stats.width {
				t.Fatal("horizontal overflow", row)
			}
		}
		n, cmd = stats.Update(tea.KeyMsg{Type: tea.KeyRight})
		stats = asModel(t, n)
		if cmd != nil {
			t.Fatal("choosing check caused external work")
		}
	}
	n, cmd = stats.Update(tea.KeyMsg{Type: tea.KeyEsc})
	back := asModel(t, n)
	if cmd != nil || back.View() != caseView || back.selected != originalSelected {
		t.Fatal("Stats did not return to exact case")
	}
	n, cmd = back.Update(tea.KeyMsg{Type: tea.KeyEnter})
	caseEvidence := asModel(t, n)
	n, cmd = caseEvidence.Update(tea.KeyMsg{Type: tea.KeyRight})
	fromEvidence := asModel(t, n)
	n, cmd = fromEvidence.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if cmd != nil || asModel(t, n).View() != caseEvidence.View() {
		t.Fatal("Stats did not return to Case evidence caller")
	}
}

func TestCasePilotPinnedCheckReceiptAllocations(t *testing.T) {
	m := selectedCasePilot(t)
	if !m.casePilotReceiptCurrent() {
		t.Fatal("invalid fixture")
	}
	if got := testing.AllocsPerRun(100, func() {
		if !m.casePilotReceiptCurrent() {
			panic("receipt changed")
		}
	}); got != 0 {
		t.Fatalf("same-result proof allocates after selection: %.0f allocs", got)
	}
}

func TestCasePilotWrapsEveryEvidenceTailBeforeViewport(t *testing.T) {
	m := selectedCasePilot(t)
	r := m.results[diagnostic.ProbeDNS]
	r.Detail = strings.Repeat("Synthetic long diagnostic line ", 150) + "FIXTURE END OF LOOKUP EVIDENCE"
	m.results[diagnostic.ProbeDNS] = r
	// This modified synthetic fixture is a new selection, not revival of the
	// receipt the previous observation created.
	m.casePilotStamp, _ = m.makeCasePilotStamp()
	n, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	c := asModel(t, n)
	n, _ = c.Update(tea.KeyMsg{Type: tea.KeyRight})
	d := asModel(t, n)
	v := d.casePilotEvidenceVP
	if v.TotalLineCount() <= v.Height {
		t.Fatal("expected multiple vertical pages")
	}
	for _, row := range v.lines {
		if textWidth(row) > m.width {
			t.Fatal("will clip when shown", row)
		}
	}
	// Independently compare source bytes modulo visible whitespace, not
	// another call to the wrapper under test. Original safe text must
	// survive row breaks, including words before the last sentinel.
	rawModel := c
	rawModel.selected = c.answerRow()
	rows := rawModel.detailRows(false, c.width)[1:]
	joined := func(s string) string { return strings.Join(strings.Fields(ansi.Strip(s)), "") }
	if joined(strings.Join(rows, "\n")) != joined(strings.Join(v.lines, "\n")) {
		t.Fatal("viewport wrapping lost content from a source evidence line")
	}

	if strings.Contains(strings.Join(strings.Fields(ansi.Strip(d.View())), " "), "FIXTURE END OF LOOKUP EVIDENCE") {
		t.Fatal("test does not require actual scrolling")
	}
	d.casePilotEvidenceVP.GotoBottom()
	if !strings.Contains(strings.Join(strings.Fields(ansi.Strip(d.View())), " "), "FIXTURE END OF LOOKUP EVIDENCE") {
		t.Fatal("tail not reachable at bottom")
	}
}

func TestCasePreviewCannotActivateAfterCompactResize(t *testing.T) {
	m := selectedCasePilot(t)
	n, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	active := asModel(t, n)
	if cmd != nil || active.casePilotPanel != 1 {
		t.Fatal("missing initial case")
	}
	n, cmd = active.Update(tea.WindowSizeMsg{Width: 80, Height: 8})
	tiny := asModel(t, n)
	view := ansi.Strip(tiny.View())
	if cmd != nil || tiny.casePilotPanel != 0 || !strings.Contains(view, "Case unavailable here.") || strings.Contains(view, "enter run") {
		t.Fatalf("shrunk view must not offer retired Case action: %s", view)
	}
	n, cmd = tiny.Update(tea.KeyMsg{Type: tea.KeyEnter})
	after := asModel(t, n)
	if cmd != nil || after.casePilotPanel != 0 || !after.actionsOpen {
		t.Fatal("expired Case entered or executed another action")
	}
	n, cmd = after.Update(tea.KeyMsg{Type: tea.KeyDown})
	if cmd != nil || asModel(t, n).actionsSelID == casePilotID() {
		t.Fatal("did not move to deliberate stock selection")
	}
}

func TestCasePreviewCompactMinimumAndReturnWide(t *testing.T) {
	m := selectedCasePilot(t)
	n, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	c := asModel(t, n)
	n, _ = c.Update(tea.KeyMsg{Type: tea.KeyRight})
	stats := asModel(t, n)
	n, cmd := stats.Update(tea.WindowSizeMsg{Width: 29, Height: 5})
	tiny := asModel(t, n)
	v := ansi.Strip(tiny.View())
	if cmd != nil || !strings.Contains(v, "Case unavailable here.") || !strings.Contains(v, "esc close") ||
		tiny.casePilotPanel != 0 || tiny.casePilotEvidenceVP.TotalLineCount() != 0 {
		t.Fatalf("compact minimum must show retired Case safely: %s", v)
	}
	for _, r := range strings.Split(v, "\n") {
		if textWidth(r) > tiny.width {
			t.Fatal("overflow", r)
		}
	}
	n, cmd = tiny.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil || asModel(t, n).View() != tiny.View() {
		t.Fatal("compact Enter acted")
	}
	n, _ = tiny.Update(tea.WindowSizeMsg{Width: 28, Height: 5})
	sub := asModel(t, n)
	if strings.Contains(sub.View(), "enter run") {
		t.Fatal("too narrow for any activation")
	}
	n, _ = sub.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	wide := asModel(t, n)
	n, cmd = wide.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil || asModel(t, n).casePilotPanel != 0 || !asModel(t, n).actionsOpen {
		t.Fatal("wide resize rearmed stale Case")
	}
	n, cmd = wide.Update(tea.KeyMsg{Type: tea.KeyEsc})
	out := asModel(t, n)
	if cmd != nil || out.actionsOpen || out.casePilotStamp.subject != "" || out.casePilotEvidenceVP.TotalLineCount() != 0 {
		t.Fatal("closing Actions did not release private evidence")
	}
}
