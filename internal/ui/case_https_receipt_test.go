package ui

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	saved "github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

func caseHTTPSReceiptFixture(t *testing.T, target string) model {
	t.Helper()
	m := (answerScenario{target: target, over: map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbeHTTP:  {Status: diagnostic.StatusPass, Dur: time.Millisecond, HTTPStatusCode: 200, DetailKey: "200", Detail: "fixture HTTP reply"},
		diagnostic.ProbeHTTPS: {Status: diagnostic.StatusPass, Dur: time.Millisecond, HTTPStatusCode: 204, DetailKey: "204", Detail: "fixture HTTPS reply"},
	}}).build(t)
	m.width, m.height = 80, 24
	// Seeded answerScenario records acceptance through the normal final
	// probeDoneMsg path; this fixture never calls Init or executes a command.
	if m.accepted == nil {
		t.Fatal("fixture lacks an accepted run")
	}
	return m
}

func TestCaseHTTPSReceiptStartsAtStockAndKeepsEvidenceRoute(t *testing.T) {
	m := caseHTTPSReceiptFixture(t, "https://site.example")
	p := WithCasePreviewModel(m).(casePreview)
	if want := p.inner.View(); !strings.HasPrefix(p.View(), want) ||
		!strings.Contains(p.View(), casePreviewCue) || strings.Contains(p.View(), "Website reply recorded") {
		t.Fatalf("not an explicit Case entry:\n%s", p.View())
	}
	step := func(msg tea.Msg) {
		t.Helper()
		n, cmd := p.Update(msg)
		if cmd != nil {
			t.Fatal("Case action unexpectedly scheduled work")
		}
		p = n.(casePreview)
	}
	matches := func(wants ...string) {
		t.Helper()
		v := ansi.Strip(p.View())
		for _, want := range wants {
			if !strings.Contains(v, want) {
				t.Fatalf("missing %q in %s", want, v)
			}
		}
		rows := strings.Split(strings.TrimSuffix(v, "\n"), "\n")
		if len(rows) > p.inner.height {
			t.Fatalf("Case panel overflows height: %d", len(rows))
		}
		for _, row := range rows {
			if textWidth(row) > p.inner.width {
				t.Fatalf("Case panel overflows width: %q", row)
			}
		}
	}
	step(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'C'}})
	if p.panel != 1 {
		t.Fatal("explicit C did not open the typed receipt")
	}
	matches("Website reply recorded", "Website: https://site.example", "Observed",
		"Not tested", "Page contents, sign-in, and your browser session.",
		"No repair suggested by this result.", "Case evidence", "Stats for Nerds")
	step(tea.KeyMsg{Type: tea.KeyEnter})
	matches("Case evidence", "HTTPS reply: 204", "Separate HTTP reply: 200", "Not tested")
	evidence := p.View()
	if act, ok := p.inner.keys.lookup(ctxList, []string{"D"}); !ok || act != actCheckDetails {
		t.Fatal("test needs stock's actual Check Details key")
	}
	step(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'D'}})
	if p.View() != evidence || p.panel != 2 || p.detailsReturn != nil || p.inner.detailsViewing {
		t.Fatal("an undisclosed Check Details key silently opened a stock row")
	}
	step(tea.KeyMsg{Type: tea.KeyRight})
	if p.panel != 3 || p.inner.probes[p.statIndex].ID != diagnostic.ProbeHTTPS {
		t.Fatal("Stats did not start at the receipt's HTTPS row")
	}
	matches("Stats for Nerds", "Local diagnostic details. Not a shareable report.", "fixture HTTPS reply")
	httpsRow := p.statIndex
	step(tea.KeyMsg{Type: tea.KeyLeft})
	if p.statIndex != httpsRow-1 || p.inner.probes[p.statIndex].ID == diagnostic.ProbeHTTPS {
		t.Fatal("Stats hid the preceding configured check")
	}
	step(tea.KeyMsg{Type: tea.KeyRight})
	if p.statIndex != httpsRow {
		t.Fatal("Stats did not allow choosing HTTPS again")
	}
	matches("fixture HTTPS reply")
	step(tea.KeyMsg{Type: tea.KeyEsc})
	if p.View() != evidence {
		t.Fatal("Stats did not return to the caller's evidence")
	}
	step(tea.WindowSizeMsg{Width: 40, Height: 8})
	if p.panel != 0 || p.View() != p.inner.View() {
		t.Fatal("narrow resize must close Case and render stock byte for byte")
	}
	step(tea.WindowSizeMsg{Width: 80, Height: 24})
	if p.panel != 0 || !strings.Contains(p.View(), casePreviewCue) ||
		strings.Contains(p.View(), "Website reply recorded") {
		t.Fatal("widening should offer entry without reopening Case")
	}
	step(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'C'}})
	step(tea.KeyMsg{Type: tea.KeyEsc})
	if p.panel != 0 || p.inner.selected != m.selected {
		t.Fatal("Esc did not return to the original selection")
	}
	step(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'D'}})
	if !p.inner.detailsViewing || p.inner.selected != m.selected {
		t.Fatal("Check Details did not remain available from stock results")
	}
}

func TestCaseHTTPSReceiptMissesAreStock(t *testing.T) {
	setHTTPS := func(m *model, f func(*diagnostic.ProbeResult)) {
		r := m.results[diagnostic.ProbeHTTPS]
		f(&r)
		m.results[diagnostic.ProbeHTTPS] = r
	}
	acceptHTTPSCode := func(m *model, code int) {
		setHTTPS(m, func(r *diagnostic.ProbeResult) {
			r.HTTPStatusCode, r.DetailKey = code, strconv.Itoa(code)
		})
		m.refreshAnalysis()
		m.acceptRun()
	}
	for _, c := range []struct {
		name   string
		target string
		mutate func(*model)
	}{
		{"no accepted run", "https://site.example", func(m *model) { m.accepted = nil }},
		{"new generation without comparable pair", "https://site.example", func(m *model) { m.generation++ }},
		{"nil target", "https://site.example", func(m *model) { m.target = nil; m.analysisReady = false }},
		{"implicit protocol", "site.example", func(*model) {}},
		{"IP literal", "https://192.0.2.40", func(*model) {}},
		{"accepted target differs", "https://site.example", func(m *model) { m.accepted.snap.Target.Port++ }},
		{"Watch", "https://site.example", func(m *model) { m.watch = true }},
		{"queued work", "https://site.example", func(m *model) { m.pending = &pendingAction{} }},
		{"narrow", "https://site.example", func(m *model) { m.width, m.height = 40, 8 }},
		{"not started", "https://site.example", func(m *model) { delete(m.started, diagnostic.ProbeHTTPS) }},
		{"missing reply", "https://site.example", func(m *model) { delete(m.results, diagnostic.ProbeHTTPS) }},
		{"typed reply absent", "https://site.example", func(m *model) { setHTTPS(m, func(r *diagnostic.ProbeResult) { r.HTTPStatusCode = 0 }) }},
		{"unmeasured reply", "https://site.example", func(m *model) { setHTTPS(m, func(r *diagnostic.ProbeResult) { r.Dur = 0 }) }},
		{"redirect reply", "https://site.example", func(m *model) { setHTTPS(m, func(r *diagnostic.ProbeResult) { r.HTTPStatusCode = 302 }) }},
		{"accepted 401 reply", "https://site.example", func(m *model) { acceptHTTPSCode(m, 401) }},
		{"accepted HTTPS 503 reply", "https://site.example", func(m *model) { acceptHTTPSCode(m, 503) }},
		{"accepted HTTP 503 companion", "https://site.example", func(m *model) {
			r := m.results[diagnostic.ProbeHTTP]
			r.HTTPStatusCode, r.DetailKey = 503, "503"
			m.results[diagnostic.ProbeHTTP] = r
			m.refreshAnalysis()
			m.acceptRun()
		}},
		{"accepted typed code differs", "https://site.example", func(m *model) { setHTTPS(m, func(r *diagnostic.ProbeResult) { r.HTTPStatusCode = 206 }) }},
		{"stock notice", "https://site.example", func(m *model) { m.notice = "Could not save your report." }},
		{"portal", "https://site.example", func(m *model) { setHTTPS(m, func(r *diagnostic.ProbeResult) { r.Portal = &diagnostic.Portal{} }) }},
		{"missing HTTP companion", "https://site.example", func(m *model) { delete(m.results, diagnostic.ProbeHTTP) }},
		{"contradictory finding", "https://site.example", func(m *model) {
			m.analysis.diagnosis.Findings = []diagnostic.DiagnosisFinding{{ID: diagnostic.DiagnosisSystemDNSFailure}}
		}},
		{"accepted finding", "https://site.example", func(m *model) {
			m.accepted.snap.Diagnosis.Findings = []saved.Finding{{ID: string(diagnostic.DiagnosisSystemDNSFailure)}}
		}},
		{"non-passing configured check", "https://site.example", func(m *model) {
			r := m.results[diagnostic.ProbeHTTP]
			r.Status = diagnostic.StatusWarn
			m.results[diagnostic.ProbeHTTP] = r
		}},
		{"passing check with repair advice", "https://site.example", func(m *model) {
			r := m.results[diagnostic.ProbeProxy]
			r.Status = diagnostic.StatusPass
			r.Fix = "an http:// proxy sends the CONNECT destination hostname in cleartext on the client-to-proxy hop"
			m.results[diagnostic.ProbeProxy] = r
			m.refreshAnalysis()
			m.acceptRun()
		}},
		{"live passing check with repair advice", "https://site.example", func(m *model) {
			r := m.results[diagnostic.ProbeProxy]
			r.Status = diagnostic.StatusPass
			r.Fix = "check proxy configuration"
			m.results[diagnostic.ProbeProxy] = r
		}},
		{"accepted passing check with repair advice", "https://site.example", func(m *model) {
			for i, probe := range m.probes {
				if probe.ID == diagnostic.ProbeProxy {
					m.accepted.snap.Checks[i].Fix = "check proxy configuration"
					break
				}
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := caseHTTPSReceiptFixture(t, c.target)
			c.mutate(&m)
			p := WithCasePreviewModel(m).(casePreview)
			if p.entryAvailable() {
				t.Fatal("unsafe scope admitted")
			}
			// All denials preserve the exact stock visual, not a lookalike.
			if got, want := p.View(), m.View(); got != want {
				t.Fatalf("stock view changed:\n%s", got)
			}
		})
	}
}

func TestCaseHTTPSReceiptInvalidatesChangedObservation(t *testing.T) {
	for _, change := range []struct {
		name   string
		mutate func(*model)
	}{
		{"accepted instance", func(m *model) { old := *m.accepted; m.accepted = &old }},
		{"typed code", func(m *model) {
			r := m.results[diagnostic.ProbeHTTPS]
			r.HTTPStatusCode = 206
			m.results[diagnostic.ProbeHTTPS] = r
		}},
		{"duration", func(m *model) {
			r := m.results[diagnostic.ProbeHTTPS]
			r.Dur++
			m.results[diagnostic.ProbeHTTPS] = r
		}},
		{"target or generation", func(m *model) { m.generation++ }},
		{"lost target", func(m *model) { m.target = nil }},
	} {
		t.Run(change.name, func(t *testing.T) {
			m := caseHTTPSReceiptFixture(t, "https://site.example")
			p := WithCasePreviewModel(m).(casePreview)
			p.stamp, _ = p.makeStamp()
			p.panel = 1
			if !p.receiptCurrent() {
				t.Fatal("fixture receipt not current")
			}
			change.mutate(&p.inner)
			if p.receiptCurrent() || strings.Contains(p.View(), "Website reply recorded") {
				t.Fatal("changed run survived the stamped receipt")
			}
		})
	}
}

func TestCaseHTTPSReceiptKeepsActionableNoticeVisible(t *testing.T) {
	m := caseHTTPSReceiptFixture(t, "https://site.example")
	p := WithCasePreviewModel(m).(casePreview)
	n, cmd := p.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'C'}})
	p = n.(casePreview)
	if cmd != nil || p.panel != 1 {
		t.Fatal("expected the ordinary explicit entry")
	}
	next := p.inner
	const notice = "Could not save your report."
	_ = next.setNotice(notice, false)
	n, cmd = p.receive(next, nil)
	p = n.(casePreview)
	if cmd != nil || p.panel != 0 || p.View() != p.inner.View() ||
		!strings.Contains(ansi.Strip(p.View()), notice) {
		t.Fatal("actionable stock notice was hidden or changed")
	}
	n, cmd = p.Update(noticeDoneMsg{deadline: p.inner.noticeDeadline})
	p = n.(casePreview)
	if cmd != nil || p.panel != 0 || p.inner.notice != "" ||
		!strings.Contains(p.View(), casePreviewCue) {
		t.Fatal("dismissing stock notice should offer Case without reopening it")
	}
}

func TestCaseHTTPSReceiptRejectsActuallyReusedRow(t *testing.T) {
	m := caseHTTPSReceiptFixture(t, "https://site.example")
	now := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)
	session := diagnostic.NewWatchSession(func() time.Time { return now })
	row := m.results[diagnostic.ProbeHTTPS]
	probes := []diagnostic.Probe{{ID: diagnostic.ProbeHTTPS,
		Run: func(context.Context, map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
			return row
		}}}
	initial := session.Begin(probes, time.Second)
	fresh := initial.Probes()[0].Run(context.Background(), nil)
	if !initial.Publish(map[diagnostic.ProbeID]diagnostic.ProbeResult{diagnostic.ProbeHTTPS: fresh}) {
		t.Fatal("synthetic initial row was not accepted")
	}
	now = now.Add(time.Second)
	second := session.Begin(probes, time.Second)
	reused := second.Probes()[0].Run(context.Background(), nil)
	if _, ok := reused.ReusedFrom(); !ok {
		t.Fatal("synthetic Watch pass did not produce real reuse provenance")
	}
	// Even a positive duration in a contradictory reused record is not proof
	// of freshness. Preserve its real private reuse bit without unsafe writes.
	reused.Dur = time.Millisecond
	m.results[diagnostic.ProbeHTTPS] = reused
	p := WithCasePreviewModel(m).(casePreview)
	if p.entryAvailable() || p.View() != m.View() {
		t.Fatal("an earlier reused reply was promoted into a fresh receipt")
	}
}
