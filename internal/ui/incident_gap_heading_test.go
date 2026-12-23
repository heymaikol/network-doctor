package ui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
)

const incidentGapHeading = "Includes time not observed"

func TestIncidentGapViewerReport(t *testing.T) {
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	at := func(sec int) time.Time { return base.Add(time.Duration(sec) * time.Second) }
	for _, tc := range []struct {
		name   string
		spans  []unobservedSpan
		legacy []string
		gap    bool
	}{
		{name: "no gap"},
		{name: "positive before failure", spans: []unobservedSpan{{from: at(1), to: at(5)}},
			legacy: []string{"2026-12-20T12:00:01Z to 2026-12-20T12:00:05Z"}, gap: true},
		{name: "zero length inside", spans: []unobservedSpan{{from: at(7), to: at(7)}},
			legacy: []string{"2026-12-20T12:00:07Z to 2026-12-20T12:00:07Z"}},
		{name: "reversed inside", spans: []unobservedSpan{{from: at(10), to: at(7)}},
			legacy: []string{"2026-12-20T12:00:10Z to 2026-12-20T12:00:07Z"}},
		{name: "zero start", spans: []unobservedSpan{{to: at(7)}},
			legacy: []string{"0001-01-01T00:00:00Z to 2026-12-20T12:00:07Z"}},
		{name: "touches either edge", spans: []unobservedSpan{
			{from: at(-2), to: at(0)}, {from: at(15), to: at(18)},
		}},
		{name: "unrelated", spans: []unobservedSpan{{from: at(18), to: at(20)}}},
		{name: "positive after malformed", spans: []unobservedSpan{{from: at(7), to: at(7)}, {from: at(8), to: at(9)}},
			legacy: []string{"2026-12-20T12:00:07Z to 2026-12-20T12:00:07Z", "2026-12-20T12:00:08Z to 2026-12-20T12:00:09Z"}, gap: true},
	} {
		for _, size := range [][2]int{{80, 24}, {32, 20}, {40, 8}} {
			t.Run(fmt.Sprintf("%s/%dx%d", tc.name, size[0], size[1]), func(t *testing.T) {
				m := newModel(mustTarget(t, "example.com:443"), false)
				m.watch, m.width, m.height = true, size[0], size[1]
				recordWatchPass(&m, at(0), false, "wlan0")
				recordWatchPass(&m, at(5), true, "wg0")
				recordWatchPass(&m, at(15), false, "wlan0")
				m.unobserved = tc.spans
				m.now = func() time.Time { return at(20) }
				m.openIncidentViewer()
				i, ok := m.selectedIncident()
				if !ok {
					t.Fatal("no selected incident")
				}
				var legacy string
				if len(tc.legacy) > 0 {
					legacy = "\nNot observed while paused\n  " + strings.Join(tc.legacy, "\n  ") + "\n"
				}
				if got := unobservedNote(i, m.incidentNow(), m.unobservedSpans()); got != legacy {
					t.Fatalf("legacy note = %q, want exact %q", got, legacy)
				}
				raw := incidentReport(i, 1, 1, m.observedNow())
				rawHeading := "Network Doctor incident 1 of 1"
				if !strings.HasPrefix(raw, rawHeading+"\nstate: recovered\n") || strings.Contains(raw, incidentGapHeading) {
					t.Fatalf("raw report changed:\n%s", raw)
				}
				// Independent expected display uses the old raw report and the exact legacy suffix.
				want := raw + legacy
				if tc.gap {
					want = incidentGapHeading + strings.TrimPrefix(raw, rawHeading) + legacy
				}
				ref := m
				ref.incidentVP = newTextViewport(m.width, m.incidentVP.Height)
				ref.incidentVP.SetContent(wrapText(want, m.width))
				old := newTextViewport(m.width, m.incidentVP.Height)
				old.SetContent(wrapText(raw+legacy, m.width))
				if m.incidentVP.TotalLineCount() != old.TotalLineCount() {
					t.Fatalf("added or removed a row: %d vs stock %d", m.incidentVP.TotalLineCount(), old.TotalLineCount())
				}
				if got := m.View(); got != ref.View() {
					t.Fatalf("top differs from exact intended projection:\n%s\nwant:\n%s", got, ref.View())
				}
				top := strings.Split(ansi.Strip(m.View()), "\n")
				if len(top) < 2 || strings.Contains(top[1], incidentGapHeading) != tc.gap {
					t.Fatalf("gap cue absent/unexpected in first report row:\n%s", m.View())
				}
				next, cmd := m.handleIncidentKey(keyPress("end"))
				if cmd != nil {
					t.Fatal("End emitted a command")
				}
				end := asModel(t, next)
				ref.incidentVP.GotoBottom()
				if end.incidentVP.YOffset == 0 || end.incidentVP.YOffset != ref.incidentVP.YOffset || end.View() != ref.View() {
					t.Fatalf("End changed the retained report suffix or offset:\n%s", end.View())
				}
			})
		}
	}
}

func TestIncidentGapViewerActiveRedrawKeepsScroll(t *testing.T) {
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch, m.width, m.height = true, 40, 20
	recordWatchPass(&m, base, false, "wlan0")
	onset := base.Add(5 * time.Second)
	recordWatchPass(&m, onset, true, "wg0")
	m.paused, m.lastPassAt = true, onset
	now := onset.Add(9 * time.Second)
	m.now = func() time.Time { return now }
	m.openIncidentViewer()
	if got := ansi.Strip(m.View()); !strings.Contains(got, incidentGapHeading) {
		t.Fatalf("active positive open pause did not qualify:\n%s", got)
	}
	next, cmd := m.handleIncidentKey(keyPress("down"))
	if cmd != nil {
		t.Fatal("Down emitted a command")
	}
	shown := asModel(t, next)
	offset, selected := shown.incidentVP.YOffset, shown.incidentSelected
	if offset == 0 {
		t.Fatal("fixture failed to scroll")
	}
	now = onset.Add(10 * time.Second)
	rendered := ansi.Strip(shown.View())
	if !strings.Contains(rendered, fmt.Sprintf("lines %d-", offset+1)) ||
		!strings.Contains(rendered, "state: active") || !strings.Contains(rendered, "duration: 0s") {
		t.Fatalf("active paused redraw moved the reader or advanced frozen observed duration:\n%s", rendered)
	}
	if shown.incidentVP.YOffset != offset || shown.incidentSelected != selected {
		t.Fatal("View mutated stored scroll or incident selection")
	}
	if items := shown.incidents.Incidents(); len(items) != 1 || items[0].Passes != 1 {
		t.Fatal("View recorded a new pass")
	}
}
