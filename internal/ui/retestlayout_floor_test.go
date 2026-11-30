package ui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// retestFloorCase is one terminal size of the real TUI after a completed retest.
// withNotice keeps the retest notice, which is one footer row that the summary's
// room does not count.
type retestFloorCase struct {
	w, h       int
	withNotice bool
}

// TestRetestSummaryDrawsInTheFreeRowBesideTheChecksFloor: after a completed retest
// the real TUI draws the summary whenever one row is free beside the Checks floor,
// which is the heading and one probe row. The retest notice is a footer row the
// layout does not count, so 80x13 through 17 with the notice, and 40x14 through
// 18 without it, all have room for the summary. The view fits every size.
// Red at db5d2256: the summary is absent at 80x13 with the notice and at 40x14
// without it, where the layout leaves exactly one spare row.
func TestRetestSummaryDrawsInTheFreeRowBesideTheChecksFloor(t *testing.T) {
	base := retestOf(t, completePlainRun(t, &tuiLink{}))
	if base.notice == "" {
		t.Fatal("the retest left no notice, so the notice cases prove nothing")
	}
	var cases []retestFloorCase
	for h := 13; h <= 17; h++ {
		cases = append(cases, retestFloorCase{80, h, true})
	}
	for h := 14; h <= 18; h++ {
		cases = append(cases, retestFloorCase{40, h, false})
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%dx%d/notice=%v", c.w, c.h, c.withNotice), func(t *testing.T) {
			m := base
			if !c.withNotice {
				m.notice, m.noticeDeadline = "", time.Time{}
			}
			u, _ := m.Update(tea.WindowSizeMsg{Width: c.w, Height: c.h})
			m = asModel(t, u)
			assertViewFits(t, m)
			screen := ansi.Strip(m.View())
			if !strings.Contains(screen, "Checks") || !strings.Contains(screen, m.probes[0].Name) {
				t.Errorf("the Checks floor is not intact at %dx%d: heading or probe row missing:\n%s", c.w, c.h, screen)
			}
			if _, _, ok := retestlayoutSummaryCounts(screen); !ok {
				t.Errorf("the summary is absent at %dx%d, where one row is free beside the Checks floor:\n%s", c.w, c.h, screen)
			}
		})
	}
}
