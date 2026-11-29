package ui

import (
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// retestlayoutPress sends each key in turn.
func retestlayoutPress(t *testing.T, m model, keys ...string) model {
	t.Helper()
	for _, key := range keys {
		m = sendKey(t, m, key)
	}
	return m
}

// TestRetestlayoutViewerHonoursPresetEndAndTop: the comparison opened from
// Actions reaches its last line and its first line with each preset's own
// keys, as the Check details viewer does. Default uses end and home, vim uses G
// and g g. A comparison that handled only the arrows, j/k, page keys, esc and q
// would fail here.
func TestRetestlayoutViewerHonoursPresetEndAndTop(t *testing.T) {
	cases := []struct {
		preset       string
		toEnd, toTop []string
	}{
		{"default", []string{"end"}, []string{"home"}},
		{"vim", []string{"G"}, []string{"g", "g"}},
	}
	for _, c := range cases {
		t.Run(c.preset, func(t *testing.T) {
			km, err := PresetKeymap(c.preset)
			if err != nil {
				t.Fatal(err)
			}
			base := retestOf(t, completePlainRun(t, &tuiLink{}))
			base.keys = km
			m := retestlayoutOpened(t, base, 80, 24)
			_, last, total := retestlayoutWindow(t, ansi.Strip(m.View()))
			if last >= total {
				t.Fatalf("the comparison fits on one screen (%d of %d), so the keys prove nothing", last, total)
			}

			m = retestlayoutPress(t, m, c.toEnd...)
			_, last, total = retestlayoutWindow(t, ansi.Strip(m.View()))
			if last != total {
				t.Errorf("%s: %v stopped at line %d of %d, not the end", c.preset, c.toEnd, last, total)
			}

			// Page to the bottom first, so the top keys have somewhere to go.
			for range 200 {
				m = sendKey(t, m, "pgdown")
			}
			if _, last, total = retestlayoutWindow(t, ansi.Strip(m.View())); last != total {
				t.Fatalf("paging down reached line %d of %d, so the top keys prove nothing", last, total)
			}
			m = retestlayoutPress(t, m, c.toTop...)
			first, _, _ := retestlayoutWindow(t, ansi.Strip(m.View()))
			if first != 1 {
				t.Errorf("%s: %v left the window at line %d, not the top", c.preset, c.toTop, first)
			}
		})
	}
}
