package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// retestlayoutMapWithDevices is the network map with eight devices, with a
// completed retest on it. The retest pair is constructed (a live retest leaves
// the map), and it is stamped with the current generation so the summary can
// draw.
func retestlayoutMapWithDevices(t *testing.T, netmap bool) model {
	t.Helper()
	m := mapModel(t)
	var rows []string
	for i := 1; i <= 8; i++ {
		rows = append(rows, fmt.Sprintf("192.168.12.%d dev%d.lan", i, i))
	}
	setLANHosts(&m, rows...)
	m.networkMap = netmap
	before, after := viewerFlip()
	m.retestResult = viewerPair(t, before, after, viewerBeforeAt, viewerAfterAt)
	m.retestResult.gen = m.generation
	return m
}

// TestRetestSummaryShowsOnTheNetworkMap: a completed retest's summary is drawn on
// the network map at every size where the same retest's summary is drawn on the
// normal screen. Red today at 40x20, 40x21 and 40x22: the map reserves two more
// body rows than the normal screen, and at 40 columns that is enough to lose the
// summary.
func TestRetestSummaryShowsOnTheNetworkMap(t *testing.T) {
	normal := retestlayoutMapWithDevices(t, false)
	onMap := retestlayoutMapWithDevices(t, true)
	for _, w := range []int{40, 80, 100, 120} {
		for _, h := range []int{20, 21, 22} {
			t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
				n, _ := sized(t, normal, w, h)
				mm, _ := sized(t, onMap, w, h)
				if !strings.Contains(ansi.Strip(n.View()), retestInlineTitle) {
					t.Fatal("the normal screen draws no summary here, so the map comparison proves nothing")
				}
				if !strings.Contains(ansi.Strip(mm.View()), retestInlineTitle) {
					t.Errorf("the network map hides the summary the normal screen shows:\n%s", ansi.Strip(mm.View()))
				}
			})
		}
	}
}
