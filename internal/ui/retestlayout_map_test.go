package ui

import (
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// retestlayoutMapAfterFailure is a failed manual retest, with the Network Map open
// on the same run. The map is set the way the map fixtures set it, since a live
// retest leaves the map.
func retestlayoutMapAfterFailure(t *testing.T) model {
	t.Helper()
	m := retestlayoutRealFailure(t)
	m.networkMap = true
	m.cur.name, m.cur.status = lanDiscoveryName, JobDone
	m.cur.networkCIDR = "192.168.12.0/24"
	setLANHosts(&m, "192.168.12.1 router.lan", "192.168.12.50 printer.lan")
	return m
}

// TestRetestlayoutNetworkMapHidesTheSummary: after a failed manual retest, the
// summary is drawn on the normal screen at 100x40 and not on the Network Map, and
// Actions still offers the comparison. The map guard in view.go is what hides it.
func TestRetestlayoutNetworkMapHidesTheSummary(t *testing.T) {
	normal, _ := sized(t, retestlayoutRealFailure(t), 100, 40)
	if !strings.Contains(ansi.Strip(normal.View()), retestInlineTitle) {
		t.Fatal("the normal screen draws no summary, so the map comparison proves nothing")
	}

	onMap, _ := sized(t, retestlayoutMapAfterFailure(t), 100, 40)
	if !onMap.networkMap {
		t.Fatal("the screen is not on the Network Map")
	}
	assertViewFits(t, onMap)
	if screen := ansi.Strip(onMap.View()); strings.Contains(screen, retestInlineTitle) {
		t.Errorf("the Network Map draws the retest summary:\n%s", screen)
	}
	if !slices.Contains(menuNames(onMap), "Compare with last retest") {
		t.Errorf("Actions lost the comparison on the Network Map: %v", menuNames(onMap))
	}
}
