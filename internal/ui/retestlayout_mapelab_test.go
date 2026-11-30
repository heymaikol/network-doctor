package ui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// TestRetestlayoutNetworkMapKeepsTheElaboration: after a failed manual retest, the
// plain-language answer stays on the Network Map at 100x40. The summary is hidden
// on the map by rule, so nothing else may take the elaboration's place. Red on
// b8381f8b: the elaboration gate asks whether a summary exists, not whether one is
// drawn, so the map loses both. The control below shows the same map keeps the
// elaboration when there is no retest pair, so the room is not the cause.
func TestRetestlayoutNetworkMapKeepsTheElaboration(t *testing.T) {
	const headline = "Your internet connection works"
	const tryFirst = "Try first:"

	control := retestlayoutMapAfterFailure(t)
	control.retestResult = nil
	noPair, _ := sized(t, control, 100, 40)
	if s := ansi.Strip(noPair.View()); !strings.Contains(s, headline) || !strings.Contains(s, tryFirst) {
		t.Fatalf("precondition: the map without a retest pair does not show the elaboration at 100x40:\n%s", s)
	}

	onMap, _ := sized(t, retestlayoutMapAfterFailure(t), 100, 40)
	assertViewFits(t, onMap)
	screen := ansi.Strip(onMap.View())
	if !strings.Contains(screen, headline) {
		t.Errorf("the Network Map drops the plain-language answer after a failed retest:\n%s", screen)
	}
	if !strings.Contains(screen, tryFirst) {
		t.Errorf("the Network Map drops the \"Try first\" guidance after a failed retest:\n%s", screen)
	}
}
