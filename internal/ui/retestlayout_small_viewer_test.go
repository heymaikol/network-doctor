package ui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// TestRetestlayoutViewersFitA30x12Terminal: at 30 columns by 12 rows the
// comparison and the Check details viewer both fit, and each still says how to
// scroll and how to leave.
func TestRetestlayoutViewersFitA30x12Terminal(t *testing.T) {
	failed := retestlayoutRealFailure(t)
	comparison := retestlayoutOpened(t, failed, 30, 12)
	assertViewFits(t, comparison)
	if view := ansi.Strip(comparison.View()); !strings.Contains(view, "scroll") || !strings.Contains(view, "back") {
		t.Errorf("the 30x12 comparison does not say how to scroll or leave:\n%s", view)
	}

	details, _ := sized(t, evidenceModel(t), 30, 12)
	details = openCheckDetails(t, details)
	assertViewFits(t, details)
	if view := ansi.Strip(details.View()); !strings.Contains(view, "back") {
		t.Errorf("the 30x12 Check details viewer does not say how to leave:\n%s", view)
	}
}
