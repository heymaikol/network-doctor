package ui

import (
	"strings"
	"testing"
)

// While paused the header must say that nothing is being observed.
func TestPausedWatchShowsThePauseInTheHeader(t *testing.T) {
	m, _, _ := pausedWatchModel(t)
	m.width, m.height = 100, 40
	if !strings.Contains(strings.ToLower(m.headerView()), "paused") {
		t.Errorf("the header of a paused session does not say it is paused:\n%s", m.headerView())
	}
}
