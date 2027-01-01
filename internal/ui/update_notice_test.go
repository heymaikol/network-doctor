package ui

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/update"
)

// updateView builds the interactive model with one update check whose answer
// is status, and returns it with the request counter.
func updateView(t *testing.T, res update.Result) (model, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	check := func() update.Result {
		calls.Add(1)
		return res
	}
	m := NewWithSelection(mustTarget(t, "example.com:443"), nil, false, false, "", "2.2.1", "", false,
		diagnostic.ProbeSelection{}, WithUpdateNotice(check)).(model)
	m.width, m.height = 120, 40
	return m, &calls
}

// A newer stable release gets a banner on the first line, and nothing else does.
func TestUpdateNoticeShowsOnlyANewerRelease(t *testing.T) {
	const phrase = "Update available: v2.3.0"
	cases := []struct {
		name string
		res  update.Result
		want bool
	}{
		{"newer release", update.Result{Status: update.UpdateAvailable, Installed: "2.2.1", Latest: "v2.3.0"}, true},
		{"up to date", update.Result{Status: update.UpToDate, Installed: "2.3.0", Latest: "v2.3.0"}, false},
		{"unknown build", update.Result{Status: update.UnknownVersion, Installed: "dev"}, false},
		{"offline", update.Result{Status: update.Offline, Installed: "2.2.1"}, false},
		{"disabled", update.Result{Status: update.Disabled, Installed: "2.2.1"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := updateView(t, tc.res)
			next, _ := m.Update(updateMsg{res: tc.res})
			view := ansi.Strip(next.(model).View())
			first, _, _ := strings.Cut(view, "\n")
			if got := strings.Contains(first, phrase); got != tc.want {
				t.Fatalf("first line names the release = %v, want %v:\n%s", got, tc.want, view)
			}
			if got := strings.Count(view, "v2.3.0"); tc.want && got != 1 {
				t.Fatalf("release named %d times, want once:\n%s", got, view)
			}
			pressed, _ := next.(model).Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("U")})
			if got := pressed.(model).updateHelp; got != tc.want {
				t.Fatalf("U opened the update screen = %v, want %v", got, tc.want)
			}
		})
	}
}

// U shows how to update, and back returns to the run without changing it.
func TestUpdateKeyShowsInstructions(t *testing.T) {
	m, _ := updateView(t, update.Result{})
	next, _ := m.Update(updateMsg{res: update.Result{Status: update.UpdateAvailable, Latest: "v2.3.0"}})
	open, cmd := next.(model).Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("U")})
	if cmd != nil {
		t.Fatal("opening the instructions ran a command")
	}
	view := ansi.Strip(open.(model).View())
	for _, want := range []string{"Update available: v2.3.0", "You have v2.2.1", "does not install updates", "brew upgrade network-doctor"} {
		if !strings.Contains(view, want) {
			t.Errorf("update screen is missing %q:\n%s", want, view)
		}
	}
	closed, _ := open.(model).Update(tea.KeyMsg{Type: tea.KeyEsc})
	if c := closed.(model); c.detailsViewing || c.updateHelp {
		t.Fatal("esc left the update screen open")
	}
}

// The notice never costs the run anything it would otherwise say: every line of
// the answer stays, so does the Checks section, and nothing grows past the
// terminal. From updateBannerMinRows up, a screen with room has it first.
func TestUpdateBannerCostsTheAnswerNothing(t *testing.T) {
	const notice = "Update available: v2.3.0"
	runs := map[string]func(*testing.T) model{
		"healthy": healthyModel,
		"offline": func(t *testing.T) model { return offlineRun(t, mustTarget(t, "example.com:443")) },
	}
	for name, run := range runs {
		for _, size := range [][2]int{{40, 12}, {40, 16}, {80, 16}, {80, 24}, {100, 40}} {
			width, height := size[0], size[1]
			sized, _ := run(t).Update(tea.WindowSizeMsg{Width: width, Height: height})
			plain := ansi.Strip(sized.(model).View())
			told, _ := sized.(model).Update(updateMsg{res: update.Result{Status: update.UpdateAvailable, Latest: "v2.3.0"}})
			view := ansi.Strip(told.(model).View())
			at := fmt.Sprintf("%s %dx%d", name, width, height)

			if rows := strings.Count(strings.TrimRight(view, "\n"), "\n") + 1; rows > height {
				t.Errorf("%s: %d rows:\n%s", at, rows, view)
			}
			answer, _, _ := strings.Cut(plain, "example.com:443\n")
			for _, line := range strings.Split(answer, "\n") {
				if !strings.Contains(view, line) {
					t.Errorf("%s: lost %q:\n%s", at, line, view)
				}
			}
			if strings.Contains(plain, "Checks ") && !strings.Contains(view, "Checks ") {
				t.Errorf("%s: lost the Checks section:\n%s", at, view)
			}
			first, _, _ := strings.Cut(view, "\n")
			if height >= 24 && !strings.Contains(first, notice+" · U how to") {
				t.Errorf("%s: no banner on the first line:\n%s", at, view)
			}
			if height < updateBannerMinRows && strings.Contains(first, notice) {
				t.Errorf("%s: a short terminal gave a row to the banner:\n%s", at, view)
			}
		}
	}
}

// Init starts no request itself. The check runs only when its command runs.
func TestInitStartsNoRequestItself(t *testing.T) {
	m, calls := updateView(t, update.Result{Status: update.UpToDate})
	started := time.Now()
	cmd := m.Init()
	if cmd == nil {
		t.Fatal("Init returned no command")
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("Init made %d requests", n)
	}
	if took := time.Since(started); took > time.Second {
		t.Fatalf("Init took %v", took)
	}
}

// Negative control: a checker that never returns does not stop the view from
// handling its own messages, so the probes are never held back by the check.
func TestBlockedCheckDoesNotStopTheView(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	m := NewWithSelection(mustTarget(t, "example.com:443"), nil, false, false, "", "2.2.1", "", false,
		diagnostic.ProbeSelection{}, WithUpdateNotice(func() update.Result {
			<-block
			return update.Result{}
		})).(model)
	batch, ok := m.Init()().(tea.BatchMsg)
	if !ok {
		t.Fatal("Init did not batch its commands")
	}
	for _, c := range batch {
		if c != nil {
			go c()
		}
	}
	done := make(chan struct{})
	go func() {
		m.Update(scheduleMsg{gen: 0})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handling a message waited on the blocked update check")
	}
}
