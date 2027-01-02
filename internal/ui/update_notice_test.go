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

// The notice never costs the run anything it would otherwise say: at every
// size, with a short or a long target, each line of the answer stays, so does the
// Checks section, and nothing grows past the terminal. A screen with room has the
// banner first, and a narrow one keeps the key.
func TestUpdateBannerCostsTheAnswerNothing(t *testing.T) {
	const long = "edge-router-observability-control-plane.documentation.example:8443"
	runs := []struct {
		name, target string
		run          func(*testing.T) model
	}{
		{"healthy", "example.com:443", healthyModel},
		{"offline", "example.com:443", func(t *testing.T) model { return offlineRun(t, mustTarget(t, "example.com:443")) }},
		{"long target", long, func(t *testing.T) model { return offlineRun(t, mustTarget(t, long)) }},
	}
	for _, r := range runs {
		base := r.run(t)
		for _, width := range []int{24, 30, 40, 80, 120} {
			for height := 6; height <= 40; height++ {
				sized, _ := base.Update(tea.WindowSizeMsg{Width: width, Height: height})
				plain := ansi.Strip(sized.(model).View())
				told, _ := sized.(model).Update(updateMsg{res: update.Result{Status: update.UpdateAvailable, Latest: "v2.3.0"}})
				view := ansi.Strip(told.(model).View())
				at := fmt.Sprintf("%s %dx%d", r.name, width, height)

				if rows := strings.Count(strings.TrimRight(view, "\n"), "\n") + 1; rows > height {
					t.Fatalf("%s: %d rows:\n%s", at, rows, view)
				}
				for _, line := range strings.Split(plain, "\n") {
					if strings.HasPrefix(line, r.target[:11]) {
						break // the context line, which the notice may join
					}
					if !strings.Contains(view, line) {
						t.Fatalf("%s: lost %q:\n%s\nwithout the notice:\n%s", at, line, view, plain)
					}
				}
				if strings.Contains(plain, " expand)") && !strings.Contains(view, " expand)") {
					t.Fatalf("%s: lost the count of folded checks:\n%s\nwithout the notice:\n%s", at, view, plain)
				}
				if strings.Contains(plain, "Checks") && !strings.Contains(view, "Checks") {
					t.Fatalf("%s: lost the Checks section:\n%s", at, view)
				}
				first, _, _ := strings.Cut(view, "\n")
				banner := strings.Contains(first, "v2.3.0")
				if banner && (height < updateBannerMinRows || !strings.Contains(first, "· U")) {
					t.Fatalf("%s: banner %q", at, first)
				}
				if !banner && width >= 40 && height == 40 {
					t.Fatalf("%s: no banner on a screen with room:\n%s", at, view)
				}
			}
		}
	}
}

// A waiting update does not send the reasons to Check details where they fit
// beside the answer without it, and its arrival does not cut open ones short.
func TestUpdateBannerLeavesTheReasonsInPlace(t *testing.T) {
	const long = "edge-router-observability-control-plane.documentation.example:8443"
	why := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("e")}
	news := updateMsg{res: update.Result{Status: update.UpdateAvailable, Latest: "v2.3.0"}}
	for _, target := range []string{"example.com:443", long} {
		base := offlineRun(t, mustTarget(t, target))
		for _, width := range []int{24, 40, 80, 120} {
			for height := 20; height <= 60; height++ {
				sized, _ := base.Update(tea.WindowSizeMsg{Width: width, Height: height})
				told, _ := sized.(model).Update(news)
				plain, _ := sized.(model).Update(why)
				if plain.(model).detailsViewing {
					continue // no room for them with or without the notice
				}
				at := fmt.Sprintf("%s %dx%d", target, width, height)
				if pressed, _ := told.(model).Update(why); pressed.(model).detailsViewing {
					t.Fatalf("%s: the notice sent the reasons to Check details", at)
				}
				later, _ := plain.(model).Update(news)
				if m := later.(model); !m.showsWholeReasons() {
					t.Fatalf("%s: the notice cut the reasons short:\n%s", at, ansi.Strip(m.View()))
				}
			}
		}
	}
}

// Help that is open when the release check answers gains the update key.
func TestOpenHelpGainsTheUpdateKey(t *testing.T) {
	const row = "how to get the new release"
	m, _ := updateView(t, update.Result{})
	m.height = 60 // the whole sheet, without scrolling
	open, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("?")})
	if view := ansi.Strip(open.(model).View()); !open.(model).helping || strings.Contains(view, row) {
		t.Fatalf("want Help without the update key:\n%s", view)
	}
	told, _ := open.(model).Update(updateMsg{res: update.Result{Status: update.UpdateAvailable, Latest: "v2.3.0"}})
	if view := ansi.Strip(told.(model).View()); !strings.Contains(view, row) {
		t.Fatalf("open Help is missing %q:\n%s", row, view)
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
