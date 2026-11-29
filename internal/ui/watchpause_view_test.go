package ui

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/heymaikol/network-doctor/v2/internal/incident"
)

var (
	pauseBase   = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	pauseLast   = pauseBase.Add(0)               // 10:00:00, last completed pass
	pausedAt    = pauseBase.Add(2 * time.Minute) // 10:02:00
	pauseResume = pauseBase.Add(9 * time.Minute) // 10:09:00
	pauseFresh  = pauseBase.Add(9*time.Minute + 7*time.Second)
)

func TestWatchSessionChipsOutsidePause(t *testing.T) {
	if got := watchSessionChips(watchPause{}, 5*time.Second); !reflect.DeepEqual(got, []string{"watch 5s"}) {
		t.Errorf("no pass yet: chips = %q, want only the interval", got)
	}
	w := watchPause{lastPassAt: pauseLast, asOf: pausedAt}
	want := []string{"watch 5s", "last pass 10:00:00 UTC"}
	if got := watchSessionChips(w, 5*time.Second); !reflect.DeepEqual(got, want) {
		t.Errorf("watching: chips = %q, want %q", got, want)
	}
}

func TestWatchSessionChipsWhilePaused(t *testing.T) {
	w := watchPause{paused: true, pausedAt: pausedAt, lastPassAt: pauseLast, asOf: pauseLast}
	got := watchSessionChips(w, 5*time.Second)
	want := []string{
		"PAUSED since 10:02:00 UTC",
		"watch 5s",
		"last pass 10:00:00 UTC",
		"paused, not observed from 10:00:00 UTC",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("paused: chips = %q, want %q", got, want)
	}
}

func TestWatchSessionChipsNameAPassStillFinishing(t *testing.T) {
	w := watchPause{paused: true, finishing: true, pausedAt: pausedAt, lastPassAt: pauseLast, asOf: pauseLast}
	got := watchSessionChips(w, 5*time.Second)
	if len(got) < 2 || got[0] != "PAUSED since 10:02:00 UTC" || got[1] != "finishing the current pass" {
		t.Errorf("finishing pass: chips = %q, want the pause then the pass still finishing", got)
	}
}

func TestWatchSessionChipsAfterResume(t *testing.T) {
	pending := watchPause{lastPassAt: pauseLast, gapFrom: pauseLast, asOf: pauseResume}
	got := watchSessionChips(pending, 5*time.Second)
	if last := got[len(got)-1]; last != "not observed from 10:00:00 UTC, until the next pass" {
		t.Errorf("resumed, fresh pass pending: last chip = %q", last)
	}

	done := watchPause{lastPassAt: pauseFresh, gapFrom: pauseLast, gapTo: pauseFresh, asOf: pauseFresh}
	got = watchSessionChips(done, 5*time.Second)
	if last := got[len(got)-1]; last != "not observed 10:00:00 UTC to 10:09:07 UTC" {
		t.Errorf("fresh pass done: last chip = %q", last)
	}
	if strings.Contains(strings.Join(got, " "), "PAUSED") {
		t.Errorf("resumed run still says PAUSED: %q", got)
	}
}

func TestWatchIncidentChipNeverCountsPausedTime(t *testing.T) {
	open := incident.Incident{Started: pauseBase}
	paused := watchPause{paused: true, pausedAt: pausedAt, lastPassAt: pauseLast, gapFrom: pauseLast, asOf: pauseLast}
	if got := watchIncidentChip(open, paused); got != "incident active at last pass 10:00:00 UTC" {
		t.Errorf("active while paused: chip = %q; a duration here would count paused time", got)
	}

	// The incident opened before the gap and is still active after the resume,
	// so the duration would include time nobody observed.
	afterResume := watchPause{lastPassAt: pauseFresh, gapFrom: pauseLast, gapTo: pauseFresh, asOf: pauseFresh}
	if got := watchIncidentChip(open, afterResume); got != "incident active since 10:00:00 UTC, includes time not observed" {
		t.Errorf("active across the gap: chip = %q", got)
	}
}

func TestWatchIncidentChipOutsideTheGap(t *testing.T) {
	open := incident.Incident{Started: pauseFresh}
	now := pauseFresh.Add(3 * time.Minute)
	none := watchPause{asOf: now}
	if got := watchIncidentChip(open, none); got != "incident active for 3m0s" {
		t.Errorf("active, no gap: chip = %q", got)
	}

	recovered := incident.Incident{Started: pauseFresh, Ended: pauseFresh.Add(time.Minute)}
	if got := watchIncidentChip(recovered, none); got != "last incident recovered after 1m0s" {
		t.Errorf("recovered, no gap: chip = %q", got)
	}

	// A recovery inside the unobserved span has an end time we did not watch.
	inGap := incident.Incident{Started: pauseBase.Add(-time.Minute), Ended: pauseBase.Add(5 * time.Minute)}
	gapped := watchPause{lastPassAt: pauseFresh, gapFrom: pauseLast, gapTo: pauseFresh, asOf: pauseFresh}
	if got := watchIncidentChip(inGap, gapped); got != "last incident recovered at 10:05:00 UTC, includes time not observed" {
		t.Errorf("recovered across the gap: chip = %q", got)
	}
}

func TestWatchVerdictNoteQualifiesOnlyWhilePaused(t *testing.T) {
	if got := watchVerdictNote(watchPause{lastPassAt: pauseLast}); got != "" {
		t.Errorf("not paused: note = %q, want none", got)
	}
	if got := watchVerdictNote(watchPause{paused: true, pausedAt: pausedAt}); got != "" {
		t.Errorf("paused before any pass: note = %q, want none", got)
	}
	w := watchPause{paused: true, pausedAt: pausedAt, lastPassAt: pauseLast}
	want := "Verdict from the pass at 10:00:00 UTC. Paused since 10:02:00 UTC, so nothing is observed now."
	if got := watchVerdictNote(w); got != want {
		t.Errorf("paused: note = %q, want %q", got, want)
	}
}

func TestWatchPausedBannerOnlyWhilePassFinishes(t *testing.T) {
	if got := watchPausedBanner(watchPause{paused: true, pausedAt: pausedAt}); got != "" {
		t.Errorf("paused with nothing running: banner = %q, want none", got)
	}
	if got := watchPausedBanner(watchPause{finishing: true}); got != "" {
		t.Errorf("finishing but not paused: banner = %q, want none", got)
	}
	got := watchPausedBanner(watchPause{paused: true, finishing: true, pausedAt: pausedAt})
	if !strings.HasPrefix(got, "Paused. Finishing the current pass") {
		t.Errorf("paused, pass finishing: banner = %q", got)
	}
}

func TestWatchHeaderChipsKeepSessionAndDropOptional(t *testing.T) {
	w := watchPause{paused: true, pausedAt: pausedAt, lastPassAt: pauseLast, asOf: pauseLast}
	recovered := incident.Incident{Started: pauseBase.Add(-2 * time.Minute), Ended: pauseBase.Add(-time.Minute)}
	session, optional := watchHeaderChips(w, 5*time.Second, recovered, true, 3)
	if last := session[len(session)-1]; last != "paused, not observed from 10:00:00 UTC" {
		t.Errorf("session chips = %q, want the unobserved span last", session)
	}
	if want := []string{"last incident recovered after 1m0s", "3 incidents recorded"}; !reflect.DeepEqual(optional, want) {
		t.Errorf("optional chips = %q, want %q", optional, want)
	}

	active := incident.Incident{Started: pauseBase}
	session, optional = watchHeaderChips(w, 5*time.Second, active, true, 1)
	if got := session[len(session)-1]; got != "incident active at last pass 10:00:00 UTC" {
		t.Errorf("active incident: session = %q, want the incident chip with the session", session)
	}
	if len(optional) != 0 {
		t.Errorf("one active incident: optional = %q, want none", optional)
	}
}

// TestWatchHeaderSessionFitsNarrowWidths renders the session chips through
// joinChips at terminal widths down to 40 columns. Each row must fit the width,
// and no chip may be cut: the reader is shown the whole pause state.
func TestWatchHeaderSessionFitsNarrowWidths(t *testing.T) {
	w := watchPause{paused: true, finishing: true, pausedAt: pausedAt, lastPassAt: pauseLast, gapFrom: pauseLast, asOf: pauseLast}
	session, _ := watchHeaderChips(w, 5*time.Second, incident.Incident{}, false, 0)
	for _, width := range []int{40, 60, 80, 120} {
		out := joinChips(width, "  ·  ", []string{strings.Join(session, "  ·  ")})
		for _, line := range strings.Split(out, "\n") {
			if got := lipgloss.Width(line); got > width {
				t.Errorf("width %d: row %q is %d columns", width, line, got)
			}
		}
		flat := strings.Join(strings.Fields(out), " ")
		for _, chip := range session {
			if !strings.Contains(flat, strings.Join(strings.Fields(chip), " ")) {
				t.Errorf("width %d: chip %q is cut in %q", width, chip, out)
			}
		}
	}
}
