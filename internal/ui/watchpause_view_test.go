package ui

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/incident"
)

var (
	pauseBase   = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	pauseLast   = pauseBase                      // 10:00:00, last completed pass
	pausedAt    = pauseBase.Add(2 * time.Minute) // 10:02:00
	pauseResume = pauseBase.Add(9 * time.Minute) // 10:09:00
	pauseFresh  = pauseBase.Add(9*time.Minute + 7*time.Second)
)

func TestWatchSessionChipsOutsidePause(t *testing.T) {
	if got := watchSessionChips(watchPause{}, 5*time.Second); !reflect.DeepEqual(got, []string{"watch 5s"}) {
		t.Errorf("no pass yet: session = %q, want only the interval", got)
	}
	// A live run keeps its header rows: the last pass is shown only while paused.
	w := watchPause{lastPassAt: pauseLast, asOf: pausedAt}
	if got := watchSessionChips(w, 5*time.Second); !reflect.DeepEqual(got, []string{"watch 5s"}) {
		t.Errorf("watching: session = %q, want only the interval", got)
	}
	if got := watchRecordChips(w); len(got) != 0 {
		t.Errorf("watching: record = %q, want none", got)
	}
}

func TestWatchChipsWhilePaused(t *testing.T) {
	w := watchPause{paused: true, pausedAt: pausedAt, lastPassAt: pauseLast, asOf: pauseLast}
	wantSession := []string{"PAUSED since 10:02:00\u00a0UTC", "watch 5s"}
	if got := watchSessionChips(w, 5*time.Second); !reflect.DeepEqual(got, wantSession) {
		t.Errorf("paused: session = %q, want %q", got, wantSession)
	}
	wantRecord := []string{"last pass 10:00:00\u00a0UTC", "paused, not observed from 10:00:00\u00a0UTC"}
	if got := watchRecordChips(w); !reflect.DeepEqual(got, wantRecord) {
		t.Errorf("paused: record = %q, want %q", got, wantRecord)
	}
}

func TestWatchSessionChipsNameAPassStillFinishing(t *testing.T) {
	w := watchPause{paused: true, finishing: true, pausedAt: pausedAt, lastPassAt: pauseLast, asOf: pauseLast}
	got := watchSessionChips(w, 5*time.Second)
	if len(got) < 2 || got[0] != "PAUSED since 10:02:00\u00a0UTC" || got[1] != "finishing the current pass" {
		t.Errorf("finishing pass: session = %q, want the pause then the pass still finishing", got)
	}
}

func TestWatchRecordChipsAfterResume(t *testing.T) {
	pending := watchPause{lastPassAt: pauseLast, gapFrom: pauseLast, asOf: pauseResume}
	got := watchRecordChips(pending)
	if want := []string{"not observed from 10:00:00\u00a0UTC, until the next pass"}; !reflect.DeepEqual(got, want) {
		t.Errorf("resumed, fresh pass pending: record = %q, want %q", got, want)
	}

	done := watchPause{lastPassAt: pauseFresh, gapFrom: pauseLast, gapTo: pauseFresh, asOf: pauseFresh}
	got = watchRecordChips(done)
	if want := []string{"not observed 10:00:00\u00a0UTC to 10:09:07\u00a0UTC"}; !reflect.DeepEqual(got, want) {
		t.Errorf("fresh pass done: record = %q, want %q", got, want)
	}
	if strings.Contains(strings.Join(watchSessionChips(done, 5*time.Second), " "), "PAUSED") {
		t.Errorf("resumed run still says PAUSED")
	}
}

// A pause that began before any pass completed opens its span at pausedAt,
// since nothing was observed before it.
func TestWatchRecordChipsPauseBeforeFirstPass(t *testing.T) {
	w := watchPause{paused: true, pausedAt: pausedAt, asOf: pausedAt}
	if got := watchRecordChips(w); !reflect.DeepEqual(got, []string{"paused, not observed from 10:02:00\u00a0UTC"}) {
		t.Errorf("pause before any pass: record = %q", got)
	}
}

func TestWatchIncidentChipNeverCountsPausedTime(t *testing.T) {
	open := incident.Incident{Started: pauseBase}
	paused := watchPause{paused: true, pausedAt: pausedAt, lastPassAt: pauseLast, gapFrom: pauseLast, asOf: pauseLast}
	if got := watchIncidentChip(open, paused); got != "incident active at last pass 10:00:00\u00a0UTC" {
		t.Errorf("active while paused: chip = %q; a duration here would count paused time", got)
	}

	// The incident opened before the gap and is still active after the resume,
	// so the duration would include time nobody observed.
	gap := []unobservedSpan{{from: pauseLast, to: pauseFresh}}
	afterResume := watchPause{lastPassAt: pauseFresh, gapFrom: pauseLast, gapTo: pauseFresh, asOf: pauseFresh, now: pauseFresh, spans: gap}
	if got := watchIncidentChip(open, afterResume); got != "incident active since 10:00:00\u00a0UTC, includes time not observed" {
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
	gapped := watchPause{lastPassAt: pauseFresh, gapFrom: pauseLast, gapTo: pauseFresh, asOf: pauseFresh, now: pauseFresh,
		spans: []unobservedSpan{{from: pauseLast, to: pauseFresh}}}
	if got := watchIncidentChip(inGap, gapped); got != "last incident recovered at 10:05:00\u00a0UTC, includes time not observed" {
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
	want := "Verdict from the pass at 10:00:00\u00a0UTC. Paused since 10:02:00\u00a0UTC, so nothing is observed now."
	if got := watchVerdictNote(w); got != want {
		t.Errorf("paused: note = %q, want %q", got, want)
	}
}

func TestWatchPausedBannerNamesWhatIsKnown(t *testing.T) {
	if got := watchPausedBanner(watchPause{finishing: true}); got != "" {
		t.Errorf("finishing but not paused: banner = %q, want none", got)
	}
	// No confirmed pass: there is no verdict, and nothing running is claimed.
	none := watchPausedBanner(watchPause{paused: true, pausedAt: pausedAt, finishing: true})
	if !strings.HasPrefix(none, "Paused before any pass was confirmed") || strings.Contains(none, "Finishing") {
		t.Errorf("paused before any confirmed pass: banner = %q", none)
	}
	finishing := watchPausedBanner(watchPause{paused: true, finishing: true, pausedAt: pausedAt, lastPassAt: pauseLast})
	if !strings.HasPrefix(finishing, "Paused. Finishing the current pass") {
		t.Errorf("paused, pass finishing: banner = %q", finishing)
	}
	idle := watchPausedBanner(watchPause{paused: true, pausedAt: pausedAt, lastPassAt: pauseLast})
	if idle != "Paused. No new pass starts until you resume." {
		t.Errorf("paused, nothing running, confirmed pass: banner = %q", idle)
	}
}

// TestPausedBeforeAnyPassShowsNoSpinner: a run paused before any pass is
// confirmed has no verdict to show. Its banner says so, even while a probe is in
// flight, and never shows a spinner, "Finishing" or a verdict.
func TestPausedBeforeAnyPassShowsNoSpinner(t *testing.T) {
	m := press(t, watchModelOn(t, newFakeWatchClock()), "p")
	m.started[m.probes[0].ID] = true // a probe of the held pass is in flight
	banner := ansi.Strip(m.banner())
	if !strings.HasPrefix(banner, "Paused before any pass was confirmed") {
		t.Errorf("paused before any confirmed pass: banner = %q", banner)
	}
	for _, wrong := range []string{"Checking your connection", "Finishing", "Verdict from the pass"} {
		if strings.Contains(banner, wrong) {
			t.Errorf("banner contains %q:\n%s", wrong, banner)
		}
	}
}

// TestPausedAfterAConfirmedPassKeepsItsVerdict: with a confirmed pass and
// nothing running, the paused banner still shows that pass's verdict, qualified
// by when it was taken, and does not replace it with the neutral line.
func TestPausedAfterAConfirmedPassKeepsItsVerdict(t *testing.T) {
	m := press(t, watchRun(t, watchModelOn(t, newFakeWatchClock()), nil), "p")
	banner := ansi.Strip(m.banner())
	if strings.HasPrefix(banner, "Paused") {
		t.Errorf("paused after a confirmed pass lost its verdict:\n%s", banner)
	}
	if !strings.Contains(banner, "Verdict from the pass at 12:00:00\u00a0UTC") {
		t.Errorf("verdict is not qualified by its pass time:\n%s", banner)
	}
}

func TestWatchHeaderChipsKeepSessionAndDropOptional(t *testing.T) {
	w := watchPause{paused: true, pausedAt: pausedAt, lastPassAt: pauseLast, asOf: pauseLast}
	recovered := incident.Incident{Started: pauseBase.Add(-2 * time.Minute), Ended: pauseBase.Add(-time.Minute)}
	_, record, optional := watchHeaderChips(w, 5*time.Second, recovered, true, 3)
	if want := []string{"last pass 10:00:00\u00a0UTC", "paused, not observed from 10:00:00\u00a0UTC"}; !reflect.DeepEqual(record, want) {
		t.Errorf("record = %q, want %q", record, want)
	}
	if want := []string{"last incident recovered after 1m0s", "3 incidents recorded"}; !reflect.DeepEqual(optional, want) {
		t.Errorf("optional chips = %q, want %q", optional, want)
	}

	active := incident.Incident{Started: pauseBase}
	session, _, optional := watchHeaderChips(w, 5*time.Second, active, true, 1)
	if got := session[len(session)-1]; got != "incident active at last pass 10:00:00\u00a0UTC" {
		t.Errorf("active incident: session = %q, want the incident chip with the session", session)
	}
	if len(optional) != 0 {
		t.Errorf("one active incident: optional = %q, want none", optional)
	}
}

// TestWatchHeaderSessionFitsNarrowWidths renders the session and record groups
// through joinChips at terminal widths down to 40 columns. Each row must fit the
// width, and no chip may be cut: the reader is shown the whole pause state.
func TestWatchHeaderSessionFitsNarrowWidths(t *testing.T) {
	w := watchPause{paused: true, finishing: true, pausedAt: pausedAt, lastPassAt: pauseLast, gapFrom: pauseLast, asOf: pauseLast}
	session, record, _ := watchHeaderChips(w, 5*time.Second, incident.Incident{}, false, 0)
	groups := []string{strings.Join(session, "  ·  "), strings.Join(record, "  ·  ")}
	for _, width := range []int{40, 60, 80, 120} {
		out := joinChips(width, "  │  ", groups)
		for _, line := range strings.Split(out, "\n") {
			if got := lipgloss.Width(line); got > width {
				t.Errorf("width %d: row %q is %d columns", width, line, got)
			}
		}
		flat := strings.Join(strings.Fields(out), " ")
		for _, chip := range append(append([]string(nil), session...), record...) {
			if !strings.Contains(flat, strings.Join(strings.Fields(chip), " ")) {
				t.Errorf("width %d: chip %q is cut in %q", width, chip, out)
			}
		}
	}
}

// TestWatchPauseThroughTheModel drives pause and resume through the real model
// and reads the screen back. The header must say PAUSED with the observed span,
// the verdict must be qualified, and after the fresh pass the span must close.
func TestWatchPauseThroughTheModel(t *testing.T) {
	clock := newFakeWatchClock() // 12:00:00\u00a0UTC
	m := watchModelOn(t, clock)
	m = watchRun(t, m, nil)
	clock.advance(2 * time.Minute)
	u, _ := m.toggleWatchPause()
	m = asModel(t, u)
	clock.advance(7 * time.Minute)
	m.width, m.height = 100, 40

	header := strings.Join(strings.Fields(ansi.Strip(m.headerView())), " ")
	// The header is normalised to ASCII spaces, so the expectations are too.
	for _, want := range []string{"PAUSED since 12:02:00\u00a0UTC", "watch 5s", "last pass 12:00:00\u00a0UTC", "paused, not observed from 12:00:00\u00a0UTC"} {
		want = strings.ReplaceAll(want, "\u00a0", " ")
		if !strings.Contains(header, want) {
			t.Errorf("paused header lacks %q:\n%s", want, header)
		}
	}
	view := ansi.Strip(m.View())
	if !strings.Contains(view, "Verdict from the pass at 12:00:00\u00a0UTC") {
		t.Errorf("paused verdict is not qualified:\n%s", view)
	}

	u, _ = m.resumeWatch()
	m = asModel(t, u)
	clock.advance(7 * time.Second)
	u, _ = m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = asModel(t, u)
	m = watchRun(t, m, nil)
	header = strings.Join(strings.Fields(ansi.Strip(m.headerView())), " ")
	if strings.Contains(header, "PAUSED") {
		t.Errorf("resumed header still says PAUSED:\n%s", header)
	}
	if !strings.Contains(header, "not observed 12:00:00 UTC to 12:09:07 UTC") {
		t.Errorf("resumed header does not close the unobserved span:\n%s", header)
	}
}

// TestWatchZoneStaysWithItsTime: a wrapped closed span never leaves a time at
// the end of a row with its zone alone on the next, at any narrow width.
func TestWatchZoneStaysWithItsTime(t *testing.T) {
	closed := watchPause{lastPassAt: pauseFresh, gapFrom: pauseLast, gapTo: pauseFresh, asOf: pauseFresh}
	group := strings.Join(watchRecordChips(closed), "  ·  ")
	bareTime := regexp.MustCompile(`\d\d:\d\d:\d\d\s*$`)
	for _, width := range []int{40, 50, 60} {
		out := joinChips(width, "  │  ", []string{group})
		for _, line := range strings.Split(out, "\n") {
			if bareTime.MatchString(line) {
				t.Errorf("width %d: row ends with a time whose zone wrapped away: %q", width, line)
			}
		}
		if strings.Contains(out, "\nUTC") {
			t.Errorf("width %d: zone starts a row:\n%s", width, out)
		}
	}
}

// TestPauseIsListedOnlyInWatchMode: p pauses a Watch run and does nothing in a
// one-shot run, so the Keys sheet lists the pause row only in Watch Mode. A tool
// whose hotkey is p is listed as Actions-menu-only there, because the built-in wins.
func TestPauseIsListedOnlyInWatchMode(t *testing.T) {
	watch := watchModel(t)
	watch.width = 200
	watchSheet := ansi.Strip(watch.helpContent())
	if !strings.Contains(watchSheet, "in Watch Mode, stop scheduling passes") {
		t.Errorf("watch sheet lacks the pause row:\n%s", watchSheet)
	}
	for _, tool := range watch.tools {
		if tool.Key == "p" && !strings.Contains(watchSheet, "run "+tool.Name+" (Actions menu only in Watch Mode)") {
			t.Errorf("watch sheet names the built-in p for %q:\n%s", tool.Name, watchSheet)
		}
	}

	oneShot := newModel(mustTarget(t, "example.com:443"), false)
	oneShot.width = 200
	oneShotSheet := ansi.Strip(oneShot.helpContent())
	if strings.Contains(oneShotSheet, "stop scheduling passes") {
		t.Errorf("one-shot sheet lists the watch-only pause row:\n%s", oneShotSheet)
	}
	for _, tool := range oneShot.tools {
		if tool.Key == "p" && strings.Contains(oneShotSheet, "Actions menu only") {
			t.Errorf("one-shot sheet hides the p tool %q behind the built-in", tool.Name)
		}
	}
}

// TestPKeyPausesAndResumesWatchThroughTheKeymap drives the pause through the
// real key path, not the toggle, and reads the header back after each press.
func TestPKeyPausesAndResumesWatchThroughTheKeymap(t *testing.T) {
	clock := newFakeWatchClock() // 12:00:00 UTC
	m := watchModelOn(t, clock)
	m = watchRun(t, m, nil)
	clock.advance(2 * time.Minute)
	m = press(t, m, "p")
	if !m.paused {
		t.Fatal("p did not pause the Watch run")
	}
	if header := strings.Join(strings.Fields(ansi.Strip(m.headerView())), " "); !strings.Contains(header, "PAUSED since 12:02:00 UTC") {
		t.Errorf("p paused the run but the header does not say so:\n%s", header)
	}
	clock.advance(time.Minute)
	m = press(t, m, "p")
	if m.paused {
		t.Fatal("p did not resume the Watch run")
	}
}

// TestIncidentAcrossAPauseSaysSoInTheHeader: an incident that opens before a
// pause and recovers after the resume must not read as continuously watched.
// The recovered chip carries the same note the incident viewer gives.
func TestIncidentAcrossAPauseSaysSoInTheHeader(t *testing.T) {
	clock := newFakeWatchClock() // 12:00:00 UTC
	m := watchModelOn(t, clock)
	failing := map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail}
	m = watchRun(t, m, failing)
	clock.advance(2 * time.Minute)
	m = press(t, m, "p")
	clock.advance(7 * time.Minute)
	m = press(t, m, "p")
	clock.advance(7 * time.Second)
	// A status change is confirmed before it is published, so the healthy pass
	// is held once and the confirming pass records the recovery.
	m = watchRun(t, m, nil)
	m = watchRun(t, m, nil)
	if got := m.incidents.Incidents(); len(got) != 1 || got[0].Active() {
		t.Fatalf("incidents = %+v, want one recovered incident", got)
	}
	m.width = 200
	header := strings.Join(strings.Fields(ansi.Strip(m.headerView())), " ")
	if !strings.Contains(header, "last incident recovered at 12:09:07 UTC, includes time not observed") {
		t.Errorf("recovered incident across a pause reads as watched:\n%s", header)
	}
}

// TestNextStepDoesNotAskForPWhileWatchPauses: in Watch Mode p pauses the run,
// so the hint for a failing Internet row must not send the reader to press p.
// It names the Actions menu, which does list ping there. Outside Watch Mode the
// same row keeps its direct hint, and p still resolves to the ping tool.
func TestNextStepDoesNotAskForPWhileWatchPauses(t *testing.T) {
	oldLookPath := toolLookPath
	toolLookPath = func(bin string) (string, error) { return bin, nil }
	t.Cleanup(func() { toolLookPath = oldLookPath })

	const pingName = "ping the host"
	internetDown := map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeInternet: diagnostic.StatusFail}

	watch := watchRun(t, watchModelOn(t, newFakeWatchClock()), internetDown)
	if act, pending := watch.resolveKey(ctxList, "p"); act != actPause || len(pending) != 0 {
		t.Fatalf("in Watch Mode p resolves to %v, want pause: the hint below depends on it", act)
	}
	menu := watch.keys.label(ctxList, actActions)
	wantHint := "Next: press " + menu + " for the Actions menu, then run " + pingName + " (ping)"
	banner := ansi.Strip(watch.banner())
	if !strings.Contains(banner, wantHint) {
		t.Errorf("Watch Mode banner lacks %q:\n%s", wantHint, banner)
	}
	if strings.Contains(banner, "press p ") {
		t.Errorf("Watch Mode banner asks for p, which pauses the run:\n%s", banner)
	}
	listed := false
	for _, item := range watch.actionItems() {
		if strings.EqualFold(item.name, pingName) && item.key == "" {
			listed = true
		}
	}
	if !listed {
		t.Errorf("the Actions menu does not list %q with no key in Watch Mode, so the hint points nowhere", pingName)
	}

	oneShot := watchRun(t, newModel(mustTarget(t, "example.com:443"), false), internetDown)
	if act, pending := oneShot.resolveKey(ctxList, "p"); act != actNone || len(pending) != 0 {
		t.Fatalf("outside Watch Mode p resolves to %v, want the tool hotkey", act)
	}
	if tool, ok := oneShot.toolForKey("p"); !ok || tool.Name != pingName {
		t.Fatalf("outside Watch Mode p runs %q, want %q", tool.Name, pingName)
	}
	if banner := ansi.Strip(oneShot.banner()); !strings.Contains(banner, "Next: press p for "+pingName+" (ping)") {
		t.Errorf("one-shot banner lost the direct ping hint:\n%s", banner)
	}
}

// TestPausedWithAPassStillRunningSaysFinishing: a pass dispatched before the
// pause is finishing, so the banner says so and shows no spinner. The tick and
// the scheduling message it starts go through Update, so the scheduler sets the
// dispatch state itself.
func TestPausedWithAPassStillRunningSaysFinishing(t *testing.T) {
	m := watchRun(t, watchModelOn(t, newFakeWatchClock()), nil)
	u, _ := m.Update(watchMsg{gen: m.generation, seq: m.tickSeq})
	m = asModel(t, u)
	u, _ = m.Update(scheduleMsg{gen: m.generation})
	m = press(t, asModel(t, u), "p")
	if !m.paused {
		t.Fatal("p did not pause the Watch run")
	}
	if _, running := m.runProgress(); running == 0 {
		t.Fatal("the tick dispatched no probe, so the case below proves nothing")
	}
	m.width = 200
	if banner := ansi.Strip(m.banner()); !strings.HasPrefix(banner, "Paused. Finishing the current pass") {
		t.Errorf("paused with a pass running: banner = %q", banner)
	}
	if banner := ansi.Strip(m.banner()); strings.Contains(banner, "Checking your connection") {
		t.Errorf("paused banner shows the spinner:\n%s", banner)
	}
	if header := strings.Join(strings.Fields(ansi.Strip(m.headerView())), " "); !strings.Contains(header, "finishing the current pass") {
		t.Errorf("header does not say the pass is finishing:\n%s", header)
	}
}

// TestPausedWithNothingDispatchedIsNotFinishing: "finishing" means a probe was
// dispatched and has not answered. A run paused before any dispatch is not
// finishing, even though no pass has completed.
func TestPausedWithNothingDispatchedIsNotFinishing(t *testing.T) {
	m := press(t, watchModelOn(t, newFakeWatchClock()), "p")
	if !m.paused {
		t.Fatal("p did not pause the Watch run")
	}
	if got := m.watchPauseState().finishing; got {
		t.Error("paused before any probe was dispatched: finishing = true, want false")
	}
}
