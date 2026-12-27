package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/incident"
)

// watchPause is what the Watch pause presentation reads. Update owns every
// field and decides asOf: lastPassAt while paused, the current time otherwise.
// The presentation never reads the clock itself, so a paused run's durations
// cannot keep counting up while nothing is being observed.
type watchPause struct {
	paused     bool
	pausedAt   time.Time
	lastPassAt time.Time
	// gapFrom and gapTo are the most recent span no pass observed. gapTo stays
	// zero until the first fresh pass after the resume completes. While paused
	// the span is open and starts at lastPassAt, so it needs no gapFrom.
	gapFrom time.Time
	gapTo   time.Time
	// finishing is a pass with a probe dispatched that has not answered yet. It
	// completes and is observed, but nothing starts after it.
	finishing bool
	asOf      time.Time
	// now is the clock an incident's open end is measured on, and spans is every
	// unobserved stretch the session holds. The incident chip and the incident
	// viewer share one rule for both, through unobservedNote.
	now   time.Time
	spans []unobservedSpan
	// resumeKey ends the pause, empty when no key is bound to it.
	resumeKey string
}

// untilResumed says how long the pause lasts and names the key that ends it. It
// stands under the answer, which even the smallest window keeps.
func (w watchPause) untilResumed() string {
	if w.resumeKey == "" {
		return "until you resume"
	}
	return "until you press " + w.resumeKey
}

// watchZone joins the UTC label to its time with a non-breaking space, so a
// wrapped header never leaves the zone alone at the start of a row.
const watchZone = "\u00a0UTC"

// watchClock is the time form every Watch pause line uses. UTC with a label,
// the same form the reused-measurement line uses, so a reader can line the
// times up against an exported report.
func watchClock(t time.Time) string {
	return t.UTC().Format("15:04:05") + watchZone
}

// unobserved is the span no pass observed. The start is zero when nothing was
// observed yet, and the end is zero while the span is still open. A pause
// that began before any pass completed opens its span at pausedAt.
func (w watchPause) unobserved() (from, to time.Time) {
	if w.paused {
		if w.lastPassAt.IsZero() {
			return w.pausedAt, time.Time{}
		}
		return w.lastPassAt, time.Time{}
	}
	return w.gapFrom, w.gapTo
}

// watchPauseState reads the presentation state off the model. Durations use
// observedNow, which stops at the last published pass while paused.
func (m *model) watchPauseState() watchPause {
	finishing := false
	if m.paused {
		_, running := m.runProgress()
		finishing = running > 0
	}
	return watchPause{
		paused:     m.paused,
		pausedAt:   m.pausedAt,
		lastPassAt: m.lastPassAt,
		gapFrom:    m.gapFrom,
		gapTo:      m.gapTo,
		finishing:  finishing,
		asOf:       m.observedNow(),
		now:        m.incidentNow(),
		spans:      m.unobservedSpans(),
		resumeKey:  m.keys.label(ctxList, actPause),
	}
}

// includesPause reports whether an unobserved stretch overlaps the incident. It
// uses the incident viewer's rule, so the header and the viewer cannot disagree.
func (w watchPause) includesPause(latest incident.Incident) bool {
	return unobservedNote(latest, w.now, w.spans) != ""
}

// watchSessionChips are the session-group chips of the Watch header: the pause
// state and the interval. They are not optional, so they survive the header's
// row budget that drops the optional chips on a narrow terminal.
func watchSessionChips(w watchPause, interval time.Duration) []string {
	var chips []string
	if w.paused {
		chips = append(chips, "PAUSED since "+watchClock(w.pausedAt))
		if w.finishing {
			chips = append(chips, "finishing the current pass")
		}
	}
	return append(chips, "watch "+interval.String())
}

// watchRecordChips name the span no pass observed. While paused it is open and
// starts at the last completed pass, so one time says both. They form a header
// group of their own, so a span wraps at its boundary, not mid-phrase.
func watchRecordChips(w watchPause) []string {
	var chips []string
	if from, to := w.unobserved(); !from.IsZero() {
		switch {
		case to.IsZero() && w.paused:
			chips = append(chips, "not observed since "+watchClock(from))
		case to.IsZero():
			chips = append(chips, "not observed from "+watchClock(from)+", until the next pass")
		default:
			chips = append(chips, fmt.Sprintf("not observed %s to %s", watchClock(from), watchClock(to)))
		}
	}
	return chips
}

// watchIncidentChip is the header chip for the latest incident. Durations are
// measured to asOf, and an incident whose span includes unobserved time says
// so rather than presenting the span as watched.
func watchIncidentChip(latest incident.Incident, w watchPause) string {
	if latest.Active() {
		switch {
		case w.paused:
			return "incident active at last pass " + watchClock(w.asOf)
		case w.includesPause(latest):
			return "incident active since " + watchClock(latest.Started) + ", includes time not observed"
		default:
			return "incident active for " + durationText(latest.Duration(w.asOf))
		}
	}
	if w.includesPause(latest) {
		return "last incident recovered at " + watchClock(latest.Ended) + ", includes time not observed"
	}
	return "last incident recovered after " + durationText(latest.Duration(w.asOf))
}

// watchHeaderChips splits the Watch header's chips the way headerView keeps
// them. The session and record groups always stay. An active incident joins the
// session group, while a recovered one and the incident count are optional and
// drop first on a narrow terminal. count is the number of incidents recorded.
func watchHeaderChips(w watchPause, interval time.Duration, latest incident.Incident, hasLatest bool, count int) (session, record, optional []string) {
	session = watchSessionChips(w, interval)
	record = watchRecordChips(w)
	if hasLatest {
		if latest.Active() {
			session = append(session, watchIncidentChip(latest, w))
		} else {
			optional = append(optional, watchIncidentChip(latest, w))
		}
		if count > 1 {
			optional = append(optional, fmt.Sprintf("%d incidents recorded", count))
		}
	}
	return session, record, optional
}

// pausedText is a quiet sentence whose one key stands out.
func (m *model) pausedText(w watchPause, text string) string {
	before, after, found := strings.Cut(text, w.untilResumed())
	if !found || w.resumeKey == "" {
		return m.st.renderFaint(text)
	}
	return m.st.renderFaint(before+"until you press ") + m.st.renderSel(w.resumeKey) + m.st.renderFaint(after)
}

// watchVerdictNote qualifies the verdict under the banner while paused. The
// verdict is from the last completed pass, so it must not read as current. While
// a pass that started before the pause is still finishing, that pass is observed
// but not yet part of the verdict, so the note says so rather than claiming that
// nothing is observed. Empty when the run is not paused, or when no pass has
// completed to qualify.
func watchVerdictNote(w watchPause) string {
	if !w.paused || w.lastPassAt.IsZero() {
		return ""
	}
	note := "This is the result from " + watchClock(w.lastPassAt)
	if w.finishing {
		return note + "; the pass still finishing is not part of it."
	}
	return "Paused " + w.untilResumed() + ". " + note + "; nothing is observed now."
}

// watchPausedBanner is the banner line for a paused run whose verdict cannot be
// shown as current. It replaces the spinner, which would read as an active
// check. Before any pass is confirmed there is no verdict, so the line says so
// and claims nothing else. Empty when the run is not paused.
func watchPausedBanner(w watchPause) string {
	switch {
	case !w.paused:
		return ""
	case w.lastPassAt.IsZero():
		return "Paused before any pass was confirmed, so there is no verdict yet. No new pass starts " + w.untilResumed() + "."
	case w.finishing:
		return "Paused. Finishing the current pass; no new pass starts " + w.untilResumed() + "."
	default:
		return "Paused. No new pass starts " + w.untilResumed() + "."
	}
}
