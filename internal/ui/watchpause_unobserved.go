package ui

import (
	"strings"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/incident"
)

// unobservedSpan is a stretch a pause left unobserved: from the last published
// pass to the first pass after the resume that closed it.
type unobservedSpan struct {
	from, to         time.Time
	closedGeneration int // accepted pass that closed this span; not a clock-derived identity
}

// pruneUnobservedSpans bounds the closed spans a session keeps. The newest
// incident.MaxIncidents are always kept. An older span is kept while it can
// still overlap the oldest retained incident, whose window begins at its
// healthy baseline, so a long outage keeps every pause inside it. A span that
// ends at or before that window cannot be named by any retained incident, and
// later incidents start later still, so only those are dropped, oldest first.
// ponytail: with no retained incident, the count bound alone decides. A later
// incident whose baseline predates the kept spans is the one case this can miss.
func (m *model) pruneUnobservedSpans() {
	var floor time.Time
	if items := m.incidents.Incidents(); len(items) > 0 {
		floor = incidentWindowStart(items[0])
	}
	for len(m.unobserved) > incident.MaxIncidents && (floor.IsZero() || !m.unobserved[0].to.After(floor)) {
		m.unobserved = m.unobserved[1:]
	}
}

// unobservedSpans is every unobserved stretch the session holds, the closed ones
// and the one in progress. While paused the span runs from the last published
// pass to now, since nothing after that pass was observed.
func (m *model) unobservedSpans() []unobservedSpan {
	spans := append([]unobservedSpan(nil), m.unobserved...)
	if m.paused {
		from := m.lastPassAt
		if from.IsZero() {
			from = m.pausedAt
		}
		return append(spans, unobservedSpan{from: from, to: m.incidentNow()})
	}
	if !m.gapFrom.IsZero() && m.gapTo.IsZero() {
		return append(spans, unobservedSpan{from: m.gapFrom, to: m.incidentNow()})
	}
	return spans
}

// incidentWindowStart is the earliest moment the incident's onset can be: its
// healthy baseline when it has one, since the onset lies after that pass, and
// its first failing pass otherwise.
func incidentWindowStart(i incident.Incident) time.Time {
	if i.Before != nil {
		return i.Before.At
	}
	return i.Started
}

// unobservedNote names the unobserved stretches that overlap an incident, so its
// duration and recovery are not read as continuous observation. It is empty when
// no stretch overlaps it. The window runs from the healthy baseline, not from the
// first failing pass, because the onset can fall in a gap that opened after it.
func unobservedNote(i incident.Incident, now time.Time, spans []unobservedSpan) string {
	note, _ := incidentGapEvidence(i, now, spans)
	return note
}

// incidentGapEvidence retains the exact detailed note. Its boolean labels
// only strictly positive unobserved time within a nonempty incident window.
func incidentGapEvidence(i incident.Incident, now time.Time, spans []unobservedSpan) (string, bool) {
	end := i.Ended
	if end.IsZero() {
		end = now
	}
	start := incidentWindowStart(i)
	hasGap := false
	var b strings.Builder
	for _, s := range spans {
		if spanOverlapsWindow(s, start, end) {
			b.WriteString("  " + s.from.UTC().Format(time.RFC3339) + " to " + s.to.UTC().Format(time.RFC3339) + "\n")
			hasGap = hasGap || (!s.from.IsZero() && s.to.After(s.from) && end.After(start))
		}
	}
	if b.Len() == 0 {
		return "", false
	}
	return "\nNot observed while paused\n" + b.String(), hasGap
}

func spanOverlapsWindow(s unobservedSpan, start, end time.Time) bool {
	return s.from.Before(end) && s.to.After(start)
}
