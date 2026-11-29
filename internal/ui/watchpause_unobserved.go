package ui

import (
	"strings"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/incident"
)

// unobservedSpan is a stretch a pause left unobserved: from the last published
// pass to the first pass after the resume that closed it.
type unobservedSpan struct{ from, to time.Time }

// unobservedSpans is every unobserved stretch the session holds, the closed ones
// and the one in progress. While paused the span runs from the last published
// pass to now, since nothing after that pass was observed.
func (m model) unobservedSpans() []unobservedSpan {
	spans := append([]unobservedSpan(nil), m.unobserved...)
	if m.paused {
		from := m.lastPassAt
		if from.IsZero() {
			from = m.pausedAt
		}
		return append(spans, unobservedSpan{from, m.incidentNow()})
	}
	if !m.gapFrom.IsZero() && m.gapTo.IsZero() {
		return append(spans, unobservedSpan{m.gapFrom, m.incidentNow()})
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
	end := i.Ended
	if end.IsZero() {
		end = now
	}
	start := incidentWindowStart(i)
	var b strings.Builder
	for _, s := range spans {
		if s.from.Before(end) && s.to.After(start) {
			b.WriteString("  " + s.from.UTC().Format(time.RFC3339) + " to " + s.to.UTC().Format(time.RFC3339) + "\n")
		}
	}
	if b.Len() == 0 {
		return ""
	}
	return "\nNot observed while paused\n" + b.String()
}
