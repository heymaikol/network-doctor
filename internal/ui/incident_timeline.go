package ui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/incident"
	ndoc "github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// timelineEvent is one place on the line: what a run saw, or that none looked.
type timelineEvent struct {
	at    time.Time // zero for a place no run stands behind
	glyph string
	text  []string
}

// unwatched is the line where no run stands behind it.
const unwatched = "┊"

// incidentPauses are the pauses an incident reaches into, and where it ends. A
// stretch without a start or a length stays in the record and off the line, and
// so does every stretch when the incident itself has no length to reach into.
func (m *model) incidentPauses(i incident.Incident) ([]unobservedSpan, time.Time) {
	end := m.incidentNow()
	if i.Recovered != nil {
		end = i.Recovered.At
	}
	start := incidentWindowStart(i)
	return slices.DeleteFunc(m.unobservedSpans(), func(s unobservedSpan) bool {
		return s.from.IsZero() || !s.to.After(s.from) || !end.After(start) || !spanOverlapsWindow(s, start, end)
	}), end
}

// incidentTimeline draws an incident as a line from top to bottom. Each mark is
// one run, so it says when a run passed or failed, and never what happened
// between two of them.
func (m *model) incidentTimeline(i incident.Incident, width int) string {
	// "Passed" and not "worked": a website that answers with an error page passes,
	// and a recorded run does not say with which one it answered.
	health := func(s ndoc.Snapshot, passed string) (string, string) {
		if incident.Classify(s) == incident.Degraded {
			return m.st.renderStatusGlyph(diagnostic.StatusWarn), passed + ", with a warning"
		}
		return m.st.renderStatusGlyph(diagnostic.StatusPass), passed
	}
	failed := m.st.renderStatusGlyph(diagnostic.StatusFail)

	later := "" // what the latest failed run said, where that is something else
	if i.During != nil {
		if s := plainVerdict(i.During.Snap); s != plainVerdict(i.Onset.Snap) {
			later = s
		}
	}
	spans, end := m.incidentPauses(i)
	var pauses []timelineEvent
	paused, recovery := false, "Passed again" // paused while it failed, and not only before
	for _, s := range spans {
		paused = paused || spanOverlapsWindow(s, i.Started, end)
		pauses = append(pauses, timelineEvent{s.from, unwatched, []string{"Not watched for " + durationText(s.to.Sub(s.from)) + " (paused)"}})
		switch {
		case i.Recovered != nil && s.to.Equal(end):
			recovery = "The first run after the pause passed"
		case s.to.Before(end) && !s.to.Equal(i.Started) && (later == "" || !s.to.Equal(i.During.At)):
			// Not "still failing": this run may have reused results, and such a
			// run is not recorded.
			pauses = append(pauses, timelineEvent{s.to, m.st.renderFaint("│"), []string{"Watched again"}})
		}
	}
	seen := fmt.Sprintf("%d failed runs", i.Passes)
	if i.Passes == 1 {
		seen = "1 failed run"
	}
	pause := ""
	if paused {
		pause = " with a pause" // or the duration would pass for an observed time
	} else if len(pauses) > 0 {
		pause = " after a pause" // it may have begun in there
	}
	if d := i.Duration(m.observedNow()); d >= time.Second {
		seen = "About " + durationText(d) + pause + ", " + seen
	} else if !paused {
		seen += pause
	}
	onset := []string{plainVerdict(i.Onset.Snap), seen}
	// Of what else differed only this is plain to see: another cable, Wi-Fi or VPN.
	for _, c := range incident.Environment(i.OnsetChanges) {
		if strings.HasSuffix(c.Path, ".interface") && c.Before != "" && c.After != "" {
			onset = append(onset, "Connection: "+c.Before+" → "+c.After+". That need not be the cause.")
			break
		}
	}
	events := []timelineEvent{{i.Started, failed, onset}}
	if i.Before != nil {
		// A later run may have passed too, on the strength of this one: only a run
		// that measured everything is kept.
		glyph, text := health(i.Before.Snap, "The last full check passed")
		events = append(events, timelineEvent{i.Before.At, glyph, []string{text}})
	}
	if later != "" {
		events = append(events, timelineEvent{i.During.At, failed, []string{later}})
	}
	if i.Recovered != nil {
		glyph, text := health(i.Recovered.Snap, recovery)
		events = append(events, timelineEvent{i.Recovered.At, glyph, []string{text}})
	}
	events = append(events, pauses...)
	// A pause starts at the last run before it, and is told after that run.
	slices.SortStableFunc(events, func(a, b timelineEvent) int { return a.at.Compare(b.at) })
	form := "15:04:05"
	if last := events[len(events)-1].at.UTC(); last.Format(time.DateOnly) != events[0].at.UTC().Format(time.DateOnly) {
		form = "Jan 02 15:04:05"
	}
	if i.Before == nil {
		events = slices.Insert(events, 0, timelineEvent{glyph: "·", text: []string{"Not watched before this"}})
	}
	if i.Recovered == nil {
		events = append(events, timelineEvent{glyph: "·", text: []string{"No run has passed since"}})
	}

	// The times stand in a column of their own while the text keeps the larger
	// part of the row, and above it otherwise.
	indent := len("x ") + len(form) + len(" UTC  ")
	beside := width >= 2*indent
	if !beside {
		indent = 2
	}
	var b strings.Builder
	for n, e := range events {
		last := n == len(events)-1
		rail := m.st.renderFaint("│")
		if last {
			rail = " "
		} else if e.glyph == unwatched {
			rail = unwatched
		}
		stamp := ""
		if !e.at.IsZero() {
			stamp = e.at.UTC().Format(form) + watchZone
		}
		var rows []string
		for _, text := range e.text {
			rows = append(rows, strings.Split(wrapText(text, max(width-indent, 1)), "\n")...)
		}
		first := e.glyph + " " + stamp
		if beside || stamp == "" {
			first = e.glyph + " " + stamp + padSpaces(indent-2-textWidth(stamp)) + rows[0]
			rows = rows[1:]
		}
		b.WriteString(first + "\n")
		for _, row := range rows {
			b.WriteString(rail + padSpaces(indent-1) + row + "\n")
		}
		if !last && len(e.text) > 1 {
			b.WriteString(rail + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// plainVerdict is the sentence the result screen leads with, read back from a
// recorded run.
func plainVerdict(s ndoc.Snapshot) string {
	if e, err := diagnostic.ExplainSnapshot(s); err == nil {
		return e.Headline
	}
	return snapshotVerdict(s)
}
