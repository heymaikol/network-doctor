// The full comparison of a completed manual retest: both accepted runs, check
// by check. Everything it says comes from the frozen pair, so an automatic
// Watch pass, a pause or a resize changes no line of it. The caller owns the
// scrolling and the keys.

package ui

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	ndoc "github.com/heymaikol/network-doctor/v2/internal/snapshot"
	"github.com/heymaikol/network-doctor/v2/internal/textsafe"
)

// retestViewerTitle names the full comparison. The frame draws it once, above
// the text, so the text itself does not repeat it.
const retestViewerTitle = "Retest comparison"

// retestViewerNote says what the comparison is: observations, not a verdict on
// whether the user's change worked.
const retestViewerNote = "Not proof of a cause or a fix."

// retestViewerStamp is the observation time, in UTC, with the date so two runs
// on different days read apart.
const retestViewerStamp = "2006-01-02 15:04:05 UTC"

// retestViewerContent is the comparison of the current pair as lines of text,
// wrapped to width columns (width <= 0 means no wrap). It is "" when there is no
// pair. A viewer that stays open across a later retest holds its own pair and
// calls retestViewerOf with it, so the text it shows does not move underneath it.
func (m model) retestViewerContent(width int) string {
	return retestViewerOf(m.retestResult, width)
}

// retestViewerOf is retestViewerContent for a given pair.
func retestViewerOf(p *retestPair, width int) string {
	if p == nil {
		return ""
	}
	var out []string
	add := func(lines ...string) {
		for _, l := range lines {
			out = append(out, textsafe.Clean(l))
		}
	}
	// Put the answer and its evidence together. Run metadata and unchanged
	// checks stay available without making a reader scan them first.
	add("What changed between runs")
	lead, leadIndex := retestViewerLead(p.rows, width)
	add(lead...)
	add(retestViewerNote)
	if leadIndex >= 0 {
		add("Before run: "+p.before.at.UTC().Format(retestViewerStamp),
			"After run:  "+p.after.at.UTC().Format(retestViewerStamp))
		r := p.rows[leadIndex]
		add(retestCompactWitness("Before check", p.before, r.ID),
			retestCompactWitness("After check", p.after, r.ID))
		add("Scroll to compare check evidence.")
	}
	add("")
	writeCheck := func(r retestRow) {
		add(fmt.Sprintf("%s  %s  %s", r.Name, r.Before+" -> "+r.After, r.Kind.String()))
		add(retestViewerSide("before", p.before, r.ID)...)
		add(retestViewerSide("after", p.after, r.ID)...)
		add("")
	}
	if leadIndex >= 0 {
		add("Changed checks")
		writeCheck(p.rows[leadIndex])
		for i, r := range p.rows {
			if i != leadIndex && r.Kind != retestUnchanged {
				writeCheck(r)
			}
		}
	}
	add("Run details")
	add(retestViewerRun("before", p.before)...)
	add(retestViewerRun("after", p.after)...)
	add("")
	remaining := false
	for _, r := range p.rows {
		if r.Kind != retestUnchanged {
			continue
		}
		if !remaining {
			add("Unchanged checks")
			remaining = true
		}
		writeCheck(r)
	}
	text := strings.Join(out, "\n")
	if width > 0 {
		text = wrapText(text, width)
	}
	return text
}

// retestCompactWitness identifies when each displayed reading was acquired;
// the headline already names its status. Never imply a non-result ran.
func retestCompactWitness(label string, run *acceptedRun, id diagnostic.ProbeID) string {
	if fact := run.facts[id]; !fact.reusedFrom.IsZero() {
		return label + ": reused from " + fact.reusedFrom.UTC().Format(retestViewerStamp)
	}
	if c, ok := retestViewerCheck(run.snap, id); ok {
		switch {
		case c.Status == ndoc.StatusNA:
			return label + ": not applicable"
		case c.Status == ndoc.StatusSkip && c.Ran:
			return label + ": skipped; no result"
		case !c.Ran:
			return label + ": did not run"
		default:
			return label + fmt.Sprintf(": ran in %d ms", c.DurationMs)
		}
	}
	return label + ": not recorded"
}

// retestViewerLead prefers a transition between measured outcomes, then any
// other status transition, then a change to recorded detail. Ties follow check
// order. Status comes before a label that could contain a long hostname.
func retestViewerLead(rows []retestRow, width int) ([]string, int) {
	var lead *retestRow
	changed, priority, index := 0, -1, -1
	for i := range rows {
		r := &rows[i]
		if r.Kind == retestUnchanged {
			continue
		}
		changed++
		rank := 0
		if r.Before != r.After {
			rank = 1
			if observed(r.Before) && observed(r.After) {
				rank = 2
			}
		}
		if rank > priority {
			lead, priority, index = r, rank, i
		}
	}
	if lead == nil {
		return []string{"No comparable check changes recorded."}, -1
	}

	line := retestViewerStatus(lead.Before) + " -> " + retestViewerStatus(lead.After)
	if lead.Before == lead.After {
		kind := lead.Kind.String()
		if lead.Kind == retestCauseChanged {
			kind = "recorded explanation changed"
		}
		line = fmt.Sprintf("Still %s; %s", retestViewerStatus(lead.After), kind)
	}
	name := textsafe.Clean(lead.Name)
	if width <= 0 {
		width = 80
	}
	lines := []string{line}
	if name != "" {
		if room := width - ansi.StringWidth(line) - 2; room >= 4 {
			lines[0] += ": " + ansi.Truncate(name, room, "…")
		} else {
			lines = append(lines, ansi.Truncate("Check: "+name, width, "…"))
		}
	}
	if changed > 1 {
		lines = append(lines, fmt.Sprintf("Other changed checks: %d", changed-1))
	}
	return lines, index
}

// retestViewerStatus explains non-results without interpreting their cause.
func retestViewerStatus(status string) string {
	switch status {
	case ndoc.StatusSkip:
		return "SKIP (no result)"
	case ndoc.StatusNA:
		return "N/A (not applicable)"
	default:
		return status
	}
}

// retestViewerRun is the header of one side: when it was observed, the target it
// was run against, and the diagnosis it showed.
func retestViewerRun(label string, run *acceptedRun) []string {
	head := fmt.Sprintf("%s run: %s", label, run.at.UTC().Format(retestViewerStamp))
	if run.snap.Target != nil && run.snap.Target.Raw != "" {
		head += ", target " + run.snap.Target.Raw
	}
	lines := []string{head}
	d := run.snap.Diagnosis
	if d.Verdict != "" || d.Summary != "" {
		diagnosis := d.Verdict
		if d.Summary != "" {
			if diagnosis != "" {
				diagnosis += ": "
			}
			diagnosis += d.Summary
		}
		lines = append(lines, "  diagnosis: "+diagnosis)
	}
	if d.FailedStage != "" {
		lines = append(lines, "  failed stage: "+d.FailedStage)
	}
	return lines
}

// retestViewerSide is one check as one run recorded it. Each field the snapshot
// holds appears, and the Observed and Derived evidence appears as the snapshot's
// own JSON so no field is left out when the schema grows.
func retestViewerSide(label string, run *acceptedRun, id diagnostic.ProbeID) []string {
	c, ok := retestViewerCheck(run.snap, id)
	if !ok {
		return []string{"  " + label + "  no row recorded"}
	}
	const ind = "    "
	lines := []string{"  " + label + "  " + c.Status}
	if c.Cause != "" {
		cause := "cause: " + c.Cause
		if c.CauseFamily != "" {
			cause += " (" + c.CauseFamily + ")"
		}
		lines = append(lines, ind+cause)
	}
	// The run's own runtime facts: the HTTP status key the comparison reads, and
	// when a Watch pass measured this row before the pass it was reused in. A reused
	// row has no duration, so it is described as reused and never as unrun.
	f := run.facts[id]
	switch {
	case !f.reusedFrom.IsZero():
		lines = append(lines, ind+"reused, measured "+f.reusedFrom.UTC().Format(retestViewerStamp))
	case c.Status == ndoc.StatusSkip && c.Ran:
		lines = append(lines, ind+fmt.Sprintf("skipped; no result (recorded elapsed: %d ms)", c.DurationMs))
	case c.Ran:
		lines = append(lines, ind+fmt.Sprintf("ran in %d ms", c.DurationMs))
	default:
		lines = append(lines, ind+"did not run")
	}
	if f.detailKey != "" {
		lines = append(lines, ind+"detail key: "+f.detailKey)
	}
	if c.Detail != "" {
		lines = append(lines, ind+"detail: "+c.Detail)
	}
	if c.Fix != "" {
		lines = append(lines, ind+"fix: "+c.Fix)
	}
	if len(c.Deps) > 0 {
		lines = append(lines, ind+"depends on: "+strings.Join(c.Deps, ", "))
	}
	if c.Observed != nil {
		lines = append(lines, retestViewerJSON(ind, "observed", c.Observed)...)
	}
	if c.Derived != nil {
		lines = append(lines, retestViewerJSON(ind, "derived", c.Derived)...)
	}
	return lines
}

// retestViewerJSON prints one piece of evidence as the snapshot's JSON under a
// title. A value that will not encode is named as unavailable, not dropped.
func retestViewerJSON(ind, title string, v any) []string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return []string{ind + title + ": unavailable"}
	}
	lines := []string{ind + title + ":"}
	for _, l := range strings.Split(string(b), "\n") {
		lines = append(lines, ind+"  "+l)
	}
	return lines
}

// retestViewerCheck finds one check of a snapshot by probe ID.
func retestViewerCheck(snap ndoc.Snapshot, id diagnostic.ProbeID) (ndoc.Check, bool) {
	for _, c := range snap.Checks {
		if c.ID == string(id) {
			return c, true
		}
	}
	return ndoc.Check{}, false
}
