// The difference between a manual retest and the accepted run it repeats. It
// reads two accepted runs, compares their snapshots with the compare package,
// and says what moved on each row. It writes nothing: the runs it is given keep
// every field they had.

package ui

import (
	"slices"

	"github.com/heymaikol/network-doctor/v2/internal/compare"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	ndoc "github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// retestKind says how one row moved between the accepted run and the retest.
type retestKind int

const (
	retestUnchanged          retestKind = iota
	retestImproved                      // status moved to a better outcome
	retestRegressed                     // status moved to a worse outcome
	retestNewlyObservable               // SKIP or N/A became PASS, WARN or FAIL
	retestNoLongerObservable            // PASS, WARN or FAIL became SKIP or N/A
	retestStatusChanged                 // unordered move between SKIP and N/A
	retestCauseChanged                  // same status, different cause or cause family
	retestDetailChanged                 // same status and cause, different DetailKey
	retestEvidenceChanged               // same status and cause, other semantic evidence
)

// String is the wording a reader sees for the row.
func (k retestKind) String() string {
	switch k {
	case retestUnchanged:
		return "unchanged"
	case retestImproved:
		return "improved"
	case retestRegressed:
		return "regressed"
	case retestNewlyObservable:
		return "newly observable"
	case retestNoLongerObservable:
		return "no longer observable"
	case retestStatusChanged:
		return "changed"
	case retestCauseChanged:
		return "cause changed"
	case retestDetailChanged:
		return "detail changed"
	case retestEvidenceChanged:
		return "evidence changed"
	}
	return ""
}

// retestRow is one probe's transition. Before and After are snapshot statuses.
type retestRow struct {
	ID            diagnostic.ProbeID
	Name          string
	Before, After string
	Kind          retestKind
}

// retestSide is one accepted run as the comparison reads it: its snapshot, the
// checks it answered from an earlier Watch pass, and the runtime detail key of
// each check. The snapshot carries everything compare reads. The other two are
// facts a snapshot does not hold.
type retestSide struct {
	snap   ndoc.Snapshot
	reused map[string]bool
	keys   map[string]string
}

// classifyRetest compares a retest with the accepted run it repeats. ok is
// false, with no rows, when either run is missing or cannot be compared: see
// compareRetest.
func classifyRetest(before, after *acceptedRun) (rows []retestRow, ok bool) {
	if before == nil || after == nil {
		return nil, false
	}
	return compareRetest(sideOf(before), sideOf(after))
}

// sideOf reads the comparison facts of an accepted run. The snapshot is built
// from the run's own copies, so nothing the live run does later can change it.
func sideOf(run *acceptedRun) retestSide {
	side := retestSide{
		snap:   diagnostic.BuildSnapshotWithDiagnosis(run.target, run.probes, run.results, diagnostic.Diagnosis{}),
		reused: make(map[string]bool),
		keys:   make(map[string]string, len(run.results)),
	}
	for id, r := range run.results {
		side.keys[string(id)] = r.DetailKey
		if _, ok := r.ReusedFrom(); ok {
			side.reused[string(id)] = true
		}
	}
	return side
}

// compareRetest classifies a retest against the accepted run it repeats. It
// reads both sides and changes neither. ok is false, with no rows, when either
// side is empty, of another schema, or holds a row that did not finish; when the
// two sides do not have the same checks in the same order; when they are not for
// the same target; or when their configuration differs.
func compareRetest(before, after retestSide) (rows []retestRow, ok bool) {
	bs, as := before.snap, after.snap
	if !readableSnapshot(bs) || !readableSnapshot(as) {
		return nil, false
	}
	if !slices.Equal(snapshotCheckIDs(bs), snapshotCheckIDs(as)) {
		return nil, false
	}
	cmp := compare.Snapshots(bs, as)
	if !cmp.SameTarget || anyChange(cmp.Changes, compare.SectionOptions) {
		return nil, false
	}
	changes := semanticChanges(cmp.Changes, before.reused)

	byCheck := make(map[string][]compare.Change)
	for _, c := range changes {
		if c.Section == compare.SectionCheck {
			byCheck[c.Check] = append(byCheck[c.Check], c)
		}
	}
	rows = make([]retestRow, 0, len(bs.Checks))
	for i, c := range bs.Checks {
		b, a := c.Status, as.Checks[i].Status
		rows = append(rows, retestRow{
			ID:     diagnostic.ProbeID(c.ID),
			Name:   c.Name,
			Before: b,
			After:  a,
			Kind:   rowKind(c.ID, byCheck[c.ID], b, a, before.keys[c.ID] != after.keys[c.ID]),
		})
	}
	return rows, true
}

// readableSnapshot reports whether a snapshot can be compared at all: it has the
// schema this package reads, it has rows, and every row finished. A row a run
// never reported is recorded as INCOMPLETE, and that is not a status to compare.
func readableSnapshot(s ndoc.Snapshot) bool {
	if s.Schema != ndoc.Schema || len(s.Checks) == 0 {
		return false
	}
	for _, c := range s.Checks {
		if c.Status == ndoc.StatusIncomplete {
			return false
		}
	}
	return true
}

// snapshotCheckIDs lists the check IDs of a snapshot in its own order.
func snapshotCheckIDs(s ndoc.Snapshot) []string {
	ids := make([]string, len(s.Checks))
	for i, c := range s.Checks {
		ids[i] = c.ID
	}
	return ids
}

// anyChange reports whether a change falls in one section.
func anyChange(changes []compare.Change, section string) bool {
	for _, c := range changes {
		if c.Section == section {
			return true
		}
	}
	return false
}

// semanticChanges drops the one difference that reuse causes without any change
// in the network: a row that the accepted run took from an earlier Watch pass
// has no duration, so it reads as not having run, and the retest that measured
// it again reads as having run. Only that no -> yes ran change, on a check the
// accepted run explicitly reused, is dropped. A baseline that did not run a row
// for any other reason keeps its change. The input slice is not modified.
func semanticChanges(changes []compare.Change, reused map[string]bool) []compare.Change {
	out := make([]compare.Change, 0, len(changes))
	for _, c := range changes {
		if c.Section == compare.SectionCheck && c.Path == "checks."+c.Check+".ran" &&
			c.Before == "no" && c.After == "yes" && reused[c.Check] {
			continue
		}
		out = append(out, c)
	}
	return out
}

// rowKind reads one row's kind from its remaining changes. A status change is
// the strongest and decides the kind on its own; a cause change comes next, then
// a detail change, then any other evidence.
func rowKind(id string, changes []compare.Change, before, after string, detail bool) retestKind {
	var status, cause, other bool
	var direction string
	for _, c := range changes {
		switch c.Path {
		case "checks." + id + ".status":
			status, direction = true, c.Direction
		case "checks." + id + ".cause", "checks." + id + ".cause_family":
			cause = true
		default:
			other = true
		}
	}
	switch {
	case status:
		return statusKind(direction, before, after)
	case cause:
		return retestCauseChanged
	case detail:
		return retestDetailChanged
	case other:
		return retestEvidenceChanged
	}
	return retestUnchanged
}

// statusKind names a status move. compare orders only PASS, WARN and FAIL, so
// anything else moves without a direction, and is either newly observable,
// no longer observable, or a plain change between SKIP and N/A.
func statusKind(direction, before, after string) retestKind {
	switch direction {
	case compare.DirectionBetter:
		return retestImproved
	case compare.DirectionWorse:
		return retestRegressed
	}
	switch {
	case !observed(before) && observed(after):
		return retestNewlyObservable
	case observed(before) && !observed(after):
		return retestNoLongerObservable
	}
	return retestStatusChanged
}

// observed reports whether a status is a measured outcome rather than a row the
// run did not evaluate.
func observed(status string) bool {
	return status == ndoc.StatusPass || status == ndoc.StatusWarn || status == ndoc.StatusFail
}
