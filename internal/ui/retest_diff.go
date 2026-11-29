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

// classifyRetest compares a retest with the accepted run it repeats. ok is
// false, with no rows, when either run is missing, the probe graphs differ,
// either run has a row it did not finish, or the runs are not for the same
// target.
func classifyRetest(before, after *acceptedRun) (rows []retestRow, ok bool) {
	if before == nil || after == nil {
		return nil, false
	}
	if !slices.Equal(diagnostic.ProbeOrder(before.probes), diagnostic.ProbeOrder(after.probes)) {
		return nil, false
	}
	bs := diagnostic.BuildSnapshotWithDiagnosis(before.target, before.probes, before.results, diagnostic.Diagnosis{})
	as := diagnostic.BuildSnapshotWithDiagnosis(after.target, after.probes, after.results, diagnostic.Diagnosis{})
	if !finished(bs) || !finished(as) {
		return nil, false
	}
	cmp := compare.Snapshots(bs, as)
	if !cmp.SameTarget {
		return nil, false
	}
	changes := semanticChanges(cmp.Changes, before.results)

	byCheck := make(map[string][]compare.Change)
	for _, c := range changes {
		if c.Section == compare.SectionCheck {
			byCheck[c.Check] = append(byCheck[c.Check], c)
		}
	}
	rows = make([]retestRow, 0, len(after.probes))
	for i, p := range before.probes {
		id := string(p.ID)
		b, a := bs.Checks[i].Status, as.Checks[i].Status
		rows = append(rows, retestRow{
			ID:     p.ID,
			Name:   p.Name,
			Before: b,
			After:  a,
			Kind:   rowKind(id, byCheck[id], b, a, before.results[p.ID].DetailKey != after.results[p.ID].DetailKey),
		})
	}
	return rows, true
}

// finished reports whether every row of the snapshot holds a result. A row a
// run never reported is recorded as INCOMPLETE, and that is not a status to
// compare.
func finished(s ndoc.Snapshot) bool {
	for _, c := range s.Checks {
		if c.Status == ndoc.StatusIncomplete {
			return false
		}
	}
	return true
}

// semanticChanges drops the one difference that reuse causes without any change
// in the network: a row that the accepted run took from an earlier Watch pass
// has no duration, so it reads as not having run, and the retest that measured
// it again reads as having run. Only that no -> yes ran change, on a row the
// accepted run reused, is dropped. Every other change stays.
func semanticChanges(changes []compare.Change, accepted map[diagnostic.ProbeID]diagnostic.ProbeResult) []compare.Change {
	out := make([]compare.Change, 0, len(changes))
	for _, c := range changes {
		if c.Section == compare.SectionCheck && c.Path == "checks."+c.Check+".ran" && c.Before == "no" && c.After == "yes" {
			if _, reused := accepted[diagnostic.ProbeID(c.Check)].ReusedFrom(); reused {
				continue
			}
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
