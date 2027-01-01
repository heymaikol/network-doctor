// The difference between a manual retest and the accepted run it repeats. It
// reads two accepted runs, compares their snapshots with the compare package,
// and says what moved on each row. It writes nothing: the runs it is given keep
// every field they had.

package ui

import (
	"net/netip"
	"slices"
	"strings"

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
	if before == nil || after == nil || before.zone != after.zone {
		return nil, false
	}
	return compareRetest(sideOf(before), sideOf(after))
}

// sideOf reads the comparison facts of an accepted run: the frozen snapshot as
// it was taken, the checks that run reused from an earlier pass, and the detail
// key of each check that carries one.
func sideOf(run *acceptedRun) retestSide {
	side := retestSide{
		snap:   run.snap,
		reused: make(map[string]bool),
		keys:   make(map[string]string, len(run.facts)),
	}
	for id, f := range run.facts {
		side.keys[string(id)] = f.detailKey
		if !f.reusedFrom.IsZero() {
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
	changes := semanticChanges(cmp.Changes, bs, as, before.reused)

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

// semanticChanges drops the differences that are not evidence about the network.
// The first is the one reuse causes: a row that the accepted run took from an
// earlier Watch pass has no duration, so it reads as not having run, and the
// retest that measured it again reads as having run. Only that no -> yes ran
// change, on a check the accepted run explicitly reused, is dropped. The second
// is the measurement noise volatileChange names. The input slice is not modified.
func semanticChanges(changes []compare.Change, before, after ndoc.Snapshot, reused map[string]bool) []compare.Change {
	answers := resolvedAnswers(before, after)
	out := make([]compare.Change, 0, len(changes))
	for _, c := range changes {
		if c.Section == compare.SectionCheck && c.Path == "checks."+c.Check+".ran" &&
			c.Before == "no" && c.After == "yes" && reused[c.Check] {
			continue
		}
		if volatileChange(c, before, after, answers) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// resolvedAnswers is the set of addresses the system resolver answered with in
// both runs: the intersection, and only when DNS passed on both sides. A changed
// answer set is a cutover to other addresses, not a choice among the same ones,
// so anything outside the shared answers is evidence.
func resolvedAnswers(before, after ndoc.Snapshot) map[string]bool {
	answers := make(map[string]bool)
	id := string(diagnostic.ProbeDNS)
	if !bothPassed(before, after, id) {
		return answers
	}
	b, _ := checkByID(before, id)
	a, _ := checkByID(after, id)
	if b.Observed == nil || a.Observed == nil {
		return answers
	}
	inAfter := make(map[string]bool, len(a.Observed.Addresses))
	for _, addr := range a.Observed.Addresses {
		inAfter[ndoc.RecordedAddressIdentity(addr)] = true
	}
	for _, addr := range b.Observed.Addresses {
		if key := ndoc.RecordedAddressIdentity(addr); inAfter[key] {
			answers[key] = true
		}
	}
	return answers
}

// isTargetEndpoint reports whether a probe dials the target's own endpoint. Only
// those rows choose an address for the target, so only they can change address
// for that reason.
func isTargetEndpoint(id string) bool {
	switch diagnostic.ProbeID(id) {
	case diagnostic.ProbeTargetTCP, diagnostic.ProbePMTU, diagnostic.ProbeTLS,
		diagnostic.ProbeHTTP, diagnostic.ProbeHTTPS, diagnostic.ProbeSSH, diagnostic.ProbeSMTP:
		return true
	}
	return false
}

// volatileChange names the difference a healthy repeat produces with no change
// in the network: which resolved address a row dialed, and which of them it
// tried. A target that load-balances answers with several addresses, so two runs
// that see the same answers can dial different ones. This applies only where the
// row passed in both runs, and only to a selection between resolved addresses or
// a tried address that was added or removed. A failing row keeps its attempts.
// The internet check races fixed addresses instead; egressRace reads that one.
func volatileChange(c compare.Change, before, after ndoc.Snapshot, answers map[string]bool) bool {
	if c.Section != compare.SectionCheck {
		return false
	}
	prefix := "checks." + c.Check + ".observed."
	switch {
	case c.Check == string(diagnostic.ProbeInternet):
		return bothPassed(before, after, c.Check) && egressRace(c, before, after)
	case !isTargetEndpoint(c.Check) || !bothPassed(before, after, c.Check):
		return false
	case !rowKeepsFamily(before, after, c.Check):
		return false
	case c.Path == prefix+"selected_ip" && c.Kind == compare.KindChanged:
		return answers[ndoc.RecordedAddressIdentity(c.Before)] && answers[ndoc.RecordedAddressIdentity(c.After)]
	case strings.HasPrefix(c.Path, prefix+"attempts."):
		switch c.Kind {
		case compare.KindAdded:
			row, _ := checkByID(after, c.Check)
			return cleanAttempt(row, ndoc.RecordedAddressIdentity(c.After), answers)
		case compare.KindRemoved:
			row, _ := checkByID(before, c.Check)
			return cleanAttempt(row, ndoc.RecordedAddressIdentity(c.Before), answers)
		}
	}
	return false
}

// egressRace reports whether a change on the internet check says only which of
// its fixed addresses answered first. The one that was cut off because the other
// won did not fail, so that is no evidence. An attempt that failed for a reason
// of its own is, and so is a move to the other IP family.
func egressRace(c compare.Change, before, after ndoc.Snapshot) bool {
	b, _ := checkByID(before, c.Check)
	a, _ := checkByID(after, c.Check)
	if b.Observed == nil || a.Observed == nil {
		return false
	}
	v4, v6 := diagnostic.InternetProbeEndpoints()
	endpoints := make(map[string]bool)
	prefix := "checks." + c.Check + ".observed."
	for _, endpoint := range slices.Concat(v4, v6) {
		ip := endpoint.String()
		endpoints[ip] = true
		if strings.HasPrefix(c.Path+".", prefix+"attempts."+ip+".") {
			return !failedAt(b, ip) && !failedAt(a, ip)
		}
	}
	return c.Path == prefix+"selected_ip" && rowKeepsFamily(before, after, c.Check) &&
		endpoints[ndoc.RecordedAddressIdentity(c.Before)] && endpoints[ndoc.RecordedAddressIdentity(c.After)]
}

// failedAt reports whether a row recorded a failure at one address, other than
// being cut off when another address won.
func failedAt(row ndoc.Check, ip string) bool {
	return slices.ContainsFunc(row.Observed.Attempts, func(a ndoc.Attempt) bool {
		return ndoc.RecordedAddressIdentity(a.IP) == ip && a.Cause != diagnostic.ConnectionCauseCanceled &&
			(a.Error != "" || a.Cause != "" || a.Aborted)
	})
}

// cleanAttempt reports whether the attempts a row recorded at one address are all
// clean, and the address is one both runs answered with. An attempt that failed,
// was cut short, or carries a cause is evidence on its own, appearing or going.
func cleanAttempt(row ndoc.Check, ip string, answers map[string]bool) bool {
	if row.Observed == nil || !answers[ip] {
		return false
	}
	found := false
	for _, a := range row.Observed.Attempts {
		if ndoc.RecordedAddressIdentity(a.IP) != ip {
			continue
		}
		if a.Error != "" || a.Cause != "" || a.Aborted {
			return false
		}
		found = true
	}
	return found
}

// rowKeepsFamily reports whether a row dialed an address of the same IP family in
// both runs. A row that moved between IPv4 and IPv6 has changed how it reaches the
// target, and every address it recorded is evidence of that, so none of them is
// noise. A row with no selected address on either side is not known to keep its
// family, so it keeps its changes too.
func rowKeepsFamily(before, after ndoc.Snapshot, id string) bool {
	b, okB := checkByID(before, id)
	a, okA := checkByID(after, id)
	if !okB || !okA || b.Observed == nil || a.Observed == nil {
		return false
	}
	return sameFamily(b.Observed.SelectedIP, a.Observed.SelectedIP)
}

// sameFamily reports whether two recorded addresses are of the same IP family. An
// address that does not parse is not known to match anything.
func sameFamily(a, b string) bool {
	x, errA := netip.ParseAddr(a)
	y, errB := netip.ParseAddr(b)
	return errA == nil && errB == nil && x.Unmap().Is4() == y.Unmap().Is4()
}

// bothPassed reports whether a check passed in both runs.
func bothPassed(before, after ndoc.Snapshot, id string) bool {
	b, okB := checkByID(before, id)
	a, okA := checkByID(after, id)
	return okB && okA && b.Status == ndoc.StatusPass && a.Status == ndoc.StatusPass
}

// checkByID finds one check of a snapshot by its ID.
func checkByID(s ndoc.Snapshot, id string) (ndoc.Check, bool) {
	for _, c := range s.Checks {
		if c.ID == id {
			return c, true
		}
	}
	return ndoc.Check{}, false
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
