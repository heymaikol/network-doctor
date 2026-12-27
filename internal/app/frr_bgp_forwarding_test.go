package app

import (
	"encoding/json"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/frrbgp"
	"github.com/heymaikol/network-doctor/v2/internal/frrospf"
)

// timelineDir holds the v2 correlation bundles of the genuine lab runs.
const timelineDir = "../../testdata/frr/10.7.0/bgp/correlation-v2-timeline"

// correlatedRun is one genuine instrumented FRR 10.7.0 lab run and its bundle.
type correlatedRun struct{ name, run, bundle string }

var correlatedRuns = []correlatedRun{
	{"noreplace", "../../testdata/frr/10.7.0/bgp/correlation-v1-noreplace/proof", timelineDir + "/noreplace-proof-bundle.json"},
	{"nonroot", "../../testdata/frr/10.7.0/bgp/correlation-v1-nonroot/proof", timelineDir + "/nonroot-proof-bundle.json"},
	{"nonroot-initial", "../../testdata/frr/10.7.0/bgp/correlation-v1-nonroot/initial-proof", timelineDir + "/nonroot-initial-proof-bundle.json"},
	{"fresh", timelineDir + "/fresh-proof", timelineDir + "/fresh-proof-bundle.json"},
}

// stageCorrelated stages r1's summary and table of one phase of run, as
// stageLabPhase does, with bundle as r1's correlation bundle. A non-empty
// collectedAt replaces the table's collection time.
func stageCorrelated(t *testing.T, run, phase string, bundle []byte, collectedAt string) string {
	t.Helper()
	manifest := stageLabPhase(t, run, phase)
	// #nosec G703 -- manifest is in this test's own t.TempDir.
	if err := os.WriteFile(filepath.Join(filepath.Dir(manifest), "r1-bundle.json"), bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	readJSON(t, manifest, &m)
	captures := m["captures"].([]any)
	if collectedAt != "" {
		for _, c := range captures {
			if c.(map[string]any)["command"] == frrbgp.CommandRoute {
				c.(map[string]any)["collected_at"] = collectedAt
			}
		}
	}
	m["captures"] = append(captures, map[string]any{
		"file": "r1-bundle.json", "source": "r1-bundle", "node": "r1", "vrf": "default",
		"frr_version": "10.7.0", "command": frrbgp.CommandCorrelation, "collected_at": "2026-12-11T01:23:00Z",
	})
	writeFRRJSON(t, manifest, m)
	return manifest
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- test fixture path
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

// correlatedReading is one counterfactual's forwarding reading.
type correlatedReading struct {
	impact, reason string
	fwd            *frrBGPForwarding
	limitations    []string
	notRead        []string
	text           string
}

// runCorrelated runs the import with args, in JSON and text, and returns the
// counterfactual's forwarding reading.
func runCorrelated(t *testing.T, manifest string, args ...string) correlatedReading {
	t.Helper()
	args = append([]string{"--import-frr-bgp", manifest}, args...)
	code, stdout, stderr := runNetdoc(t, append(args, "--json")...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	var r frrBGPReport
	if err := json.Unmarshal([]byte(stdout), &r); err != nil {
		t.Fatal(err)
	}
	code, text, stderr := runNetdoc(t, args...)
	if code != 0 {
		t.Fatalf("text exit %d, stderr %q", code, stderr)
	}
	out := correlatedReading{limitations: r.Limitations, notRead: r.NotRead, text: text}
	switch {
	case r.Withdrawal != nil:
		out.impact, out.reason, out.fwd = r.Withdrawal.ForwardingImpact, r.Withdrawal.ForwardingReason, r.Withdrawal.Forwarding
	case r.SessionLoss != nil:
		out.impact, out.reason, out.fwd = r.SessionLoss.ForwardingImpact, r.SessionLoss.ForwardingReason, r.SessionLoss.Forwarding
	default:
		t.Fatal("no counterfactual in the report")
	}
	return out
}

// ratings maps each listed row's prefix to its impact.
func (c correlatedReading) ratings() map[string]string {
	out := map[string]string{}
	if c.fwd != nil {
		for _, r := range c.fwd.Rows {
			out[r.Prefix] = r.Impact
		}
	}
	return out
}

func (c correlatedReading) row(prefix string) frrBGPForwardingRow {
	if c.fwd != nil {
		for _, r := range c.fwd.Rows {
			if r.Prefix == prefix {
				return r
			}
		}
	}
	return frrBGPForwardingRow{}
}

// kernelRows reads the main-table rows zebra installed in one phase's kernel
// dump, as destination to gateway. Kernel-owned rows are left out.
func kernelRows(t *testing.T, run, phase string) map[string]string {
	t.Helper()
	var rows []struct {
		Dst      string `json:"dst"`
		Gateway  string `json:"gateway"`
		Protocol string `json:"protocol"`
		Table    string `json:"table"`
	}
	readJSON(t, filepath.Join(run, "r1-"+phase+"-all-routes.json"), &rows)
	out := map[string]string{}
	for _, r := range rows {
		if (r.Table == "" || r.Table == "main") && r.Protocol != "kernel" {
			out[r.Dst] = r.Gateway
		}
	}
	return out
}

// TestCorrelatedForwardingMatchesKernelTransitions rates, from the bundle and
// the tables of one lab phase, the very change the lab then made, and checks
// each rating against the kernel FIB dumped in the next phase. The withdrawal
// removes r2's 10.10.9.0/24, which the static 198.51.100.0/24 resolves through;
// the session loss kills r2's bgpd while r3 still sends 10.10.2.0/24 with the
// same next hop.
func TestCorrelatedForwardingMatchesKernelTransitions(t *testing.T) {
	cases := []struct {
		from, to string
		args     []string
		impact   string
		rows     map[string]string
	}{
		{"before", "withdrawn", []string{"--withdraw-bgp", "r1:10.0.1.2:10.10.9.0/24"}, fwdReachabilityLost,
			map[string]string{"10.10.9.0/24": fwdReachabilityLost, "198.51.100.0/24": fwdReachabilityLost}},
		{"withdrawn", "session_lost", []string{"--fail-bgp-session", "r1:10.0.1.2"}, fwdRedundancyLost,
			map[string]string{"10.10.2.0/24": fwdRedundancyLost}},
	}
	for _, run := range correlatedRuns {
		bundle, err := os.ReadFile(run.bundle)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cases {
			t.Run(run.name+"/"+c.from, func(t *testing.T) {
				got := runCorrelated(t, stageCorrelated(t, run.run, c.from, bundle, ""), c.args...)
				if got.impact != c.impact || !mapsEqual(got.ratings(), c.rows) {
					t.Fatalf("impact %s rows %v, want %s %v; reason %s", got.impact, got.ratings(), c.impact, c.rows, got.reason)
				}
				before, after := kernelRows(t, run.run, c.from), kernelRows(t, run.run, c.to)
				for dst := range after {
					if _, ok := before[dst]; !ok {
						t.Errorf("%s appeared in the kernel after the change", dst)
					}
				}
				for dst, gw := range before {
					impact, rated := got.ratings()[dst]
					switch {
					case impact == fwdReachabilityLost:
						if _, ok := after[dst]; ok {
							t.Errorf("%s rated reachability_lost, and the kernel still holds it", dst)
						}
					case !rated || impact == fwdNone || impact == fwdRedundancyLost:
						if after[dst] != gw {
							t.Errorf("%s rated %q, and its kernel gateway went from %q to %q", dst, impact, gw, after[dst])
						}
					default:
						t.Errorf("%s rated %s", dst, impact)
					}
				}
			})
		}
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// bundleEdit edits a decoded bundle. at is the route table's collection time.
type bundleEdit func(t *testing.T, b map[string]any, at uint64)

func list(b map[string]any, key string) []map[string]any {
	var out []map[string]any
	for _, v := range b[key].([]any) {
		out = append(out, v.(map[string]any))
	}
	return out
}

func setList(b map[string]any, key string, rows []map[string]any) {
	out := make([]any, 0, len(rows))
	for _, r := range rows {
		out = append(out, r)
	}
	b[key] = out
}

// routeIDs returns the route IDs zebra recorded for prefix with origin.
func routeIDs(b map[string]any, prefix, origin string) []string {
	var out []string
	for _, r := range list(b, "routes") {
		if r["prefix"] == prefix && r["origin"] == origin && r["table"].(float64) == 254 && !slices.Contains(out, r["route_id"].(string)) {
			out = append(out, r["route_id"].(string))
		}
	}
	return out
}

func clone(m map[string]any) map[string]any {
	data, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return out
}

// injectOperation adds an operation for the selected generation of prefix,
// queued three seconds before at, with the producer's clock offset. completed
// says whether its result was recorded. No installation claim names it.
func injectOperation(prefix, op string, completed bool) bundleEdit {
	return func(t *testing.T, b map[string]any, at uint64) {
		ops := list(b, "operations")
		var base map[string]any
		for _, o := range ops {
			if o["prefix"] == prefix && o["table"].(float64) == 254 {
				base = o
			}
		}
		if base == nil {
			t.Fatalf("no operation for %s", prefix)
		}
		offset := base["queued_utc_ns"].(float64) - base["queued_monotonic_ns"].(float64)
		queued := float64(at - 3*uint64(time.Second))
		o := clone(base)
		o["operation_id"], o["operation"], o["queued_utc_ns"], o["queued_monotonic_ns"] = "injected/operation/1", op, queued, queued-offset
		o["kernel_ack_error"], o["result"], o["accepted_generation"], o["completed_utc_ns"], o["completed_monotonic_ns"] = nil, nil, nil, nil, nil
		if completed {
			o["kernel_ack_error"], o["result"], o["accepted_generation"] = 0, "SUCCESS", true
			o["completed_utc_ns"], o["completed_monotonic_ns"] = queued+1e6, queued+1e6-offset
		}
		ops = append(ops, o)
		slices.SortStableFunc(ops, func(x, y map[string]any) int {
			return int(x["queued_utc_ns"].(float64)/1e3) - int(y["queued_utc_ns"].(float64)/1e3)
		})
		setList(b, "operations", ops)
	}
}

// TestCorrelatedForwardingRefusesWhatTheBundleDoesNotProve takes the noreplace
// bundle, read at the before phase, removes or contradicts one piece of the
// evidence a rating rests on, and checks the rating falls to unknown with the
// reason that names it. Each case starts from a bundle the kernel transitions
// above confirm. The last cases rate none and keep their proof.
func TestCorrelatedForwardingRefusesWhatTheBundleDoesNotProve(t *testing.T) {
	w9 := []string{"--withdraw-bgp", "r1:10.0.1.2:10.10.9.0/24"}
	w2 := []string{"--withdraw-bgp", "r1:10.0.1.2:10.10.2.0/24"}
	w2r3 := []string{"--withdraw-bgp", "r1:10.0.3.3:10.10.2.0/24"}
	bgp9 := func(b map[string]any) []string { return routeIDs(b, "10.10.9.0/24", "bgp") }
	dropR3 := func(t *testing.T, b map[string]any, _ uint64) {
		for _, r := range list(b, "routes") {
			if r["prefix"] == "10.10.2.0/24" && r["origin"] == "bgp" {
				var keep []any
				for _, c := range r["contributors"].([]any) {
					if pathPeer(b, c.(map[string]any)) != "10.0.3.3" {
						keep = append(keep, c)
					}
				}
				r["contributors"] = keep
			}
		}
	}
	// installOps returns the operations the installation claims of routes name.
	installOps := func(b map[string]any, routes []string) []map[string]any {
		var ids []any
		for _, c := range list(b, "claims") {
			if c["type"] == frrbgp.ClaimInstalled && slices.Contains(routes, c["route_id"].(string)) {
				ids = append(ids, c["operation_id"])
			}
		}
		return slices.DeleteFunc(list(b, "operations"), func(o map[string]any) bool { return !slices.Contains(ids, o["operation_id"]) })
	}
	// later moves records to three seconds after at, wall and monotonic time
	// together, which keeps them inside their histories and outside the fence.
	later := func(at uint64, recs ...map[string]any) {
		for _, r := range recs {
			d := float64(at) + 3e9 - r["utc_ns"].(float64)
			r["utc_ns"], r["monotonic_ns"] = r["utc_ns"].(float64)+d, r["monotonic_ns"].(float64)+d
		}
	}
	cases := []struct {
		name       string
		edit       bundleEdit
		at         string // replaces the table's collection time
		args       []string
		row        string
		impact     string
		reason     string
		summary    string
		rowsAbsent []string
	}{
		{name: "installation without BGP provenance", args: w9, row: "10.10.9.0/24", reason: "records no submission identity",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				for _, r := range list(b, "routes") {
					if slices.Contains(bgp9(b), r["route_id"].(string)) {
						r["contributors"] = []any{}
					}
				}
				installs := 0
				for _, c := range list(b, "claims") {
					if c["type"] == frrbgp.ClaimInstalled && slices.Contains(bgp9(b), c["route_id"].(string)) {
						installs++
					}
				}
				if installs == 0 {
					t.Fatal("the mutation must keep the installation claim")
				}
			}},
		{name: "missing submission edge", args: w9, row: "10.10.9.0/24", reason: "no recorded submission edge",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				setList(b, "claims", slices.DeleteFunc(list(b, "claims"), func(c map[string]any) bool {
					return c["type"] == frrbgp.ClaimSubmitted && slices.Contains(bgp9(b), c["route_id"].(string))
				}))
			}},
		{name: "submission edge naming another peer and session", args: w9, row: "10.10.9.0/24", reason: "no recorded submission edge",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				// The claims name peer P|q and session S, the paths peer P and
				// session q|S. Joined with "|", the two would read the same.
				routes := bgp9(b)
				for _, r := range list(b, "routes") {
					if slices.Contains(routes, r["route_id"].(string)) {
						for _, c := range r["contributors"].([]any) {
							c.(map[string]any)["session_id"] = "q|" + c.(map[string]any)["session_id"].(string)
						}
					}
				}
				for _, p := range list(b, "bgp_paths") {
					if p["prefix"] == "10.10.9.0/24" {
						p["session_id"] = "q|" + p["session_id"].(string)
					}
				}
				for _, c := range list(b, "claims") {
					if c["type"] == frrbgp.ClaimSubmitted && slices.Contains(routes, c["route_id"].(string)) {
						c["peer_id"] = c["peer_id"].(string) + "|q"
					}
				}
			}},
		{name: "source path recorded for another prefix", args: w9, row: "10.10.9.0/24", reason: "recorded for another prefix",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				for _, p := range list(b, "bgp_paths") {
					if p["prefix"] == "10.10.9.0/24" {
						p["prefix"] = "10.10.2.0/24"
					}
				}
			}},
		{name: "selection names another generation", args: w9, row: "10.10.9.0/24", reason: "does not hold exactly once",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				for _, s := range list(b, "selections") {
					if s["prefix"] == "10.10.9.0/24" && s["route_id"] != nil {
						s["generation"] = s["generation"].(float64) + 100
					}
				}
			}},
		{name: "installation of another generation", args: w9, row: "10.10.9.0/24", reason: "not an accepted, kernel-acknowledged installation",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				for _, c := range list(b, "claims") {
					if c["type"] == frrbgp.ClaimInstalled && slices.Contains(bgp9(b), c["route_id"].(string)) {
						c["generation"] = c["generation"].(float64) + 100
					}
				}
			}},
		{name: "installation claim missing", args: w9, row: "10.10.9.0/24", reason: "not an accepted, kernel-acknowledged installation",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				setList(b, "claims", slices.DeleteFunc(list(b, "claims"), func(c map[string]any) bool {
					return c["type"] == frrbgp.ClaimInstalled && slices.Contains(bgp9(b), c["route_id"].(string))
				}))
			}},
		{name: "historical installation followed by a delete", args: w9, row: "10.10.9.0/24", reason: "not an accepted, kernel-acknowledged installation",
			edit: injectOperation("10.10.9.0/24", "ROUTE_DELETE", true)},
		{name: "operation in flight", args: w9, row: "10.10.9.0/24", reason: "had not completed",
			edit: injectOperation("10.10.9.0/24", "ROUTE_UPDATE", false)},
		{name: "installation finishing first on the monotonic clock only", args: w9, row: "10.10.9.0/24", reason: "completing before one queued ahead of it",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				// A delete queued just ahead of the installation finishes before
				// it on the wall clock and after it on the monotonic clock.
				ins := installOps(b, bgp9(b))
				last := ins[len(ins)-1]
				d := clone(last)
				d["operation_id"], d["operation"] = "injected/operation/1", "ROUTE_DELETE"
				d["queued_utc_ns"], d["queued_monotonic_ns"] = last["queued_utc_ns"].(float64)-2e3, last["queued_monotonic_ns"].(float64)-2e3
				d["completed_utc_ns"], d["completed_monotonic_ns"] = last["completed_utc_ns"].(float64)-1e3, last["completed_monotonic_ns"].(float64)+1e3
				ops := list(b, "operations")
				i := slices.IndexFunc(ops, func(o map[string]any) bool { return o["operation_id"] == last["operation_id"] })
				setList(b, "operations", slices.Insert(ops, i, d))
			}},
		{name: "delete completing before the installation queued ahead of it", args: w9, row: "10.10.9.0/24", reason: "completing before one queued ahead of it",
			edit: func(t *testing.T, b map[string]any, at uint64) {
				injectOperation("10.10.9.0/24", "ROUTE_DELETE", true)(t, b, at)
				for _, o := range installOps(b, bgp9(b)) {
					o["completed_utc_ns"] = float64(at) - 2e9
					o["completed_monotonic_ns"] = o["queued_monotonic_ns"].(float64) + float64(at) - 2e9 - o["queued_utc_ns"].(float64)
				}
			}},
		{name: "unknown origin label", args: w9, row: "198.51.100.0/24", reason: "outside the producer's mapping",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				for _, r := range list(b, "routes") {
					if r["prefix"] == "198.51.100.0/24" && r["table"].(float64) == 254 {
						r["origin"] = "sharp"
					}
				}
			}},
		{name: "ambiguous peer", args: w2, row: "10.10.2.0/24", reason: "name the same peer",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				for _, r := range list(b, "routes") {
					if r["prefix"] == "10.10.2.0/24" && r["origin"] == "bgp" {
						cs := r["contributors"].([]any)
						r["contributors"] = append(cs, cs[0])
					}
				}
			}},
		{name: "ambiguous path identity", args: w9, row: "10.10.9.0/24", reason: "no recorded submission edge",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				paths := list(b, "bgp_paths")
				for _, p := range paths {
					if p["prefix"] == "10.10.9.0/24" {
						paths = append(paths, clone(p))
						break
					}
				}
				setList(b, "bgp_paths", paths)
			}},
		{name: "missing recursive resolution edge", args: w9, row: "198.51.100.0/24", reason: "no recorded edge resolves it",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				static := routeIDs(b, "198.51.100.0/24", "static")
				setList(b, "claims", slices.DeleteFunc(list(b, "claims"), func(c map[string]any) bool {
					return c["type"] == frrbgp.ClaimResolved && slices.Contains(static, c["route_id"].(string))
				}))
			}},
		{name: "missing resolution record", args: w9, row: "198.51.100.0/24", reason: "resolution its installation used is not recorded",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				static := routeIDs(b, "198.51.100.0/24", "static")
				setList(b, "resolutions", slices.DeleteFunc(list(b, "resolutions"), func(r map[string]any) bool {
					return slices.Contains(static, r["route_id"].(string))
				}))
			}},
		{name: "redundant paths with different next hops", args: w2, row: "10.10.2.0/24", reason: "does not use the next hop the bundle records",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				for _, p := range list(b, "bgp_paths") {
					if p["prefix"] == "10.10.2.0/24" && p["peer_address"] == "10.0.3.3" {
						p["nexthop"] = "10.0.3.3"
					}
				}
			}},
		{name: "installed leg uses another gateway", args: w2, row: "10.10.2.0/24", reason: "do not all name one next hop",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				ids := routeIDs(b, "10.10.2.0/24", "bgp")
				for _, r := range list(b, "resolutions") {
					if slices.Contains(ids, r["route_id"].(string)) {
						r["gateway"] = "10.0.3.3"
					}
				}
			}},
		{name: "gateway outside its recorded resolver", args: w9, row: "198.51.100.0/24", reason: "no recorded edge resolves it through that row",
			edit: func(t *testing.T, b map[string]any, at uint64) {
				var id, gen any
				for _, s := range list(b, "selections") {
					if s["prefix"] == "10.0.1.0/24" && s["route_id"] != nil && uint64(s["utc_ns"].(float64)) <= at {
						id, gen = s["route_id"], s["generation"]
					}
				}
				if id == nil {
					t.Fatal("the bundle selects no 10.0.1.0/24 row")
				}
				static := routeIDs(b, "198.51.100.0/24", "static")
				for _, c := range list(b, "claims") {
					if c["type"] == frrbgp.ClaimResolved && slices.Contains(static, c["route_id"].(string)) {
						c["resolver_id"], c["resolver_generation"] = id, gen
					}
				}
			}},
		{name: "edge to a changed row that does not hold the gateway", args: w9, row: "198.51.100.0/24", reason: "which does not hold that gateway",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				static := routeIDs(b, "198.51.100.0/24", "static")
				for _, r := range list(b, "resolutions") {
					if slices.Contains(static, r["route_id"].(string)) {
						r["gateway"] = "10.0.3.9"
					}
				}
			}},
		{name: "installation claim names a delete", args: w9, row: "10.10.9.0/24", reason: "not an accepted, kernel-acknowledged installation",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				var ops []any
				for _, c := range list(b, "claims") {
					if c["type"] == frrbgp.ClaimInstalled && slices.Contains(bgp9(b), c["route_id"].(string)) {
						ops = append(ops, c["operation_id"])
					}
				}
				for _, o := range list(b, "operations") {
					if slices.Contains(ops, o["operation_id"]) {
						o["operation"] = "ROUTE_DELETE"
					}
				}
			}},
		{name: "kernel ACK error on the installation", args: w9, row: "10.10.9.0/24", reason: "not an accepted, kernel-acknowledged installation",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				for _, o := range installOps(b, bgp9(b)) {
					o["kernel_ack_error"] = 1
				}
			}},
		{name: "installation of a generation zebra did not accept", args: w9, row: "10.10.9.0/24", reason: "not an accepted, kernel-acknowledged installation",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				for _, o := range installOps(b, bgp9(b)) {
					o["accepted_generation"] = false
				}
			}},
		{name: "selected route recorded after the read instant", args: w9, row: "10.10.9.0/24", reason: "recorded after its selection",
			edit: func(t *testing.T, b map[string]any, at uint64) {
				var id, gen any
				for _, s := range list(b, "selections") {
					if s["prefix"] == "10.10.9.0/24" && s["route_id"] != nil && uint64(s["utc_ns"].(float64)) <= at {
						id, gen = s["route_id"], s["generation"]
					}
				}
				for _, r := range list(b, "routes") {
					if r["route_id"] == id && r["generation"] == gen {
						later(at, r)
					}
				}
			}},
		{name: "source path recorded after its route", args: w9, row: "10.10.9.0/24", reason: "recorded after this route generation",
			edit: func(t *testing.T, b map[string]any, at uint64) {
				for _, p := range list(b, "bgp_paths") {
					if p["prefix"] == "10.10.9.0/24" && p["peer_address"] == "10.0.1.2" {
						later(at, p)
					}
				}
			}},
		{name: "resolution recorded after its installation", args: w9, row: "198.51.100.0/24", reason: "resolution its installation used is not recorded",
			edit: func(t *testing.T, b map[string]any, at uint64) {
				static := routeIDs(b, "198.51.100.0/24", "static")
				for _, r := range list(b, "resolutions") {
					if slices.Contains(static, r["route_id"].(string)) {
						later(at, r)
					}
				}
			}},
		{name: "installation operation did not succeed", args: w9, row: "10.10.9.0/24", reason: "not an accepted, kernel-acknowledged installation",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				var ops []any
				for _, c := range list(b, "claims") {
					if c["type"] == frrbgp.ClaimInstalled && slices.Contains(bgp9(b), c["route_id"].(string)) {
						ops = append(ops, c["operation_id"])
					}
				}
				for _, o := range list(b, "operations") {
					if slices.Contains(ops, o["operation_id"]) {
						o["result"] = "FAILURE"
					}
				}
			}},
		{name: "best path among remaining paths", args: w2, row: "10.10.2.0/24", reason: "which one FRR would select", edit: dropR3},
		{name: "surviving path uses another next hop than its source", args: w2r3, row: "10.10.2.0/24", reason: "does not use the next hop the bundle records",
			edit: func(t *testing.T, b map[string]any, at uint64) {
				dropR3(t, b, at)
				for _, p := range list(b, "bgp_paths") {
					if p["prefix"] == "10.10.2.0/24" && p["peer_address"] == "10.0.1.2" {
						p["nexthop"] = "10.0.1.9"
					}
				}
			}},
		{name: "producer refused the capture", args: w9, reason: "the producer refused this capture",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				b["capture"].(map[string]any)["complete"] = false
				b["refusals"] = []any{map[string]any{"reason": "need exactly one closed bgpd epoch and one closed zebra epoch"}}
			}},
		{name: "gap in the histories", args: w9, reason: "records gaps",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				b["capture"].(map[string]any)["gaps"] = []any{map[string]any{"daemon": "zebra"}}
			}},
		{name: "clock step", args: w9, reason: "wall clock moved",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				s := list(b, "selections")
				s[len(s)-1]["monotonic_ns"] = s[len(s)-1]["monotonic_ns"].(float64) - 2e9
			}},
		{name: "no route event", args: w9, reason: "records no route event",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				for _, k := range []string{"selections", "operations", "routes", "bgp_paths", "resolutions"} {
					b[k] = []any{}
				}
			}},
		{name: "local AS mismatch", args: w9, reason: "name local AS 65099",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				for _, p := range list(b, "bgp_paths") {
					p["local_as"] = 65099
				}
			}},
		{name: "less specific selected row", args: w9, row: "10.10.9.0/24", reason: "the selected row 10.0.0.0/8 shares addresses",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				routes, sels := list(b, "routes"), list(b, "selections")
				r := clone(routes[0])
				r["route_id"], r["prefix"], r["origin"], r["contributors"] = "injected/route/1", "10.0.0.0/8", "connected", []any{}
				s := clone(sels[0])
				s["destination_id"], s["prefix"], s["route_id"], s["generation"] = "injected/destination/1", "10.0.0.0/8", "injected/route/1", r["generation"]
				setList(b, "routes", append(routes, r))
				setList(b, "selections", slices.Insert(sels, 1, s))
			}},
		{name: "more specific selected row holds the gateway", args: w9, row: "198.51.100.0/24", reason: "whose rating is unknown",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				routes, sels := list(b, "routes"), list(b, "selections")
				r := clone(routes[0])
				r["route_id"], r["prefix"], r["origin"], r["contributors"] = "injected/route/1", "10.10.9.0/25", "connected", []any{}
				s := clone(sels[0])
				s["destination_id"], s["prefix"], s["route_id"], s["generation"] = "injected/destination/1", "10.10.9.0/25", "injected/route/1", r["generation"]
				setList(b, "routes", append(routes, r))
				setList(b, "selections", slices.Insert(sels, 1, s))
			}},
		{name: "another protocol's route recorded", args: w9, row: "10.10.9.0/24", reason: "recorded a ospf route",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				routes := list(b, "routes")
				r := clone(routes[0])
				r["route_id"], r["prefix"], r["origin"], r["contributors"] = "injected/route/1", "10.10.9.0/24", "ospf", []any{}
				setList(b, "routes", append(routes, r))
			}},
		{name: "no selection for the withdrawn prefix", args: w9, row: "10.10.9.0/24", reason: "recorded no selected route",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				setList(b, "selections", slices.DeleteFunc(list(b, "selections"), func(s map[string]any) bool { return s["prefix"] == "10.10.9.0/24" }))
			}},
		{name: "session loss over a prefix with no selection", args: []string{"--fail-bgp-session", "r1:10.0.1.2"}, row: "10.10.9.0/24", reason: "recorded no selected route",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				setList(b, "selections", slices.DeleteFunc(list(b, "selections"), func(s map[string]any) bool { return s["prefix"] == "10.10.9.0/24" }))
			}},
		{name: "session loss over a connected row that shares a peer prefix", args: []string{"--fail-bgp-session", "r1:10.0.1.2"}, row: "10.10.9.0/24", reason: "more than one selected destination",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				routes, sels := list(b, "routes"), list(b, "selections")
				r := clone(routes[0])
				r["route_id"], r["prefix"], r["origin"], r["contributors"] = "injected/route/1", "10.10.9.0/24", "connected", []any{}
				s := clone(sels[0])
				s["destination_id"], s["prefix"], s["route_id"], s["generation"] = "injected/destination/1", "10.10.9.0/24", "injected/route/1", r["generation"]
				setList(b, "routes", append(routes, r))
				setList(b, "selections", slices.Insert(sels, 1, s))
			}},
		{name: "record outside its history", args: w9, reason: "outside the zebra history",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				for _, s := range list(b, "sources") {
					if s["daemon"] == "zebra" {
						s["start_monotonic_ns"] = s["end_monotonic_ns"]
					}
				}
			}},
		{name: "two destinations select one prefix", args: w9, row: "10.10.9.0/24", reason: "more than one selected destination",
			edit: func(t *testing.T, b map[string]any, _ uint64) {
				sels := list(b, "selections")
				for i, s := range sels {
					if s["prefix"] == "10.10.9.0/24" && s["route_id"] != nil {
						d := clone(s)
						d["destination_id"] = "injected/destination/1"
						setList(b, "selections", slices.Insert(sels, i+1, d))
						return
					}
				}
			}},
		{name: "table read inside the fence", args: w9, reason: "records a route event", at: "fence"},
		{name: "table read outside the histories", args: w9, reason: "does not cover the route table's collection time", at: "2026-12-01T00:00:00Z"},
		// Ratings that stand. The unchanged bundle, through the same decoding,
		// keeps its rating. With only r2's path recorded as the source of
		// 10.10.2.0/24, r3 withdrawing its own path leaves the selection.
		{name: "unchanged", args: w9, row: "198.51.100.0/24", impact: fwdReachabilityLost, summary: fwdReachabilityLost, reason: "by a recorded edge, only through 10.10.9.0/24"},
		{name: "removed path is not a source", args: w2r3, row: "10.10.2.0/24", impact: fwdNone, summary: fwdNone, reason: "the selection stands", edit: dropR3},
	}
	data, err := os.ReadFile(correlatedRuns[0].bundle)
	if err != nil {
		t.Fatal(err)
	}
	stamp, err := os.ReadFile(filepath.Join(correlatedRuns[0].run, "r1-before-show_ip_bgp_json.collected_at"))
	if err != nil {
		t.Fatal(err)
	}
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(stamp)))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var b map[string]any
			if err := json.Unmarshal(data, &b); err != nil {
				t.Fatal(err)
			}
			if c.edit != nil {
				c.edit(t, b, uint64(at.UnixNano()))
			}
			mutated, err := json.Marshal(b)
			if err != nil {
				t.Fatal(err)
			}
			collected := c.at
			if collected == "fence" {
				sel := list(b, "selections")
				collected = time.Unix(0, int64(sel[len(sel)/2]["utc_ns"].(float64))).Add(300 * time.Millisecond).UTC().Format(time.RFC3339Nano)
			}
			got := runCorrelated(t, stageCorrelated(t, correlatedRuns[0].run, "before", mutated, collected), c.args...)
			impact, summary := cmpOr(c.impact, withdrawUnknown), cmpOr(c.summary, withdrawUnknown)
			if got.impact != summary {
				t.Errorf("summary %s, want %s: %s", got.impact, summary, got.reason)
			}
			if c.row == "" {
				if !strings.Contains(got.reason, c.reason) || len(got.fwd.Rows) != 0 {
					t.Errorf("reason %q, rows %v; want %q and no rows", got.reason, got.ratings(), c.reason)
				}
				return
			}
			row := got.row(c.row)
			if row.Impact != impact || !strings.Contains(row.Reason, c.reason) {
				t.Errorf("row %s: %s %q; want %s and %q", c.row, row.Impact, row.Reason, impact, c.reason)
			}
		})
	}
}

// manifestCaptureAt is a manifest entry for r1 collected at stamp.
func manifestCaptureAt(tb testing.TB, stamp string) frrospf.ManifestCapture {
	tb.Helper()
	at, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		tb.Fatal(err)
	}
	return frrospf.ManifestCapture{Source: "r1-fuzz", Node: "r1", VRF: "default", FRRVersion: frrbgp.Version, CollectedAt: at}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// pathPeer returns the peer address of the BGP path a contributor names.
func pathPeer(b map[string]any, c map[string]any) string {
	for _, p := range list(b, "bgp_paths") {
		if p["path_id"] == c["path_id"] && p["revision"] == c["revision"] {
			return p["peer_address"].(string)
		}
	}
	return ""
}

// authenticityWords finds each word that could present a reading as
// authenticated or verified, with the words before it.
var authenticityWords = regexp.MustCompile(`(?i)(\S+\s+\S+\s+)?\b(authenticated|authentic|verified|certified|trusted)\b`)

// TestCorrelatedForwardingIsDeclaredEvidence pins the trust boundary: a
// rating from a bundle names the bundle as declared evidence, says it is not
// authenticated, and never calls itself verified. Without a bundle every
// counterfactual stays unknown, as it was.
func TestCorrelatedForwardingIsDeclaredEvidence(t *testing.T) {
	run := correlatedRuns[0]
	bundle, err := os.ReadFile(run.bundle)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--withdraw-bgp", "r1:10.0.1.2:10.10.9.0/24"},
		{"--fail-bgp-session", "r1:10.0.1.2"},
	} {
		got := runCorrelated(t, stageCorrelated(t, run.run, "before", bundle, ""), args...)
		if got.fwd == nil || got.fwd.Basis != "declared_correlation_bundle" || got.fwd.Bundle.Source != "r1-bundle" {
			t.Fatalf("%v: forwarding %+v", args, got.fwd)
		}
		if !strings.HasPrefix(got.reason, "read from the declared correlation bundle") || !strings.Contains(got.reason, "not authenticated") {
			t.Errorf("%v: reason %q", args, got.reason)
		}
		if !strings.Contains(got.text, "declared evidence, not authenticated") {
			t.Errorf("%v: the text report does not mark the bundle as declared evidence", args)
		}
		if !slices.Contains(got.limitations, frrBGPForwardingLimitations[0]) {
			t.Errorf("%v: limitations %q", args, got.limitations)
		}
		for _, l := range slices.Concat(got.limitations, got.notRead) {
			for _, superseded := range []string{"the forwarding impact of", "other prefixes are not rated:", "kernel routing table, FIB, and installation:", "next hops that resolve through removed prefixes, aggregates"} {
				if strings.Contains(l, superseded) {
					t.Errorf("%v: a line the bundle supersedes remains: %q", args, l)
				}
			}
		}
		for _, m := range authenticityWords.FindAllStringSubmatch(got.text, -1) {
			if !strings.Contains(m[0], "not ") && !strings.Contains(m[0], "cannot ") {
				t.Errorf("%v: %q presents a reading as authenticated", args, m[0])
			}
		}
	}

	// Without a bundle nothing changes: no forwarding key, unknown, and the
	// "always unknown" limitation.
	manifest := stageLabPhase(t, run.run, "before")
	code, stdout, stderr := runNetdoc(t, "--import-frr-bgp", manifest, "--withdraw-bgp", "r1:10.0.1.2:10.10.9.0/24", "--json")
	if code != 0 || strings.Contains(stdout, `"forwarding":`) || !strings.Contains(stdout, `"forwarding_impact": "unknown"`) ||
		!strings.Contains(stdout, "the forwarding impact of a withdrawal is always unknown") {
		t.Errorf("without a bundle: exit %d, stderr %q, stdout %s", code, stderr, stdout)
	}
}

// TestCorrelationBundleIsBoundToItsNode checks the import refuses a bundle it
// cannot place: another schema, another FRR version, a second bundle for one
// node, or a node with no route table to read it against.
func TestCorrelationBundleIsBoundToItsNode(t *testing.T) {
	run := correlatedRuns[0]
	good, err := os.ReadFile(run.bundle)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := os.ReadFile("../../testdata/frr/10.7.0/bgp/correlation-v1-noreplace/proof-bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		bundle []byte
		edit   func(m map[string]any)
		want   string
	}{
		{"version 1 bundle", v1, nil, `schema "netdoc-frr-correlation/v1" is not "netdoc-frr-correlation/v2"`},
		{"repeated key", append([]byte(`{"schema":"x",`), good[1:]...), nil, `duplicate key "schema"`},
		{"another FRR version", good, func(m map[string]any) { last(m)["frr_version"] = "10.6.0" }, `FRR version "10.6.0" is not "10.7.0"`},
		{"another node", good, func(m map[string]any) { last(m)["node"] = "r2" }, `node "r2" has a correlation bundle and no "show ip bgp json" capture`},
		{"two bundles", good, func(m map[string]any) {
			dup := clone(last(m))
			dup["file"], dup["source"] = "r1-bundle-2.json", "r1-bundle-2"
			m["captures"] = append(m["captures"].([]any), dup)
		}, `node "r1" has more than one correlation bundle`},
	} {
		t.Run(c.name, func(t *testing.T) {
			manifest := stageCorrelated(t, run.run, "before", c.bundle, "")
			if c.edit != nil {
				var m map[string]any
				readJSON(t, manifest, &m)
				c.edit(m)
				writeFRRJSON(t, manifest, m)
				if err := os.WriteFile(filepath.Join(filepath.Dir(manifest), "r1-bundle-2.json"), c.bundle, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			code, stdout, stderr := runNetdoc(t, "--import-frr-bgp", manifest)
			if code != 2 || stdout != "" || !strings.Contains(stderr, c.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want 2 and %q", code, stdout, stderr, c.want)
			}
		})
	}
}

func last(m map[string]any) map[string]any {
	c := m["captures"].([]any)
	return c[len(c)-1].(map[string]any)
}

// labBefore returns the noreplace run's bundle, its before-phase route table,
// and their manifest entries, for tests that read the bundle in process.
func labBefore(tb testing.TB) (bundle []byte, table frrbgp.RouteTable, bc, tc frrospf.ManifestCapture) {
	tb.Helper()
	run := correlatedRuns[0]
	bundle, err := os.ReadFile(run.bundle)
	if err != nil {
		tb.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(run.run, "r1-before-show_ip_bgp_json.raw"))
	if err != nil {
		tb.Fatal(err)
	}
	stamp, err := os.ReadFile(filepath.Join(run.run, "r1-before-show_ip_bgp_json.collected_at"))
	if err != nil {
		tb.Fatal(err)
	}
	if table, err = frrbgp.DecodeRouteCapture(raw, "r1"); err != nil {
		tb.Fatal(err)
	}
	return bundle, table, manifestCaptureAt(tb, "2026-12-11T01:23:00Z"), manifestCaptureAt(tb, strings.TrimSpace(string(stamp)))
}

// TestCorrelatedForwardingIsDeterministic reads one bundle many times, with
// every installation claim removed so that each BGP and static row carries a
// problem and several rows compete for the same reasons. Map order varies
// between reads; the reading must not.
func TestCorrelatedForwardingIsDeterministic(t *testing.T) {
	data, table, bc, tc := labBefore(t)
	var b map[string]any
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatal(err)
	}
	setList(b, "claims", slices.DeleteFunc(list(b, "claims"), func(c map[string]any) bool { return c["type"] == frrbgp.ClaimInstalled }))
	data, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := frrbgp.DecodeCorrelation(data)
	if err != nil {
		t.Fatal(err)
	}
	prefix := netip.MustParsePrefix("10.10.9.0/24")
	for _, only := range []*netip.Prefix{nil, &prefix} {
		var first []byte
		for range 50 {
			impact, reason, fwd := correlateForwarding(&bundle, bc, tc, table, netip.MustParseAddr("10.0.1.2"), only)
			got, err := json.Marshal([]any{impact, reason, fwd})
			if err != nil {
				t.Fatal(err)
			}
			if first == nil {
				first = got
				if len(fwd.Rows) < 3 || impact != withdrawUnknown {
					t.Fatalf("the case must rate several rows unknown: %s", got)
				}
			} else if string(got) != string(first) {
				t.Fatalf("readings differ:\n%s\n%s", first, got)
			}
		}
	}
}

// TestCorrelationPlacementDoesNotWrap places a bundle's records within a
// second of the top of uint64's range, so its histories start long after the
// table was collected. Adding the second of margin must not wrap the start
// around to before the table's time.
func TestCorrelationPlacementDoesNotWrap(t *testing.T) {
	top := uint64(math.MaxUint64) - 6e8
	var b frrbgp.Correlation
	b.Capture.Complete = true
	b.Sources = []frrbgp.CorrelationSource{{Daemon: "bgpd", StartMonotonicNS: 1e9, EndMonotonicNS: 15e8}, {Daemon: "zebra", StartMonotonicNS: 1e9, EndMonotonicNS: 15e8}}
	b.Selections = []frrbgp.CorrelationSelection{{UTCNS: top, MonotonicNS: 12e8}}
	b.Paths = []frrbgp.CorrelationPath{{UTCNS: top, MonotonicNS: 12e8}}
	if v, why := readCorrelation(&b, time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC), 0); v != nil || !strings.Contains(why, "does not cover") {
		t.Fatalf("a bundle placed past the end of the clock was read (%v): %q", v != nil, why)
	}
}

// FuzzCorrelateForwarding feeds arbitrary bundles to both counterfactuals
// against the lab's before-phase table. A bundle may be refused or rated
// unknown, and must never crash the reading or rate a row outside the
// vocabulary.
func FuzzCorrelateForwarding(f *testing.F) {
	seed, table, bc, tc := labBefore(f)
	f.Add(seed)
	peer, prefix := netip.MustParseAddr("10.0.1.2"), netip.MustParsePrefix("10.10.9.0/24")
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := frrbgp.DecodeCorrelation(data)
		if err != nil {
			return
		}
		for _, only := range []*netip.Prefix{nil, &prefix} {
			impact, _, fwd := correlateForwarding(&b, bc, tc, table, peer, only)
			if _, ok := fwdSeverity[impact]; !ok {
				t.Fatalf("impact %q", impact)
			}
			for _, r := range fwd.Rows {
				if _, ok := fwdSeverity[r.Impact]; !ok {
					t.Fatalf("row impact %q", r.Impact)
				}
			}
		}
	})
}

// correlatedGoldenCases are the pinned reports of both counterfactuals read
// with a bundle, from the noreplace run: the lab's own withdrawal, from the
// before phase, and its own session loss, from the withdrawn phase.
func correlatedGoldenCases() []withdrawGoldenCase {
	stage := func(phase string) func(t *testing.T) string {
		return func(t *testing.T) string {
			bundle, err := os.ReadFile(correlatedRuns[0].bundle)
			if err != nil {
				t.Fatal(err)
			}
			return stageCorrelated(t, correlatedRuns[0].run, phase, bundle, "")
		}
	}
	return []withdrawGoldenCase{
		{"correlated-withdraw-before", stage("before"), []string{"--withdraw-bgp", "r1:10.0.1.2:10.10.9.0/24"}},
		{"correlated-session-withdrawn", stage("withdrawn"), []string{"--fail-bgp-session", "r1:10.0.1.2"}},
	}
}

// TestCorrelatedReportIsByteStable pins both reports, in text and JSON.
func TestCorrelatedReportIsByteStable(t *testing.T) {
	for _, c := range correlatedGoldenCases() {
		t.Run(c.name, func(t *testing.T) {
			text, js := runWithdrawGolden(t, c)
			dir := filepath.Join(frrBGPWithdrawGoldenDir, c.name)
			assertGolden(t, filepath.Join(dir, "text.txt"), text)
			assertGolden(t, filepath.Join(dir, "json.json"), js)
		})
	}
}
