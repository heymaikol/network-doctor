package app

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/report"
	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

func TestIssue530HeadlessReportAndSupportPreserveGating(t *testing.T) {
	saved := buildHeadlessProbes
	t.Cleanup(func() { buildHeadlessProbes = saved })
	for _, c := range []struct{ cause, id, confidence, remedy string }{
		{"interface_inventory_unavailable", "interface_state_unknown", "insufficient_evidence", "verify_interface_state"},
		{"interface_addresses_unavailable", "interface_state_unknown", "insufficient_evidence", "verify_interface_state"},
		{"interface_source_unassigned", "interface_source_unassigned", "high", "check_interface_source"},
		{"interface_bound_link_down", "no_usable_interface", "high", "bring_up_link"},
	} {
		t.Run(c.cause, func(t *testing.T) {
			buildHeadlessProbes = func(headless) []diagnostic.Probe {
				return []diagnostic.Probe{
					{ID: diagnostic.ProbeIface, Name: "Interface", Run: func(context.Context, map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
						return diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: c.cause, Detail: "fixture only", Dur: time.Millisecond}
					}},
					{ID: diagnostic.ProbeDNS, Name: "DNS", Deps: []diagnostic.ProbeID{diagnostic.ProbeIface}, Run: func(context.Context, map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
						t.Error("DNS ran behind a failed interface prerequisite")
						return diagnostic.ProbeResult{Status: diagnostic.StatusPass}
					}},
				}
			}
			var stdout, stderr bytes.Buffer
			dir := t.TempDir()
			root := openRoot(t, dir)
			const name = "support.ndoc"
			path := filepath.Join(dir, name)
			h := headless{json: true, timeout: time.Second, save: path, support: true}
			if rc := runHeadless(context.Background(), h, &stdout, &stderr); rc != 1 {
				t.Fatalf("exit=%d, stderr=%s", rc, stderr.String())
			}
			if err := validateJSON(compileReportSchema(t), stdout.Bytes()); err != nil {
				t.Fatal(err)
			}
			var rep report.Report
			if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
				t.Fatal(err)
			}
			if rep.OK || rep.Verdict != "network" || rep.FailedStage != "iface" || len(rep.Checks) != 2 || rep.Checks[0].Cause != c.cause || rep.Checks[0].Status != "FAIL" || rep.Checks[1].Status != "SKIP" {
				t.Fatalf("bad failure report: %+v", rep)
			}
			if len(rep.Findings) != 1 {
				t.Fatalf("findings=%+v", rep.Findings)
			}
			f := rep.Findings[0]
			if f.ID != c.id || f.Confidence != c.confidence || f.Remediation == nil || f.Remediation.ID != c.remedy {
				t.Fatalf("finding=%+v", f)
			}
			data, err := root.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			s, err := snapshot.Decode(data)
			if err != nil {
				t.Fatal(err)
			}
			if s.OK || s.Redaction == nil || len(s.Checks) != 2 || s.Checks[0].Cause != c.cause || !s.Checks[0].Ran || s.Checks[1].Ran || s.Checks[1].Status != "SKIP" {
				t.Fatalf("bad saved support evidence: %+v", s)
			}
			d, err := diagnostic.ReplaySnapshot(s)
			if err != nil || len(d.Findings) != 1 || string(d.Findings[0].ID) != c.id || string(d.Findings[0].Confidence) != c.confidence {
				t.Fatalf("bad replay: %+v, %v", d, err)
			}
		})
	}
}
