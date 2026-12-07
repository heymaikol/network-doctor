package app

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestRunCompareOutputDelivery(t *testing.T) {
	dir := t.TempDir()
	before := writeSnapshotFile(t, dir, "before", comparableSnapshot())
	changed := comparableSnapshot()
	changed.Checks[1].Status = "FAIL"
	changed.OK = false
	changed.Diagnosis.Verdict = "dns"
	changed.Diagnosis.FailedStage = "dns"
	after := writeSnapshotFile(t, dir, "after", changed)
	for _, format := range []string{"text", "json"} {
		for _, pair := range []struct {
			name    string
			other   string
			success int
		}{{"same", before, 0}, {"different", after, 1}} {
			t.Run(format+"/"+pair.name, func(t *testing.T) {
				args := []string{"--compare"}
				if format == "json" {
					args = append(args, "--json")
				}
				args = append(args, before, pair.other)
				var stdout, stderr bytes.Buffer
				if code := run(args, &stdout, &stderr); code != pair.success || stdout.Len() == 0 || stderr.Len() != 0 {
					t.Fatalf("successful delivery: exit=%d, stdout=%q, stderr=%q", code, &stdout, &stderr)
				}
				for _, failure := range []struct {
					name   string
					writer io.Writer
				}{{"no bytes", failWriter{}}, {"partial report", &partialWriter{}}} {
					t.Run(failure.name, func(t *testing.T) {
						var stderr bytes.Buffer
						if code := run(args, failure.writer, &stderr); code != 2 || !strings.Contains(stderr.String(), "-compare: write report: disk full") {
							t.Errorf("write failed: exit=%d, stderr=%q; want exit 2 and a write diagnostic", code, &stderr)
						}
					})
				}
			})
		}
	}
}
