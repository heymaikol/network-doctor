package app

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestTwoSidedResultWriteFailure(t *testing.T) {
	dir := filepath.Join("testdata", "twosided")
	there := filepath.Join(dir, "there.ndoc")
	for _, outcome := range []string{"no failure", "divergent"} {
		here := there
		if outcome == "divergent" {
			here = filepath.Join(dir, "here.ndoc")
		}
		for _, format := range []string{"text", "json"} {
			for _, sink := range []string{"full", "partial"} {
				t.Run(outcome+"/"+format+"/"+sink, func(t *testing.T) {
					var stdout io.Writer = failWriter{}
					if sink == "partial" {
						stdout = &partialWriter{}
					}
					var stderr bytes.Buffer
					args := []string{"--two-sided", here, there}
					if format == "json" {
						args = append([]string{"--json"}, args...)
					}
					code := run(args, stdout, &stderr)
					if got := stderr.String(); code != 2 || !strings.Contains(got, "cannot write result") || !strings.Contains(got, "disk full") {
						t.Fatalf("exit = %d; stderr = %q; want exit 2 and output error", code, got)
					}
				})
			}
		}
	}
}
