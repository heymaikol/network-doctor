package app

import (
	"bytes"
	"strings"
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

func TestLiveTwoSidedReportsUndeliveredResult(t *testing.T) {
	for _, local := range []string{snapshot.StatusPass, snapshot.StatusFail} {
		for _, format := range []string{"text", "json"} {
			t.Run(local+"/"+format, func(t *testing.T) {
				localCalls, remoteReq := stubLiveTwoSided(t, local, snapshot.StatusPass)
				args := []string{"--two-sided", "--via", "vantage.example.test", "--check", "target_tcp", "endpoint.example.test"}
				if format == "json" {
					args = append([]string{"--json"}, args...)
				}
				var stderr bytes.Buffer
				code := run(args, failWriter{}, &stderr)
				if *localCalls != 1 || remoteReq.Target != "endpoint.example.test" {
					t.Fatalf("want one local acquisition and one request for target, got %d and %+v", *localCalls, *remoteReq)
				}
				if code != 2 || !strings.Contains(stderr.String(), "cannot write result: disk full") {
					t.Fatalf("exit = %d, stderr = %q; want delivery error", code, stderr.String())
				}
			})
		}
	}
}
