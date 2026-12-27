package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReportModesDistinguishWriteFailureFromTheDiagnosticVerdict(t *testing.T) {
	for _, tc := range []struct {
		name        string
		args        []string
		scope       string
		stub        func(*testing.T)
		verdictExit int
	}{
		{"via healthy text", []string{"--via", "server", "example.com"}, "-via", func(t *testing.T) { stubRemote(t, remoteAnswer(true), nil) }, 0},
		{"via unhealthy text", []string{"--via", "server", "example.com"}, "-via", func(t *testing.T) { stubRemote(t, remoteAnswer(false), nil) }, 1},
		{"via healthy JSON", []string{"--via", "server", "--json", "example.com"}, "-via", func(t *testing.T) { stubRemote(t, remoteAnswer(true), nil) }, 0},
		{"via unhealthy JSON", []string{"--via", "server", "--json", "example.com"}, "-via", func(t *testing.T) { stubRemote(t, remoteAnswer(false), nil) }, 1},
		{"profile text", []string{"--profile", "github", "--no-history"}, "-profile", stubPassingRun, 0},
		{"profile JSON", []string{"--profile", "github", "--json", "--no-history"}, "-profile", stubPassingRun, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.stub(t)
			var good, stderr bytes.Buffer
			if got := run(tc.args, &good, &stderr); got != tc.verdictExit || good.Len() == 0 {
				t.Fatalf("working sink: exit %d, expected %d and nonempty report; stderr %q", got, tc.verdictExit, stderr.String())
			}
			for _, sink := range []struct {
				name    string
				partial bool
			}{{"refused", false}, {"partial", true}} {
				t.Run(sink.name, func(t *testing.T) {
					stderr.Reset()
					if sink.partial {
						var out partialWriter
						if got := run(tc.args, &out, &stderr); got != 2 || out.buf.Len() != 16 {
							t.Fatalf("partial sink: exit %d and %d bytes, expected 2 and 16; stderr %q", got, out.buf.Len(), stderr.String())
						}
					} else if got := run(tc.args, failWriter{}, &stderr); got != 2 {
						t.Fatalf("rejected output: exit %d, expected 2; stderr %q", got, stderr.String())
					}
					if want := "netdoc: " + tc.scope + ": cannot write result: disk full"; !strings.Contains(stderr.String(), want) {
						t.Fatalf("stderr %q, expected %q", stderr.String(), want)
					}
				})
			}
		})
	}
}

func TestReportDeliveryPreservesArtifactOnlyAndDoesNotSaveFailedJSON(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		stub func(*testing.T)
	}{
		{"via", []string{"--via", "server", "example.com"}, func(t *testing.T) { stubRemote(t, remoteAnswer(true), nil) }},
		{"profile", []string{"--profile", "ssh", "example.com"}, stubPassingRun},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.stub(t)
			var stderr bytes.Buffer
			path := filepath.Join(t.TempDir(), "artifact.ndoc")
			args := append([]string{"--save", path}, tc.args...)
			if got := run(append([]string{"--json"}, args...), failWriter{}, &stderr); got != 2 {
				t.Fatalf("failed JSON plus save: exit %d, expected 2; stderr %q", got, stderr.String())
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("failed JSON must not create the artifact: %v", err)
			}
			stderr.Reset()
			if got := run(args, failWriter{}, &stderr); got != 0 {
				t.Fatalf("artifact-only exit %d, expected 0; stderr %q", got, stderr.String())
			}
			if info, err := os.Stat(path); err != nil || info.Size() == 0 {
				t.Fatalf("artifact-only mode did not write its artifact: %v", err)
			}
		})
	}
}

func TestProfileWatchWriteFailureDoesNotScheduleAnotherPass(t *testing.T) {
	stubPassingRun(t)
	stubWatchInterval(t, func(time.Duration) <-chan time.Time {
		t.Fatal("profile Watch armed another pass after output failed")
		return nil
	})
	var stderr bytes.Buffer
	if got := run([]string{"--profile", "github", "--json", "--watch", "--no-history"}, failWriter{}, &stderr); got != 2 ||
		!strings.Contains(stderr.String(), "netdoc: -profile: cannot write result: disk full") {
		t.Fatalf("profile Watch exit %d; stderr %q", got, stderr.String())
	}
}
