package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// Orchestration tier for one headless run. Every probe body is replaced with a
// passing constant before the real scheduler runs, so the DAG, scheduler,
// interpretation, report and snapshot paths are real and nothing touches the
// network. The timings are CLI orchestration cost, not what the probes cost,
// and not user-visible latency. The loopback arms in
// loopback_bench_integration_test.go are the real-socket counterpart.

// oneShotProbeBodies gives every probe a passing body, then runs the real
// scheduler over the graph. The duration is fixed because the snapshot validator
// treats a PASS with no duration as a row that never ran, and the native
// wrapper that would set it is unexported.
func oneShotProbeBodies(ctx context.Context, probes []diagnostic.Probe, timeout time.Duration) map[diagnostic.ProbeID]diagnostic.ProbeResult {
	for i := range probes {
		probes[i].Run = func(context.Context, map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
			return diagnostic.ProbeResult{Status: diagnostic.StatusPass, Detail: "controlled observation", Dur: time.Millisecond}
		}
	}
	return diagnostic.RunAll(ctx, probes, timeout)
}

// oneShotSizes are the two graph sizes one bare host:port target can have. The
// DAG is fixed per flag set, so there is no third size. "target-tcp" is the
// closure of one row. "all-local-rows" is every row a run without reference
// egress keeps. For a bare endpoint that is few rows: no HTTP, TLS or DNS rows
// apply, so it does not stand for a typical HTTPS target.
var oneShotSizes = []struct {
	name string
	args []string
}{
	{"target-tcp", []string{"--check", "target_tcp"}},
	{"all-local-rows", nil},
}

// oneShotEndpoint is the target the fake arms name. It is never dialed, since
// every body is replaced.
const oneShotEndpoint = "127.0.0.1:443"

// BenchmarkHeadlessOneShot runs the whole one-shot path through run(): flags,
// target parse, graph build, scheduling, interpretation, report, and then either
// JSON encoding to a discard writer or a snapshot file write.
func BenchmarkHeadlessOneShot(b *testing.B) {
	original := runAll
	b.Cleanup(func() { runAll = original })
	runAll = oneShotProbeBodies
	for _, size := range oneShotSizes {
		for _, output := range []string{"json", "save"} {
			b.Run(fmt.Sprintf("size=%s/output=%s", size.name, output), func(b *testing.B) {
				args := append([]string{"--no-reference-egress"}, size.args...)
				if output == "json" {
					args = append(args, "--json")
				} else {
					args = append(args, "--save", filepath.Join(b.TempDir(), "run.ndoc"))
				}
				args = append(args, oneShotEndpoint)
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					if code := run(args, io.Discard, io.Discard); code != 0 && code != 1 {
						b.Fatalf("run exited %d, want 0 or 1 (the fake bodies pass, so 0 is expected)", code)
					}
				}
			})
		}
	}
}

// BenchmarkHeadlessStages times each stage of one all-local-rows run on its
// own, so the one-shot total can be split. Inputs come from one fake run, and
// the stage under test is the only thing timed. Graph build is timed per
// iteration because the scheduler consumes the graph it was given.
func BenchmarkHeadlessStages(b *testing.B) {
	original := runAll
	b.Cleanup(func() { runAll = original })
	runAll = oneShotProbeBodies
	target, err := diagnostic.ParseTarget(oneShotEndpoint)
	if err != nil {
		b.Fatal(err)
	}
	h := headless{
		target:        target,
		selection:     diagnostic.ProbeSelection{NoReferenceEgress: true},
		publicDNS:     diagnostic.DefaultPublicDNS,
		publicDNSAuto: true,
		timeout:       diagnostic.DefaultProbeTimeout,
	}
	build := func() []diagnostic.Probe {
		return h.selection.BuildProbesFromSources(h.target, h.sources, h.publicDNS, h.publicDNSAuto)
	}
	probes := build()
	results := oneShotProbeBodies(context.Background(), probes, h.timeout)
	order := diagnostic.ProbeOrder(probes)
	d := diagnostic.Interpret(target, order, results)
	rep := buildReportWithDiagnosis(target, probes, results, d)

	b.Run("graph", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			_ = build()
		}
	})
	b.Run("schedule", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			b.StopTimer()
			graph := build()
			b.StartTimer()
			_ = oneShotProbeBodies(context.Background(), graph, h.timeout)
		}
	})
	b.Run("interpret", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			_ = diagnostic.Interpret(target, order, results)
		}
	})
	b.Run("report", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			_ = buildReportWithDiagnosis(target, probes, results, d)
		}
	})
	b.Run("snapshot", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			_ = buildSnapshotArtifactWithDiagnosis(h, probes, results, d)
		}
	})
	b.Run("encode", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			enc := json.NewEncoder(io.Discard)
			enc.SetIndent("", "  ")
			if err := enc.Encode(rep); err != nil {
				b.Fatal(err)
			}
		}
	})
}
