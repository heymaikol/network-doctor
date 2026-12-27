package app

import (
	"context"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/profile"
)

// Orchestration tier for one profile pass. The runAll seam returns fixed
// results, as the profile tests do, so probe bodies, scheduling and sharing are
// not exercised here; diagnostic.BenchmarkProfilePassComponents covers those.
// What this times is plan handling, the per-component graph build, the component
// fan-out, aggregation, and the JSON or text output. Plans are built by the
// same profile package the CLI uses.

// syntheticProfilePlan builds an N-component plan with the same shape a
// built-in profile produces. Each component is one TCP row focused on its own
// endpoint. The plan is synthetic and is not a shipped profile.
func syntheticProfilePlan(tb testing.TB, endpoints []string) profile.Plan {
	tb.Helper()
	runs := make([]profile.Run, len(endpoints))
	for i, raw := range endpoints {
		target, err := diagnostic.ParseTarget(raw)
		if err != nil {
			tb.Fatal(err)
		}
		id := fmt.Sprintf("c%d", i+1)
		runs[i] = profile.Run{
			ID: id, Label: "Component " + id, Target: target,
			Focus: diagnostic.ProbeTargetTCP, Check: []diagnostic.ProbeID{diagnostic.ProbeTargetTCP},
		}
	}
	return profile.Plan{Name: "synthetic", Title: "Synthetic", Description: "Synthetic benchmark plan.", Version: 1, Runs: runs}
}

// builtinProfilePlan returns one built-in profile's plan for a target the
// profile accepts. Each built-in profile takes its own endpoints, so the arm
// counts are the profile's component counts, not a size we chose.
func builtinProfilePlan(b *testing.B, name, target string) profile.Plan {
	b.Helper()
	def, ok := profile.Builtins().Lookup(name)
	if !ok {
		b.Fatalf("no built-in profile %q", name)
	}
	plan, err := def.Plan(target)
	if err != nil {
		b.Fatal(err)
	}
	return plan
}

// BenchmarkProfileOrchestration runs runProfile over the built-in profiles and
// over synthetic plans of 1, 4 and 8 components, once as JSON and once as text.
func BenchmarkProfileOrchestration(b *testing.B) {
	original := runAll
	b.Cleanup(func() { runAll = original })
	runAll = func(_ context.Context, probes []diagnostic.Probe, _ time.Duration) map[diagnostic.ProbeID]diagnostic.ProbeResult {
		return profileSharingResults(probes, diagnostic.StatusPass, "controlled observation")
	}
	type arm struct {
		name string
		plan profile.Plan
	}
	arms := []arm{
		{"builtin=ssh", builtinProfilePlan(b, "ssh", "127.0.0.1")},
		{"builtin=web", builtinProfilePlan(b, "web", "127.0.0.1")},
		{"builtin=github", builtinProfilePlan(b, "github", "")},
	}
	for _, n := range []int{1, 4, 8} {
		endpoints := make([]string, n)
		for i := range endpoints {
			endpoints[i] = fmt.Sprintf("127.0.0.1:%d", 9000+i)
		}
		arms = append(arms, arm{fmt.Sprintf("synthetic=%d", n), syntheticProfilePlan(b, endpoints)})
	}
	for _, a := range arms {
		for _, output := range []string{"json", "text"} {
			b.Run(fmt.Sprintf("%s/components=%d/output=%s", a.name, len(a.plan.Runs), output), func(b *testing.B) {
				base := headless{
					selection:     diagnostic.ProbeSelection{NoReferenceEgress: true},
					publicDNS:     diagnostic.DefaultPublicDNS,
					publicDNSAuto: true,
					timeout:       diagnostic.DefaultProbeTimeout,
					json:          output == "json",
				}
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					if code := runProfile(context.Background(), base, a.plan, io.Discard, io.Discard); code != 0 {
						b.Fatalf("runProfile exited %d; the fake results pass, so 0 is expected", code)
					}
				}
			})
		}
	}
}
