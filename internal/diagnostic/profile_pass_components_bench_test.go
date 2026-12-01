package diagnostic

import (
	"fmt"
	"sync"
	"testing"
)

// BenchmarkProfilePassComponents runs one profile pass at 1, 4 and 8 components,
// shared and independent, through the fixture BenchmarkProfilePassGitHub uses.
// Every probe body is replaced before sharing, so the timing is graph build,
// component schedulers and shared-observation handoff, with no I/O. Each
// component is a synthetic loopback HTTPS endpoint that is never dialed, so
// these sizes say nothing about any shipped profile.
func BenchmarkProfilePassComponents(b *testing.B) {
	for _, components := range []int{1, 4, 8} {
		targets := make([]string, components)
		for i := range targets {
			targets[i] = fmt.Sprintf("https://127.0.0.%d:443", i+1)
		}
		for _, shared := range []bool{false, true} {
			b.Run(fmt.Sprintf("components=%d/shared=%t", components, shared), func(b *testing.B) {
				b.ReportAllocs()
				var counts sync.Map
				var nodes int
				for range b.N {
					graphs := profileProbeFixture(b, targets, shared, &counts, nil)
					for _, probes := range graphs {
						nodes += len(probes)
					}
					runProfileFixture(graphs)
				}
				b.ReportMetric(float64(fixtureExecutionCount(&counts))/float64(b.N), "executions/pass")
				b.ReportMetric(float64(nodes)/float64(b.N), "nodes/pass")
			})
		}
	}
}
