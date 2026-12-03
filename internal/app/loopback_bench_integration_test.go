//go:build integration

package app

// Real-socket arms for the one-shot and profile benchmarks. Every endpoint is a
// listener this package opens on 127.0.0.1 that accepts and closes at once, so
// target_tcp passes against a socket the process owns. Nothing leaves the host:
// reference egress is removed by --no-reference-egress, and profiles use only
// the synthetic loopback plans. The built-in profiles name public hosts, so they
// are not benchmarked here. Run with:
// go test -tags integration -run '^$' -bench 'Loopback' ./internal/app

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// loopbackEndpoints opens n accept-and-close listeners on 127.0.0.1 and returns
// their addresses. The listeners close with the benchmark.
func loopbackEndpoints(b *testing.B, n int) []string {
	b.Helper()
	endpoints := make([]string, n)
	for i := range endpoints {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		endpoints[i] = ln.Addr().String()
	}
	return endpoints
}

// BenchmarkHeadlessOneShotLoopback runs the one-shot path through run() with
// real probes against a loopback endpoint, at the two sizes the fake tier uses.
func BenchmarkHeadlessOneShotLoopback(b *testing.B) {
	endpoint := loopbackEndpoints(b, 1)[0]
	for _, size := range oneShotSizes {
		b.Run("size="+size.name, func(b *testing.B) {
			args := append([]string{"--json", "--no-reference-egress"}, size.args...)
			args = append(args, endpoint)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if code := run(args, io.Discard, io.Discard); code == 2 {
					b.Fatalf("run exited 2: the argument or environment was rejected")
				}
			}
		})
	}
}

// BenchmarkProfileOrchestrationLoopback runs a profile pass with real probes
// against N loopback endpoints, so components overlap over real sockets.
func BenchmarkProfileOrchestrationLoopback(b *testing.B) {
	for _, n := range []int{1, 4, 8} {
		b.Run(fmt.Sprintf("components=%d", n), func(b *testing.B) {
			plan := syntheticProfilePlan(b, loopbackEndpoints(b, n))
			base := headless{
				selection:     diagnostic.ProbeSelection{NoReferenceEgress: true},
				publicDNS:     diagnostic.DefaultPublicDNS,
				publicDNSAuto: true,
				timeout:       diagnostic.DefaultProbeTimeout,
				json:          true,
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if code := runProfile(context.Background(), base, plan, io.Discard, io.Discard); code == 2 {
					b.Fatalf("runProfile exited 2: the pass was refused")
				}
			}
		})
	}
}
