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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/profile"
)

// loopbackEndpoints opens n accept-and-close listeners on 127.0.0.1 and returns
// their addresses. The listeners close with the benchmark.
func loopbackEndpoints(b testing.TB, n int, accepted ...[]atomic.Int64) []string {
	b.Helper()
	endpoints := make([]string, n)
	for i := range endpoints {
		address := "127.0.0.1:0"
		if len(accepted) != 0 {
			address = fmt.Sprintf("127.0.0.1:%d", 38180+i)
		}
		ln, err := net.Listen("tcp", address)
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
				if len(accepted) != 0 {
					accepted[0][i].Add(1)
				}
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

// TestHealthyProfileEligibility records one untimed numeric localhost pass.
func TestHealthyProfileEligibility(t *testing.T) {
	witness := os.Getenv("NETDOC_HEALTHY_WITNESS")
	if witness == "" {
		t.Fatal("NETDOC_HEALTHY_WITNESS must name the artifact file")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("eligibility rejected before execution: interface enumeration: %v", err)
	}
	hasLoopback := false
	for _, device := range interfaces {
		if device.Flags&net.FlagLoopback != 0 && device.Flags&net.FlagUp != 0 {
			hasLoopback = true
		}
	}
	if !hasLoopback {
		t.Fatal("eligibility rejected before execution: no active loopback")
	}
	const n = 8
	accepted := make([]atomic.Int64, n)
	plan := syntheticProfilePlan(t, loopbackEndpoints(t, n, accepted))
	base := headless{
		selection:     diagnostic.ProbeSelection{NoReferenceEgress: true},
		publicDNS:     diagnostic.DefaultPublicDNS,
		publicDNSAuto: true,
		timeout:       diagnostic.DefaultProbeTimeout,
		json:          true,
	}
	var out, errOut bytes.Buffer
	// Wrap post-sharing Run callbacks. Counts are scheduler-facing invocations,
	// not counts of the underlying shared observations or kernel operations.
	originalBuild := buildProfileProbes
	t.Cleanup(func() { buildProfileProbes = originalBuild })
	var countsByPort [n][3]atomic.Int64 // iface, numeric DNS, target TCP
	var buildsByPort [n]atomic.Int64
	var unexpected atomic.Int64
	buildProfileProbes = func(pass *diagnostic.ProfilePass, target *diagnostic.Target, selection diagnostic.ProbeSelection, publicDNS string, auto bool) []diagnostic.Probe {
		probes := originalBuild(pass, target, selection, publicDNS, auto)
		if target == nil || target.Host != "127.0.0.1" || target.Port < 38180 || target.Port >= 38180+n {
			unexpected.Add(1)
			return probes
		}
		port := target.Port - 38180
		buildsByPort[port].Add(1)
		for index := range probes {
			var column int
			switch probes[index].ID {
			case diagnostic.ProbeIface:
				column = 0
			case diagnostic.ProbeDNS:
				column = 1
			case diagnostic.ProbeTargetTCP:
				column = 2
			default:
				unexpected.Add(1)
				continue
			}
			originalRun := probes[index].Run
			probes[index].Run = func(ctx context.Context, deps map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
				countsByPort[port][column].Add(1)
				return originalRun(ctx, deps)
			}
		}
		return probes
	}
	var memBefore, memAfter runtime.MemStats
	runtime.ReadMemStats(&memBefore)
	started := time.Now()
	code := runProfile(context.Background(), base, plan, &out, &errOut)
	elapsed := time.Since(started).Nanoseconds()
	runtime.ReadMemStats(&memAfter)
	if memAfter.TotalAlloc <= memBefore.TotalAlloc || memAfter.Mallocs <= memBefore.Mallocs {
		t.Fatal("invalid sample: allocation counters did not increase")
	}
	deadline := time.Now().Add(time.Second)
	counts := make([]int64, n)
	for i := range accepted {
		for accepted[i].Load() < 1 && time.Now().Before(deadline) && code == 0 {
			time.Sleep(time.Millisecond)
		}
		counts[i] = accepted[i].Load()
	}
	if err := os.WriteFile(witness+".stdout.json", out.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(witness+".stderr.txt", errOut.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("preflight=PASS active_loopback=true exit=%d accepted_per_listener=%v fixed_ports=38180..38187", code, counts)
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("eligibility rejected: exit=%d stderr=%q", code, errOut.String())
	}
	if err := validateNumericLoopbackResult(out.Bytes(), plan); err != nil {
		t.Fatal(err)
	}
	for i, count := range counts {
		if count != 1 {
			t.Fatalf("eligibility rejected: listener %d accepted %d connections; want 1", i, count)
		}
	}
	if unexpected.Load() != 0 {
		t.Fatal("invalid sample: unexpected target or probe")
	}
	builds := make([]int64, n)
	countsByComponent := make([][3]int64, n)
	for i := range countsByPort {
		builds[i] = buildsByPort[i].Load()
		for j := range countsByPort[i] {
			countsByComponent[i][j] = countsByPort[i][j].Load()
		}
		if builds[i] != 1 || countsByComponent[i] != [3]int64{1, 1, 1} {
			t.Fatalf("invalid sample: port %d builds=%d scheduler invocations=%v", 38180+i, builds[i], countsByComponent[i])
		}
	}
	ledger, err := json.Marshal(map[string]any{
		"elapsed_ns": elapsed, "preflight_interfaces": true, "exit": code,
		"allocated_bytes": memAfter.TotalAlloc - memBefore.TotalAlloc,
		"malloc_calls":    memAfter.Mallocs - memBefore.Mallocs,
		"fixed_ports":     []int{38180, 38181, 38182, 38183, 38184, 38185, 38186, 38187},
		"components":      builds, "accepted": counts, "scheduler_callbacks": countsByComponent,
	})
	if err != nil || elapsed <= 0 {
		t.Fatalf("could not record sample: elapsed=%d error=%v", elapsed, err)
	}
	if err := os.WriteFile(witness+".ledger.json", ledger, 0600); err != nil {
		t.Fatal(err)
	}
}

// validateNumericLoopbackResult classifies the exact three JSON rows for the
// numeric loopback fixture. DNS N/A is structural, not a DNS lookup or a pass.
func validateNumericLoopbackResult(raw []byte, plan profile.Plan) error {
	var result profile.Result
	if err := json.Unmarshal(raw, &result); err != nil || !result.OK || len(result.Components) != len(plan.Runs) {
		return fmt.Errorf("invalid healthy sample: error=%v ok=%v components=%d want=%d", err, result.OK, len(result.Components), len(plan.Runs))
	}
	if result.Schema != profile.ReportSchema || result.Profile != plan.Name ||
		result.ProfileVersion != plan.Version || result.Aggregate.Status != profile.StatusPass {
		return fmt.Errorf("invalid healthy sample: unexpected schema, profile, version, or aggregate status")
	}
	for i, component := range result.Components {
		run := plan.Runs[i]
		if run.Target == nil || run.Target.Host != "127.0.0.1" {
			return fmt.Errorf("invalid healthy sample: non-numeric-loopback plan at %d", i)
		}
		top, nested := component.Target, component.Report.Target
		if top == nil || nested == nil || *top != *nested ||
			top.Host != run.Target.Host || top.Port != run.Target.Port ||
			top.Protocol != run.Target.Proto.String() || top.Zone != "" {
			return fmt.Errorf("invalid healthy sample: target does not match component %d", i)
		}
		if component.ID != run.ID || component.Focus != "target_tcp" ||
			component.Status != profile.StatusPass || component.Fallback != "" || !component.Report.OK {
			return fmt.Errorf("invalid healthy sample: unexpected or unhealthy component at %d", i)
		}
		expected := map[string]bool{"iface": true, "dns": true, "target_tcp": true}
		for _, check := range component.Report.Checks {
			if !expected[check.ID] {
				return fmt.Errorf("invalid healthy sample: unexpected or duplicate check %q", check.ID)
			}
			delete(expected, check.ID)
			if check.ID == "dns" {
				if check.Status != diagnostic.StatusNA.String() ||
					check.Detail != "literal IP 127.0.0.1, no DNS needed" || check.Ms < 0 {
					return fmt.Errorf("invalid healthy sample: unexpected DNS result %q (%q)", check.Status, check.Detail)
				}
				continue
			}
			if check.Status != diagnostic.StatusPass.String() || check.Ms < 1 {
				return fmt.Errorf("invalid healthy sample: unexecuted or failing check %q (%s)", check.ID, check.Status)
			}
		}
		if len(expected) != 0 {
			return fmt.Errorf("invalid healthy sample: missing checks: %v", expected)
		}
	}
	return nil
}

func TestValidateNumericLoopbackResult(t *testing.T) {
	plan := syntheticProfilePlan(t, []string{"127.0.0.1:9000"})
	base := `{"schema":"netdoc.profile-report.v1","profile":"synthetic","profile_version":1,"aggregate":{"status":"PASS"},"ok":true,"components":[{"id":"c1","focus":"target_tcp","status":"PASS","target":{"host":"127.0.0.1","port":9000,"protocol":"none"},"report":{"target":{"host":"127.0.0.1","port":9000,"protocol":"none"},"ok":true,"checks":[
	  {"id":"iface","status":"PASS","ms":1},
	  {"id":"dns","status":"N/A","ms":0,"detail":"literal IP 127.0.0.1, no DNS needed"},
	  {"id":"target_tcp","status":"PASS","ms":1}
	]}}]}`
	if err := validateNumericLoopbackResult([]byte(base), plan); err != nil {
		t.Fatal(err)
	}
	cases := map[string][2]string{
		"dns skipped":             {`"status":"N/A"`, `"status":"SKIP"`},
		"dns failed":              {`"status":"N/A"`, `"status":"FAIL"`},
		"dns unanticipated pass":  {`"status":"N/A"`, `"status":"PASS"`},
		"wrong structural reason": {"no DNS needed", "resolver unavailable"},
		"wrong numeric address":   {"literal IP 127.0.0.1", "literal IP 127.0.0.2"},
		"non-DNS N/A":             {`"id":"iface","status":"PASS"`, `"id":"iface","status":"N/A"`},
		"incomplete TCP":          {`"id":"target_tcp","status":"PASS","ms":1`, `"id":"target_tcp","status":"PASS","ms":0`},
		"duplicate":               {`"id":"target_tcp"`, `"id":"iface"`},
		"missing DNS":             {`{"id":"dns","status":"N/A","ms":0,"detail":"literal IP 127.0.0.1, no DNS needed"},`, ""},
	}
	cases["wrong schema"] = [2]string{"netdoc.profile-report.v1", "wrong"}
	cases["wrong profile"] = [2]string{`"profile":"synthetic"`, `"profile":"wrong"`}
	cases["wrong version"] = [2]string{`"profile_version":1`, `"profile_version":2`}
	cases["aggregate WARN"] = [2]string{`"aggregate":{"status":"PASS"}`, `"aggregate":{"status":"WARN"}`}
	cases["component WARN"] = [2]string{`"focus":"target_tcp","status":"PASS"`, `"focus":"target_tcp","status":"WARN"`}
	cases["wrong focus"] = [2]string{`"focus":"target_tcp"`, `"focus":"dns"`}
	cases["wrong component target"] = [2]string{`"target":{"host":"127.0.0.1","port":9000`, `"target":{"host":"127.0.0.1","port":9001`}
	cases["wrong nested target"] = [2]string{`"report":{"target":{"host":"127.0.0.1","port":9000`, `"report":{"target":{"host":"127.0.0.2","port":9000`}

	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			raw := bytes.Replace([]byte(base), []byte(change[0]), []byte(change[1]), 1)
			if string(raw) == base || validateNumericLoopbackResult(raw, plan) == nil {
				t.Fatal("invalid report not rejected")
			}
		})
	}
}
