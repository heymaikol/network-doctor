//go:build netns_integration

package simulation

import (
	"context"
	"flag"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
)

var netnsExecutedScenarios sync.Map

func noteNetnsScenarioExecution(name string, reports ...*Report) {
	if netnsScenarioExecuted(name, reports...) {
		netnsExecutedScenarios.Store(name, struct{}{})
	}
}

// netnsScenarioExecuted reports whether a run counts toward library coverage:
// name is a built-in scenario and at least one report holds a test outcome.
func netnsScenarioExecuted(name string, reports ...*Report) bool {
	if !slices.Contains(LibraryNames(), name) {
		return false
	}
	for _, report := range reports {
		if report != nil && len(report.Tests) > 0 {
			return true
		}
	}
	return false
}

func noteNetnsCampaignExecution(name string, result *CampaignResult) {
	for _, outcome := range result.Outcomes {
		noteNetnsScenarioExecution(name, outcome.Report)
	}
}

func missingNetnsScenarioExecutions(library, executed []string) []string {
	seen := make(map[string]bool, len(executed))
	for _, name := range executed {
		seen[name] = true
	}
	var missing []string
	for _, name := range library {
		if !seen[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	return missing
}

func executedNetnsScenarios() []string {
	var names []string
	netnsExecutedScenarios.Range(func(key, _ any) bool {
		names = append(names, key.(string))
		return true
	})
	return names
}

func TestMissingNetnsScenarioExecutions(t *testing.T) {
	executed := LibraryNames()
	library := append(slices.Clone(executed), "future-z", "future-a")
	got := missingNetnsScenarioExecutions(
		library,
		append(executed, executed[0], "not-in-library"),
	)
	want := []string{"future-a", "future-z"}
	if !slices.Equal(got, want) {
		t.Fatalf("missing scenarios = %v, want %v", got, want)
	}
}

// TestNetnsScenarioExecutedNeedsALibraryRunWithOutcomes tests the predicate, not
// the recorder, so no case here can mark a scenario covered in this binary.
func TestNetnsScenarioExecutedNeedsALibraryRunWithOutcomes(t *testing.T) {
	ran := &Report{Tests: []TestOutcome{{Name: "ran"}}}
	for _, tc := range []struct {
		why     string
		name    string
		reports []*Report
		want    bool
	}{
		{"library run with an outcome", "proxy-only-network-broken-dns", []*Report{ran}, true},
		{"one qualifying report among others", "proxy-only-network-http-proxy", []*Report{nil, {}, ran}, true},
		{"never ran", "proxy-only-network-broken-dns", nil, false},
		{"no report", "proxy-only-network-broken-dns", []*Report{nil}, false},
		{"report with no outcomes", "proxy-only-network-http-proxy", []*Report{{}}, false},
		{"not a library scenario", "proxy-only-network-derived", []*Report{ran}, false},
	} {
		if got := netnsScenarioExecuted(tc.name, tc.reports...); got != tc.want {
			t.Errorf("%s: netnsScenarioExecuted(%q) = %v, want %v", tc.why, tc.name, got, tc.want)
		}
	}
}

// TestMain checks execution after the complete suite because library scenarios
// are spread across scenario, campaign, and hunt tests. Filtered runs skip
// this check by default; the broad CI lane requires coverage even with its
// fixed-seed test filtered out.
func TestMain(m *testing.M) {
	// A test that re-executes this binary as its own director makes the
	// backend spawn node holders from it too, the way netdoc-sim does.
	if len(os.Args) == 3 && os.Args[1] == NodeCommand {
		if err := RunNode(context.Background(), os.Args[2], os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "node:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// The same binary is the forwarding helper the director runs in a router.
	if len(os.Args) >= 3 && os.Args[1] == ForwardCommand {
		if err := RunForward(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "forward:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	exit := func(code int) {
		if err := os.RemoveAll(netnsBinaryDir); err != nil {
			fmt.Fprintln(os.Stderr, "netns test binaries:", err)
			if code == 0 {
				code = 1
			}
		}
		os.Exit(code)
	}
	// Apply coverage to this run, not to test helpers it re-executes.
	const coverageEnv = "NETDOC_SIM_REQUIRE_LIBRARY_COVERAGE"
	requireCoverage := os.Getenv(coverageEnv) == "1"
	if requireCoverage {
		if err := os.Unsetenv(coverageEnv); err != nil {
			fmt.Fprintln(os.Stderr, "netns integration cannot scope library coverage:", err)
			exit(1)
		}
	}
	code := m.Run()
	if code != 0 || (!requireCoverage && (testFlagSet("run") || testFlagSet("skip"))) {
		exit(code)
		return
	}
	if caps := DefaultBackend(false, nil).Capabilities(context.Background()); !caps.Supported {
		if requireCoverage {
			fmt.Fprintf(os.Stderr, "netns integration cannot verify library coverage: %s\n", caps.Reason)
			code = 1
		}
		exit(code)
		return
	}
	if missing := missingNetnsScenarioExecutions(LibraryNames(), executedNetnsScenarios()); len(missing) > 0 {
		fmt.Fprintf(os.Stderr, "netns integration did not execute library scenarios: %s\n", strings.Join(missing, ", "))
		code = 1
	}
	exit(code)
}

func testFlagSet(name string) bool {
	f := flag.Lookup("test." + name)
	return f != nil && f.Value.String() != ""
}
