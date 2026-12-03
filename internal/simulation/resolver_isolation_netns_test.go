//go:build netns_integration && linux

package simulation

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// A simulated node is a machine, so its names may be answered only by the
// resolver its resolv.conf names. Network namespaces do not scope path-based
// Unix sockets, so a glibc NSS module that talks to a host daemon, such as
// systemd-resolved's socket under /run, reaches that daemon from inside the
// node unless the node's own name service rules it out.

// simulatorDirectorFlag marks the copy of this test binary that
// inSimulatorDirector launches as a director, so it runs the test body rather
// than launching another director.
var simulatorDirectorFlag = flag.Bool("simulator-director", false, "internal: run this test body inside a simulator director")

func TestNodeNameLookupsUseOnlyTheSimulatedResolver(t *testing.T) {
	t.Parallel()
	inSimulatorDirector(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ne := prepareLibraryNetwork(ctx, t, "healthy")

		// The default getent path is glibc NSS, the same one curl, ping and nc use.
		res := ne.Exec(ctx, "client", []string{"getent", "ahostsv4", "example.test"}, nil)
		if res.Err != nil || res.ExitCode != 0 {
			t.Fatalf("getent example.test in client: exit %d, err %v, stderr %q", res.ExitCode, res.Err, res.Stderr)
		}
		if !strings.Contains(string(res.Stdout), "10.77.0.20") {
			t.Fatalf("getent example.test answered %q, want the simulated zone's 10.77.0.20", res.Stdout)
		}
	})
}

func TestNodeNameServiceOffersOnlyFilesAndDNS(t *testing.T) {
	t.Parallel()
	inSimulatorDirector(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		hostBefore := readHostNSSwitch(t)
		ne := prepareLibraryNetwork(ctx, t, "healthy")

		res := ne.Exec(ctx, "client", []string{"cat", "/etc/nsswitch.conf"}, nil)
		if res.Err != nil || res.ExitCode != 0 {
			t.Fatalf("read nsswitch.conf in client: exit %d, err %v", res.ExitCode, res.Err)
		}
		sources := hostsSources(string(res.Stdout))
		if len(sources) == 0 {
			t.Fatalf("node nsswitch.conf has no hosts database:\n%s", res.Stdout)
		}
		for _, source := range sources {
			if source != "files" && source != "dns" {
				t.Errorf("node hosts database includes %q; a node's names may come only from files and dns, sources %v", source, sources)
			}
		}
		if hostAfter := readHostNSSwitch(t); hostAfter != hostBefore {
			t.Error("the host's nsswitch.conf changed while the simulation ran")
		}
	})
}

// The files source answers from the node's /etc/hosts before DNS runs, so a
// host entry would win inside the node. The node sees only its own table.
func TestNodeStaticNamesAreLoopbackOnly(t *testing.T) {
	t.Parallel()
	inSimulatorDirector(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ne := prepareLibraryNetwork(ctx, t, "healthy")

		res := ne.Exec(ctx, "client", []string{"cat", "/etc/hosts"}, nil)
		if res.Err != nil || res.ExitCode != 0 {
			t.Fatalf("read hosts in client: exit %d, err %v", res.ExitCode, res.Err)
		}
		if string(res.Stdout) != nodeHosts {
			t.Errorf("node /etc/hosts = %q, want only the node's loopback table %q", res.Stdout, nodeHosts)
		}
		// localhost is the one static name every node needs, and it must still
		// resolve to the node's own loopback.
		res = ne.Exec(ctx, "client", []string{"getent", "ahostsv4", "localhost"}, nil)
		if res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "127.0.0.1") {
			t.Errorf("getent localhost: exit %d, answered %q", res.ExitCode, res.Stdout)
		}
	})
}

// The simulated resolver drops every query in broken-dns. A name it serves must
// stay unanswered inside the node: a host resolver that knows the name would
// otherwise hide the injected outage.
func TestNodeResolverOutageIsNotAnsweredByTheHost(t *testing.T) {
	t.Parallel()
	inSimulatorDirector(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		s, err := LibraryScenario("broken-dns")
		if err != nil {
			t.Fatal(err)
		}
		ne := prepareScenarioNetwork(ctx, t, s)
		if _, err := ne.ApplyFaults(ctx, s.Faults); err != nil {
			t.Fatal(err)
		}

		// connectivitycheck.gstatic.com is served by the simulated internet node,
		// and it is a real public name the host's own resolver can answer.
		res := ne.Exec(ctx, "client", []string{"getent", "ahostsv4", "connectivitycheck.gstatic.com"}, nil)
		if res.ExitCode == 0 {
			t.Fatalf("name answered inside the outage: %q", res.Stdout)
		}
	})
}

// LOCALDOMAIN is read by glibc as a search suffix. The node's resolv.conf has
// none, so a short name the node asks for must not gain the launcher's suffix.
// Not parallel: t.Setenv must run before the director inherits the variable.
func TestNodeIgnoresLauncherSearchDomain(t *testing.T) {
	t.Setenv("LOCALDOMAIN", "test")
	inSimulatorDirector(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ne := prepareLibraryNetwork(ctx, t, "healthy")

		// example.test exists, so only the launcher's suffix could answer example.
		res := ne.Exec(ctx, "client", []string{"getent", "ahostsv4", "example"}, nil)
		if res.ExitCode != 2 {
			t.Fatalf("short name example in client: exit %d, answered %q; want the name absent (exit 2) because the node has no search domain", res.ExitCode, res.Stdout)
		}
	})
}

// A holder runs the node's own services and Exec runs its commands, so both must
// carry the resolver-setting filter. Not parallel: t.Setenv must run before the
// director inherits the variables.
func TestNodeHolderAndCommandsDropResolverSettings(t *testing.T) {
	for _, name := range resolverEnvNames {
		t.Setenv(name, "launcher-value")
	}
	inSimulatorDirector(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ne := prepareLibraryNetwork(ctx, t, "healthy")

		for _, node := range []string{"client", "server"} {
			raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", ne.byName[node].pid))
			if err != nil {
				t.Fatal(err)
			}
			for _, kv := range strings.Split(string(raw), "\x00") {
				if name, _, _ := strings.Cut(kv, "="); isResolverEnvName(name) {
					t.Errorf("holder of %s carries %s", node, name)
				}
			}
		}
		res := ne.Exec(ctx, "client", []string{"env"}, nil)
		if res.Err != nil || res.ExitCode != 0 {
			t.Fatalf("env in client: exit %d, err %v", res.ExitCode, res.Err)
		}
		for _, line := range strings.Split(string(res.Stdout), "\n") {
			if name, _, _ := strings.Cut(line, "="); isResolverEnvName(name) {
				t.Errorf("command environment carries %s", name)
			}
		}
	})
}

func isResolverEnvName(name string) bool {
	return slices.Contains(resolverEnvNames, name) || strings.HasPrefix(name, "RESOLV_")
}

// inSimulatorDirector runs body inside a real simulator director: this test
// binary re-run as the director, so the namespaces are the ones a simulation
// uses. The calling test fails with the director's output if body does.
func inSimulatorDirector(t *testing.T, body func(t *testing.T)) {
	t.Helper()
	if *simulatorDirectorFlag {
		body(t)
		return
	}
	requireBackend(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	code, err := LaunchDirector(context.Background(), self, []string{
		"-test.run=^" + t.Name() + "$", "-simulator-director",
	}, nil, &log, &log)
	if err != nil || code != 0 {
		t.Fatalf("director exit %d (%v):\n%s", code, err, log.String())
	}
}

// prepareLibraryNetwork builds a built-in scenario and returns its namespace
// backend, cleaned up when the test ends.
func prepareLibraryNetwork(ctx context.Context, t *testing.T, name string) *netnsEnv {
	t.Helper()
	s, err := LibraryScenario(name)
	if err != nil {
		t.Fatal(err)
	}
	return prepareScenarioNetwork(ctx, t, s)
}

func prepareScenarioNetwork(ctx context.Context, t *testing.T, s *Scenario) *netnsEnv {
	t.Helper()
	env, err := DefaultBackend(false, nil).Prepare(ctx, s, NewID())
	if env != nil {
		t.Cleanup(func() {
			if info := env.Cleanup(context.Background(), false); !info.Done || len(info.Errors) > 0 {
				t.Errorf("cleanup: done=%t errors=%v", info.Done, info.Errors)
			}
		})
	}
	if err != nil {
		t.Fatal(err)
	}
	return env.(*netnsEnv)
}

// hostsSources returns the sources named on the hosts line, without the
// bracketed actions such as [NOTFOUND=return] that follow them.
func hostsSources(conf string) []string {
	for _, line := range strings.Split(conf, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		key, rest, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(key) != "hosts" {
			continue
		}
		var sources []string
		for _, field := range strings.Fields(rest) {
			if !strings.HasPrefix(field, "[") {
				sources = append(sources, field)
			}
		}
		return sources
	}
	return nil
}

// readHostNSSwitch returns the host's nsswitch.conf, or "" when it has none,
// so the test can show the simulation left the host's copy alone.
func readHostNSSwitch(t *testing.T) string {
	t.Helper()
	blob, err := os.ReadFile("/etc/nsswitch.conf")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return string(blob)
}
