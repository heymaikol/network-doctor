//go:build netns_integration && linux

package simulation

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A simulated node is a machine, so its names may be answered only by the
// resolver its resolv.conf names. Network namespaces do not scope path-based
// Unix sockets, so a glibc NSS module that talks to a host daemon, such as
// systemd-resolved's socket under /run, reaches that daemon from inside the
// node unless the node's own name service rules it out. glibc also asks nscd's
// socket under /var/run for names, and the node's runtime directory masks keep
// that socket out as well.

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

// A host that edits its name-service files after a node starts must not change
// that node. The host replaces two files by rename and adds one it did not have.
func TestNodeEtcIgnoresHostChangesAfterStart(t *testing.T) {
	t.Parallel()
	inSimulatorDirector(t, func(t *testing.T) {
		stageHostEtc(t, map[string]string{
			"nsswitch.conf": "passwd: files\nhosts: files dns\n",
			"resolv.conf":   "nameserver 192.0.2.53\nsearch corp.invalid\n",
			"hosts":         "192.0.2.1 example.test\n",
		}, "host.conf")
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ne := prepareLibraryNetwork(ctx, t, "healthy")

		replaceHostFile(t, "nsswitch.conf", "passwd: files\nhosts: resolve [!UNAVAIL=return] dns\n")
		replaceHostFile(t, "resolv.conf", "nameserver 192.0.2.99\n")
		replaceHostFile(t, "host.conf", "multi on\n")

		res := ne.Exec(ctx, "client", []string{"cat", "/etc/nsswitch.conf"}, nil)
		if sources := hostsSources(string(res.Stdout)); !slices.Equal(sources, []string{"files", "dns"}) {
			t.Errorf("node hosts database sources = %v after the host changed its switch, want [files dns]", sources)
		}
		res = ne.Exec(ctx, "client", []string{"cat", "/etc/resolv.conf"}, nil)
		if !strings.Contains(string(res.Stdout), "nameserver 10.77.0.1\n") {
			t.Errorf("node resolv.conf = %q, want its own resolver 10.77.0.1", res.Stdout)
		}
		res = ne.Exec(ctx, "client", []string{"cat", "/etc/host.conf"}, nil)
		if res.ExitCode == 0 {
			t.Errorf("node sees host.conf the host created after the node started: %q", res.Stdout)
		}
		res = ne.Exec(ctx, "client", []string{"getent", "ahostsv4", "example.test"}, nil)
		if strings.Contains(string(res.Stdout), "192.0.2.1") || !strings.Contains(string(res.Stdout), "10.77.0.20") {
			t.Errorf("getent example.test answered %q, want the simulated 10.77.0.20 and not the host's stale entry", res.Stdout)
		}
	})
}

// A node with no resolver configured must not inherit the host's nameservers or
// search domains. The server node of the healthy scenario has none.
func TestResolverlessNodeHasNoHostNameservers(t *testing.T) {
	t.Parallel()
	inSimulatorDirector(t, func(t *testing.T) {
		stageHostEtc(t, map[string]string{
			"resolv.conf": "nameserver 192.0.2.53\nsearch corp.invalid\n",
		})
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ne := prepareLibraryNetwork(ctx, t, "healthy")

		res := ne.Exec(ctx, "server", []string{"cat", "/etc/resolv.conf"}, nil)
		if res.ExitCode != 0 {
			t.Fatalf("read resolv.conf in server: exit %d, err %v", res.ExitCode, res.Err)
		}
		for _, line := range strings.Split(string(res.Stdout), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			// "domain ." is the node's own: it sets no suffix.
			if f[0] == "nameserver" || f[0] == "search" || (f[0] == "domain" && (len(f) < 2 || f[1] != ".")) {
				t.Errorf("resolverless server carries %q from the host's resolver file", line)
			}
		}
		res = ne.Exec(ctx, "server", []string{"getent", "ahostsv4", "example.test"}, nil)
		if strings.TrimSpace(string(res.Stdout)) != "" {
			t.Errorf("resolverless server answered example.test: %q", res.Stdout)
		}
	})
}

// glibc takes a search suffix from the node's hostname when its resolv.conf names
// no search or domain. A hostname of node.test makes the suffix test, and the
// zone serves example.test, so a short name would resolve through the suffix.
// The hostname is set in a UTS namespace of the command's own, so the host's name
// is untouched. Where the runtime denies that namespace, the test uses the
// director's own name if it ends in .test, and otherwise skips.
func TestNodeHostnameGivesNoSearchDomain(t *testing.T) {
	t.Parallel()
	inSimulatorDirector(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ne := prepareLibraryNetwork(ctx, t, "healthy")

		res := ne.Exec(ctx, "client", []string{"cat", "/etc/resolv.conf"}, nil)
		if !slices.Contains(strings.Split(string(res.Stdout), "\n"), "domain .") {
			t.Errorf("client resolv.conf has no \"domain .\" line, so the hostname can supply a suffix:\n%s", res.Stdout)
		}
		// The node sets its own hostname in a UTS namespace of its own, where the
		// runtime lets it. Rootless containers usually do not, and then the node
		// shares the director's name, which the container can set to a name under
		// .test with --hostname.
		res = ne.Exec(ctx, "client", []string{"unshare", "-u", "sh", "-c",
			"hostname node.test && echo SET && exec getent ahostsv4 example"}, nil)
		out := string(res.Stdout)
		if rest, ok := strings.CutPrefix(out, "SET\n"); ok {
			out = rest
		} else {
			host, _ := os.Hostname()
			if !strings.HasSuffix(host, ".test") {
				t.Skipf("the node cannot set its own hostname here (%s), and the host name %q is not under .test; run the container with --hostname NAME.test to exercise this", strings.TrimSpace(string(res.Stderr)), host)
			}
			res = ne.Exec(ctx, "client", []string{"getent", "ahostsv4", "example"}, nil)
			out = string(res.Stdout)
		}
		if strings.TrimSpace(out) != "" {
			t.Errorf("short name example resolved through a hostname suffix: %q", out)
		}
	})
}

// stageHostEtc replaces the director's /etc with a synthetic one so a test can
// play the host's administrator. The director's mount namespace belongs to the
// director alone, so the real host's /etc is not touched. Only regular files and
// symlinks are carried over from the real /etc: a bind-mounted directory could
// let cleanup reach real files through it. A nil entry in files is absent from
// the synthetic /etc, whether or not the real host has it. Cleanup detaches the
// synthetic /etc before anything is removed.
func stageHostEtc(t *testing.T, files map[string]string, absent ...string) {
	t.Helper()
	// The host's switch is often a symlink into a directory this stage does not
	// carry, so the stage always has its own.
	if _, set := files["nsswitch.conf"]; !set {
		files = maps.Clone(files)
		files["nsswitch.conf"] = "passwd: files\nhosts: files dns\n"
	}
	stage := t.TempDir()
	if err := syscall.Mount("tmpfs", stage, "tmpfs", 0, "mode=0755"); err != nil {
		t.Fatalf("mount staging tmpfs: %v", err)
	}
	t.Cleanup(func() {
		if err := syscall.Unmount(hostEtc, syscall.MNT_DETACH); err != nil {
			t.Errorf("detach synthetic %s: %v", hostEtc, err)
		}
		if err := syscall.Unmount(stage, syscall.MNT_DETACH); err != nil {
			t.Errorf("detach staging tmpfs: %v", err)
		}
	})
	entries, err := os.ReadDir(hostEtc)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if _, listed := files[name]; listed || entry.IsDir() || slices.Contains(absent, name) {
			continue
		}
		if err := passThroughEtcEntry(stage, name); err != nil {
			t.Fatalf("carry %s/%s into the synthetic /etc: %v", hostEtc, name, err)
		}
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(stage, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mount(stage, hostEtc, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		t.Fatalf("mount synthetic %s: %v", hostEtc, err)
	}
}

// replaceHostFile does what a host administrator's editor does: it writes the
// new file beside the old and renames it over, then checks the director sees it.
func replaceHostFile(t *testing.T, name, content string) {
	t.Helper()
	path := filepath.Join(hostEtc, name)
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	// #nosec G304 -- path is the synthetic host file this test just wrote.
	if got, err := os.ReadFile(path); err != nil || string(got) != content {
		t.Fatalf("host %s after rename = %q, %v; want %q", path, got, err, content)
	}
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
		"-test.run=^" + t.Name() + "$", "-test.v", "-simulator-director",
	}, nil, &log, &log)
	if err != nil || code != 0 {
		t.Fatalf("director exit %d (%v):\n%s", code, err, log.String())
	}
	// The director exits 0 when its body skips, so the skip is passed on here.
	if skipped := directorSkip(log.String()); skipped != "" {
		t.Skip(skipped)
	}
}

// directorSkip returns the skip the director printed for the test body, with its
// reason, or "" when the body ran. Without it a skipped body would pass. Go
// prints the reason's indented lines before the "--- SKIP:" header.
func directorSkip(out string) string {
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "--- SKIP:") {
			continue
		}
		var msg []string
		for j := i - 1; j >= 0 && strings.HasPrefix(lines[j], " "); j-- {
			msg = append([]string{strings.TrimSpace(lines[j])}, msg...)
		}
		msg = append(msg, line)
		return "run in the simulator director: " + strings.Join(msg, " ")
	}
	return ""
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

// LaunchDirector starts the director in new namespaces with the filtered
// environment, so a launcher's resolver setting does not reach the director or
// the holders it starts. The probe is env, which prints its environment.
func TestDirectorDropsLauncherResolverSettings(t *testing.T) {
	requireBackend(t)
	for _, name := range resolverEnvNames {
		t.Setenv(name, "launcher-value")
	}
	probe, err := exec.LookPath("env")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := LaunchDirector(context.Background(), probe, nil, nil, &out, io.Discard); err != nil {
		t.Fatalf("LaunchDirector: %v", err)
	}
	for _, name := range resolverEnvNames {
		if strings.Contains(out.String(), name+"=") {
			t.Errorf("director environment carries %s from the launcher", name)
		}
	}
}
