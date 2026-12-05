//go:build linux

package simulation

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// resolverEnvNames are the environment variables glibc reads as resolver
// settings. RESOLV_* is glibc's own prefix for host.conf and trim-domain
// overrides, so a variable with that prefix is dropped even if it is new.
var resolverEnvNames = []string{
	"LOCALDOMAIN", "RES_OPTIONS", "HOSTALIASES",
	"RESOLV_HOST_CONF", "RESOLV_MULTI", "RESOLV_REORDER",
	"RESOLV_ADD_TRIM_DOMAINS", "RESOLV_OVERRIDE_TRIM_DOMAINS",
	"RESOLV_FUTURE_SETTING",
}

func TestNodeCommandsDropLauncherResolverSettings(t *testing.T) {
	for _, name := range resolverEnvNames {
		t.Setenv(name, "launcher-value")
	}
	names := envVarNames(simEnv())
	for _, name := range resolverEnvNames {
		if slices.Contains(names, name) {
			t.Errorf("node environment carries %s from the launcher", name)
		}
	}
}

// Setup commands, such as the ip and nft calls the director makes, run with the
// same filtered environment as a node command. The probe prints its environment
// to stderr and fails, so run returns it in the error.
func TestSetupCommandsDropLauncherResolverSettings(t *testing.T) {
	for _, name := range resolverEnvNames {
		t.Setenv(name, "launcher-value")
	}
	err := (&netnsEnv{backend: &netnsBackend{}}).run(context.Background(), "sh", "-c", "env >&2; exit 1")
	if err == nil {
		t.Fatal("the probe command did not fail, so its environment was not captured")
	}
	for _, name := range resolverEnvNames {
		if strings.Contains(err.Error(), name+"=") {
			t.Errorf("setup command environment carries %s from the launcher", name)
		}
	}
}

// The host's switch is found in /etc, then in the vendor copy under /usr/etc, and
// a broken entry is an error rather than a fallback. Each case builds the node's
// switch from what discovery returned.
func TestHostNSSwitchDiscovery(t *testing.T) {
	put := func(t *testing.T, path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(t *testing.T, target, path string) {
		t.Helper()
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	const generated = "hosts: files dns\n"
	for _, tc := range []struct {
		name, want, wantErr string
		setup               func(t *testing.T, etc, vendor string)
	}{
		{
			name: "regular file in etc",
			want: "passwd: files\nhosts: files dns\n",
			setup: func(t *testing.T, etc, _ string) {
				put(t, filepath.Join(etc, "nsswitch.conf"), "passwd: files\nhosts: resolve dns\n")
			},
		},
		{
			name: "valid symlink in etc",
			want: "hosts: files dns\n",
			setup: func(t *testing.T, etc, _ string) {
				target := filepath.Join(t.TempDir(), "nsswitch.conf")
				put(t, target, "hosts: resolve dns\n")
				link(t, target, filepath.Join(etc, "nsswitch.conf"))
			},
		},
		{
			name:    "dangling symlink in etc, with a vendor copy",
			wantErr: "does not resolve",
			setup: func(t *testing.T, etc, vendor string) {
				link(t, filepath.Join(t.TempDir(), "gone"), filepath.Join(etc, "nsswitch.conf"))
				put(t, filepath.Join(vendor, "nsswitch.conf"), "hosts: dns\n")
			},
		},
		{
			name:    "symlink to a directory",
			wantErr: "not a regular file",
			setup: func(t *testing.T, etc, _ string) {
				link(t, t.TempDir(), filepath.Join(etc, "nsswitch.conf"))
			},
		},
		{
			name:    "directory in place of the file",
			wantErr: "not a regular file",
			setup: func(t *testing.T, etc, _ string) {
				if err := os.Mkdir(filepath.Join(etc, "nsswitch.conf"), 0o750); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "absent from etc, vendor copy used",
			want: "passwd: files\nhosts: files dns\n",
			setup: func(t *testing.T, _, vendor string) {
				put(t, filepath.Join(vendor, "nsswitch.conf"), "passwd: files\nhosts: dns\n")
			},
		},
		{
			name:    "absent from etc, dangling vendor copy",
			wantErr: "does not resolve",
			setup: func(t *testing.T, _, vendor string) {
				link(t, filepath.Join(t.TempDir(), "gone"), filepath.Join(vendor, "nsswitch.conf"))
			},
		},
		{
			name: "etc wins, and a broken vendor copy is not read",
			want: "hosts: files dns\n",
			setup: func(t *testing.T, etc, vendor string) {
				put(t, filepath.Join(etc, "nsswitch.conf"), "hosts: resolve dns\n")
				link(t, filepath.Join(t.TempDir(), "gone"), filepath.Join(vendor, "nsswitch.conf"))
			},
		},
		{
			name:  "absent from both, only the generated hosts line",
			want:  generated,
			setup: func(t *testing.T, _, _ string) {},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			etc, vendor := t.TempDir(), t.TempDir()
			tc.setup(t, etc, vendor)
			host, err := hostNSSwitch(etc, vendor)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("hostNSSwitch error = %v, want one naming %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("hostNSSwitch: %v", err)
			}
			got, err := nodeNSSwitch(host)
			if err != nil {
				t.Fatalf("nodeNSSwitch: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("node switch =\n%q\nwant\n%q", got, tc.want)
			}
		})
	}
}

// /var/run is usually a link to /run, which must be masked once, not twice. The
// workspace may not sit under either, since the holders must still see it.
func TestRuntimeDirsAreMaskedOnceAndWorkspaceAvoidsThem(t *testing.T) {
	dirs, err := runtimeDirs()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, dir := range dirs {
		if seen[dir] {
			t.Errorf("runtime directory %s is listed twice: %v", dir, dirs)
		}
		seen[dir] = true
	}
	if _, err := os.Stat("/run"); err == nil && !seen["/run"] && !seen[mustEvalSymlinks(t, "/run")] {
		t.Errorf("/run exists but is not among the masked directories %v", dirs)
	}
	for _, tc := range []struct {
		work    string
		refused bool
	}{
		{work: filepath.Join(t.TempDir(), "netdoc-sim-x"), refused: false},
		{work: "/run/netdoc-sim-x", refused: true},
	} {
		err := rejectWorkspaceUnderRuntimeDir(tc.work)
		if tc.refused && err == nil {
			t.Errorf("workspace %s was accepted under a masked runtime directory", tc.work)
		}
		if !tc.refused && err != nil {
			t.Errorf("workspace %s refused: %v", tc.work, err)
		}
	}
}

func mustEvalSymlinks(t *testing.T, path string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

// withRuntimeDirs points the runtime directory list at synthetic paths for the
// rest of one test. It is a package variable, so the test must not be parallel.
func withRuntimeDirs(t *testing.T, names ...string) {
	t.Helper()
	saved := runtimeDirNames
	runtimeDirNames = names
	t.Cleanup(func() { runtimeDirNames = saved })
}

// runtimeLayout builds a synthetic host under a temporary directory: a run
// directory, a /var/run that links to it, links into it, a link to an ordinary
// directory, a dangling link, and a regular file. None of it is a real runtime
// directory; the tests point runtimeDirNames here.
func runtimeLayout(t *testing.T) string {
	t.Helper()
	root := mustEvalSymlinks(t, t.TempDir())
	for _, dir := range []string{"run/user/1000", "plain", "var", "work"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for _, ln := range [][2]string{
		{"../run", "var/run"},
		{"run/user", "runlink"},
		{"plain", "otherlink"},
		{"nowhere", "dangling"},
	} {
		if err := os.Symlink(ln[0], filepath.Join(root, ln[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

// A directory that lies under another runtime directory is masked by that mask,
// so it is not listed again: a second mount there would fail once the outer mask
// has emptied its parent.
func TestRuntimeDirsLeaveOutDirectoriesUnderAnotherMask(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, root string)
		names []string
		want  []string
	}{
		{
			name:  "a link to run is one directory",
			names: []string{"run", "var/run"},
			want:  []string{"run"},
		},
		{
			name: "separate directories are both kept",
			setup: func(t *testing.T, root string) {
				must(t, os.Remove(filepath.Join(root, "var/run")))
				must(t, os.Mkdir(filepath.Join(root, "var/run"), 0o750))
			},
			names: []string{"run", "var/run"},
			want:  []string{"run", "var/run"},
		},
		{
			name: "a link into run is covered by it",
			setup: func(t *testing.T, root string) {
				must(t, os.Mkdir(filepath.Join(root, "run/varrun"), 0o750))
				must(t, os.Remove(filepath.Join(root, "var/run")))
				must(t, os.Symlink("../run/varrun", filepath.Join(root, "var/run")))
			},
			names: []string{"run", "var/run"},
			want:  []string{"run"},
		},
		{
			name: "the same, with the inner name listed first",
			setup: func(t *testing.T, root string) {
				must(t, os.Mkdir(filepath.Join(root, "run/varrun"), 0o750))
				must(t, os.Remove(filepath.Join(root, "var/run")))
				must(t, os.Symlink("../run/varrun", filepath.Join(root, "var/run")))
			},
			names: []string{"var/run", "run"},
			want:  []string{"run"},
		},
		{
			name: "a link two levels into run is covered by it",
			setup: func(t *testing.T, root string) {
				must(t, os.MkdirAll(filepath.Join(root, "run/a/b"), 0o750))
				must(t, os.Remove(filepath.Join(root, "var/run")))
				must(t, os.Symlink("../run/a/b", filepath.Join(root, "var/run")))
			},
			names: []string{"run", "var/run"},
			want:  []string{"run"},
		},
		{
			name: "a missing directory is skipped",
			setup: func(t *testing.T, root string) {
				must(t, os.Remove(filepath.Join(root, "var/run")))
			},
			names: []string{"run", "var/run"},
			want:  []string{"run"},
		},
		{
			name: "a name that only shares a prefix is not nested",
			setup: func(t *testing.T, root string) {
				must(t, os.Mkdir(filepath.Join(root, "run2"), 0o750))
			},
			names: []string{"run", "run2"},
			want:  []string{"run", "run2"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := runtimeLayout(t)
			if tc.setup != nil {
				tc.setup(t, root)
			}
			var names []string
			for _, n := range tc.names {
				names = append(names, filepath.Join(root, n))
			}
			withRuntimeDirs(t, names...)
			got, err := runtimeDirs()
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			for _, w := range tc.want {
				want = append(want, filepath.Join(root, w))
			}
			if !slices.Equal(got, want) {
				t.Errorf("runtimeDirs() = %v, want %v", got, want)
			}
		})
	}
}

func TestPrepareRefusesProspectiveRuntimeDir(t *testing.T) {
	root := runtimeLayout(t)
	// The runtime name and TMPDIR use different spellings of a missing directory.
	withRuntimeDirs(t, filepath.Join(root, "otherlink", "run"))
	run := filepath.Join(root, "plain", "run")
	t.Setenv("TMPDIR", filepath.Join(run, "tmp"))
	env, err := DefaultBackend(true, nil).Prepare(t.Context(), &Scenario{}, NewID())
	if err == nil || env != nil {
		t.Errorf("Prepare returned env %v, err %v for a workspace under %s", env, err, run)
	}
	if _, err := os.Stat(run); !os.IsNotExist(err) {
		t.Errorf("runtime directory should still be absent, stat returned %v", err)
	}
}

func TestWorkspaceGuardWithDanglingRuntimeLink(t *testing.T) {
	root := runtimeLayout(t)
	withRuntimeDirs(t, filepath.Join(root, "dangling"))
	if err := rejectWorkspaceUnderRuntimeDir(filepath.Join(root, "nowhere", "work")); err == nil {
		t.Fatal("accepted a workspace that would create the runtime link target")
	}
	must(t, rejectWorkspaceUnderRuntimeDir(filepath.Join(root, "plain", "work")))
}

func TestHolderWorkspaceSurvivesMaskedAlias(t *testing.T) {
	root := guardLayout(t)
	withRuntimeDirs(t, filepath.Join(root, "run"))
	alias := filepath.Join(root, "run", "alias")
	t.Setenv("TMPDIR", alias)
	s, err := LibraryScenario("tls-valid")
	must(t, err)
	id := NewID()
	env, err := DefaultBackend(true, nil).Prepare(t.Context(), s, id)
	must(t, err)
	work := workspaceFor(id)
	raw, err := os.ReadFile(filepath.Join(work, "target.json"))
	must(t, err)
	var cfg nodeConfig
	must(t, json.Unmarshal(raw, &cfg))
	anchor, err := env.TrustAnchor("tls-target")
	must(t, err)

	// The holder has read its config. Masking run now hides the alias.
	must(t, os.Remove(alias))
	for _, path := range []string{cfg.Evidence, cfg.ForwardingStatus, filepath.Join(cfg.TrustDir, "tls-target-ca.pem")} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Errorf("holder write after masking: %v", err)
		}
	}
	mustExist(t, anchor)

	// The director still sees the original alias when it keeps or cleans the run.
	must(t, os.Symlink("../work", alias))
	if kept := env.Cleanup(t.Context(), true); kept.Workspace != work {
		t.Errorf("kept workspace = %q, want %q", kept.Workspace, work)
	}
	if info := env.Cleanup(t.Context(), false); !info.Done {
		t.Fatalf("cleanup: %+v", info)
	}
	mustBeGone(t, work)
}

// The workspace guard compares where the workspace will be created, with every
// symlink followed, so no spelling of a path under a runtime directory gets past
// it. Workspaces that do not reach one are accepted, and nothing is created while
// deciding.
func TestWorkspaceGuardFollowsLinksAndRelativePaths(t *testing.T) {
	root := runtimeLayout(t)
	withRuntimeDirs(t, filepath.Join(root, "run"), filepath.Join(root, "var", "run"))
	for _, tc := range []struct {
		name     string
		cwd      string // the working directory, when the workspace is relative
		work     string
		reject   bool // true: the guard must return an error; false: it must accept
		existing bool // the workspace already exists, so nothing is created
	}{
		{name: "the runtime directory itself", work: filepath.Join(root, "run"), reject: true, existing: true},
		{name: "an existing directory under it", work: filepath.Join(root, "run/user/1000"), reject: true, existing: true},
		{name: "a missing leaf under it", work: filepath.Join(root, "run/user/1000/ndoc-x"), reject: true},
		{name: "a missing directory under a link to it", work: filepath.Join(root, "var/run/missing/ndoc-x"), reject: true},
		{name: "a missing directory under a custom link into it", work: filepath.Join(root, "runlink/missing/ndoc-x"), reject: true},
		{name: "a relative name from inside it", cwd: filepath.Join(root, "run/user"), work: "ndoc-x", reject: true},
		{name: "a relative path through a link in the working directory", cwd: filepath.Join(root, "runlink"), work: "missing/ndoc-x", reject: true},
		{name: "an absolute path outside", work: filepath.Join(root, "work/ndoc-x")},
		{name: "missing directories under an ordinary directory", work: filepath.Join(root, "plain/missing/ndoc-x")},
		{name: "missing directories under a link to an ordinary directory", work: filepath.Join(root, "otherlink/missing/ndoc-x")},
		{name: "a sibling whose name starts with the runtime name", work: filepath.Join(root, "run2/ndoc-x")},
		{name: "a relative name from an ordinary directory", cwd: filepath.Join(root, "work"), work: "ndoc-x"},
		{name: "a dangling link on the path", work: filepath.Join(root, "dangling/ndoc-x"), reject: true},
		{name: "a regular file where a directory is needed", work: filepath.Join(root, "file/ndoc-x"), reject: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.cwd != "" {
				t.Chdir(tc.cwd)
			}
			err := rejectWorkspaceUnderRuntimeDir(tc.work)
			if tc.reject && err == nil {
				t.Errorf("workspace %s was accepted, want it refused", tc.work)
			}
			if !tc.reject && err != nil {
				t.Errorf("workspace %s refused: %v", tc.work, err)
			}
			// Deciding must not create anything: a workspace that was missing is still missing.
			if _, statErr := os.Lstat(tc.work); !tc.existing && statErr == nil {
				t.Errorf("workspace %s exists after the check", tc.work)
			}
		})
	}
}

// guardHelperID is a run id of the length isRunID requires.
const guardHelperID = "0123456789abcdef01234567"

// The workspace guard must judge the directory the kernel will create the
// workspace in. A relative TMPDIR resolves against the physical working
// directory, not against $PWD: a shell's $PWD can name a symlink, and resolving
// ".." against it takes a different directory from the one the kernel uses.
//
// Each case runs the guard in a child process, as Prepare does, so the child has
// its own physical working directory and its own $PWD. The child reports the
// path the guard resolved and the real path of the directory it created. The
// parent requires those to be the same place, and nothing else to change.
func TestWorkspaceGuardUsesThePhysicalWorkingDirectory(t *testing.T) {
	cases := []struct {
		name      string
		cwd       string // physical working directory of the child, under the layout
		pwd       string // $PWD the child inherits, under the layout; it may name a link
		tmpdir    string // TMPDIR; @ROOT@ stands for the layout root
		deleteCwd bool   // remove the working directory before the guard runs
		refuse    bool
		want      string // with !refuse: the directory the workspace is created in
		wantErr   string // with refuse: a substring the refusal must contain
	}{
		{name: "logical outside, physical inside, parent escapes the mask",
			cwd: "run/user", pwd: "safe/runlink", tmpdir: "..", refuse: true},
		{name: "logical outside, physical inside, missing parent",
			cwd: "run/user", pwd: "safe/runlink", tmpdir: "../missing-parent", refuse: true},
		{name: "logical inside, physical outside, parent is valid",
			cwd: "work", pwd: "run/alias", tmpdir: "..", want: "."},
		{name: "logical inside, physical outside, sibling is valid",
			cwd: "work", pwd: "run/alias", tmpdir: "../sub", want: "sub"},
		{name: "physical inside, logical equal, parent is the mask",
			cwd: "run/user", pwd: "run/user", tmpdir: "..", refuse: true},
		{name: "relative without parents, inside the mask",
			cwd: "run/user", pwd: "run/user", tmpdir: "ws", refuse: true},
		{name: "relative without parents, outside the mask",
			cwd: "work", pwd: "work", tmpdir: "ws", want: "work/ws"},
		{name: "several parents out of the mask",
			cwd: "run/user", pwd: "run/user", tmpdir: "../../work/deep", want: "work/deep"},
		{name: "several parents back into the mask",
			cwd: "safe", pwd: "safe", tmpdir: "../run/user/../user/x", refuse: true},
		{name: "missing directories under a link into the mask",
			cwd: "safe", pwd: "safe", tmpdir: "runlink/a/b", refuse: true},
		{name: "embedded link and parent cleaned before creation, outside",
			cwd: "work", pwd: "work", tmpdir: "../safe/runlink/../x", want: "safe/x"},
		{name: "embedded link and parent cleaned into the mask",
			cwd: "work", pwd: "work", tmpdir: "../safe/runlink/../../run/user", refuse: true},
		{name: "absolute path outside the mask",
			cwd: "safe", pwd: "safe", tmpdir: "@ROOT@/work/abs", want: "work/abs"},
		{name: "absolute path inside the mask",
			cwd: "safe", pwd: "safe", tmpdir: "@ROOT@/run/user/abs", refuse: true},
		{name: "absolute path through a link into the mask",
			cwd: "work", pwd: "work", tmpdir: "@ROOT@/safe/runlink/abs", refuse: true},
		{name: "logical PWD missing, physical outside",
			cwd: "work", pwd: "missing/logical", tmpdir: "..", want: "."},
		{name: "logical PWD missing, physical inside",
			cwd: "run/user", pwd: "missing/logical", tmpdir: "..", refuse: true},
		{name: "working directory removed",
			cwd: "doomed", pwd: "doomed", tmpdir: "ws", deleteCwd: true, refuse: true,
			wantErr: "working directory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := guardLayout(t)
			before := treeOf(t, root)
			tmpdir := strings.ReplaceAll(tc.tmpdir, "@ROOT@", root)
			lines := runGuardChild(t, root, tc.cwd, tc.pwd, tmpdir, tc.deleteCwd)

			var refusal, created, resolved string
			for _, line := range lines {
				switch {
				case strings.HasPrefix(line, "refused "):
					refusal = strings.TrimPrefix(line, "refused ")
				case strings.HasPrefix(line, "created "):
					created = strings.TrimPrefix(line, "created ")
				case strings.HasPrefix(line, "resolved "):
					resolved = strings.TrimPrefix(line, "resolved ")
				}
			}
			after := treeOf(t, root)
			if tc.refuse {
				if refusal == "" || created != "" {
					t.Fatalf("want refused, got refusal %q created %q", refusal, created)
				}
				if tc.wantErr != "" && !strings.Contains(refusal, tc.wantErr) {
					t.Errorf("refusal %q does not say %q", refusal, tc.wantErr)
				}
				wantTree := maps.Clone(before)
				if tc.deleteCwd {
					for k := range wantTree {
						if k == "doomed" || strings.HasPrefix(k, "doomed/") {
							delete(wantTree, k)
						}
					}
				}
				if !maps.Equal(after, wantTree) {
					t.Errorf("refused workspace changed the tree: %v", treeDiff(wantTree, after))
				}
				return
			}
			if refusal != "" || created == "" {
				t.Fatalf("want created, got refusal %q created %q", refusal, created)
			}
			workspace := filepath.Join(root, tc.want, "netdoc-sim-"+guardHelperID)
			if created != workspace {
				t.Errorf("created %s, want %s", created, workspace)
			}
			if resolved != workspace {
				t.Errorf("guard resolved %s, want %s", resolved, workspace)
			}
			rel, err := filepath.Rel(root, workspace)
			must(t, err)
			if after[rel] != fs.ModeDir.String() {
				t.Errorf("workspace %s is not a directory in the tree", rel)
			}
			// Only the workspace and the directories above it may have appeared.
			for k := range after {
				if _, ok := before[k]; ok {
					continue
				}
				if k != rel && !strings.HasPrefix(rel, k+string(filepath.Separator)) && !strings.HasPrefix(k, rel+string(filepath.Separator)) {
					t.Errorf("unexpected new entry %s", k)
				}
			}
		})
	}
}

// TestWorkspaceGuardHelperProcess is the child of
// TestWorkspaceGuardUsesThePhysicalWorkingDirectory. It runs the steps
// netnsBackend.Prepare runs, and only when NETDOC_GUARD_HELPER is set.
func TestWorkspaceGuardHelperProcess(t *testing.T) {
	if os.Getenv("NETDOC_GUARD_HELPER") != "1" {
		t.Skip("runs only as a child of TestWorkspaceGuardUsesThePhysicalWorkingDirectory")
	}
	runtimeDirNames = strings.Split(os.Getenv("GUARD_RUNTIME"), "\n")
	if os.Getenv("GUARD_DELETE_CWD") == "1" {
		wd, err := syscall.Getwd()
		must(t, err)
		must(t, os.Remove(wd))
	}
	id := os.Getenv("GUARD_ID")
	work := workspaceFor(id)
	if resolved, err := resolveWorkspacePath(work); err == nil {
		fmt.Printf("GUARD resolved %s\n", resolved)
	}
	if err := rejectWorkspaceUnderRuntimeDir(work); err != nil {
		fmt.Printf("GUARD refused %v\n", err)
		return
	}
	created, err := createWorkspace(id)
	must(t, err)
	// Measure what was created from the kernel's working directory, not $PWD.
	physical := created
	if !filepath.IsAbs(created) {
		wd, err := syscall.Getwd()
		must(t, err)
		physical = filepath.Join(wd, created)
	}
	real, err := filepath.EvalSymlinks(physical)
	must(t, err)
	fmt.Printf("GUARD created %s\n", real)
}

// guardLayout builds a synthetic host under a temporary directory. run is the
// masked runtime directory; alias is logically inside it and physically outside,
// and runlink is logically outside it and physically inside.
func guardLayout(t *testing.T) string {
	t.Helper()
	root := mustEvalSymlinks(t, t.TempDir())
	for _, dir := range []string{"run/user", "work", "safe", "doomed"} {
		must(t, os.MkdirAll(filepath.Join(root, dir), 0o750))
	}
	must(t, os.Symlink("../work", filepath.Join(root, "run", "alias")))
	must(t, os.Symlink("../run/user", filepath.Join(root, "safe", "runlink")))
	return root
}

// runGuardChild runs TestWorkspaceGuardHelperProcess in the physical directory
// cwd with $PWD set to pwd, and returns the lines it reported after "GUARD ".
func runGuardChild(t *testing.T, root, cwd, pwd, tmpdir string, deleteCwd bool) []string {
	t.Helper()
	exe, err := os.Executable()
	must(t, err)
	env := []string{
		"NETDOC_GUARD_HELPER=1",
		"PWD=" + filepath.Join(root, pwd),
		"TMPDIR=" + tmpdir,
		"GUARD_ID=" + guardHelperID,
		"GUARD_RUNTIME=" + filepath.Join(root, "run"),
	}
	if deleteCwd {
		env = append(env, "GUARD_DELETE_CWD=1")
	}
	args := []string{"-test.run=^TestWorkspaceGuardHelperProcess$", "-test.count=1"}
	if testing.CoverMode() != "" {
		// An instrumented child with no coverage directory makes one under TMPDIR
		// when it exits, and these cases make TMPDIR unusable on purpose. Name the
		// directory go test named for this binary, as the go command does for the
		// test binary itself, so the child's counters still reach the profile.
		// Without one, a directory of the test's own will do.
		dir := t.TempDir()
		if parent := os.Getenv("GOCOVERDIR"); parent != "" {
			abs, err := filepath.Abs(parent)
			must(t, err)
			dir = abs
		}
		args = append(args, "-test.gocoverdir="+dir)
		env = append(env, "GOCOVERDIR="+dir)
	}
	// #nosec G204 G702 -- exe is this test binary, re-run to act as the guard's child.
	cmd := exec.Command(exe, args...)
	cmd.Dir = filepath.Join(root, cwd)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("guard child: %v\n%s", err, out)
	}
	var lines []string
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "GUARD "); ok {
			lines = append(lines, rest)
		}
	}
	return lines
}

// treeOf maps each path under root, relative to it, to its file type.
func treeOf(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		tree[rel] = d.Type().String()
		return nil
	})
	must(t, err)
	return tree
}

// treeDiff describes how two trees differ, for a failure message.
func treeDiff(want, got map[string]string) []string {
	var diff []string
	for k := range want {
		if _, ok := got[k]; !ok {
			diff = append(diff, "missing "+k)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			diff = append(diff, "extra "+k)
		}
	}
	slices.Sort(diff)
	return diff
}

// must fails the test on an error from a setup step.
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestNodeNSSwitchReplacesOnlyTheHostsDatabase(t *testing.T) {
	for _, tc := range []struct{ name, host, want, wantErr string }{
		{
			name: "systemd-resolved host",
			host: "# keep me\npasswd: files systemd\nhosts:      files myhostname mdns4_minimal [NOTFOUND=return] resolve [!UNAVAIL=return] dns\nnetworks: files dns\n",
			want: "# keep me\npasswd: files systemd\nnetworks: files dns\nhosts: files dns\n",
		},
		{
			name: "commented hosts line and no trailing newline",
			host: "# hosts: files resolve\nhosts: resolve\ngroup: files",
			want: "# hosts: files resolve\ngroup: files\nhosts: files dns\n",
		},
		{
			name: "no hosts database",
			host: "passwd: files\n",
			want: "passwd: files\nhosts: files dns\n",
		},
		{
			name: "database name in other cases and spacing",
			host: "HOSTS : resolve dns\npasswd: files\nHosts:\tfiles\n",
			want: "passwd: files\nhosts: files dns\n",
		},
		{
			name: "every hosts line is removed, since the last one wins",
			host: "hosts: dns\nhosts: resolve\n",
			want: "hosts: files dns\n",
		},
		{
			name: "comment ending in a backslash does not continue",
			host: "# note \\\nhosts: dns\n",
			want: "# note \\\nhosts: files dns\n",
		},
		{
			name:    "continued hosts line is refused",
			host:    "hosts: files \\\n resolve dns\n",
			wantErr: "line 1",
		},
		{
			name:    "a continued line cannot hide a hosts line",
			host:    "passwd: files \\\nhosts: dns\n",
			wantErr: "line 1",
		},
	} {
		got, err := nodeNSSwitch([]byte(tc.host))
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s: err = %v, want an error naming %s", tc.name, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: unexpected error %v", tc.name, err)
			continue
		}
		if string(got) != tc.want {
			t.Errorf("%s: nodeNSSwitch =\n%q\nwant\n%q", tc.name, got, tc.want)
		}
	}
}
