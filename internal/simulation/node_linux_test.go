//go:build linux

package simulation

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
