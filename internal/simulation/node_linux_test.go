//go:build linux

package simulation

import (
	"slices"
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

func TestNodeNSSwitchReplacesOnlyTheHostsDatabase(t *testing.T) {
	for _, tc := range []struct{ name, host, want string }{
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
	} {
		if got := string(nodeNSSwitch([]byte(tc.host))); got != tc.want {
			t.Errorf("%s: nodeNSSwitch =\n%q\nwant\n%q", tc.name, got, tc.want)
		}
	}
}
