//go:build linux

package simulation

import (
	"slices"
	"testing"
)

func TestNodeCommandsDropLauncherResolverSettings(t *testing.T) {
	for _, name := range []string{"LOCALDOMAIN", "RES_OPTIONS", "HOSTALIASES"} {
		t.Setenv(name, "launcher-value")
	}
	names := envVarNames(simEnv())
	for _, name := range []string{"LOCALDOMAIN", "RES_OPTIONS", "HOSTALIASES"} {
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
