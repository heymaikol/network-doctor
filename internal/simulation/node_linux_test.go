//go:build linux

package simulation

import (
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
