package ui

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func toolByKey(t *testing.T, tools []Tool, key string) Tool {
	t.Helper()
	for _, tl := range tools {
		if tl.Key == key {
			return tl
		}
	}
	t.Fatalf("tool %q not offered", key)
	return Tool{}
}

func TestToolAvailabilityCachedUntilRestart(t *testing.T) {
	oldLookPath := toolLookPath
	t.Cleanup(func() { toolLookPath = oldLookPath })

	installed, calls := true, 0
	toolLookPath = func(bin string) (string, error) {
		calls++
		if installed {
			return bin, nil
		}
		return "", errors.New("not found")
	}

	m := newModel(mustTarget(t, "github.com"), false)
	initial := calls
	installed = false
	for range 5 {
		m.actionsView(0)
		m.nextStep(diagnostic.ProbeDNS)
	}
	if calls != initial {
		t.Fatalf("rendering performed %d extra LookPath calls", calls-initial)
	}

	(&m).doRestart()
	if calls != initial+len(m.tools) || m.tools[0].Available {
		t.Fatalf("restart did not refresh availability: calls=%d avail=%v", calls-initial, m.tools[0].Available)
	}
}

func TestToolsCrossOSContractsAndHotkeys(t *testing.T) {
	tgt := mustTarget(t, "github.com")
	wantKeys := []string{"I", "s", "p", "d", "c", "t", "m", "n"}

	// Keep the real route and socket modes across platforms. On macOS both
	// tools use netstat, so the executable alone cannot distinguish them.
	type command struct {
		bin  string
		args []string
	}
	for _, tc := range []struct {
		goos           string
		route, sockets command
	}{
		{"linux", command{"ip", []string{"route"}}, command{"ss", []string{"-tunp"}}},
		{"darwin", command{"netstat", []string{"-rn"}}, command{"netstat", []string{"-an", "-p", "tcp"}}},
		{"windows", command{"route", []string{"print", "-4"}}, command{"netstat", []string{"-ano"}}},
	} {
		goos := tc.goos
		tools := toolsFor(tgt, goos, toolBind{})
		for _, cmd := range []struct {
			key  string
			want command
		}{
			{"I", tc.route}, {"s", tc.sockets},
		} {
			tool := toolByKey(t, tools, cmd.key)
			args, _, _ := tool.Build(tgt, nil)
			if tool.Bin != cmd.want.bin || !slices.Equal(args, cmd.want.args) {
				t.Errorf("%s tool %q = %q %q, want %q %q", goos, cmd.key, tool.Bin, args, cmd.want.bin, cmd.want.args)
			}
		}
		var keys []string
		for _, tl := range tools {
			keys = append(keys, tl.Key)
		}
		if !slices.Equal(keys, wantKeys) {
			t.Errorf("%s hotkeys = %v, want %v", goos, keys, wantKeys)
		}
		generic := toolsFor(nil, goos, toolBind{})
		if len(generic) != 2 || generic[0].Key != "I" || generic[1].Key != "s" {
			t.Errorf("%s targetless tools = %v, want [I s]", goos, generic)
		}
	}

	// OS-specific behavioral invariants: curl LC_ALL=C + NUL on Windows, BSD ping omits -W, mtr/pathping timeout floors.
	linuxTools := toolsFor(tgt, "linux", toolBind{})
	_, env, disp := toolByKey(t, linuxTools, "c").Build(tgt, nil)
	if len(env) == 0 || env[len(env)-1] != "LC_ALL=C" || !strings.HasPrefix(disp, "LC_ALL=C curl ") {
		t.Errorf("linux curl env/display unexpected: disp=%q", disp)
	}

	darwinTools := toolsFor(tgt, "darwin", toolBind{})
	if args, _, _ := toolByKey(t, darwinTools, "p").Build(tgt, nil); slices.Contains(args, "-W") {
		t.Errorf("darwin ping must omit BSD -W flag: %q", args)
	}
	if toolByKey(t, darwinTools, "m").Timeout != 45*time.Second {
		t.Errorf("darwin mtr timeout = %v, want 45s", toolByKey(t, darwinTools, "m").Timeout)
	}

	winTools := toolsFor(tgt, "windows", toolBind{})
	if got := toolByKey(t, winTools, "d").Bin; got != "nslookup" {
		t.Errorf("windows DNS executable = %q, want nslookup", got)
	}
	wCurlArgs, wCurlEnv, wCurlDisp := toolByKey(t, winTools, "c").Build(tgt, nil)
	if toolByKey(t, winTools, "c").Bin != "curl.exe" || !slices.Contains(wCurlArgs, "NUL") || slices.Contains(wCurlArgs, "/dev/null") {
		t.Errorf("windows curl args = %q", wCurlArgs)
	}
	if strings.Contains(wCurlDisp, "LC_ALL") || !strings.Contains(wCurlDisp, `'%{http_code}`) || len(wCurlEnv) == 0 || wCurlEnv[len(wCurlEnv)-1] != "LC_ALL=C" {
		t.Errorf("windows curl display/env unexpected: %q", wCurlDisp)
	}
	if pp := toolByKey(t, winTools, "m"); pp.Bin != "pathping" || pp.Timeout != 90*time.Second {
		t.Errorf("windows pathping = {bin:%q timeout:%v}", pp.Bin, pp.Timeout)
	}
}

func TestToolsProtocolCSlotTargetFormattingAndReverseDNS(t *testing.T) {
	// Protocol-aware c slot: SSH (Unix /dev/null vs Windows NUL), SMTP (openssl starttls), HTTP/S/default (curl).
	ssh := mustTarget(t, "example.com:22")
	cSSH := toolByKey(t, toolsFor(ssh, "linux", toolBind{}), "c")
	sshArgs, sshEnv, _ := cSSH.Build(ssh, nil)
	if cSSH.Bin != "ssh" || sshEnv != nil || !slices.Contains(sshArgs, "BatchMode=yes") || !slices.Contains(sshArgs, "UserKnownHostsFile=/dev/null") {
		t.Errorf("linux ssh c-slot = {bin:%q args:%q}", cSSH.Bin, sshArgs)
	}
	wSSHArgs, _, _ := toolByKey(t, toolsFor(ssh, "windows", toolBind{}), "c").Build(ssh, nil)
	if !slices.Contains(wSSHArgs, "UserKnownHostsFile=NUL") {
		t.Errorf("windows ssh missing NUL known-hosts: %q", wSSHArgs)
	}
	// This is a handshake check, not an attempt to authenticate.
	for os, args := range map[string][]string{"linux": sshArgs, "windows": wSSHArgs} {
		if !slices.Contains(args, "PreferredAuthentications=none") {
			t.Errorf("%s SSH check does not disable authentication", os)
		}
	}

	smtp := mustTarget(t, "mail.example.com:587")
	cSMTP := toolByKey(t, toolsFor(smtp, "linux", toolBind{}), "c")
	smtpArgs, _, _ := cSMTP.Build(smtp, nil)
	if cSMTP.Bin != "openssl" || !slices.Contains(smtpArgs, "-starttls") || !slices.Contains(smtpArgs, "smtp") {
		t.Errorf("smtp c-slot = {bin:%q args:%q}", cSMTP.Bin, smtpArgs)
	}

	// Target formatting for c slot across schemes, explicit ports, IPv6 brackets, and zone escaping.
	for _, tc := range []struct{ raw, want string }{
		{"http://example.com", "http://example.com"},
		{"https://example.com:8443", "https://example.com:8443"},
		{"example.com:9999", "https://example.com:9999"},
		{"2001:db8::1", "https://[2001:db8::1]"},
		{"[fe80::1%eth0]:8443", "https://[fe80::1%25eth0]:8443"},
		{"ssh://[fe80::1%eth0]", "fe80::1%eth0"},
		{"[fe80::1%eth0]:587", "[fe80::1%eth0]:587"},
	} {
		tgt := mustTarget(t, tc.raw)
		args, _, _ := toolByKey(t, toolsFor(tgt, "linux", toolBind{}), "c").Build(tgt, nil)
		if got := args[len(args)-1]; got != tc.want {
			t.Errorf("c-slot target for %q = %q, want %q", tc.raw, got, tc.want)
		}
	}

	// dig reverses IPv4, IPv6, and zoned IPv6 literals (stripping the zone).
	for _, raw := range []string{"1.1.1.1", "2001:db8::1", "fe80::1%eth0"} {
		tgt := mustTarget(t, raw)
		tl := toolByKey(t, toolsFor(tgt, "linux", toolBind{}), "d")
		args, _, _ := tl.Build(tgt, nil)
		if tl.Name != "reverse DNS lookup" || !slices.Contains(args, "-x") || args[len(args)-1] != tgt.Host {
			t.Errorf("dig for %q = {name:%q args:%q}", raw, tl.Name, args)
		}
	}
}

func TestToolsSafetyNmapFamilySelectionLANAndQuoting(t *testing.T) {
	// nmap requires confirmation, scopes explicit ports, never carries aggressive flags, and follows IPv4/IPv6 selection.
	explicit := mustTarget(t, "example.com:8443")
	nmap := toolByKey(t, toolsFor(explicit, "linux", toolBind{}), "n")
	if !nmap.Confirm {
		t.Error("nmap must require confirmation")
	}
	args, _, disp := nmap.Build(explicit, nil)
	if !strings.HasPrefix(disp, "nmap ") || !slices.Contains(args, "-p") || !slices.Contains(args, "8443") {
		t.Errorf("nmap explicit-port = args:%q disp:%q", args, disp)
	}
	for _, bad := range []string{"-sS", "-sV", "-sU", "-O", "-A"} {
		if slices.Contains(args, bad) {
			t.Errorf("nmap carries aggressive flag %q", bad)
		}
	}
	implicit := mustTarget(t, "example.com")
	if impArgs, _, _ := toolByKey(t, toolsFor(implicit, "linux", toolBind{}), "n").Build(implicit, nil); slices.Contains(impArgs, "-p") {
		t.Errorf("nmap implicit-port added -p: %q", impArgs)
	}

	v6, v4 := net.ParseIP("2001:db8::1"), net.ParseIP("192.0.2.7")
	for _, tc := range []struct {
		raw      string
		sel      net.IP
		wantV6   bool
		wantType string
	}{
		{"example.com", v6, true, "AAAA"},
		{"example.com", v4, false, "A"},
		{"example.com", nil, false, ""},
		{"[2001:db8::1]:443", nil, true, ""},
		{"1.1.1.1", v6, false, ""},
	} {
		tgt := mustTarget(t, tc.raw)
		tools := toolsFor(tgt, "linux", toolBind{})
		nArgs, _, _ := toolByKey(t, tools, "n").Build(tgt, tc.sel)
		if slices.Contains(nArgs, "-6") != tc.wantV6 {
			t.Errorf("%q sel=%v: nmap -6=%v, want %v", tc.raw, tc.sel, slices.Contains(nArgs, "-6"), tc.wantV6)
		}
		if tc.wantType != "" {
			dArgs, _, _ := toolByKey(t, tools, "d").Build(tgt, tc.sel)
			if !slices.Contains(dArgs, tc.wantType) {
				t.Errorf("%q sel=%v: dig missing record type %s in %q", tc.raw, tc.sel, tc.wantType, dArgs)
			}
		}
	}

	// LAN discovery requires confirmation, binds source/iface, and describes scope.
	src := netip.MustParseAddr("192.168.12.34")
	lan := lanDiscoveryTool(src, "lan-test", "192.168.12.0/24")
	lanArgs, _, lanDisp := lan.Build(nil, nil)
	if !lan.Confirm || !lan.Available || lan.Bin != "" || len(lanArgs) != 0 || lan.lanSource != src || lan.lanIface != "lan-test" {
		t.Fatalf("lanDiscoveryTool unexpected: %+v", lan)
	}
	for _, want := range []string{"ICMP echo", "TCP 80/443", "neighbor cache", "192.168.12.34", "192.168.12.0/24"} {
		if !strings.Contains(lanDisp, want) {
			t.Errorf("LAN display missing %q: %q", want, lanDisp)
		}
	}

	// POSIX and PowerShell display quoting.
	if got := shellArgs([]string{"-w", `%{http_code}\n`, "https://x"}); got != `-w '%{http_code}\n' https://x` {
		t.Errorf("shellArgs = %q", got)
	}
	if got := psArgs([]string{"-w", `%{http_code}\n`, "it's", "https://x"}); got != `-w '%{http_code}\n' 'it''s' https://x` {
		t.Errorf("psArgs = %q", got)
	}
}

func TestListBindingsDoNotCollideWithToolHotkeys(t *testing.T) {
	tgt := mustTarget(t, "example.com:443")
	for _, preset := range presets {
		km := newKeymap(preset.preset)
		for _, goos := range []string{"linux", "darwin", "windows"} {
			for _, tool := range toolsFor(tgt, goos, toolBind{}) {
				if act, ok := km.lookup(ctxList, []string{tool.Key}); ok && (act != actPause || tool.Key != "p") {
					t.Errorf("%s/%s: tool %q shadowed by action %d", preset.name, goos, tool.Key, act)
				}
				if km.isPrefix(ctxList, []string{tool.Key}) {
					t.Errorf("%s/%s: tool %q swallowed by chord prefix", preset.name, goos, tool.Key)
				}
			}
		}
		for _, tool := range newModel(tgt, false).tools {
			m := newModel(tgt, false)
			m.keys = km
			for i := range m.tools {
				m.tools[i].Available = false
			}
			m = pressed(t, m, keyPress(tool.Key))
			if m.confirmTool == nil && m.cur.name != tool.Name {
				t.Errorf("%s: %q opened %q, want %q", preset.name, tool.Key, m.cur.name, tool.Name)
			}
		}
	}
}
