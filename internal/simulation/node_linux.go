//go:build linux

package simulation

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// resolvConf is the path a node's resolver configuration is bound over. The
// bind lives in the node's own mount namespace, since the host's file is not
// writable from the director's user namespace, and would not be touched even
// if it were.
const resolvConf = "/etc/resolv.conf"

// nsswitchConf is the name-service switch glibc reads for every lookup. The
// host's copy can name a source that answers from a host daemon over a Unix
// socket, such as systemd-resolved's resolve module. Network namespaces do not
// scope path-based sockets, so the node would be answered by the host.
const nsswitchConf = "/etc/nsswitch.conf"

// hostsFile is the static name table the files source reads before DNS. The
// host's copy can map a name to an address the node was never meant to reach,
// so every node gets its own table instead.
const hostsFile = "/etc/hosts"

// nodeHosts is each node's static table: loopback only, so localhost still
// resolves to the node's own loopback and no host entry does.
const nodeHosts = "127.0.0.1 localhost\n::1 localhost\n"

// RunNode is the node holder: the process that owns one simulated machine's
// network and mount namespaces. It is spawned by the director as
// `netdoc-sim __node <config.json>` with those namespaces already created by
// clone(2), so all it has to do is furnish them and stay alive.
//
// It never touches the network itself. The director does the wiring from
// outside via nsenter, which keeps the holder small enough to read in one go.
func RunNode(ctx context.Context, cfgPath string, stdin io.Reader, stdout, stderr io.Writer) (err error) {
	// #nosec G304 -- production supplies a run-owned path; the internal command can select another, but this unprivileged read is parsed before use and performs no write.
	blob, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var cfg nodeConfig
	if err := json.Unmarshal(blob, &cfg); err != nil {
		return fmt.Errorf("%s: %w", cfgPath, err)
	}
	if err := bindNSSwitch(filepath.Dir(cfgPath), cfg.Name); err != nil {
		return err
	}
	if err := bindNodeFile(filepath.Dir(cfgPath), cfg.Name, "hosts", hostsFile, []byte(nodeHosts)); err != nil {
		return err
	}
	if cfg.Resolver != "" {
		if err := bindResolver(filepath.Dir(cfgPath), cfg.Name, cfg.Resolver); err != nil {
			return err
		}
	}
	if cfg.EnableIPv6 {
		if err := enableIPv6(); err != nil {
			return err
		}
	}
	if cfg.ForwardIPv4 {
		if err := enableForwarding(ipv4ForwardPath, "IPv4"); err != nil {
			return err
		}
	}
	if cfg.ForwardIPv6 {
		if err := enableForwarding(ipv6ForwardPath, "IPv6"); err != nil {
			return err
		}
	}
	if cfg.ForwardingStatus != "" && (cfg.ForwardIPv4 || cfg.ForwardIPv6) {
		status, err := json.Marshal(forwardingStatus{IPv4: cfg.ForwardIPv4, IPv6: cfg.ForwardIPv6})
		if err != nil {
			return err
		}
		if err := os.WriteFile(cfg.ForwardingStatus, status, 0o600); err != nil {
			return fmt.Errorf("record namespace forwarding: %w", err)
		}
	}
	fmt.Fprintln(stdout, holderNSReady)

	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != holderStart {
		return errNoStart
	}
	recorder, err := openEvidenceRecorder(cfg.Evidence, cfg.Name)
	if err != nil {
		return fmt.Errorf("open evidence recording for node %q: %w", cfg.Name, err)
	}
	defer func() { err = finishEvidenceRecording(err, recorder) }()
	closers, dns, err := startServices(ctx, cfg.Services, cfg.Addresses, cfg.Resolver, cfg.TrustDir, recorder)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := closeServices(closers); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("stop services for node %q: %w", cfg.Name, closeErr))
		}
	}()
	fmt.Fprintln(stdout, holderServicesReady)

	return serveHolderCommands(ctx, stdin, stdout, dns, recorder)
}

func finishEvidenceRecording(err error, recorder *evidenceRecorder) error {
	closeErr := recorder.Close()
	if closeErr == nil {
		return err
	}
	if err == nil || errors.Is(closeErr, err) {
		return closeErr
	}
	return errors.Join(err, closeErr)
}

const ipv4ForwardPath = "/proc/sys/net/ipv4/ip_forward"
const ipv6ForwardPath = "/proc/sys/net/ipv6/conf/all/forwarding"

var ipv6DisablePaths = []string{
	"/proc/sys/net/ipv6/conf/all/disable_ipv6",
	"/proc/sys/net/ipv6/conf/default/disable_ipv6",
}

type forwardingStatus struct {
	IPv4 bool `json:"ipv4"`
	IPv6 bool `json:"ipv6"`
}

// enableIPv4Forwarding runs in the router holder's network namespace. Linux
// virtualizes this sysctl per network namespace; writing it here cannot alter
// the director or host value. The status file lets the director report the
// value read back from this exact namespace without invoking a shell.
func enableForwarding(path, family string) error {
	if err := os.WriteFile(path, []byte("1\n"), 0o600); err != nil {
		return fmt.Errorf("enable namespace %s forwarding: %w", family, err)
	}
	// #nosec G304 -- callers pass only the fixed namespaced forwarding sysctls above.
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("verify namespace %s forwarding: %w", family, err)
	}
	if strings.TrimSpace(string(raw)) != "1" {
		return fmt.Errorf("namespace %s forwarding remained %q", family, strings.TrimSpace(string(raw)))
	}
	return nil
}

func enableIPv6() error {
	for _, path := range ipv6DisablePaths {
		if err := os.WriteFile(path, []byte("0\n"), 0o600); err != nil {
			return fmt.Errorf("enable IPv6 in simulator namespace through %s: %w", path, err)
		}
		// #nosec G304 -- ipv6DisablePaths is the fixed sysctl list above.
		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("verify IPv6 in simulator namespace through %s: %w", path, err)
		}
		if strings.TrimSpace(string(raw)) != "0" {
			return fmt.Errorf("simulator namespace IPv6 remained disabled at %s", path)
		}
	}
	return nil
}

// bindResolver points this node at its own nameserver by bind-mounting a
// generated resolv.conf over the system one. The mount is confined to this
// process's mount namespace, which was created with clone(2) and made private,
// so it is invisible to the host and to every other node, which is what lets
// two simulated machines disagree about who their resolver is.
func bindResolver(dir, node, resolver string) error {
	src := filepath.Join(dir, node+"-resolv.conf")
	// #nosec G306 -- resolv.conf is conventionally world-readable and contains no secret.
	if err := os.WriteFile(src, []byte("nameserver "+resolver+"\n"), 0o644); err != nil {
		return err
	}
	if err := syscall.Mount(src, resolvConf, "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind %s over %s: %w", src, resolvConf, err)
	}
	return nil
}

// bindNSSwitch gives this node nodeNSSwitch's version of the host's switch. A
// host without the file has no switch to inherit, so nothing is replaced.
func bindNSSwitch(dir, node string) error {
	host, err := os.ReadFile(nsswitchConf)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	content, err := nodeNSSwitch(host)
	if err != nil {
		return err
	}
	return bindNodeFile(dir, node, "nsswitch.conf", nsswitchConf, content)
}

// bindNodeFile writes content into the holder's workspace and bind-mounts it
// over target in this process's private mount namespace, so the host's file is
// untouched and every other node keeps its own. A target the host does not have
// is skipped: there is nothing for the node to inherit.
func bindNodeFile(dir, node, kind, target string, content []byte) error {
	if _, err := os.Stat(target); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	src := filepath.Join(dir, node+"-"+kind)
	// #nosec G306 -- generated name-service files are world-readable and contain no secret.
	if err := os.WriteFile(src, content, 0o644); err != nil {
		return err
	}
	if err := syscall.Mount(src, target, "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind %s over %s: %w", src, target, err)
	}
	return nil
}

// nodeNSSwitch returns the host's name-service switch with every hosts database
// removed and "hosts: files dns" appended: the node's own /etc/hosts, then the
// node's own resolver. Every other database is copied verbatim, so passwd and
// the rest behave as they do on the host.
//
// glibc matches the database name without regard to case or surrounding
// spacing, and the last hosts line wins, so every line whose trimmed name is
// hosts, in any case, goes. A line ending in a backslash continues onto the
// next line, and glibc versions disagree about how far that goes. The simulator
// refuses such a file rather than guess which hosts database the host meant.
func nodeNSSwitch(host []byte) ([]byte, error) {
	var out bytes.Buffer
	for n, line := range strings.SplitAfter(string(host), "\n") {
		code, _, _ := strings.Cut(line, "#")
		code = strings.TrimSpace(code)
		if strings.HasSuffix(code, `\`) {
			return nil, fmt.Errorf("line %d of the host's nsswitch.conf continues onto the next line with a backslash; the simulator cannot tell which hosts database that file means, so it does not build the node's name service from it", n+1)
		}
		if key, _, ok := strings.Cut(code, ":"); ok && strings.EqualFold(strings.TrimSpace(key), "hosts") {
			continue
		}
		out.WriteString(line)
	}
	if n := out.Len(); n > 0 && out.Bytes()[n-1] != '\n' {
		out.WriteByte('\n')
	}
	out.WriteString("hosts: files dns\n")
	return out.Bytes(), nil
}
