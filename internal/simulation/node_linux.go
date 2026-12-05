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
	"slices"
	"strings"
	"syscall"
)

// hostEtc is the host's configuration directory. Each node is given a private
// tree of it, mounted over this path in that node's mount namespace only.
const hostEtc = "/etc"

// vendorEtc holds a distribution's default copies of the files in hostEtc. It is
// read only for the name-service switch, and only when hostEtc has none.
const vendorEtc = "/usr/etc"

// nodeEtcFiles are the host entries the simulator writes itself instead of
// binding through. They are the files glibc reads for name service: the switch
// that orders the sources, the static table the files source reads, the
// resolver configuration, and host.conf. The host's copies can name a source
// that answers from a host daemon, such as systemd-resolved's resolve module,
// or map a name to an address the node was never meant to reach.
var nodeEtcFiles = []string{"nsswitch.conf", "hosts", "resolv.conf", "host.conf"}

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
	// #nosec G304 G703 -- production supplies a run-owned path; the internal command can select another, but this unprivileged read is parsed before use and performs no write.
	blob, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var cfg nodeConfig
	if err := json.Unmarshal(blob, &cfg); err != nil {
		return fmt.Errorf("%s: %w", cfgPath, err)
	}
	if err := buildNodeEtc(filepath.Dir(cfgPath), cfg.Name, cfg.Resolver); err != nil {
		return err
	}
	if err := maskRuntimeDirs(); err != nil {
		return fmt.Errorf("node %s: %w", cfg.Name, err)
	}
	if cfg.EnableIPv6 {
		if err := enableIPv6(); err != nil {
			return err
		}
	}
	// A read-only /proc/sys (rootless Podman) refuses the global IPv4 switch. The
	// director then enables forwarding on each router interface, which exists
	// only once the director has wired it, so the status file says so.
	perInterfaceIPv4 := false
	if cfg.ForwardIPv4 {
		if err := enableForwarding(ipv4ForwardPath, "IPv4"); errors.Is(err, syscall.EROFS) {
			perInterfaceIPv4 = true
		} else if err != nil {
			return err
		}
	}
	if cfg.ForwardIPv6 {
		if err := enableForwarding(ipv6ForwardPath, "IPv6"); err != nil {
			return err
		}
	}
	if cfg.ForwardingStatus != "" && (cfg.ForwardIPv4 || cfg.ForwardIPv6) {
		status, err := json.Marshal(forwardingStatus{IPv4: cfg.ForwardIPv4, IPv6: cfg.ForwardIPv6, IPv4PerInterface: perInterfaceIPv4})
		if err != nil {
			return err
		}
		if err := os.WriteFile(cfg.ForwardingStatus, status, 0o600); err != nil {
			return fmt.Errorf("record namespace forwarding: %w", err)
		}
	}
	fmt.Fprintln(stdout, holderNSReady)

	line, err := bufio.NewReader(stdin).ReadString('\n')
	// Nothing at all before EOF is the director closing its end on purpose: an
	// aborted setup tearing down a holder that was never started. That is a
	// clean stop, not a failure for the director to report as teardown.
	if errors.Is(err, io.EOF) && line == "" {
		return nil
	}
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
	// IPv4PerInterface means the global IPv4 switch was refused and the director
	// must enable forwarding on this router's interfaces with ForwardCommand.
	IPv4PerInterface bool `json:"ipv4_per_interface,omitempty"`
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
		// A namespace that already has IPv6 enabled needs no write. Rootless
		// Podman mounts /proc/sys read-only, and the kernel refuses even a write
		// of the value already held, so this is what lets an IPv6 node start
		// there. A value that has to change is still written and verified below.
		// #nosec G304 -- ipv6DisablePaths is the fixed sysctl list above.
		if raw, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(raw)) == "0" {
			continue
		}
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

// buildNodeEtc gives the node a private /etc and mounts it over the host's in the
// holder's mount namespace, which was made private when it was cloned. The tree
// is a tmpfs the host never sees. It holds plain copies of the files the
// simulator generates, bind mounts of the host's other entries, and the host's
// symlinks. The host's /etc is not written.
//
// A bind mount still exposes in-place edits to its source file. If the host
// replaces the source pathname by rename, the mount keeps the original file.
// The generated files live in the node's own tmpfs, isolated from both changes.
func buildNodeEtc(dir, node, resolver string) error {
	files, err := nodeEtcContents(resolver)
	if err != nil {
		return fmt.Errorf("node %s: %w", node, err)
	}
	root := filepath.Join(dir, node+"-etc")
	// The tmpfs mounted here sets its own mode, so the mount point's is only 0750.
	// #nosec G703 -- root is inside this holder's own workspace, named by its config file.
	if err := os.Mkdir(root, 0o750); err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", root, "tmpfs", 0, "mode=0755"); err != nil {
		return fmt.Errorf("node %s: mount private %s: %w", node, hostEtc, err)
	}
	entries, err := os.ReadDir(hostEtc)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if slices.Contains(nodeEtcFiles, entry.Name()) {
			continue
		}
		if err := passThroughEtcEntry(root, entry.Name()); err != nil {
			return fmt.Errorf("node %s: host %s/%s: %w", node, hostEtc, entry.Name(), err)
		}
	}
	for name, content := range files {
		// #nosec G306 G703 -- generated name-service files are world-readable and contain no secret, and root is this holder's own workspace.
		if err := os.WriteFile(filepath.Join(root, name), content, 0o644); err != nil {
			return err
		}
	}
	// Recursive, so the bind mounts made under root come along with it.
	if err := syscall.Mount(root, hostEtc, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("node %s: mount private %s over %s: %w", node, hostEtc, hostEtc, err)
	}
	return nil
}

// runtimeDirNames are the host paths that hold daemon sockets. glibc reaches nscd
// through the path it was compiled with, and a network namespace does not scope
// Unix socket paths, so a node would otherwise be answered from the host's nscd
// cache, and from any systemd or other daemon socket under /run. Only the ones
// that exist when a node starts are masked; see maskRuntimeDirs.
var runtimeDirNames = []string{"/run", "/var/run"}

// runtimeDirs returns the real paths of the host's runtime directories, skipping
// any that do not exist, any that resolve to one already listed, and any that lie
// under another listed one. A directory under another is already hidden by that
// mask, and mounting it again fails once the outer mask has emptied its parent.
func runtimeDirs() ([]string, error) {
	var resolved []string
	for _, name := range runtimeDirNames {
		r, err := filepath.EvalSymlinks(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !slices.Contains(resolved, r) {
			resolved = append(resolved, r)
		}
	}
	var dirs []string
	for _, d := range resolved {
		covered := false
		for _, o := range resolved {
			if o != d && pathWithin(d, o) {
				covered = true
				break
			}
		}
		if !covered {
			dirs = append(dirs, d)
		}
	}
	return dirs, nil
}

// maskRuntimeDirs covers the host's runtime directories that exist now with an
// empty tmpfs in this holder's mount namespace, so the node sees no host socket
// under them. The mount is private to the holder, so a socket the host creates
// later under a masked directory is hidden the same way. A directory that is
// absent now is not masked, and one created later stays visible to the node.
func maskRuntimeDirs() error {
	dirs, err := runtimeDirs()
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		if err := syscall.Mount("tmpfs", dir, "tmpfs", 0, "mode=0755"); err != nil {
			return fmt.Errorf("mask %s: %w", dir, err)
		}
	}
	return nil
}

// rejectWorkspaceUnderRuntimeDir refuses a workspace that the mask would hide from
// the holders that must read it. It compares the path the workspace will occupy,
// with every symlink followed, so a TMPDIR that reaches a runtime directory through
// a link, a missing directory or a relative path is refused. The default temporary
// directory is checked the same way, since it can be a link too. Nothing is
// created while deciding.
func rejectWorkspaceUnderRuntimeDir(work string) error {
	resolved, err := resolveWorkspacePath(work)
	if err != nil {
		return fmt.Errorf("workspace %s: %w", work, err)
	}
	for _, name := range runtimeDirNames {
		// MkdirAll can create a missing runtime directory before the holder starts.
		dir, err := resolveWorkspacePath(name)
		if err != nil {
			// A dangling runtime link stays absent unless workspace creation
			// supplies the component missing from its resolved target.
			var missing *fs.PathError
			if !errors.Is(err, fs.ErrNotExist) || !errors.As(err, &missing) {
				return err
			}
			dir = missing.Path
		}
		if pathWithin(resolved, dir) {
			return fmt.Errorf("workspace %s is under %s, which the simulated nodes mask; set TMPDIR elsewhere", resolved, dir)
		}
	}
	return nil
}

// resolveWorkspacePath returns the absolute path work will occupy, with every
// symlink followed. work comes from workspaceFor, already cleaned, so its only
// ".." are leading ones. The kernel reads those against the physical working
// directory when createWorkspace makes the directory, so they are joined onto
// that directory, not onto $PWD, which os.Getwd can return and which may name a
// symlink. Only the deepest existing ancestor can hold a link, so that one is
// resolved and the part below it, which does not exist, is appended as written.
// Anything other than plain absence on the way is an error, so the caller refuses
// the workspace: a dangling link, a path through a file, or no working directory.
func resolveWorkspacePath(work string) (string, error) {
	var abs string
	if filepath.IsAbs(work) {
		abs = filepath.Clean(work)
	} else {
		wd, err := syscall.Getwd()
		if err != nil {
			return "", fmt.Errorf("working directory: %w", err)
		}
		abs = filepath.Join(wd, work)
	}
	parts := strings.Split(abs, "/")
	for i := len(parts); i >= 1; i-- {
		prefix := strings.Join(parts[:i], "/")
		if prefix == "" {
			prefix = "/"
		}
		// Lstat, so a dangling link is seen here and reported by EvalSymlinks.
		if _, err := os.Lstat(prefix); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return "", err
		}
		resolved, err := filepath.EvalSymlinks(prefix)
		if err != nil {
			return "", err
		}
		return filepath.Join(append([]string{resolved}, parts[i:]...)...), nil
	}
	return "", errors.New("no existing ancestor")
}

// pathWithin reports whether p is dir or lies under it. Both are clean absolute
// paths, and the separator is part of the test, so /run2 is not under /run.
func pathWithin(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// passThroughEtcEntry gives the node the host's /etc entry name. A symlink is
// recreated as a symlink with the same target, and a file or directory is bind
// mounted. Other file types are left out: no name service reads them.
func passThroughEtcEntry(root, name string) error {
	src := filepath.Join(hostEtc, name)
	dst := filepath.Join(root, name)
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	switch mode := info.Mode(); {
	case mode&fs.ModeSymlink != 0:
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(target, dst)
	case mode.IsDir():
		// #nosec G703 -- dst is inside this holder's own tmpfs root, which is named by its workspace.
		if err := os.Mkdir(dst, 0o750); err != nil {
			return err
		}
		return syscall.Mount(src, dst, "", syscall.MS_BIND|syscall.MS_REC, "")
	case mode.IsRegular():
		// #nosec G302 G304 G703 -- dst is a name this holder just chose inside its own tmpfs root, created exclusively, and it is world-readable like the host's file it copies.
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		return syscall.Mount(src, dst, "", syscall.MS_BIND, "")
	}
	return nil
}

// nodeEtcContents returns the files the simulator writes into the node's /etc.
// The name-service switch is the host's with its hosts database replaced. The
// resolver file names the node's own resolver, or none, so the host's
// nameservers never reach a node.
func nodeEtcContents(resolver string) (map[string][]byte, error) {
	host, err := hostNSSwitch(hostEtc, vendorEtc)
	if err != nil {
		return nil, err
	}
	nss, err := nodeNSSwitch(host)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{
		"nsswitch.conf": nss,
		"hosts":         []byte(nodeHosts),
		"resolv.conf":   resolvConfContents(resolver),
	}
	hostConf, present, err := readHostFile(filepath.Join(hostEtc, "host.conf"))
	if err != nil {
		return nil, err
	}
	if present {
		files["host.conf"] = hostConf
	}
	return files, nil
}

// resolvConfContents names the node's resolver. "domain ." sets the node's search
// suffix to nothing. Without a search or domain line, glibc and Go take a suffix
// from the hostname, so a node named host.example would resolve the short name
// example through example, and the simulated zone may serve that name. A node
// without a resolver gets no nameserver line, so glibc and musl query the node's
// own loopback instead of any host resolver.
func resolvConfContents(resolver string) []byte {
	if resolver == "" {
		return []byte("domain .\n")
	}
	return []byte("domain .\nnameserver " + resolver + "\n")
}

// hostNSSwitch returns the host's name-service switch, or nil when neither
// directory has one, in which case the node's switch is only its generated
// hosts line. The host's /etc copy wins. The vendor copy in /usr/etc is read only
// when /etc has no file at all, since that is the layout a distribution ships
// without an administrator's file. A broken entry is an error, never a silent
// fallback, because a dangling symlink means the host is misconfigured.
func hostNSSwitch(etc, vendor string) ([]byte, error) {
	for _, dir := range []string{etc, vendor} {
		blob, present, err := readHostFile(filepath.Join(dir, "nsswitch.conf"))
		if err != nil {
			return nil, err
		}
		if present {
			return blob, nil
		}
	}
	return nil, nil
}

// readHostFile returns a host file's contents and whether the host has the file.
// A missing path is absent. A symlink that does not resolve, or a path that is
// not a regular file once resolved, is an error: the host is broken, and a node
// must not quietly stop inheriting the file.
func readHostFile(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		if info, err = os.Stat(path); err != nil {
			return nil, false, fmt.Errorf("%s is a symlink that does not resolve: %w", path, err)
		}
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s is not a regular file or a symlink to one", path)
	}
	// #nosec G304 -- path is a fixed host configuration file under /etc or /usr/etc, read only to be carried into the node.
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	return blob, true, nil
}

// nodeNSSwitch returns the host's name-service switch with every hosts database
// removed and "hosts: files dns" appended: the node's own /etc/hosts, then the
// node's own resolver. Every other database is copied verbatim, so passwd and
// the rest behave as they do on the host.
//
// glibc reads the database name exactly, so a "HOSTS:" line is not a hosts line
// to it and it ignores one. That holds on glibc 2.36, 2.39, 2.41, 2.42, 2.43 and
// 2.44. The last "hosts:" line wins, and every line whose trimmed name is hosts,
// in any case, goes anyway, so no mixed-case copy of the host's rule survives in
// the node's file.
//
// A line ending in a backslash is refused. None of those glibc versions joins it
// to the next line, so the refusal is conservative policy, not evidence that glibc
// disagrees. Earlier results that suggested a join came from a fixture that wrote
// a literal backslash and n rather than a newline.
func nodeNSSwitch(host []byte) ([]byte, error) {
	var out bytes.Buffer
	for n, line := range strings.SplitAfter(string(host), "\n") {
		code, _, _ := strings.Cut(line, "#")
		code = strings.TrimSpace(code)
		if strings.HasSuffix(code, `\`) {
			return nil, fmt.Errorf("line %d of the host's nsswitch.conf ends in a backslash; the simulator does not guess how such a line is read, so it does not build the node's name service from it", n+1)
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
