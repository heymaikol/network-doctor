package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/compare"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/peer"
	"github.com/heymaikol/network-doctor/v2/internal/profile"
	"github.com/heymaikol/network-doctor/v2/internal/remote"
	"github.com/heymaikol/network-doctor/v2/internal/textsafe"
	"github.com/heymaikol/network-doctor/v2/internal/ui"
)

// version is what -version reports and what artifacts stamp. Run sets it
// from the build version the entrypoint resolved.
var version = "dev"

// Run drives the whole CLI and returns the exit code. buildVersion is what
// the entrypoint's -ldflags "-X main.version=..." stamped, "dev" for a local
// build; the module version stamped into the binary takes over there.
func Run(buildVersion string, args []string, stdout, stderr io.Writer) int {
	if info, ok := debug.ReadBuildInfo(); ok {
		version = versionString(buildVersion, info.Main.Version)
	} else {
		version = buildVersion
	}
	return run(args, stdout, stderr)
}

// versionString picks what -version reports: the build-time injected value
// when there is one, else the module version stamped into the binary, so a
// plain `go install ...@vX.Y.Z` build doesn't introduce itself as "dev".
func versionString(injected, module string) string {
	if injected == "dev" && module != "" && module != "(devel)" {
		return module
	}
	return injected
}

func run(args []string, stdout, stderr io.Writer) int {
	// The word alone is a question, not a host to check. For a machine with that
	// name write "netdoc -- help".
	if len(args) == 1 {
		switch args[0] {
		case "help":
			args = []string{"-h"}
		case "version":
			args = []string{"--version"}
		}
	}
	// The far end of --via, checked before the flag set exists. It is not a
	// flag: it never appears in --help, on a man page, or in a completion,
	// because it is one netdoc talking to another and there is nothing for a
	// person to spell here. Nothing may be combined with it either, which is
	// what makes the remote command line a fixed string with no user text in
	// it. From here on its stdout is the protocol and carries one JSON object;
	// everything meant for a human goes to stderr.
	if len(args) > 0 && remote.IsWorkerFlag(args[0]) {
		if len(args) != 1 {
			fmt.Fprintf(stderr, "netdoc: %s takes no other arguments\n", remote.WorkerFlag)
			return 2
		}
		return runRemoteWorker(context.Background(), stdout, stderr)
	}
	fs := flag.NewFlagSet("netdoc", flag.ContinueOnError)
	profiles := profile.Builtins()
	// Buffered, not stderr: the flag package quotes nothing, so an undefined
	// flag name made of escape bytes would land on the terminal verbatim.
	var flagErr bytes.Buffer
	fs.SetOutput(&flagErr)
	// Suppress the automatic usage dump: an explicit -help prints the full
	// usage on stdout and exits 0, a parse error gets only a one-line hint.
	fs.Usage = func() {}
	toolbox := fs.Bool("toolbox", false, "start in toolbox mode")
	bluetooth := fs.Bool("bluetooth", false, "inspect local Bluetooth adapters on Linux, optionally followed by device for a private address prompt")
	jsonOut := fs.Bool("json", false, "run the checks headless and print a JSON report")
	save := fs.String("save", "", "run the checks headless and write a diagnostic snapshot to `file` (.ndoc)")
	support := fs.String("support", "", "run the checks headless and write a sanitized support snapshot to `file` (.ndoc)")
	compareMode := fs.Bool("compare", false, "compare two saved snapshots given as arguments; runs no probes")
	twoSided := fs.Bool("two-sided", false, "localize a failure from two saved snapshots, or from local and -via live runs")
	routeA := fs.String("route-a", "", "with offline -two-sided, add the routing context of topology `file` to side A; runs no probes")
	routeB := fs.String("route-b", "", "with offline -two-sided, add the routing context of topology `file` to side B; runs no probes")
	explain := fs.Bool("explain", false, "explain how traffic to a destination should leave a topology file; runs no probes")
	failSpec := fs.String("fail", "", "with -explain, simulate router `node` or interface node:interface failing in the recorded forwarding; runs no probes")
	failOSPF := fs.String("fail-ospf", "", "with -explain, simulate losing the OSPF adjacency `node:interface:neighbor` in the recorded forwarding, with the interface still up; runs no probes")
	failNextHop := fs.String("fail-next-hop", "", "with -explain, simulate one node losing the recorded next hop `node[@vrf]:address[%interface]`, with the interface and the next hop's node still up; runs no probes")
	changePolicy := fs.String("change-route-policy", "", "with -explain, apply recorded FRR policy `node:vrf:import|export:peer:policy`; unproven recomputation stays unknown; runs no probes")
	sourcesSpec := fs.String("sources", "", "with -explain and a failure flag, simulate that failure from each source in a comma-separated `list` of node[@vrf], or from every modeled node with all; runs no probes")
	importFRR := fs.String("import-frr-ospf", "", "import the FRR OSPF captures named by manifest `file`; runs no probes")
	writeTopology := fs.String("write-topology", "", "with -import-frr-ospf or -import-tunnels, write the topology to `file` only when every capture and record is accepted")
	importTunnels := fs.String("import-tunnels", "", "import the tunnel captures named by manifest `file` onto the base topology it names; runs no probes")
	importBGP := fs.String("import-frr-bgp", "", "import the FRR BGP summary and route captures named by manifest `file`; runs no probes")
	failBGPSession := fs.String("fail-bgp-session", "", "with -import-frr-bgp, simulate losing the BGP session `node:peer` in one node's recorded BGP table, assuming every path from the peer is removed; the forwarding impact stays unknown")
	withdrawBGP := fs.String("withdraw-bgp", "", "with -import-frr-bgp, simulate peer withdrawing a prefix from one node's recorded BGP table, as `node:peer:prefix`; the forwarding impact stays unknown")
	watch := fs.Bool("watch", false, "continuously re-run checks (with -json, stream one report per line)")
	watchInterval := fs.Duration("watch-interval", ui.WatchEvery, "pause between -watch passes, from the end of one pass to the start of the next; at least 1s")
	profileName := fs.String("profile", "", "run a service `profile` ("+strings.Join(profiles.Names(), ", ")+"; use list to describe them)")
	var peerListen peerListenList
	fs.Var(&peerListen, "peer-listen", "listen for one authenticated peer on exact `IP:port`; repeat for the other address family")
	peerConnect := fs.Bool("peer-connect", false, "read a temporary pairing string securely and run a two-ended diagnosis")
	viaDest := fs.String("via", "", "run the checks on this SSH `destination` instead of on this machine")
	iface := fs.String("iface", "", "bind probes to an interface name or exact local IP")
	publicDNS := fs.String("public-dns", diagnostic.DefaultPublicDNS, "second-opinion DNS resolver IP; empty skips that check")
	var checks, skips probeList
	fs.Var(&checks, "check", "run stable probe IDs in `probe[,probe...]` form; repeatable")
	fs.Var(&skips, "skip", "skip stable probe IDs in `probe[,probe...]` form; repeatable")
	noReferenceEgress := fs.Bool("no-reference-egress", false, "make no connections to netdoc's own built-in reference services; the target, profile endpoints, and this machine's configured DNS and routing still apply")
	noHistory := fs.Bool("no-history", false, "don't read or write the saved target history")
	keys := fs.String("keys", "", "keybinding `preset` for the TUI: "+strings.Join(ui.KeyPresets(), " or "))
	casePreview := fs.Bool("case-preview", false, "offer an experimental Case view from supported results; interactive only")
	listChecks := fs.Bool("list-checks", false, "list stable probe IDs accepted by -check and -skip, then exit")
	showVersion := fs.Bool("version", false, "print version and exit")
	updateCheck := fs.Bool("update-check", false, "check GitHub for a newer stable netdoc release, print the answer, then exit")
	noUpdateCheck := fs.Bool("no-update-check", false, "don't check GitHub for a newer release when the interactive view opens; -update-check still answers when asked")
	timeout := fs.Duration("timeout", diagnostic.DefaultProbeTimeout, "per-check probe timeout")
	verifySSH := fs.Bool("verify-ssh", false, "check SSH authentication for TARGET: list the methods it offers, or verify one credential with -verify-auth; runs no probes")
	verifyAuth := fs.String("verify-auth", "", "with -verify-ssh, verify one `method`: password, key, or agent; omit it to list the methods instead")
	verifyKey := fs.String("verify-key", "", "with -verify-auth key, the private key `file` to verify")
	verifyAgentKey := fs.String("verify-agent-key", "", "with -verify-auth agent, the SHA256 `fingerprint` of the agent key to verify")
	verifyUser := fs.String("verify-user", "", "with -verify-ssh, the login `name`; default is the one in your SSH configuration")
	passwordStdin := fs.Bool("password-stdin", false, "with -verify-auth, read the password or key passphrase from one line of standard input")

	// The stdlib flag package stops parsing at the first non-flag argument;
	// peel positionals off and re-parse the remainder so flags are accepted
	// both before and after the target. A "--" that ends the options ends that
	// too: everything after it is positional, flags included.
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				// The flag package has consumed the word that asked.
				asked, _, _ := strings.Cut(strings.TrimLeft(args[len(args)-fs.NArg()-1], "-"), "=")
				if asked == "h" {
					_, _ = io.WriteString(stdout, shortUsage)
					return 0
				}
				printUsage(stdout, fs)
				return 0
			}
			if *bluetooth || strings.Contains(flagErr.String(), "for -bluetooth:") {
				fmt.Fprintln(stderr, bluetoothUsage)
			} else if msg := textsafe.Clean(strings.TrimSpace(flagErr.String())); msg != "" {
				fmt.Fprintln(stderr, msg)
			}
			fmt.Fprintln(stderr, "run 'netdoc -h' for help")
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		if endsOptions(fs, args[:len(args)-fs.NArg()]) {
			positional = append(positional, fs.Args()...)
			break
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
	set := setFlagNames(fs)
	if *casePreview && (*jsonOut || *toolbox || *watch || *viaDest != "" || *save != "" ||
		*support != "" || *profileName != "" || *compareMode || *twoSided || *explain ||
		*peerConnect || len(peerListen) != 0 || set["bluetooth"] || *verifySSH ||
		*updateCheck || set["import-frr-ospf"] || set["import-frr-bgp"] ||
		set["import-tunnels"] || set["write-topology"]) {
		fmt.Fprintln(stderr, "netdoc: --case-preview needs a regular interactive diagnosis")
		return 2
	}
	if set["bluetooth"] {
		if !*bluetooth || fs.NFlag() != 1 || len(positional) > 1 || len(positional) == 1 && positional[0] != "device" {
			fmt.Fprintln(stderr, bluetoothUsage)
			return 2
		}
		return runBluetooth(len(positional) == 1, stdout, stderr)
	}
	// One argument everywhere except the two artifact readings. With -via,
	// -two-sided is a live target run again and accepts at most one target.
	liveTwoSided := *twoSided && *viaDest != ""
	// The pause only means something to a Watch, so it is refused in every
	// mode, including the ones dispatched below, rather than being left for
	// the Watch path to notice.
	// -verify-ssh is its own mode: it reads one target and runs no probe, so
	// it is dispatched before the others, and refuses any mode or probe setting
	// it cannot honour by name.
	if msg := verifyFlagMisuse(set, *verifySSH); msg != "" {
		fmt.Fprintln(stderr, "netdoc:", msg)
		return 2
	}
	if *verifySSH {
		return runVerifySSH(positional, set, verifySSHFlags{
			auth: *verifyAuth, key: *verifyKey, agentKey: *verifyAgentKey, user: *verifyUser,
			passwordStdin: *passwordStdin, jsonOut: *jsonOut,
		}, stdout, stderr)
	}
	if set["watch-interval"] {
		if !*watch {
			fmt.Fprintln(stderr, "netdoc: -watch-interval requires -watch")
			interactiveArgumentHint(stdout, stderr, *jsonOut, "For one check, remove --watch-interval.")
			return 2
		}
		if err := ui.ValidateWatchInterval(*watchInterval); err != nil {
			fmt.Fprintln(stderr, "netdoc:", err)
			return 2
		}
	}
	// Route files only add context to an offline two-sided reading. Anywhere else
	// they would be silently ignored, so they are refused in every other run mode,
	// including -version, -list-checks, and -profile list, which exit below. Only
	// -help is earlier: flag parsing prints it and exits before any flag is checked.
	if set["route-a"] || set["route-b"] {
		if !*twoSided || liveTwoSided {
			fmt.Fprintln(stderr, "netdoc: -route-a and -route-b need offline -two-sided with two snapshot files")
			return 2
		}
		if (set["route-a"] && *routeA == "") || (set["route-b"] && *routeB == "") {
			fmt.Fprintln(stderr, "netdoc: -route-a and -route-b need a topology file name")
			return 2
		}
	}
	// A simulated failure only changes what -explain reads, so it is refused in
	// every other mode, for the same reason as the route files.
	if set["fail"] && (!*explain || *failSpec == "") {
		fmt.Fprintln(stderr, "netdoc: -fail needs -explain and a node or node:interface")
		return 2
	}
	if set["fail-ospf"] && (!*explain || *failOSPF == "" || set["fail"]) {
		fmt.Fprintln(stderr, "netdoc: -fail-ospf needs -explain and node:interface:neighbor, and no -fail")
		return 2
	}
	if set["fail-next-hop"] && (!*explain || *failNextHop == "" || set["fail"] || set["fail-ospf"]) {
		fmt.Fprintln(stderr, "netdoc: -fail-next-hop needs -explain and node[@vrf]:address[%interface], and no -fail or -fail-ospf")
		return 2
	}
	// The sources of a blast run are read against one simulated failure, so the
	// flag is refused without -explain, without a failure flag, or without a list.
	failSet := set["fail"] || set["fail-ospf"] || set["fail-next-hop"]
	if set["change-route-policy"] && (!*explain || *changePolicy == "" || failSet || set["sources"]) {
		fmt.Fprintln(stderr, "netdoc: -change-route-policy needs -explain and node:vrf:import|export:peer:policy, and no other failure selector or -sources")
		return 2
	}
	if set["sources"] && (!*explain || !failSet || *sourcesSpec == "") {
		fmt.Fprintln(stderr, "netdoc: -sources needs -explain, one of -fail, -fail-ospf, or -fail-next-hop, and a list of node[@vrf] or all")
		return 2
	}
	if liveTwoSided && len(positional) > 1 {
		fmt.Fprintln(stderr, "netdoc: live -two-sided accepts at most one target; remove -via to read two snapshot files")
		return 2
	}
	allowed := 1
	if *compareMode || *explain || *twoSided && !liveTwoSided {
		allowed = 2
	}
	// An import reads a manifest flag and writes an optional topology flag. It
	// takes no positional argument, since the manifest names every capture. The
	// BGP import reads a manifest flag alone.
	importSet := set["import-frr-ospf"] || set["write-topology"]
	bgpSet := set["import-frr-bgp"]
	tunnelSet := set["import-tunnels"]
	// A simulated withdrawal reads only the BGP import's route tables, so it is
	// refused in every other mode, the way -fail is refused outside -explain.
	if set["withdraw-bgp"] && (!bgpSet || *withdrawBGP == "") {
		fmt.Fprintln(stderr, "netdoc: -withdraw-bgp needs -import-frr-bgp and node:peer:prefix")
		return 2
	}
	// A run simulates one failure, as -fail-ospf excludes -fail.
	if set["fail-bgp-session"] && (!bgpSet || *failBGPSession == "" || set["withdraw-bgp"]) {
		fmt.Fprintln(stderr, "netdoc: -fail-bgp-session needs -import-frr-bgp and node:peer, and no -withdraw-bgp")
		return 2
	}
	if importSet || bgpSet || tunnelSet {
		allowed = 0
	}
	if len(positional) > allowed {
		// %q, not %v: argv is untrusted enough to matter, and quoting escapes
		// control bytes so an OSC 52 in an argument prints instead of running.
		fmt.Fprintf(stderr, "netdoc: unexpected arguments: %q\n", positional[allowed:])
		return 2
	}
	// Before -version and -list-checks, so a combination with them is refused
	// rather than answered by whichever flag is checked first.
	// The BGP check comes first: it refuses the OSPF flags by name, and the OSPF
	// runner would otherwise answer a BGP combination with its own message.
	if tunnelSet {
		return runTunnelImport(set, *importTunnels, *writeTopology, *jsonOut, stdout, stderr)
	}
	if bgpSet {
		return runFRRBGPImport(set, *importBGP, *withdrawBGP, *failBGPSession, *jsonOut, stdout, stderr)
	}
	if importSet {
		return runFRRImport(set, *importFRR, *writeTopology, *jsonOut, stdout, stderr)
	}
	if *showVersion {
		if len(positional) != 0 || fs.NFlag() != 1 {
			fmt.Fprintln(stderr, "netdoc: -version cannot be combined with a target or other flags; run 'netdoc --version' by itself")
			return 2
		}
		fmt.Fprintln(stdout, "netdoc", version)
		return 0
	}
	if *updateCheck {
		return runUpdateCheck(set, positional, *jsonOut, *noReferenceEgress, stdout, stderr)
	}
	if *listChecks {
		if len(positional) != 0 || fs.NFlag() != 1 {
			fmt.Fprintln(stderr, "netdoc: -list-checks cannot be combined with a target or other flags")
			return 2
		}
		for _, probe := range diagnostic.StableProbes() {
			fmt.Fprintf(stdout, "%s\t%s\n", probe.ID, probe.Name)
		}
		return 0
	}
	if set["profile"] && *profileName == "" {
		fmt.Fprintln(stderr, "netdoc: -profile needs a name; use -profile list to see available profiles")
		return 2
	}
	if *profileName == "list" {
		if len(positional) != 0 || fs.NFlag() != 1 {
			fmt.Fprintln(stderr, "netdoc: -profile list cannot be combined with a target or other flags")
			return 2
		}
		printProfiles(stdout, profiles)
		return 0
	}
	var profilePlan *profile.Plan
	// Before every other mode, and before a single probe flag is validated:
	// the artifact readings touch the network at no point, so settings that
	// decide what probes do have nothing to say about them. The live two-sided
	// form continues below because it does perform ordinary runs.
	if *compareMode && *twoSided {
		fmt.Fprintln(stderr, "netdoc: -compare and -two-sided cannot be combined")
		return 2
	}
	// Explain reads a topology file and a destination. Like compare it runs no
	// probe, so it is dispatched here, before any probe setting is checked.
	if *explain {
		if *compareMode || *twoSided {
			fmt.Fprintln(stderr, "netdoc: -explain cannot be combined with -compare or -two-sided")
			return 2
		}
		return runExplain(positional, set, *jsonOut, *failSpec, *failOSPF, *failNextHop, *sourcesSpec, *changePolicy, stdout, stderr)
	}
	if *compareMode {
		return runCompare(positional, set, *jsonOut, stdout, stderr)
	}
	// The second reading of the same two files, and headless and probe-free for
	// the same reason: it asks where a failure is rather than what changed, and
	// everything it answers with comes out of the artifacts.
	if *twoSided && !liveTwoSided {
		return runTwoSided(positional, set, routeFiles{a: *routeA, b: *routeB}, *jsonOut, stdout, stderr)
	}
	if liveTwoSided && rejectLiveTwoSidedFlags(set, stderr) {
		return 2
	}
	if *profileName != "" {
		definition, ok := profiles.Lookup(*profileName)
		if !ok {
			fmt.Fprintf(stderr, "netdoc: -profile: unknown profile %q; available profiles: %s\n", textsafe.Clean(*profileName), strings.Join(profiles.Names(), ","))
			return 2
		}
		rawTarget := ""
		if len(positional) == 1 {
			rawTarget = positional[0]
		}
		plan, err := definition.Plan(rawTarget)
		if err != nil {
			fmt.Fprintln(stderr, "netdoc: -profile:", textsafe.Clean(err.Error()))
			return 2
		}
		profilePlan = &plan
	}
	if err := diagnostic.ValidateProbeTimeout(*timeout); err != nil {
		fmt.Fprintln(stderr, "netdoc:", err)
		return 2
	}
	peerMode := len(peerListen) > 0 || *peerConnect
	if len(peerListen) > 0 && *peerConnect {
		fmt.Fprintln(stderr, "netdoc: -peer-listen and -peer-connect cannot be combined")
		return 2
	}
	if peerMode {
		for _, name := range []string{"toolbox", "watch", "profile", "check", "skip", "no-reference-egress", "public-dns", "no-history", "keys", "save", "support", "via"} {
			if set[name] {
				fmt.Fprintf(stderr, "netdoc: -%s cannot be combined with peer mode\n", name)
				return 2
			}
		}
		if len(positional) != 0 {
			fmt.Fprintln(stderr, "netdoc: a target cannot be combined with peer mode")
			return 2
		}
		if len(peerListen) > 0 && *iface != "" {
			fmt.Fprintln(stderr, "netdoc: -iface cannot be combined with -peer-listen; bind the exact interface address instead")
			return 2
		}
		if *timeout > peer.MaxOperationTimeout {
			fmt.Fprintf(stderr, "netdoc: peer mode -timeout cannot exceed %s\n", peer.MaxOperationTimeout)
			return 2
		}
	}
	if *jsonOut && *toolbox {
		fmt.Fprintln(stderr, "netdoc: -json and -toolbox cannot be combined")
		return 2
	}
	if profilePlan != nil {
		for _, name := range []string{"toolbox", "keys"} {
			if set[name] {
				fmt.Fprintf(stderr, "netdoc: -%s cannot be combined with -profile; profiles are headless\n", name)
				return 2
			}
		}
		if *watch && !*jsonOut {
			fmt.Fprintln(stderr, "netdoc: -watch with -profile requires -json")
			return 2
		}
	}
	// --via is headless, and both of these are the interactive session it does
	// not have. -watch is the sharper one: a watch is a session that keeps
	// re-running, and re-running it would be one SSH connection per pass, which
	// is a different feature and not this one.
	if *viaDest != "" {
		for _, name := range []string{"toolbox", "watch"} {
			if set[name] {
				fmt.Fprintf(stderr, "netdoc: -%s cannot be combined with -via\n", name)
				return 2
			}
		}
	}
	if *save != "" && *support != "" {
		fmt.Fprintln(stderr, "netdoc: -save and -support cannot be combined")
		return 2
	}
	artifact, artifactFlag := *save, "-save"
	if *support != "" {
		artifact, artifactFlag = *support, "-support"
	}
	if artifact != "" {
		if *toolbox {
			fmt.Fprintf(stderr, "netdoc: %s and -toolbox cannot be combined\n", artifactFlag)
			return 2
		}
		// A snapshot is one finished run, and -watch never finishes: writing
		// one per pass would leave whichever pass happened to be last, which is
		// not a decision to make silently. Recording a watch is its own
		// feature, and this is not it.
		if *watch {
			fmt.Fprintf(stderr, "netdoc: %s and -watch cannot be combined\n", artifactFlag)
			return 2
		}
		// Checked before any probe runs: a snapshot into a directory that is
		// not there is a typo, and finding out after several seconds of
		// network traffic helps nobody. This is the argument check every other
		// flag gets, not a claim that the write will succeed.
		if dir := filepath.Dir(artifact); dir != "" {
			info, err := os.Stat(dir)
			if err != nil {
				fmt.Fprintln(stderr, "netdoc:", artifactFlag+":", textsafe.Clean(err.Error()))
				return 2
			}
			if !info.IsDir() {
				fmt.Fprintf(stderr, "netdoc: %s: %s is not a directory\n", artifactFlag, textsafe.Clean(dir))
				return 2
			}
		}
	}
	// An IP, never a hostname: resolving the second opinion through the
	// resolver it exists to cross-check would defeat the check. Empty is a
	// deliberate opt-out and the one value that isn't validated, because nothing is
	// dialed, so there is nothing to parse.
	if *publicDNS != "" {
		ip := net.ParseIP(*publicDNS)
		if ip == nil {
			fmt.Fprintf(stderr, "netdoc: -public-dns: %q is not an IP address\n", textsafe.Clean(*publicDNS))
			return 2
		}
		*publicDNS = ip.String() // canonical form, so the row label matches the probe
	}
	// Nobody named a resolver, so the row is free to follow whichever address
	// family this machine can actually use. Asked of the flag set rather than
	// of the value, because the default is a real address a user may also type,
	// and typing it is a choice this must not overrule.
	publicDNSAuto := !set["public-dns"]
	// Not resolved for --via: -iface names an interface on the machine the
	// probes run on, and for a remote run that is the far end. The spelling is
	// forwarded and the remote resolves it with this same function, so the flag
	// keeps meaning what it means rather than quietly binding a local NIC.
	var sources *diagnostic.SourceAddresses
	if *iface != "" && *viaDest == "" {
		var err error
		sources, err = diagnostic.ResolveSource(*iface)
		if err != nil {
			fmt.Fprintln(stderr, "netdoc: -iface:", err)
			return 2
		}
	}
	if peerMode {
		options := peer.Options{Version: version, Timeout: *timeout, Sources: sources}
		if len(peerListen) > 0 {
			return runPeerListener(context.Background(), peerListen, options, *jsonOut, stdout, stderr)
		}
		return runPeerConnector(context.Background(), options, *jsonOut, stdout, stderr)
	}

	var t *diagnostic.Target
	if profilePlan == nil && len(positional) == 1 {
		parsed, err := diagnostic.ParseTarget(positional[0])
		if err != nil {
			fmt.Fprintln(stderr, "netdoc:", err)
			interactiveArgumentHint(stdout, stderr, *jsonOut, "")
			return 2 // bad args / validation reject
		}
		t = parsed
	}
	selection := diagnostic.ProbeSelection{Check: checks.set(), Skip: skips.set()}
	if *noReferenceEgress {
		// Resolved once, against the shape this invocation has: which rows are
		// built-in reference egress depends on whether a target was named, and
		// on whether the second-opinion resolver was.
		reference := diagnostic.ReferenceEgressProbes(t != nil || profilePlan != nil, !publicDNSAuto)
		// The safety property is absolute, so a selector that asks for one of
		// these is a contradiction rather than a later word that wins. Refused
		// before a probe runs. Interactive guidance keeps the egress restriction.
		for _, id := range reference {
			if _, requested := selection.Check[id]; requested {
				if useInteractiveArgumentHint(stdout, stderr, *jsonOut) {
					fmt.Fprintf(stderr, "netdoc: -check %s conflicts with --no-reference-egress\n", id)
					fmt.Fprintln(stderr, "No network checks ran.")
					fmt.Fprintln(stderr, "Keep --no-reference-egress.")
					fmt.Fprintln(stderr, "Specify only the checks you intend.")
					fmt.Fprintln(stderr, "Without --check, default checks run.")
				} else {
					fmt.Fprintf(stderr, "netdoc: -check %s runs a built-in reference service, which -no-reference-egress forbids; drop one of the two\n", id)
				}
				return 2
			}
		}
		// Lowered into the ordinary skip list, so the settings that describe
		// this run already carry it: the snapshot records it, and a --via
		// worker honors it without needing to know the flag exists.
		skips = append(skips, reference...)
		selection.Skip = skips.set()
		// That list is right for the run as invoked, and the TUI can restart
		// on a target the command line never saw, which changes which rows are
		// reference rows. From here on the graph's own marks decide.
		selection.NoReferenceEgress = true
	}
	if err := selection.Validate(); err != nil {
		fmt.Fprintln(stderr, "netdoc:", err)
		return 2
	}
	// Resolve once here, then pass the result straight to the TUI.
	keymap, err := ui.PresetKeymap(*keys)
	if err != nil {
		fmt.Fprintln(stderr, "netdoc: -keys:", err)
		return 2
	}

	// Carried only when the user typed it. The flag's default is the package
	// default read at this point, and a run that did not name the flag has to
	// keep reading ui.WatchEvery when it arms each pause, as tests rely on.
	var interval time.Duration
	if set["watch-interval"] {
		interval = *watchInterval
	}
	h := headless{
		target: t, sources: sources, iface: *iface, selection: selection,
		check: checks, skip: skips, publicDNS: *publicDNS, publicDNSAuto: publicDNSAuto, timeout: *timeout,
		watch: *watch, watchInterval: interval, json: *jsonOut, save: artifact, support: *support != "",
	}
	h.via, h.viaCommand = *viaDest, os.Getenv(remote.CommandEnv)
	if liveTwoSided {
		return runLiveTwoSided(context.Background(), h, stdout, stderr)
	}
	if profilePlan != nil {
		return runProfile(context.Background(), h, *profilePlan, stdout, stderr)
	}
	// --via is headless for the same reason -json is: the run is over by the
	// time this process has anything to show. There is no live scheduling to
	// watch either, because the probes are running on another machine.
	if *viaDest != "" {
		return runVia(context.Background(), h, stdout, stderr)
	}

	// -save runs headless for the same reason -json does: a snapshot is a
	// finished run, and the TUI's run is not finished until the user leaves it.
	if *jsonOut || artifact != "" {
		return runHeadless(context.Background(), h, stdout, stderr)
	}

	// With no terminal on stdout the TUI has nowhere to draw. A finished run is
	// written out as text instead, so a pipe or a file gets the result. The
	// modes that only exist live name the fix and exit 2: the environment is
	// wrong, not the network, and exit 1 already means "a check failed".
	if !stdoutIsTerminal(stdout) {
		if *toolbox {
			fmt.Fprintln(stderr, "netdoc: --toolbox needs an interactive terminal on stdout")
			return 2
		}
		if *casePreview {
			fmt.Fprintln(stderr, "netdoc: --case-preview needs an interactive terminal on stdout; to write the result as text, remove --case-preview")
			return 2
		}
		if *watch {
			fmt.Fprintln(stderr, "netdoc: stdout is not a terminal; use --json for non-interactive output")
			return 2
		}
		h.text = true
		return runHeadless(context.Background(), h, stdout, stderr)
	}

	// No mouse tracking: terminals translate the wheel to arrow keys in the
	// alt screen (alternate scroll), and grabbing the mouse would break
	// native text selection.
	uiOpts := []ui.Option{
		ui.WithKeymap(keymap), ui.WithProbeTimeout(*timeout), ui.WithThemeFile(themeFile()),
		ui.WithSnapshotSelection(checks.strings(), skips.strings()), ui.WithRouteEvents(), ui.WithWatchInterval(interval),
	}
	if notice := updateNotice(*noUpdateCheck, *noReferenceEgress); notice != nil {
		uiOpts = append(uiOpts, notice)
	}
	model := ui.NewWithSelection(t, sources, *toolbox, *watch, historyFile(*noHistory), version, *publicDNS, publicDNSAuto, selection, uiOpts...)
	if *casePreview {
		model = ui.WithCasePreviewModel(model)
	}
	final, err := ui.Run(model, os.Stdin, stdout)
	if *casePreview {
		final = ui.CasePreviewStockModel(final)
	}
	// Every way out of Run lands here, including the ones that never reached
	// the model's own quit path.
	ui.Cleanup(final)
	if err != nil {
		fmt.Fprintln(stderr, "netdoc:", err)
		return 1
	}
	return ui.ExitCode(final)
}

// endsOptions reports whether the last token flag parsing consumed is the "--"
// marker. Parse stops right after a marker it consumes, but it also consumes the
// value of a non-boolean option, and a "--" there is a value, not a marker. So
// this walks the consumed tokens the way Parse did, skipping each option's value.
func endsOptions(fs *flag.FlagSet, consumed []string) bool {
	for i := 0; i < len(consumed); i++ {
		if consumed[i] == "--" {
			return i == len(consumed)-1
		}
		name, _, inline := strings.Cut(strings.TrimLeft(consumed[i], "-"), "=")
		f := fs.Lookup(name)
		if f == nil || inline {
			continue
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
			continue
		}
		i++ // this option's value, which is "--" when it is written that way
	}
	return false
}

// artifactReadingFlags is every flag that describes a run netdoc would perform.
// Neither reading of two saved snapshots performs one: both read two finished
// runs off disk. The settings that produced them are already recorded in the
// files, and letting one be named again here would suggest it applied to
// something.
var artifactReadingFlags = []string{
	"toolbox", "watch", "save", "support", "peer-listen", "peer-connect", "via",
	"profile", "check", "skip", "no-reference-egress", "iface", "public-dns", "no-history", "keys", "timeout",
}

// Live two-sided mode performs one ordinary run per machine. Probe settings
// with the same meaning on both machines are allowed; presentation modes,
// multi-run modes, and settings tied to one machine are not.
var liveTwoSidedRejectedFlags = []string{
	"toolbox", "watch", "save", "support", "profile", "peer-listen", "peer-connect", "no-history", "keys",
}

func rejectLiveTwoSidedFlags(setFlags map[string]bool, stderr io.Writer) bool {
	if setFlags["iface"] {
		fmt.Fprintln(stderr, "netdoc: -iface cannot be combined with live -two-sided; one interface selector cannot name both machines")
		return true
	}
	for _, name := range liveTwoSidedRejectedFlags {
		if setFlags[name] {
			fmt.Fprintf(stderr, "netdoc: -%s cannot be combined with live -two-sided\n", name)
			return true
		}
	}
	return false
}

// rejectRunFlags refuses the settings that cannot apply to a reading of two
// finished runs. mode is the flag that selected the reading, so the message
// names the command the user actually typed.
func rejectRunFlags(mode string, setFlags map[string]bool, stderr io.Writer) bool {
	for _, name := range artifactReadingFlags {
		if setFlags[name] {
			fmt.Fprintf(stderr, "netdoc: -%s cannot be combined with -%s\n", name, mode)
			return true
		}
	}
	return false
}

func emitTwoSided(result compare.TwoSided, jsonOut bool, human string, stdout, stderr io.Writer) int {
	var err error
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(result)
	} else {
		_, err = fmt.Fprint(stdout, human)
	}
	if err != nil {
		fmt.Fprintln(stderr, "netdoc: -two-sided: cannot write result:", textsafe.Clean(err.Error()))
		return 2
	}
	if result.Placed() {
		return 1
	}
	return 0
}

// timeNow is stubbed in tests so a snapshot's timestamp is reproducible.
var timeNow = time.Now
