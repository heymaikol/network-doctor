package app

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/compare"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/remote"
	"github.com/heymaikol/network-doctor/v2/internal/report"
	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
	"github.com/heymaikol/network-doctor/v2/internal/textsafe"
	"github.com/heymaikol/network-doctor/v2/internal/ui"
)

// runAll is stubbed in tests so -json runs don't touch the network.
var runAll = diagnostic.RunAll

// watchClock is the clock of the Watch session. Tests replace it to run passes
// that take longer than the clock they would otherwise see.
var watchClock = time.Now

// Tests with a simulated link supply their own route state.
var followWatchRoutes = (*diagnostic.WatchSession).FollowRouteEvents

// buildHeadlessProbes is a seam for the Watch loop: tests replace the rows with
// fakes. The pause between passes is headless.pause.
var buildHeadlessProbes = func(h headless) []diagnostic.Probe {
	return h.selection.BuildProbesFromSources(h.target, h.sources, h.publicDNS, h.publicDNSAuto)
}

// watchAfter arms the pause after a completed Watch pass. Tests replace it to
// observe the requested gap without sleeping through it.
var watchAfter = time.After

// buildProfileProbes lets tests verify pass ownership at the acquisition boundary.
var buildProfileProbes = (*diagnostic.ProfilePass).BuildProbes

// headless is one non-TUI run: what to probe, and what to do with the result.
// It is a struct rather than a parameter list because -save reads most of the
// same settings the JSON report does, and a second copy of them passed
// alongside would be a second chance for the two to disagree.
type headless struct {
	target  *diagnostic.Target
	sources *diagnostic.SourceAddresses
	// iface is the -iface binding as the user spelled it, kept beside the
	// resolved sources for the same reason check and skip are kept beside the
	// selection: a remote run forwards the spelling and resolves it there.
	iface     string
	selection diagnostic.ProbeSelection
	// check and skip are the selection as the user spelled it. selection holds
	// the same IDs as sets, which have no order to record.
	check     probeList
	skip      probeList
	publicDNS string
	// publicDNSAuto says publicDNS is the default rather than a resolver this
	// run named, which is what lets the second-opinion row cross to the other
	// address family.
	publicDNSAuto bool
	timeout       time.Duration
	watch         bool
	// watchInterval is the pause between Watch passes, from the end of one to
	// the start of the next. Zero means ui.WatchEvery, which is what a run
	// that did not name --watch-interval gets.
	watchInterval time.Duration
	// json asks for the report on stdout. It is independent of save: a run can
	// want the artifact, the report, or both.
	json bool
	// text asks for the same report in words, for a local run whose output is
	// not a terminal.
	text bool
	// save is the .ndoc destination, empty when no snapshot was asked for.
	save    string
	support bool
	// via is the SSH destination the probes run on, empty for a local run.
	// viaCommand overrides the netdoc to start there.
	via        string
	viaCommand string
	// viaBatch asks for the remote transport that cannot prompt. It is set
	// only where more than one acquisition may be in flight at once, which
	// today is a profile whose components overlap; an ordinary --via run has a
	// user in front of it and leaves it false.
	viaBatch bool
	// viaRoute holds a single profile pass's verified direct route so headless
	// components pin its endpoint without re-reading ssh_config per component.
	viaRoute *remote.PassRoute
	// profilePass belongs to one local profile refresh; remote runs ignore it.
	profilePass *diagnostic.ProfilePass
}

// pause is the gap a Watch waits after each completed pass.
func (h headless) pause() time.Duration {
	return cmp.Or(h.watchInterval, ui.WatchEvery)
}

// runLiveTwoSided acquires the two ordinary runs together, then hands their
// canonical snapshots to the existing offline localization engine. A remote
// transport failure cancels the local probes; an interruption cancels both.
func runLiveTwoSided(parent context.Context, h headless, stdout, stderr io.Writer) int {
	signalCtx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(signalCtx)
	defer cancel()

	localRun := h
	localRun.via, localRun.viaCommand = "", ""
	if needsPMTUCompatibilitySkip(h) {
		// Record the remote compatibility restriction on both snapshots. The
		// local graph already omits PMTU; persistent selection is unchanged.
		localRun.skip = append(append(probeList(nil), h.skip...), diagnostic.ProbePMTU)
	}
	var local, remote diagnosisOutput
	var wg sync.WaitGroup
	wg.Go(func() {
		local = diagnoseHeadless(ctx, localRun, true)
		if local.err != nil {
			cancel()
		}
	})
	wg.Go(func() {
		remote = diagnoseHeadless(ctx, h, true)
		if remote.err != nil {
			cancel()
		}
	})
	wg.Wait()

	if signalCtx.Err() != nil {
		fmt.Fprintln(stderr, "netdoc: -two-sided: the run was interrupted")
		return 1
	}
	if remote.err != nil {
		fmt.Fprintln(stderr, "netdoc: -two-sided -via:", remote.err)
		return 2
	}
	if local.err != nil {
		fmt.Fprintln(stderr, "netdoc: -two-sided:", textsafe.Clean(local.err.Error()))
		return 1
	}
	result, err := compare.TwoSidedSnapshots(local.snapshot, remote.snapshot)
	if err != nil {
		fmt.Fprintln(stderr, "netdoc: -two-sided:", textsafe.Clean(err.Error()))
		return 2
	}
	human := result.TextWithHeadings("LOCAL (SIDE A)", h.via+" (SIDE B)")
	return emitTwoSided(result, h.json, human, stdout, stderr)
}

// runHeadless runs the probe DAG headless, prints the JSON report when one was
// asked for, and writes the snapshot when one was. Exit code mirrors the TUI
// contract: 1 if any check failed, else 0. A snapshot that cannot be written
// is exit 2, the environment-is-wrong code, since the artifact the run was for
// does not exist; the diagnosis it reached is untouched either way.
//
// With watch it never stops on its own: one compact report per line, forever,
// until the terminal interrupts it. That's NDJSON, but not a new schema: the
// line is the same report struct, plus the ts that makes a stream readable.
func runHeadless(ctx context.Context, h headless, stdout, stderr io.Writer) int {
	enc := json.NewEncoder(stdout)
	if !h.watch {
		enc.SetIndent("", "  ")
	} else {
		// Ctrl-C, or the SIGTERM a supervisor sends, has to end the stream
		// at a line boundary rather than cut one in half, and it cancels the
		// in-flight probes on the way out.
		var stop context.CancelFunc
		ctx, stop = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
	}
	// A watch run reuses passing observations between passes. A one-shot run
	// has no next pass to reuse anything for. A saved run acquires every row on
	// every pass: a snapshot records each check's duration, and a reused check
	// has none, so the file cannot say when its evidence was acquired. This also
	// covers -support, which writes through the same path.
	var session *diagnostic.WatchSession
	if h.watch && h.save == "" {
		session = diagnostic.NewWatchSession(watchClock)
		// A route, address, link, rule or nexthop change makes the reusable rows
		// measure again on the next pass. A platform without that source keeps the
		// max-age bound.
		_ = followWatchRoutes(session)
		defer session.Close()
	}
	// code starts at 1: until a pass completes, there's no report to call a
	// success, so an interrupt before the first line lands has to fail closed.
	code := 1
	for {
		probes := buildHeadlessProbes(h)
		var pass *diagnostic.WatchPass
		if session != nil {
			pass = session.Begin(probes, h.timeout)
			probes = pass.Probes()
		}
		results := runAll(ctx, probes, h.timeout)
		if ctx.Err() != nil {
			// Interrupted mid-pass: every probe failed because we cancelled it,
			// so reporting that pass would be a lie.
			return code
		}
		if pass != nil && !pass.Publish(results) {
			// The pass reused a row and changed a status or cause, so it is not
			// printed. The next pass runs fresh at once, without waiting out
			// the interval.
			continue
		}
		d := diagnostic.Interpret(h.target, diagnostic.ProbeOrder(probes), results)
		rep := buildReportWithDiagnosis(h.target, probes, results, d)
		code = 0
		if !rep.OK {
			code = 1
		}
		if h.watch {
			rep.Ts = time.Now().UTC().Format(time.RFC3339)
		}
		if h.json {
			if err := enc.Encode(rep); err != nil {
				fmt.Fprintln(stderr, "netdoc:", err)
				return 1
			}
		}
		if h.text {
			if _, err := fmt.Fprint(stdout, reportText(rep)); err != nil {
				fmt.Fprintln(stderr, "netdoc:", err)
				return 1
			}
		}
		// The snapshot is written after the report, so a save that fails leaves
		// the stdout contract already honored: the run's answer reaches a pipe
		// either way, and only the exit code says the artifact is missing.
		if h.save != "" {
			if err := saveSnapshot(h, buildSnapshotArtifactWithDiagnosis(h, probes, results, d)); err != nil {
				flagName := "-save"
				if h.support {
					flagName = "-support"
				}
				fmt.Fprintln(stderr, "netdoc:", flagName+":", textsafe.Clean(err.Error()))
				return 2
			}
			announceSaved(stderr, h, "snapshot")
		}
		if !h.watch {
			return code
		}
		select {
		case <-ctx.Done():
			return code
		case <-watchAfter(h.pause()):
		}
	}
}

// announceSaved says where the artifact went. It goes to stderr, because stdout
// is empty or holds the report. The path is printed as it is and not quoted: a
// quoted Windows path has every backslash twice and cannot be copied. Only a
// path the terminal cannot show as it is gets quoted, and one that would look
// quoted itself: no two files may share a line. The file is there already, so a
// stderr that nobody reads must neither end the program nor change its exit code.
func announceSaved(stderr io.Writer, h headless, what string) {
	if h.support {
		what = "sanitized support " + what
	}
	path := h.save
	if textsafe.Clean(path) != path || strings.TrimSpace(path) != path || strings.HasPrefix(path, `"`) {
		path = strconv.Quote(path)
	}
	_ = withVerifyReportWriter(stderr, func(out io.Writer) error {
		_, err := fmt.Fprintln(out, strings.ToUpper(what[:1])+what[1:], "written to", path)
		return err
	})
}

type diagnosisOutput struct {
	report   report.Report
	snapshot snapshot.Snapshot
	tool     snapshot.Tool
	err      error
}

// diagnoseHeadless performs one ordinary diagnosis. A via run always uses the
// worker's artifacts. A local run always builds the report, and builds the
// snapshot only when wantSnapshot asks for it, so a caller that discards the
// snapshot does not pay to project it.
func diagnoseHeadless(ctx context.Context, h headless, wantSnapshot bool) diagnosisOutput {
	if h.via != "" {
		var (
			resp remote.Response
			err  error
		)
		if h.viaRoute != nil && h.viaRoute.Verified() {
			resp, err = remoteRunPass(ctx, h.via, h.viaCommand, requestForRemote(h), h.viaBatch, *h.viaRoute)
		} else {
			resp, err = remoteRun(ctx, h.via, h.viaCommand, requestForRemote(h), h.viaBatch)
		}
		if err != nil {
			return diagnosisOutput{err: err}
		}
		return diagnosisOutput{report: *resp.Report, snapshot: *resp.Snapshot, tool: resp.Tool}
	}
	var probes []diagnostic.Probe
	if h.profilePass != nil {
		probes = buildProfileProbes(h.profilePass, h.target, h.selection, h.publicDNS, h.publicDNSAuto)
	} else {
		probes = h.selection.BuildProbesFromSources(h.target, h.sources, h.publicDNS, h.publicDNSAuto)
	}
	results := runAll(ctx, probes, h.timeout)
	if ctx.Err() != nil {
		return diagnosisOutput{err: ctx.Err()}
	}
	d := diagnostic.Interpret(h.target, diagnostic.ProbeOrder(probes), results)
	out := diagnosisOutput{report: buildReportWithDiagnosis(h.target, probes, results, d), tool: invocationTool()}
	if wantSnapshot {
		out.snapshot = buildSnapshotArtifactWithDiagnosis(h, probes, results, d)
	}
	return out
}
