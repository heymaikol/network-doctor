// The causal path strip: which rungs it draws, where they come from, and the
// one thing it is allowed to claim about a failure.

package ui

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/muesli/termenv"
)

// planFor is the probe DAG a run really gets for this target and selection:
// the same builder the model uses, filtered by the same dependency closure.
func planFor(t *testing.T, spec string, sel diagnostic.ProbeSelection) []diagnostic.Probe {
	t.Helper()
	var target *diagnostic.Target
	if spec != "" {
		target = mustTarget(t, spec)
	}
	return sel.BuildProbesFromSources(target, nil, diagnostic.DefaultPublicDNS, true)
}

// pathRun is a finished run over spec in which the named rows carry the named
// statuses, every rung whose dependency failed is skipped the way the scheduler
// skips it, and everything else passed. It leaves each case below naming only
// the result it is about.
func pathRun(t *testing.T, spec string, status map[diagnostic.ProbeID]diagnostic.Status) model {
	t.Helper()
	m := newModel(mustTarget(t, spec), false)
	settled := map[diagnostic.ProbeID]diagnostic.Status{}
	for id, s := range status {
		settled[id] = s
	}
	// m.probes is in dependency order, so one pass settles every skip. A row
	// with no entry passed, which is the zero Status, so an absent dependency
	// blocks nothing.
	for _, p := range m.probes {
		if _, given := settled[p.ID]; given {
			continue
		}
		for _, dep := range p.Deps {
			if s := settled[dep]; s == diagnostic.StatusFail || s == diagnostic.StatusSkip {
				settled[p.ID] = diagnostic.StatusSkip
				break
			}
		}
	}
	finishedRun(&m, settled)
	m.width = 100
	return m
}

// pathLine is the strip as plain text, which is what a reader without colour
// sees and all any of these tests are about.
func pathLine(m model) string { return ansi.Strip(m.pathView()) }

// TestServicePathIsTheTargetsOwnDependencyChain: the strip follows the probe
// DAG this run was built with, from the interface up to the rung the target's
// protocol ends on, and never sweeps in the branches that hang off the side of
// it.
func TestServicePathIsTheTargetsOwnDependencyChain(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec string
		want []diagnostic.ProbeID
	}{
		{"https", "example.com:443", []diagnostic.ProbeID{
			diagnostic.ProbeIface, diagnostic.ProbeDNS, diagnostic.ProbeTargetTCP, diagnostic.ProbeTLS, diagnostic.ProbeHTTPS}},
		{"http", "http://example.com", []diagnostic.ProbeID{
			diagnostic.ProbeIface, diagnostic.ProbeDNS, diagnostic.ProbeTargetTCP, diagnostic.ProbeHTTP}},
		{"ssh", "ssh://example.com", []diagnostic.ProbeID{
			diagnostic.ProbeIface, diagnostic.ProbeDNS, diagnostic.ProbeTargetTCP, diagnostic.ProbeSSH}},
		{"smtp", "smtp://example.com", []diagnostic.ProbeID{
			diagnostic.ProbeIface, diagnostic.ProbeDNS, diagnostic.ProbeTargetTCP, diagnostic.ProbeSMTP}},
		{"no protocol rung", "example.com:9999", []diagnostic.ProbeID{
			diagnostic.ProbeIface, diagnostic.ProbeDNS, diagnostic.ProbeTargetTCP}},
		{"ip literal keeps the row DNS still has", "192.0.2.1:443", []diagnostic.ProbeID{
			diagnostic.ProbeIface, diagnostic.ProbeDNS, diagnostic.ProbeTargetTCP, diagnostic.ProbeTLS, diagnostic.ProbeHTTPS}},
		{"no target has no target path", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := servicePath(planFor(t, tc.spec, diagnostic.ProbeSelection{}))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("path = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestServicePathLeavesTheSiblingBranchesOut is the same rule stated as the
// thing that would break it: the DAG is not a line, and the branches beside
// the target chain are not rungs of it.
func TestServicePathLeavesTheSiblingBranchesOut(t *testing.T) {
	probes := planFor(t, "example.com:443", diagnostic.ProbeSelection{})
	path := servicePath(probes)
	if len(path) < 4 {
		t.Fatalf("path = %v, too short to be missing anything", path)
	}
	for _, id := range []diagnostic.ProbeID{
		diagnostic.ProbePMTU, diagnostic.ProbeInternet, diagnostic.ProbeQUIC, diagnostic.ProbeProxy,
		diagnostic.ProbeDNSPublic, diagnostic.ProbeDNSEncrypted, diagnostic.ProbeSSID, diagnostic.ProbeHTTP,
	} {
		if !inPlan(probes, id) {
			t.Fatalf("%s is not in the plan, so leaving it out of the path proves nothing", id)
		}
		if slices.Contains(path, id) {
			t.Errorf("%s is a branch beside the target path, not a rung of it: %v", id, path)
		}
	}
}

func inPlan(probes []diagnostic.Probe, id diagnostic.ProbeID) bool {
	return slices.ContainsFunc(probes, func(p diagnostic.Probe) bool { return p.ID == id })
}

// TestServicePathFollowsTheSelectedPlan: --check and --skip change which
// probes exist, so they change the path, and a rung this run does not have is
// never drawn.
func TestServicePathFollowsTheSelectedPlan(t *testing.T) {
	ids := func(v ...diagnostic.ProbeID) map[diagnostic.ProbeID]struct{} {
		out := map[diagnostic.ProbeID]struct{}{}
		for _, id := range v {
			out[id] = struct{}{}
		}
		return out
	}
	for _, tc := range []struct {
		name string
		sel  diagnostic.ProbeSelection
		want []diagnostic.ProbeID
	}{
		{"skip the top rung", diagnostic.ProbeSelection{Skip: ids(diagnostic.ProbeHTTPS)}, []diagnostic.ProbeID{
			diagnostic.ProbeIface, diagnostic.ProbeDNS, diagnostic.ProbeTargetTCP, diagnostic.ProbeTLS}},
		{"skip a rung under it", diagnostic.ProbeSelection{Skip: ids(diagnostic.ProbeTLS)}, []diagnostic.ProbeID{
			diagnostic.ProbeIface, diagnostic.ProbeDNS, diagnostic.ProbeTargetTCP}},
		{"check one rung pulls its closure", diagnostic.ProbeSelection{Check: ids(diagnostic.ProbeHTTPS)}, []diagnostic.ProbeID{
			diagnostic.ProbeIface, diagnostic.ProbeDNS, diagnostic.ProbeTargetTCP, diagnostic.ProbeTLS, diagnostic.ProbeHTTPS}},
		{"a plan with no target rung has no path", diagnostic.ProbeSelection{Check: ids(diagnostic.ProbeDNS)}, nil},
		{"skipping DNS takes the path with it", diagnostic.ProbeSelection{Skip: ids(diagnostic.ProbeDNS)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probes := planFor(t, "example.com:443", tc.sel)
			got := servicePath(probes)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("path = %v, want %v", got, tc.want)
			}
			for _, id := range got {
				if !inPlan(probes, id) {
					t.Errorf("path names %s, which this run does not check: %v", id, got)
				}
			}
		})
	}
}

// TestPathStripDrawsTheRun is the whole visualization in one table: the rungs,
// their status glyphs, and the root marker exactly where the diagnosis put its
// focus.
func TestPathStripDrawsTheRun(t *testing.T) {
	for _, tc := range []struct {
		name   string
		spec   string
		status map[diagnostic.ProbeID]diagnostic.Status
		want   string
		focus  diagnostic.ProbeID
	}{
		{
			name: "a path that worked end to end is left to the verdict",
			spec: "example.com:443",
			want: "",
		},
		{
			name:   "a degraded rung is drawn, and blamed on nobody",
			spec:   "example.com:443",
			status: map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTLS: diagnostic.StatusWarn},
			want:   "✓ This computer → ✓ Name lookup → ✓ example.com → ! Security → ✓ Website",
		},
		{
			name:   "an internet check that never ran is not drawn beside the way",
			spec:   "example.com:443",
			status: map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeIface: diagnostic.StatusFail},
			want:   "[✗ This computer] → ○ Name lookup → ○ example.com",
			focus:  diagnostic.ProbeIface,
		},
		{
			name:   "dns failure skips everything above it",
			spec:   "example.com:443",
			status: map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeDNS: diagnostic.StatusFail},
			want:   "✓ This computer → [✗ Name lookup] → ○ example.com · ✓ Internet check",
			focus:  diagnostic.ProbeDNS,
		},
		{
			name:   "a refused connect is blamed on the connect",
			spec:   "example.com:443",
			status: map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail},
			want:   "✓ This computer → ✓ Name lookup → [✗ example.com] · ✓ Internet check",
			focus:  diagnostic.ProbeTargetTCP,
		},
		{
			name:   "a handshake failure is blamed on the handshake",
			spec:   "example.com:443",
			status: map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTLS: diagnostic.StatusFail},
			want:   "✓ This computer → ✓ Name lookup → ✓ example.com → [✗ Security]",
			focus:  diagnostic.ProbeTLS,
		},
		{
			name:   "http target",
			spec:   "http://example.com",
			status: map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeHTTP: diagnostic.StatusFail},
			want:   "✓ This computer → ✓ Name lookup → ✓ example.com → [✗ Website]",
			focus:  diagnostic.ProbeHTTP,
		},
		{
			name:   "ssh target",
			spec:   "ssh://example.com",
			status: map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeSSH: diagnostic.StatusFail},
			want:   "✓ This computer → ✓ Name lookup → ✓ example.com → [✗ SSH]",
			focus:  diagnostic.ProbeSSH,
		},
		{
			name:   "smtp target",
			spec:   "smtp://example.com",
			status: map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeSMTP: diagnostic.StatusFail},
			want:   "✓ This computer → ✓ Name lookup → ✓ example.com → [✗ Mail server]",
			focus:  diagnostic.ProbeSMTP,
		},
		{
			name: "an ip literal needed no name",
			spec: "192.0.2.1:443",
			status: map[diagnostic.ProbeID]diagnostic.Status{
				diagnostic.ProbeDNS: diagnostic.StatusNA,
				diagnostic.ProbeTLS: diagnostic.StatusFail,
			},
			want:  "✓ This computer → – Name lookup → ✓ 192.0.2.1 → [✗ Security]",
			focus: diagnostic.ProbeTLS,
		},
		{
			name:   "the internet does not answer either",
			spec:   "example.com:443",
			status: map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeInternet: diagnostic.StatusFail, diagnostic.ProbeProxy: diagnostic.StatusFail, diagnostic.ProbeTargetTCP: diagnostic.StatusFail},
			want:   "✓ This computer → ✓ Name lookup → ✗ example.com · [✗ Internet check]",
			focus:  diagnostic.ProbeInternet,
		},
		{
			name:   "the internet check is in doubt",
			spec:   "example.com:443",
			status: map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeInternet: diagnostic.StatusWarn, diagnostic.ProbeTargetTCP: diagnostic.StatusFail},
			want:   "✓ This computer → ✓ Name lookup → [✗ example.com] · ! Internet check",
			focus:  diagnostic.ProbeTargetTCP,
		},
		{
			name:   "an address on this network does without the internet check",
			spec:   "192.168.1.9:443",
			status: map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeDNS: diagnostic.StatusNA, diagnostic.ProbeTargetTCP: diagnostic.StatusFail},
			want:   "✓ This computer → – Name lookup → [✗ 192.168.1.9]",
			focus:  diagnostic.ProbeTargetTCP,
		},
		{
			name:   "a site that was reached does without a failed internet check",
			spec:   "example.com:443",
			status: map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeInternet: diagnostic.StatusFail, diagnostic.ProbeProxy: diagnostic.StatusFail, diagnostic.ProbeTLS: diagnostic.StatusFail},
			want:   "✓ This computer → ✓ Name lookup → ✓ example.com → [✗ Security]",
			focus:  diagnostic.ProbeTLS,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := pathRun(t, tc.spec, tc.status)
			if got := m.diagnosis().Focus(); got != tc.focus {
				t.Fatalf("the diagnosis focuses %q, want %q: the case is not the one it describes", got, tc.focus)
			}
			if got := pathLine(m); got != tc.want {
				t.Errorf("strip =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// TestPathStripMarksTheDiagnosisFocusNotTheFirstFailure: the brackets are a
// causal claim, so they follow the row the diagnosis is about. A local device
// is drawn without the internet check, so a diagnosis about the internet marks
// nothing there.
func TestPathStripMarksTheDiagnosisFocusNotTheFirstFailure(t *testing.T) {
	m := pathRun(t, "192.168.1.9:443", map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail})
	m.results[diagnostic.ProbeInternet] = diagnostic.ProbeResult{ID: diagnostic.ProbeInternet, Status: diagnostic.StatusFail}
	path, beside := m.pathStops(servicePath(m.probes))
	about := diagnostic.Diagnosis{Findings: []diagnostic.DiagnosisFinding{{ID: diagnostic.DiagnosisOffline, Focus: diagnostic.ProbeInternet}}}
	if beside != "" || slices.Contains(path, diagnostic.ProbeInternet) || pathRoot(about, m.results, path) != "" {
		t.Errorf("a diagnosis about the internet marked a stop on the way to a local device: %v", path)
	}
	if line := pathLine(m); !strings.Contains(line, "✗ 192.168.1.9") {
		t.Errorf("the failed stop must still be drawn as failed:\n%s", line)
	}
}

// TestPathStripTrustsAReachedSiteOverTheInternetCheck: an answer from a public
// address turns a failed internet check into a warning, and a check in doubt
// beside a site that answered would still contradict it.
func TestPathStripTrustsAReachedSiteOverTheInternetCheck(t *testing.T) {
	for want, status := range map[string]map[diagnostic.ProbeID]diagnostic.Status{
		"": nil,
		"✓ This computer → ✓ Name lookup → ✓ example.com → [✗ Security]": {diagnostic.ProbeTLS: diagnostic.StatusFail},
	} {
		m := pathRun(t, "example.com:443", status)
		m.results[diagnostic.ProbeInternet] = diagnostic.ProbeResult{ID: diagnostic.ProbeInternet, Status: diagnostic.StatusFail}
		m.results[diagnostic.ProbeTargetTCP] = diagnostic.ProbeResult{ID: diagnostic.ProbeTargetTCP, SelectedIP: net.IPv4(93, 184, 216, 34)}
		diagnostic.Finalize(m.results)
		m.refreshAnalysis()
		if got := m.results[diagnostic.ProbeInternet].Status; got != diagnostic.StatusWarn {
			t.Fatalf("the internet check is %v after a public site answered, want a warning", got)
		}
		if got := pathLine(m); got != want {
			t.Errorf("strip = %q, want %q", got, want)
		}
	}
}

// TestPathStripEndsAtASignInPage: the page answers for every check behind it,
// so a stop drawn as reached there would be the page's own answer.
func TestPathStripEndsAtASignInPage(t *testing.T) {
	for _, spec := range []string{"", "example.com:443"} {
		var target *diagnostic.Target
		if spec != "" {
			target = mustTarget(t, spec)
		}
		m := newModel(target, false)
		finishedRun(&m, nil)
		m.width = 100
		m.results[diagnostic.ProbeInternet] = diagnostic.ProbeResult{ID: diagnostic.ProbeInternet, Status: diagnostic.StatusFail, Portal: &diagnostic.Portal{}}
		m.refreshAnalysis()
		if got, want := pathLine(m), "✓ This computer → [✗ Internet check]"; got != want {
			t.Errorf("%q: strip = %q, want %q", spec, got, want)
		}
	}
}

// TestPathStripNeverMarksAFallbackCursorRow is the Focus/Blamed distinction.
// Blamed falls back to the first failed row so a caller has somewhere to put
// the cursor; that is a presentation answer, and the strip must not repeat it
// as a statement about cause.
func TestPathStripNeverMarksAFallbackCursorRow(t *testing.T) {
	// Mid-run, which is where a diagnosis names nothing while a row has
	// already failed: a finished run with a failure names the row that
	// carries it, so it is no longer the case this is about.
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.width = 100
	m.results[diagnostic.ProbeIface] = diagnostic.ProbeResult{ID: diagnostic.ProbeIface, Status: diagnostic.StatusPass}
	m.results[diagnostic.ProbeQUIC] = diagnostic.ProbeResult{ID: diagnostic.ProbeQUIC, Status: diagnostic.StatusFail}
	d := m.diagnosis()
	if d.Verdict != diagnostic.VerdictIncomplete {
		t.Fatalf("verdict = %q, want an unfinished run", d.Verdict)
	}
	if d.Focus() != "" {
		t.Fatalf("the diagnosis focuses %q, so this is no longer the fallback case", d.Focus())
	}
	if d.Blamed == "" {
		t.Fatal("Blamed did not fall back, so the case cannot tell it apart from Focus")
	}
	if line := pathLine(m); strings.Contains(line, "[") {
		t.Errorf("the diagnosis names no cause, so nothing may be marked as one:\n%s", line)
	}
}

// TestPathRootReadsTheDiagnosisFocusAndNeverBlamed pins the one claim the
// strip makes, on the rule itself rather than through a run: Blamed falls back
// to the first failed row so a caller has somewhere to put a cursor, and a
// cursor position must never be rendered as a cause.
func TestPathRootReadsTheDiagnosisFocusAndNeverBlamed(t *testing.T) {
	path := []diagnostic.ProbeID{diagnostic.ProbeIface, diagnostic.ProbeDNS, diagnostic.ProbeTargetTCP}
	res := map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbeIface:     {ID: diagnostic.ProbeIface, Status: diagnostic.StatusPass},
		diagnostic.ProbeDNS:       {ID: diagnostic.ProbeDNS, Status: diagnostic.StatusFail},
		diagnostic.ProbeTargetTCP: {ID: diagnostic.ProbeTargetTCP, Status: diagnostic.StatusSkip},
		diagnostic.ProbePMTU:      {ID: diagnostic.ProbePMTU, Status: diagnostic.StatusFail},
	}
	focused := func(id diagnostic.ProbeID) []diagnostic.DiagnosisFinding {
		return []diagnostic.DiagnosisFinding{{ID: diagnostic.DiagnosisDNSFailure, Verdict: diagnostic.VerdictDNS, Focus: id}}
	}
	for _, tc := range []struct {
		name string
		d    diagnostic.Diagnosis
		want diagnostic.ProbeID
	}{
		{
			name: "a fallback cursor row is not a cause",
			d:    diagnostic.Diagnosis{Verdict: diagnostic.VerdictDegraded, Blamed: diagnostic.ProbeDNS},
			want: "",
		},
		{
			name: "the row the diagnosis is about is",
			d:    diagnostic.Diagnosis{Verdict: diagnostic.VerdictDNS, Blamed: diagnostic.ProbeDNS, Findings: focused(diagnostic.ProbeDNS)},
			want: diagnostic.ProbeDNS,
		},
		{
			name: "a focus on another branch marks nothing on this path",
			d:    diagnostic.Diagnosis{Verdict: diagnostic.VerdictNetwork, Blamed: diagnostic.ProbePMTU, Findings: focused(diagnostic.ProbePMTU)},
			want: "",
		},
		{
			name: "a focused rung that did not fail is not a root cause",
			d:    diagnostic.Diagnosis{Verdict: diagnostic.VerdictNetwork, Blamed: diagnostic.ProbeIface, Findings: focused(diagnostic.ProbeIface)},
			want: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pathRoot(tc.d, res, path); got != tc.want {
				t.Errorf("pathRoot = %q, want %q (Focus %q, Blamed %q)", got, tc.want, tc.d.Focus(), tc.d.Blamed)
			}
		})
	}
}

// TestPathStripStaysOutOfAHealthyRun: the strip explains a break in the path.
// A path that worked has none, the verdict already said so in one line, and a
// second line agreeing with it is the decoration this view does not do.
func TestPathStripStaysOutOfAHealthyRun(t *testing.T) {
	m := pathRun(t, "example.com:443", nil)
	if got, want := m.diagnosis().Verdict, diagnostic.VerdictOK; got != want {
		t.Fatalf("verdict = %q, want %q", got, want)
	}
	if line := pathLine(m); line != "" {
		t.Errorf("a healthy run drew a strip that only agrees with the verdict:\n%s", line)
	}
	if path := servicePath(m.probes); len(path) != 5 {
		t.Errorf("the path itself is still %v, so this is about drawing it, not deriving it", path)
	}
}

// TestPathStripWaitsForTheAnswer: it is part of the conclusion, so it appears
// with the conclusion rather than as a row of dots while the probes run.
func TestPathStripWaitsForTheAnswer(t *testing.T) {
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.width = 100
	m.results[diagnostic.ProbeIface] = diagnostic.ProbeResult{ID: diagnostic.ProbeIface, Status: diagnostic.StatusPass}
	m.results[diagnostic.ProbeDNS] = diagnostic.ProbeResult{ID: diagnostic.ProbeDNS, Status: diagnostic.StatusFail}
	if line := pathLine(m); line != "" {
		t.Errorf("the strip drew itself before the run finished:\n%s", line)
	}
}

// TestPathStripWithoutATarget: a run without a site is about this computer, the
// internet and names, and a healthy one still has nothing to draw.
func TestPathStripWithoutATarget(t *testing.T) {
	fail, skip := diagnostic.StatusFail, diagnostic.StatusSkip
	for _, tc := range []struct {
		want   string
		status map[diagnostic.ProbeID]diagnostic.Status
	}{
		{"", nil},
		{"✓ This computer → [✗ Name lookup] · ✓ Internet check", map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeDNS: fail}},
		{"✓ This computer → [✗ Internet check] · ✗ Name lookup", map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeInternet: fail, diagnostic.ProbeProxy: fail, diagnostic.ProbeDNS: fail}},
		// Without a network nothing behind this computer was asked.
		{"", map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeIface: fail, diagnostic.ProbeInternet: skip, diagnostic.ProbeProxy: skip, diagnostic.ProbeDNS: skip}},
	} {
		m := newModel(nil, false)
		finishedRun(&m, tc.status)
		m.width = 100
		if got := pathLine(m); got != tc.want {
			t.Errorf("strip = %q, want %q (focus %q)", got, tc.want, m.diagnosis().Focus())
		}
	}
}

// TestPathStripDrawsTheInternetCheckBesideTheWay: an arrow says that one place
// is reached through the other. The internet check reaches a server of its own,
// so with a site no arrow leads to it or away from it.
func TestPathStripDrawsTheInternetCheckBesideTheWay(t *testing.T) {
	for _, connect := range []diagnostic.Status{diagnostic.StatusFail, diagnostic.StatusSkip} {
		m := pathRun(t, "example.com:443", map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: connect})
		way, beside, _ := strings.Cut(pathLine(m), " · ")
		if strings.Contains(way, "Internet") || beside != "✓ Internet check" {
			t.Errorf("connect %v: way %q, beside %q", connect, way, beside)
		}
		delete(m.results, diagnostic.ProbeInternet)
		m.probes = slices.DeleteFunc(slices.Clone(m.probes), func(p diagnostic.Probe) bool { return p.ID == diagnostic.ProbeInternet })
		m.refreshAnalysis()
		if got := pathLine(m); got != way {
			t.Errorf("connect %v, no internet check in the run: strip = %q, want %q", connect, got, way)
		}
	}
}

// TestPathStripKeepsTheInternetCheckItBlames: the check beside the way gives up
// its place on a narrow screen, but not where it is the thing that went wrong.
func TestPathStripKeepsTheInternetCheckItBlames(t *testing.T) {
	m := pathRun(t, "example.com:443", map[diagnostic.ProbeID]diagnostic.Status{
		diagnostic.ProbeInternet: diagnostic.StatusFail, diagnostic.ProbeProxy: diagnostic.StatusFail, diagnostic.ProbeTargetTCP: diagnostic.StatusFail,
	})
	if focus := m.diagnosis().Focus(); focus != diagnostic.ProbeInternet {
		t.Fatalf("the fixture blames %q", focus)
	}
	for width := 22; width <= 120; width++ {
		m.width = width
		if line := pathLine(m); line != "" && !strings.Contains(line, "[✗ Internet check]") {
			t.Errorf("width %d leaves out what went wrong:\n%s", width, line)
		}
	}
}

// TestPathStripNeverCostsTheChecksList: without a site the strip only sums up
// the list, and with one the check beside the way takes no row of its own.
func TestPathStripNeverCostsTheChecksList(t *testing.T) {
	offline := map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeInternet: diagnostic.StatusFail, diagnostic.ProbeProxy: diagnostic.StatusFail, diagnostic.ProbeDNS: diagnostic.StatusFail}
	hidden := regexp.MustCompile(`… \d+ more`)
	for _, width := range []int{40, 60, 80, 120} {
		drawn := false
		for height := 10; height <= 60; height++ {
			m := newModel(nil, false)
			finishedRun(&m, offline)
			m.width, m.height = width, height
			v := ansi.Strip(m.View())
			if strings.Contains(v, "✓ This computer") {
				drawn = true
				if hidden.MatchString(v) {
					t.Errorf("%dx%d: the strip is drawn over hidden checks:\n%s", width, height, v)
				}
			}
		}
		if !drawn {
			t.Errorf("width %d: the strip was never drawn", width)
		}
	}
	for width := 12; width <= 120; width++ {
		m := pathRun(t, "example.com:443", map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail})
		m.width = width
		line := pathLine(m)
		if want := "✓ This computer → ✓ Name lookup → [✗ example.com] · ✓ Internet check"; ansi.StringWidth(want) <= width && line != want {
			t.Errorf("width %d: %q, want %q", width, line, want)
		}
		with := strings.Count(line, "\n")
		delete(m.results, diagnostic.ProbeInternet)
		m.probes = slices.DeleteFunc(slices.Clone(m.probes), func(p diagnostic.Probe) bool { return p.ID == diagnostic.ProbeInternet })
		if without := strings.Count(pathLine(m), "\n"); with != without {
			t.Errorf("width %d: %d line breaks with the internet check, %d without", width, with, without)
		}
	}
}

// TestPathRowsAreCountedAsDrawn: a layout plans with the rows before the strip is
// drawn, so whatever the checks found, those are the rows it has to take.
func TestPathRowsAreCountedAsDrawn(t *testing.T) {
	states := []diagnostic.Status{diagnostic.StatusPass, diagnostic.StatusWarn, diagnostic.StatusFail, diagnostic.StatusSkip}
	drawn := map[int]int{}
	for _, iface := range states {
		for _, internet := range states {
			for _, dns := range states {
				m := newModel(nil, false)
				finishedRun(&m, map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeIface: iface, diagnostic.ProbeInternet: internet, diagnostic.ProbeDNS: dns})
				for m.width = 12; m.width <= 100; m.width++ {
					rows := 0
					if line := pathLine(m); line != "" {
						rows = strings.Count(line, "\n") + 1
					}
					if planned := m.drawPath(nil); planned != rows {
						t.Errorf("width %d, computer %v, internet %v, names %v: planned %d rows, drew %d", m.width, iface, internet, dns, planned, rows)
					}
					drawn[rows]++
				}
			}
		}
	}
	if drawn[1] == 0 || drawn[2] == 0 || drawn[3] == 0 {
		t.Errorf("strips drawn by rows: %v", drawn)
	}
}

// TestPathStripDegradesOnANarrowTerminal: it wraps between rungs and never
// inside one, and a terminal too narrow for that gets no strip at all rather
// than a clipped or shredded one.
func TestPathStripDegradesOnANarrowTerminal(t *testing.T) {
	m := pathRun(t, "example.com:443", map[diagnostic.ProbeID]diagnostic.Status{
		diagnostic.ProbeDNS: diagnostic.StatusFail,
	})
	rungs := []string{"This computer", "Name lookup", "example.com"}
	for _, width := range []int{100, 80, 60, 46, 30, 20, 10} {
		m.width = width
		line := pathLine(m)
		if line == "" {
			if width >= 40 {
				t.Errorf("width %d: the strip is missing", width)
			}
			continue // too narrow to draw one, which is an answer
		}
		for _, row := range strings.Split(line, "\n") {
			if len(row) > 0 && ansi.StringWidth(row) > width {
				t.Errorf("width %d: row %q is %d columns wide", width, row, ansi.StringWidth(row))
			}
		}
		if rows := strings.Count(line, "\n") + 1; rows > pathMaxRows {
			t.Errorf("width %d: the strip took %d rows:\n%s", width, rows, line)
		}
		for _, rung := range rungs {
			if !strings.Contains(line, rung) {
				t.Errorf("width %d: the %s rung was lost:\n%s", width, rung, line)
			}
		}
	}
	m.target.Host = strings.Repeat("long", 20) + ".example"
	m.width = 80
	if line := pathLine(m); !strings.Contains(line, "→ ○ longlonglonglonglonglon…") {
		t.Errorf("a long host must be shortened, not lost:\n%s", line)
	}
	m.width = 10
	if line := pathLine(m); line != "" {
		t.Errorf("10 columns cannot hold a path, so none should be drawn:\n%s", line)
	}
}

// TestPathStripSitsUnderTheAnswer: the strip is context for the verdict, so it
// goes below the answer block and above the results block, and the verdict
// still owns the top of the screen.
func TestPathStripSitsUnderTheAnswer(t *testing.T) {
	m := pathRun(t, "example.com:443", map[diagnostic.ProbeID]diagnostic.Status{
		diagnostic.ProbeDNS: diagnostic.StatusFail,
	})
	m, v := renderAt(t, m)
	lines := viewLines(v)
	strip := lineWith(lines, "│ This computer")
	if strip < 0 {
		t.Fatalf("the strip never reached the screen:\n%s", v)
	}
	if !strings.HasPrefix(lines[0], probeGlyph(diagnostic.StatusFail)+" ") {
		t.Errorf("the verdict must still be the first row on screen:\n%s", v)
	}
	if panel := firstBodyLine(lines); strip > panel {
		t.Errorf("the strip is at row %d, below the results block at %d:\n%s", strip, panel, v)
	}
	for _, banner := range strings.Split(m.banner(), "\n") {
		if at := lineWith(lines, answerLead(banner)); at > strip {
			t.Errorf("the answer line %q is at row %d, below the strip at %d:\n%s", answerLead(banner), at, strip, v)
		}
	}
}

// TestPathStripYieldsBeforeTheConclusionDoes: on a terminal too short for
// everything, the strip goes and the verdict, its guidance, the context strip
// and the help bar stay.
func TestPathStripYieldsBeforeTheConclusionDoes(t *testing.T) {
	m := blackHoleModel(t)
	for _, h := range []int{40, 30, 24, 20, 16, 14, 12, 10} {
		u, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: h})
		nm := asModel(t, u)
		v := nm.View()
		if rows := lipgloss.Height(v); rows > h {
			t.Errorf("100x%d: view is %d display rows tall", h, rows)
		}
		checkPersistent(t, nm, fmt.Sprintf("100x%d", h), v)
		if n := unclosedPanels(v); n != 0 {
			t.Errorf("100x%d: %d panel border(s) left unclosed:\n%s", h, n, v)
		}
	}
	// The shortest terminal must actually have shed it, or nothing above says
	// the strip yields rather than pushing the conclusion off the top.
	u, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 10})
	if v := asModel(t, u).View(); strings.Contains(v, "✓ This computer") {
		t.Errorf("100x10 kept the strip instead of the conclusion:\n%s", v)
	}
}

func TestPMTUSelectionSurvivesTargetChanges(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		selection := diagnostic.ProbeSelection{}
		if explicit {
			selection.Check = map[diagnostic.ProbeID]struct{}{diagnostic.ProbePMTU: {}}
		}
		m := asModel(t, NewWithSelection(mustTarget(t, "host:9999"), nil, false, true, "", "test", "", false, selection))
		check := func(want bool) {
			t.Helper()
			if got := slices.ContainsFunc(m.probes, func(p diagnostic.Probe) bool { return p.ID == diagnostic.ProbePMTU }); got != want {
				t.Fatalf("target %v, explicit %t: PMTU = %t, want %t", m.target, explicit, got, want)
			}
		}
		check(explicit)
		for _, raw := range []string{"https://host:9999", "host:9999", ""} {
			var target *diagnostic.Target
			if raw != "" {
				target = mustTarget(t, raw)
			}
			m = asModel(t, must(m.restartWithTarget(target, true)))
			check(target != nil && (target.Proto != diagnostic.ProtoNone || explicit))
		}
	}
}

// TestPathBoxesDrawTheRun: the links say only what is known. A line reaches the
// place an answer came from, silence does not claim where it was lost, and the
// check beside the way has no line at all.
func TestPathBoxesDrawTheRun(t *testing.T) {
	fail := func(cause string) *diagnostic.ProbeResult {
		return &diagnostic.ProbeResult{Status: diagnostic.StatusFail, Cause: cause}
	}
	skip := &diagnostic.ProbeResult{Status: diagnostic.StatusSkip}
	for name, tc := range map[string]struct {
		spec   string
		failed map[diagnostic.ProbeID]*diagnostic.ProbeResult
		want   string
	}{
		"no answer": {
			"example.com:443", map[diagnostic.ProbeID]*diagnostic.ProbeResult{diagnostic.ProbeTargetTCP: fail(diagnostic.ConnectionCauseTimeout)}, `
╭───────────────╮   ╭─────────────╮   ┏━━━━━━━━━━━━━┓   ╭────────────────╮
│ This computer ┝━━━┥ Name lookup │╌?╌┃ example.com ┃   │ Internet check │
╰────── ✓ ──────╯   ╰───── ✓ ─────╯   ┗━━━━━ ✗ ━━━━━┛   ╰────── ✓ ───────╯
                                         no answer`,
		},
		"refused": {
			"example.com:443", map[diagnostic.ProbeID]*diagnostic.ProbeResult{diagnostic.ProbeTargetTCP: fail(diagnostic.ConnectionCauseRefused)}, `
╭───────────────╮   ╭─────────────╮   ┏━━━━━━━━━━━━━┓   ╭────────────────╮
│ This computer ┝━━━┥ Name lookup ┝━━━┫ example.com ┃   │ Internet check │
╰────── ✓ ──────╯   ╰───── ✓ ─────╯   ┗━━━━━ ✗ ━━━━━┛   ╰────── ✓ ───────╯
                                          refused`,
		},
		"the site answers and its certificate does not hold": {
			"example.com:443", map[diagnostic.ProbeID]*diagnostic.ProbeResult{diagnostic.ProbeTLS: fail(diagnostic.TLSCauseCertificateExpired)}, `
╭───────────────╮   ╭─────────────╮   ┏━━━━━━━━━━━━━━━━━━┓
│ This computer ┝━━━┥ Name lookup ┝━━━┫   example.com    ┃
╰────── ✓ ──────╯   ╰───── ✓ ─────╯   ┗━━━━━━━ ✗ ━━━━━━━━┛
                                        security problem`,
		},
		"the name does not exist": {
			"example.com:443", map[diagnostic.ProbeID]*diagnostic.ProbeResult{diagnostic.ProbeDNS: {Status: diagnostic.StatusFail, DNSNotFound: true}}, `
╭───────────────╮   ┏━━━━━━━━━━━━━━━━┓   ╭─────────────╮   ╭────────────────╮
│ This computer ┝━━━┫  Name lookup   ┃╌╌╌│ example.com │   │ Internet check │
╰────── ✓ ──────╯   ┗━━━━━━ ✗ ━━━━━━━┛   ╰───── ○ ─────╯   ╰────── ✓ ───────╯
                      name not found`,
		},
		"the internet check is what went wrong": {
			"example.com:443", map[diagnostic.ProbeID]*diagnostic.ProbeResult{
				diagnostic.ProbeInternet: fail(diagnostic.ConnectionCauseTimeout), diagnostic.ProbeProxy: fail(""), diagnostic.ProbeTargetTCP: fail(diagnostic.ConnectionCauseTimeout),
			}, `
╭───────────────╮   ╭─────────────╮   ╭─────────────╮   ┏━━━━━━━━━━━━━━━━┓
│ This computer ┝━━━┥ Name lookup │╌?╌│ example.com │   ┃ Internet check ┃
╰────── ✓ ──────╯   ╰───── ✓ ─────╯   ╰───── ✗ ─────╯   ┗━━━━━━ ✗ ━━━━━━━┛
                                         no answer          no answer`,
		},
		"offline, and no site was named": {
			"", map[diagnostic.ProbeID]*diagnostic.ProbeResult{
				diagnostic.ProbeInternet: fail(diagnostic.ConnectionCauseTimeout), diagnostic.ProbeProxy: fail(""), diagnostic.ProbeDNS: fail(diagnostic.DNSCauseTimeout),
			}, `
╭───────────────╮   ┏━━━━━━━━━━━━━━━━┓   ╭─────────────╮
│ This computer │╌?╌┃ Internet check ┃   │ Name lookup │
╰────── ✓ ──────╯   ┗━━━━━━ ✗ ━━━━━━━┛   ╰───── ✗ ─────╯
                        no answer           no answer`,
		},
		"only a proxy got through, so nothing came back directly": {
			"", map[diagnostic.ProbeID]*diagnostic.ProbeResult{diagnostic.ProbeInternet: fail(diagnostic.ConnectionCauseTimeout)}, `
╭───────────────╮   ╭────────────────╮   ╭─────────────╮
│ This computer │╌?╌│ Internet check │   │ Name lookup │
╰────── ✓ ──────╯   ╰────── ! ───────╯   ╰───── ✓ ─────╯
                        no answer`,
		},
		"a step that worked with a warning has no note, and leaves no empty row": {
			"example.com:443", map[diagnostic.ProbeID]*diagnostic.ProbeResult{diagnostic.ProbeDNS: {Status: diagnostic.StatusWarn}}, `
╭───────────────╮   ╭─────────────╮   ╭─────────────╮
│ This computer ┝━━━┥ Name lookup ┝━━━┥ example.com │
╰────── ✓ ──────╯   ╰───── ! ─────╯   ╰───── ✓ ─────╯`,
		},
		"an address needs no name lookup, so none is drawn": {
			"192.0.2.1:443", map[diagnostic.ProbeID]*diagnostic.ProbeResult{
				diagnostic.ProbeDNS: {Status: diagnostic.StatusNA}, diagnostic.ProbeTargetTCP: fail(diagnostic.ConnectionCauseRefused),
			}, `
╭───────────────╮   ┏━━━━━━━━━━━┓   ╭────────────────╮
│ This computer ┝━━━┫ 192.0.2.1 ┃   │ Internet check │
╰────── ✓ ──────╯   ┗━━━━ ✗ ━━━━┛   ╰────── ✓ ───────╯
                       refused`,
		},
		"a sign-in page": {
			"example.com:443", map[diagnostic.ProbeID]*diagnostic.ProbeResult{diagnostic.ProbeInternet: {Status: diagnostic.StatusFail, Portal: &diagnostic.Portal{}}}, `
╭───────────────╮   ┏━━━━━━━━━━━━━━━━┓
│ This computer ┝━━━┫ Internet check ┃
╰────── ✓ ──────╯   ┗━━━━━━ ✗ ━━━━━━━┛
                      sign-in page?`,
		},
		"no interface has a link": {
			"", map[diagnostic.ProbeID]*diagnostic.ProbeResult{diagnostic.ProbeIface: fail("interface_no_usable_link"), diagnostic.ProbeInternet: skip, diagnostic.ProbeDNS: skip}, `
┏━━━━━━━━━━━━━━━┓   ╭────────────────╮   ╭─────────────╮
┃ This computer ┃╌╌╌│ Internet check │   │ Name lookup │
┗━━━━━━ ✗ ━━━━━━┛   ╰────── ○ ───────╯   ╰───── ○ ─────╯
  not connected`,
		},
		"whether there is a link is not known": {
			"", map[diagnostic.ProbeID]*diagnostic.ProbeResult{diagnostic.ProbeIface: fail("interface_no_non_loopback"), diagnostic.ProbeInternet: skip, diagnostic.ProbeDNS: skip}, `
┏━━━━━━━━━━━━━━━┓   ╭────────────────╮   ╭─────────────╮
┃ This computer ┃╌╌╌│ Internet check │   │ Name lookup │
┗━━━━━━ ✗ ━━━━━━┛   ╰────── ○ ───────╯   ╰───── ○ ─────╯
  check failed`,
		},
		"the name server answered with an error": {
			"example.com:443", map[diagnostic.ProbeID]*diagnostic.ProbeResult{diagnostic.ProbeDNS: fail(diagnostic.DNSCauseTemporaryFailure)}, `
╭───────────────╮   ┏━━━━━━━━━━━━━━┓   ╭─────────────╮   ╭────────────────╮
│ This computer │╌?╌┃ Name lookup  ┃╌╌╌│ example.com │   │ Internet check │
╰────── ✓ ──────╯   ┗━━━━━ ✗ ━━━━━━┛   ╰───── ○ ─────╯   ╰────── ✓ ───────╯
                      check failed`,
		},
	} {
		status := map[diagnostic.ProbeID]diagnostic.Status{}
		for id, r := range tc.failed {
			status[id] = r.Status
		}
		m := newModel(nil, false)
		if finishedRun(&m, status); tc.spec != "" {
			m = pathRun(t, tc.spec, status)
		}
		m.width = 100
		for id, r := range tc.failed {
			r.ID = id
			m.results[id] = *r
		}
		diagnostic.Finalize(m.results)
		m.refreshAnalysis()
		if got := ansi.Strip(m.pathBoxes()); got != tc.want[1:] {
			t.Errorf("%s:\n%s\nwant:\n%s", name, got, tc.want[1:])
		}
		// The picture must not claim what the words above it leave open.
		if said := m.currentAnalysis().explanation.Headline; strings.Contains(tc.want, "not connected") != strings.Contains(strings.ToLower(said), "not connected") {
			t.Errorf("%s: the headline is %q", name, said)
		}
		m.width = 34
		if got := m.pathBoxes(); got != "" {
			t.Errorf("%s: 34 columns cannot hold the boxes:\n%s", name, got)
		}
		m.width = 200
		m.probes[len(m.probes)-1].ID = "a_check_whose_name_is_longer_than_any_box_can_be"
		if m.target != nil {
			m.target.Host = strings.Repeat("long", 40)
		}
		_ = m.pathBoxes() // must not outgrow its rules
	}
}

// TestPathBoxesNeverCostACheck: the boxes may take rows from the text beside
// the list, which Check details has in full. The answer, the keys and every
// check stay, and so do the first rows of that text.
func TestPathBoxesNeverCostACheck(t *testing.T) {
	const box = "│ This computer"
	for _, tc := range []struct {
		target string
		fails  diagnostic.ProbeID
		words  int
	}{
		{"example.com:443", diagnostic.ProbeTargetTCP, 60}, {"example.com:443", diagnostic.ProbeDNS, 60}, {"", diagnostic.ProbeInternet, 60},
		{"example.com:443", diagnostic.ProbeDNS, 200},                                    // one paragraph taller than the space it gets
		{"a-name-too-long-for-its-row.example-company.com:443", diagnostic.ProbeDNS, 60}, // the rows of the list wrap
	} {
		var target *diagnostic.Target
		if tc.target != "" {
			target = mustTarget(t, tc.target)
		}
		m := newModel(target, false)
		finishedRun(&m, map[diagnostic.ProbeID]diagnostic.Status{tc.fails: diagnostic.StatusFail})
		for id, r := range m.results {
			r.Detail = strings.Repeat("seen ", tc.words)
			m.results[id] = r
		}
		m.selected = m.focusRow()
		// parts is the screen above the boxes, the list, and how many rows the
		// list and the text beside it have together.
		parts := func(v string) (top string, list []string, body int) {
			lines := viewLines(v)
			start := lineWith(lines, "Checks  ")
			if start < 0 {
				t.Fatalf("no list beside its text:\n%s", v)
			}
			column := strings.Index(lines[start], "Details:")
			for _, line := range lines[start:] {
				if strings.TrimSpace(line) == "" {
					break
				}
				body++
				if left := strings.TrimSpace(ansi.Truncate(line, column, "")); left != "" {
					list = append(list, left)
				}
			}
			return strings.Join(lines[:max(lineWith(lines, box)-1, 0)], "\n"), list, body
		}
		// With a key for the reasons one paragraph stands beside the list, and
		// there is nothing to shorten. Without one the advice stands there too.
		noKey := clonePreset(defaultPreset)
		noKey[ctxList][actExplain] = nil
		for _, width := range []int{80, 120, -80, -120} {
			advice := width < 0
			if advice {
				width, m.keys = -width, newKeymap(noKey)
			}
			m.width, m.height = width, 200
			whole := m.View()
			wantTop, wantList, wantBody := parts(whole)
			if lineWith(viewLines(whole), box) < 0 {
				t.Fatalf("%q: %d columns and 200 rows have no boxes:\n%s", tc.target, width, whole)
			}
			boxes, strips, shorter := 0, 0, 0
			for h := 60; h >= 16; h-- {
				m.height = h
				v := m.View()
				if lineWith(viewLines(v), box) < 0 {
					strips++
					continue
				}
				boxes++
				top, list, body := parts(v)
				if body < wantBody {
					shorter++
				}
				if strips > 0 || top != wantTop || !slices.Equal(list, wantList) || body < wantBody && lineWith(viewLines(v), "Checks  ") > h-boxesBodyMin || !strings.Contains(v, ": seen") || !strings.Contains(v, " details") {
					t.Errorf("%q at %dx%d: the boxes cost more than text beside the list:\n%s", tc.target, width, h, v)
				}
			}
			if boxes == 0 || strips == 0 || advice && shorter == 0 {
				t.Errorf("%q, %d columns, advice %v: %d heights with boxes, %d of them with less text, %d without; want some of each", tc.target, width, advice, boxes, shorter, strips)
			}
		}
	}
}

// TestPathBoxesColorOnlyWhatWentWrong: a box that did what it should is faint.
// In the default theme the skip colour is the warning colour.
func TestPathBoxesColorOnlyWhatWentWrong(t *testing.T) {
	r := lipgloss.DefaultRenderer()
	prof := r.ColorProfile()
	r.SetColorProfile(termenv.ANSI)
	defer r.SetColorProfile(prof)
	m := pathRun(t, "example.com:443", map[diagnostic.ProbeID]diagnostic.Status{diagnostic.ProbeTargetTCP: diagnostic.StatusFail})
	boxes := m.pathBoxes()
	warn, fail := m.st.warn.Render("┏"), m.st.status[diagnostic.StatusFail].Bold(true).Render("┃")
	if color := strings.TrimSuffix(warn, "┏\x1b[0m"); color == warn || strings.Contains(boxes, color) {
		t.Errorf("a run without a warning has the warning colour %q in its boxes:\n%q", color, boxes)
	}
	if !strings.Contains(boxes, fail) || !strings.Contains(boxes, m.st.faint.Render("┝")) {
		t.Errorf("want the failed box in the failure colour and the others faint:\n%q", boxes)
	}
}

// TestPathBoxesFillInDuringTheRun: the boxes stand from the start, claim nothing
// before a check has answered, and a run that went well keeps them.
func TestPathBoxesFillInDuringTheRun(t *testing.T) {
	withTestRenderer(t, termenv.TrueColor, true)
	type step struct {
		done []diagnostic.ProbeID
		want string
	}
	for spec, steps := range map[string][]step{
		"example.com:443": {
			{nil, `
╭───────────────╮   ╭─────────────╮   ╭─────────────╮
│ This computer │╌╌╌│ Name lookup │╌╌╌│ example.com │
╰────── · ──────╯   ╰───── · ─────╯   ╰───── · ─────╯`},
			{[]diagnostic.ProbeID{diagnostic.ProbeIface, diagnostic.ProbeDNS, diagnostic.ProbeTargetTCP}, `
╭───────────────╮   ╭─────────────╮   ╭─────────────╮
│ This computer ┝━━━┥ Name lookup ┝━━━┥ example.com │
╰────── ✓ ──────╯   ╰───── ✓ ─────╯   ╰───── · ─────╯`},
			{nil, `
╭───────────────╮   ╭─────────────╮   ╭─────────────╮
│ This computer ┝━━━┥ Name lookup ┝━━━┥ example.com │
╰────── ✓ ──────╯   ╰───── ✓ ─────╯   ╰───── ✓ ─────╯`},
		},
		// An address is not looked up, so no frame has a box for it.
		"192.0.2.1:443": {
			{nil, `
╭───────────────╮   ╭───────────╮
│ This computer │╌╌╌│ 192.0.2.1 │
╰────── · ──────╯   ╰──── · ────╯`},
			{nil, `
╭───────────────╮   ╭───────────╮
│ This computer ┝━━━┥ 192.0.2.1 │
╰────── ✓ ──────╯   ╰──── ✓ ────╯`},
		},
		"": {
			{nil, `
╭───────────────╮   ╭────────────────╮   ╭─────────────╮
│ This computer │╌╌╌│ Internet check │   │ Name lookup │
╰────── · ──────╯   ╰────── · ───────╯   ╰───── · ─────╯`},
			{[]diagnostic.ProbeID{diagnostic.ProbeIface, diagnostic.ProbeDNS}, `
╭───────────────╮   ╭────────────────╮   ╭─────────────╮
│ This computer │╌╌╌│ Internet check │   │ Name lookup │
╰────── ✓ ──────╯   ╰────── · ───────╯   ╰───── ✓ ─────╯`},
			{nil, `
╭───────────────╮   ╭────────────────╮   ╭─────────────╮
│ This computer ┝━━━┥ Internet check │   │ Name lookup │
╰────── ✓ ──────╯   ╰────── ✓ ───────╯   ╰───── ✓ ─────╯`},
		},
	} {
		m := newModel(nil, false)
		if spec != "" {
			m = newModel(mustTarget(t, spec), false)
		}
		m.width = 80
		if got := m.pathBoxes(); got != "" {
			t.Errorf("%q: a run nobody started has boxes:\n%s", spec, got)
		}
		m.begun = true
		for i, step := range steps {
			for _, id := range step.done {
				m.results[id] = diagnostic.ProbeResult{ID: id}
			}
			if i == len(steps)-1 {
				finishedRun(&m, nil)
			}
			if got := ansi.Strip(m.pathBoxes()); got != step.want[1:] {
				t.Errorf("%q, step %d:\n%s\nwant:\n%s", spec, i, got, step.want[1:])
			}
		}
		if spec != "example.com:443" {
			continue
		}
		m.results[diagnostic.ProbeDNS] = diagnostic.ProbeResult{ID: diagnostic.ProbeDNS, Status: diagnostic.StatusNA}
		if got := ansi.Strip(m.pathBoxes()); strings.Contains(got, "Name lookup") || !strings.Contains(got, "This computer ┝━━━┥ example.com") {
			t.Errorf("a lookup that did not apply has a box:\n%s", got)
		}
	}
}

// TestPathBoxesOfOnlyANameLookupAreJoined: with no internet check in the plan
// the lookup is the way itself, not a check beside it.
func TestPathBoxesOfOnlyANameLookupAreJoined(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	m := newModel(nil, false)
	m.probes = slices.DeleteFunc(m.probes, func(p diagnostic.Probe) bool {
		return p.ID != diagnostic.ProbeIface && p.ID != diagnostic.ProbeDNS
	})
	m.width, m.begun = 80, true
	const waiting = `
╭───────────────╮   ╭─────────────╮
│ This computer │╌╌╌│ Name lookup │
╰────── · ──────╯   ╰───── · ─────╯`
	if got := ansi.Strip(m.pathBoxes()); got != waiting[1:] {
		t.Errorf("first frame:\n%s", got)
	}
	finishedRun(&m, nil)
	const good = `
╭───────────────╮   ╭─────────────╮
│ This computer ┝━━━┥ Name lookup │
╰────── ✓ ──────╯   ╰───── ✓ ─────╯`
	if got := ansi.Strip(m.pathBoxes()); got != good[1:] {
		t.Errorf("finished:\n%s", got)
	}
}
