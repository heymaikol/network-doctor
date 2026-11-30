package ui

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// viewerPair is a retest pair over two runs, with the times the viewer shows.
func viewerPair(t *testing.T, before, after map[diagnostic.ProbeID]diagnostic.ProbeResult, beforeAt, afterAt time.Time) *retestPair {
	t.Helper()
	probes := retestTestProbes()
	b, a := acceptedOf(probes, before), acceptedOf(probes, after)
	b.at, a.at = beforeAt, afterAt
	rows, ok := classifyRetest(b, a)
	if !ok {
		t.Fatal("the two runs did not compare")
	}
	return &retestPair{before: b, after: a, rows: rows}
}

var (
	viewerBeforeAt = time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	viewerAfterAt  = time.Date(2026, 11, 1, 9, 16, 40, 0, time.UTC)
)

// viewerFlip is a DNS FAIL on the first run and a PASS on the second, with the
// other rows passing on both.
func viewerFlip() (before, after map[diagnostic.ProbeID]diagnostic.ProbeResult) {
	probes := retestTestProbes()
	before = retestCompleteRun(probes)
	after = retestCompleteRun(probes)
	before[diagnostic.ProbeDNS] = diagnostic.ProbeResult{Status: diagnostic.StatusFail, Dur: before[diagnostic.ProbeDNS].Dur}
	return before, after
}

// TestViewerShowsEveryCheckAndBothTimes: the viewer names both observation
// times, and gives every check a block on each side, unchanged ones included.
func TestViewerShowsEveryCheckAndBothTimes(t *testing.T) {
	before, after := viewerFlip()
	m := model{retestResult: viewerPair(t, before, after, viewerBeforeAt, viewerAfterAt)}
	content := m.retestViewerContent(120)

	for _, want := range []string{
		"before run: 2026-11-01 09:00:00 UTC",
		"after run: 2026-11-01 09:16:40 UTC",
		"DNS  FAIL -> PASS  improved",
		"TLS  PASS -> PASS  unchanged",
		"HTTPS  PASS -> PASS  unchanged",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("viewer lacks %q:\n%s", want, content)
		}
	}
	if n := strings.Count(content, "\n  before  PASS") + strings.Count(content, "\n  before  FAIL"); n != 3 {
		t.Errorf("before blocks = %d, want one per check (3):\n%s", n, content)
	}
	if n := strings.Count(content, "\n  after  PASS") + strings.Count(content, "\n  after  FAIL"); n != 3 {
		t.Errorf("after blocks = %d, want one per check (3):\n%s", n, content)
	}
}

// TestViewerShowsCauseDetailAndStructuredEvidence: the status, cause, detail and
// the measured evidence of each side appear, with the evidence as the snapshot's
// own field names.
func TestViewerShowsCauseDetailAndStructuredEvidence(t *testing.T) {
	probes := retestTestProbes()
	before := retestCompleteRun(probes)
	before[diagnostic.ProbeDNS] = diagnostic.ProbeResult{
		Status: diagnostic.StatusFail,
		Cause:  "dns_timeout",
		Detail: "no answer from the resolver",
		Dur:    before[diagnostic.ProbeDNS].Dur,
	}
	after := retestCompleteRun(probes)
	after[diagnostic.ProbeDNS] = diagnostic.ProbeResult{
		Status:     diagnostic.StatusPass,
		SelectedIP: net.ParseIP("203.0.113.7"),
		Dur:        after[diagnostic.ProbeDNS].Dur,
	}
	m := model{retestResult: viewerPair(t, before, after, viewerBeforeAt, viewerAfterAt)}
	content := m.retestViewerContent(120)

	for _, want := range []string{
		"cause: dns_timeout",
		"detail: no answer from the resolver",
		`"selected_ip": "203.0.113.7"`,
		"observed:",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("viewer lacks %q:\n%s", want, content)
		}
	}
}

// TestViewerShowsReuseProvenanceAndDetailKey: a row a Watch pass reused keeps the
// time it was measured, and the detail key the comparison reads.
func TestViewerShowsReuseProvenanceAndDetailKey(t *testing.T) {
	before, after := viewerFlip()
	pair := viewerPair(t, before, after, viewerBeforeAt, viewerAfterAt)
	measured := time.Date(2026, 11, 1, 8, 55, 0, 0, time.UTC)
	pair.before.facts[diagnostic.ProbeTLS] = runFact{reusedFrom: measured, detailKey: "200"}
	content := (model{retestResult: pair}).retestViewerContent(120)

	for _, want := range []string{"reused, measured 2026-11-01 08:55:00 UTC", "detail key: 200"} {
		if !strings.Contains(content, want) {
			t.Errorf("viewer lacks %q:\n%s", want, content)
		}
	}
}

// TestViewerIgnoresLiveStateAndSurvivesResizing: the content is a function of the
// frozen pair. A Watch pass that rewrites the live results, or a new generation,
// changes nothing, and a narrower terminal still shows every check and time.
func TestViewerIgnoresLiveStateAndSurvivesResizing(t *testing.T) {
	before, after := viewerFlip()
	m := model{retestResult: viewerPair(t, before, after, viewerBeforeAt, viewerAfterAt), width: 120}
	wide := m.retestViewerContent(120)

	live := m
	live.generation += 3
	live.results = map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbeDNS: {Status: diagnostic.StatusFail, Detail: "a later pass says something else"},
	}
	if got := live.retestViewerContent(120); got != wide {
		t.Errorf("a later pass changed the viewer:\nbefore:\n%s\nafter:\n%s", wide, got)
	}

	narrow := m.retestViewerContent(40)
	for _, want := range []string{"2026-11-01 09:00:00 UTC", "2026-11-01 09:16:40 UTC", "HTTPS", "DNS"} {
		if !strings.Contains(narrow, want) {
			t.Errorf("40-column viewer lost %q", want)
		}
	}
}

// TestViewerFitsEveryWidth: no line of the viewer is wider than the terminal it
// was wrapped for.
func TestViewerFitsEveryWidth(t *testing.T) {
	before, after := viewerFlip()
	m := model{retestResult: viewerPair(t, before, after, viewerBeforeAt, viewerAfterAt)}
	for _, width := range []int{120, 80, 40, 24} {
		for _, line := range strings.Split(m.retestViewerContent(width), "\n") {
			if w := lipgloss.Width(line); w > width {
				t.Errorf("%d-column viewer has a %d-column line: %q", width, w, line)
			}
		}
	}
}

// TestViewerStatesOnlyWhatWasObserved: the viewer names the observation as an
// observation, and never claims a repair or a cause it did not measure.
func TestViewerStatesOnlyWhatWasObserved(t *testing.T) {
	before, after := viewerFlip()
	m := model{retestResult: viewerPair(t, before, after, viewerBeforeAt, viewerAfterAt)}
	// Unwrapped, so the note is one line and the phrase is not split by a wrap.
	content := m.retestViewerContent(0)
	if !strings.Contains(content, "not whether a change you made worked") {
		t.Errorf("viewer does not say the comparison is an observation:\n%s", content)
	}
	for _, banned := range []string{"fixed", "repaired", "resolved", "caused", "because"} {
		if strings.Contains(content, banned) {
			t.Errorf("viewer says %q, which claims more than the observation shows", banned)
		}
	}
}

// TestViewerHoldsItsOwnPair: a viewer opened on one pair keeps showing it when a
// later retest replaces the pair on the model, so the text under the reader
// does not change while it is open.
func TestViewerHoldsItsOwnPair(t *testing.T) {
	before, after := viewerFlip()
	opened := viewerPair(t, before, after, viewerBeforeAt, viewerAfterAt)
	held := retestViewerOf(opened, 120)

	later := viewerPair(t, before, retestCompleteRun(retestTestProbes()), viewerBeforeAt.Add(time.Hour), viewerAfterAt.Add(time.Hour))
	m := model{retestResult: later}
	if got := retestViewerOf(opened, 120); got != held {
		t.Errorf("the open viewer changed when a later pair replaced the model's:\nheld:\n%s\nnow:\n%s", held, got)
	}
	if m.retestViewerContent(120) == held {
		t.Error("the model's own viewer content did not follow the later pair, so the test proves nothing")
	}
}

// TestViewerNeedsAPair: with no completed retest there is nothing to show.
func TestViewerNeedsAPair(t *testing.T) {
	var m model
	if got := m.retestViewerContent(80); got != "" {
		t.Errorf("no pair gave %q", got)
	}
}

// TestViewerDescribesAReusedRowOnce: a row a Watch pass reused has no duration, so
// its snapshot says it did not run. The viewer says it was reused, measured at a
// time, and does not also call it unrun.
func TestViewerDescribesAReusedRowOnce(t *testing.T) {
	before, after := viewerFlip()
	pair := viewerPair(t, before, after, viewerBeforeAt, viewerAfterAt)
	measured := time.Date(2026, 11, 1, 8, 55, 0, 0, time.UTC)
	pair.before.facts[diagnostic.ProbeTLS] = runFact{reusedFrom: measured}
	for i := range pair.before.snap.Checks {
		if pair.before.snap.Checks[i].ID == string(diagnostic.ProbeTLS) {
			pair.before.snap.Checks[i].Ran = false
		}
	}
	content := retestViewerOf(pair, 0)
	if n := strings.Count(content, "reused, measured 2026-11-01 08:55:00 UTC"); n != 1 {
		t.Errorf("reused provenance appears %d times, want once:\n%s", n, content)
	}
	if strings.Contains(content, "did not run") {
		t.Errorf("a reused row is called unrun as well as reused:\n%s", content)
	}
}
