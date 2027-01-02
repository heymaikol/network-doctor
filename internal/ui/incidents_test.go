package ui

import (
	"encoding/base64"
	"fmt"
	"github.com/charmbracelet/x/ansi"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/muesli/termenv"

	"github.com/heymaikol/network-doctor/v2/internal/incident"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	ndoc "github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// recordWatchPass records one finished watch pass. Each also takes the run's
// evidence before it is finalized, which is how a test varies a reading other
// than the interface without a second pass being recorded for it.
func recordWatchPass(m *model, at time.Time, failing bool, iface string, also ...func(map[diagnostic.ProbeID]diagnostic.ProbeResult)) tea.Cmd {
	m.analysisReady = false
	m.results = make(map[diagnostic.ProbeID]diagnostic.ProbeResult, len(m.probes))
	for _, probe := range m.probes {
		status := diagnostic.StatusPass
		if failing && probe.ID == diagnostic.ProbeTargetTCP {
			status = diagnostic.StatusFail
		}
		m.results[probe.ID] = diagnostic.ProbeResult{ID: probe.ID, Status: status, Dur: time.Millisecond}
	}
	result := m.results[diagnostic.ProbeTargetTCP]
	result.Iface = iface
	m.results[diagnostic.ProbeTargetTCP] = result
	for _, apply := range also {
		apply(m.results)
	}
	diagnostic.Finalize(m.results)
	m.now = func() time.Time { return at }
	return m.recordRun()
}

// recordIncidentCycle records the nth of a run of complete incidents, twenty
// seconds apart, and returns what the failing pass that opens it returned.
func recordIncidentCycle(m *model, start time.Time, n int) tea.Cmd {
	base := start.Add(time.Duration(n*20) * time.Second)
	recordWatchPass(m, base, false, "wlan0")
	cmd := recordWatchPass(m, base.Add(5*time.Second), true, "wg0")
	recordWatchPass(m, base.Add(10*time.Second), false, "wlan0")
	return cmd
}

const incidentDiscardedNotice = "incident discarded by the retention bound"

func TestWatchCapturesAndDisplaysOneContinuingIncident(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 3, 41, 0, time.UTC)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch, m.width, m.height = true, 100, 50 // the timeline and most of the record
	recordWatchPass(&m, start, false, "wlan0")
	recordWatchPass(&m, start.Add(5*time.Second), true, "wg0")
	recordWatchPass(&m, start.Add(10*time.Second), true, "wg0")
	recordWatchPass(&m, start.Add(15*time.Second), false, "wlan0")

	items := m.incidents.Incidents()
	if len(items) != 1 || items[0].Passes != 2 || items[0].Active() || items[0].Duration(start.Add(time.Minute)) != 10*time.Second {
		t.Fatalf("incidents = %+v, want one recovered incident with two failing passes", items)
	}
	if help := m.helpView(false); strings.Contains(help, "incidents") {
		t.Fatalf("watch footer advertises incident inspection: %s", help)
	}
	if header := m.headerView(); !strings.Contains(header, "last incident recovered after 10s") {
		t.Fatalf("watch header does not summarize the latest incident: %s", header)
	}

	u, _ := m.Update(keyMsg("i"))
	shown := sendKey(t, asModel(t, u), "e")
	view := shown.View()
	for _, want := range []string{
		"Watch incidents", "state: recovered", "pre-failure state:", "Changes at failure onset",
		"target_tcp interface changed", "does not establish", "Diagnosis", "causal evidence:",
		"While failing",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("incident view is missing %q:\n%s", want, view)
		}
	}
	u, _ = shown.Update(keyPress("end"))
	shown = asModel(t, u)
	if view = shown.View(); !strings.Contains(view, "Recovery") || !strings.Contains(view, "Changes when connectivity returned") {
		t.Errorf("incident recovery is not reachable by scrolling to the end:\n%s", view)
	}
	if u, _ = shown.Update(keyMsg("q")); asModel(t, u).incidentViewing {
		t.Error("q did not close incident inspection")
	}
}

func TestWatchSupportsMultipleIncidentNavigation(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch, m.width, m.height = true, 100, 30
	for n := 0; n < 2; n++ {
		base := start.Add(time.Duration(n*20) * time.Second)
		recordWatchPass(&m, base, false, "wlan0")
		recordWatchPass(&m, base.Add(5*time.Second), true, "wg0")
		recordWatchPass(&m, base.Add(10*time.Second), false, "wlan0")
	}
	m.openIncidentViewer()
	if m.incidentSelected != 1 || !strings.Contains(m.incidentView(), "2 of 2") {
		t.Fatalf("viewer did not open on latest incident: selected=%d", m.incidentSelected)
	}
	u, _ := m.handleIncidentKey(keyPress("left"))
	m = asModel(t, u)
	if m.incidentSelected != 0 || !strings.Contains(m.incidentView(), "1 of 2") {
		t.Fatalf("left did not select the earlier incident: selected=%d", m.incidentSelected)
	}
}

func TestIncidentExportIsCompatibleNdoc(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch, m.width, m.height = true, 100, 30
	recordWatchPass(&m, start, false, "wlan0")
	recordWatchPass(&m, start.Add(5*time.Second), true, "wg0")
	recordWatchPass(&m, start.Add(10*time.Second), false, "wlan0")
	m.openIncidentViewer()

	original := incidentWriteFile
	t.Cleanup(func() { incidentWriteFile = original })
	var path string
	var data []byte
	incidentWriteFile = func(name string, content []byte, _ os.FileMode) error {
		path, data = name, append([]byte(nil), content...)
		return nil
	}
	u, _ := m.handleIncidentKey(keyMsg("w"))
	m = asModel(t, u)
	if !strings.HasSuffix(path, ndoc.Extension) || !strings.Contains(m.notice, "incident saved") {
		t.Fatalf("export path/notice = %q / %q", path, m.notice)
	}
	got, err := ndoc.Decode(data)
	if err != nil {
		t.Fatalf("exported incident does not decode: %v\n%s", err, data)
	}
	if got.Incident == nil || got.Incident.Passes != 1 || got.Incident.Before == nil || got.Incident.Recovered == nil {
		t.Fatalf("exported incident = %+v", got.Incident)
	}
}

func TestIncidentCopyNotice(t *testing.T) {
	t.Setenv("TMUX", "")
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch, m.width, m.height = true, 100, 30
	recordWatchPass(&m, start, false, "wlan0")
	recordWatchPass(&m, start.Add(5*time.Second), true, "wg0")
	recordWatchPass(&m, start.Add(10*time.Second), false, "wlan0")
	m.openIncidentViewer()

	done := captureStderr(t)
	u, _ := m.handleIncidentKey(keyMsg("y"))
	nm := asModel(t, u)
	seq := done()
	if !strings.HasPrefix(seq, "\x1b]52;c;") || !strings.HasSuffix(seq, "\a") {
		t.Fatalf("stderr = %q, want one OSC 52 request", seq)
	}
	payload, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(seq, "\x1b]52;c;"), "\a"))
	if err != nil || !strings.Contains(string(payload), "Network Doctor incident 1 of 1") {
		t.Fatalf("copied payload = %q, err = %v", payload, err)
	}
	if want := "incident copy requested (OSC 52); w saves raw .ndoc"; nm.notice != want || !nm.noticeOK {
		t.Fatalf("notice = %q, ok = %v, want %q", nm.notice, nm.noticeOK, want)
	}

	closedStderr(t)
	u, _ = m.handleIncidentKey(keyMsg("y"))
	if nm = asModel(t, u); nm.noticeOK || !strings.HasPrefix(nm.notice, "copy failed: ") {
		t.Fatalf("failed write notice = %q, ok = %v", nm.notice, nm.noticeOK)
	}
}

func TestIncidentExportNamesRepeatedSavesUniquely(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch = true
	recordWatchPass(&m, start, false, "wlan0")
	recordWatchPass(&m, start.Add(5*time.Second), true, "wg0")
	recordWatchPass(&m, start.Add(10*time.Second), false, "wlan0")
	selected, ok := m.incidents.Latest()
	if !ok {
		t.Fatal("no incident was recorded")
	}

	oldWriteFile, oldUserHomeDir := incidentWriteFile, reportUserHomeDir
	t.Cleanup(func() {
		incidentWriteFile, reportUserHomeDir = oldWriteFile, oldUserHomeDir
	})
	reportUserHomeDir = func() (string, error) { return t.TempDir(), nil }

	seen := make(map[string]bool)
	var paths []string
	incidentWriteFile = func(path string, _ []byte, _ os.FileMode) error {
		if seen[path] {
			return os.ErrExist
		}
		seen[path] = true
		paths = append(paths, path)
		return nil
	}

	for range 2 {
		if notice, ok := exportIncident(selected, start); !ok {
			t.Fatalf("exportIncident() = %q, false", notice)
		}
	}
	if len(paths) != 2 || paths[0] == paths[1] || filepath.Dir(paths[0]) != filepath.Dir(paths[1]) {
		t.Fatalf("repeated save paths = %v, want two distinct names in one directory", paths)
	}
}

func TestCancelDuringIncidentKeepsItActive(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch = true
	recordWatchPass(&m, start, false, "wlan0")
	recordWatchPass(&m, start.Add(5*time.Second), true, "wg0")
	m.doRestart()
	final, _ := m.quit()
	m = asModel(t, final)
	active, ok := m.incidents.Active()
	if !ok || !active.Active() || active.Recovered != nil || active.Passes != 1 {
		t.Fatalf("active incident after cancellation = %+v, present=%v", active, ok)
	}
	if ExitCode(m) != 1 {
		t.Error("cancellation during a failing incident lost the last completed failing exit state")
	}
}

// A TUI run outlives the flags that started it: it rebuilds the probe graph on
// every target switch and writes its own artifacts from Watch Mode. Both have
// to ask the question the run was started with, and whether anyone named the
// second-opinion resolver is part of that question, not something either one
// can re-derive from the address.
func TestTargetSwitchAndIncidentKeepHowThePublicResolverWasChosen(t *testing.T) {
	for _, tc := range []struct {
		name      string
		publicDNS string
		auto      bool
		wantRow   string
	}{
		{"nobody named it", diagnostic.DefaultPublicDNS, true, "DNS (public)"},
		{"the user named it", diagnostic.DefaultPublicDNS, false, "DNS (public 8.8.8.8)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewWithSelection(mustTarget(t, "example.com:443"), nil, false, false, "", "test",
				tc.publicDNS, tc.auto, diagnostic.ProbeSelection{}).(model)
			m.watch, m.width, m.height = true, 100, 40
			if got := publicRowName(&m); got != tc.wantRow {
				t.Errorf("public DNS row = %q, want %q", got, tc.wantRow)
			}
			m = asModel(t, must(m.restartWithTarget(mustTarget(t, "other.test:443"), true)))
			if got := publicRowName(&m); got != tc.wantRow {
				t.Errorf("after a target switch the public DNS row = %q, want %q", got, tc.wantRow)
			}
			start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
			recordWatchPass(&m, start, false, "wlan0")
			recordWatchPass(&m, start.Add(5*time.Second), true, "wlan0")
			active, ok := m.incidents.Active()
			if !ok || active.Before == nil {
				t.Fatalf("watch recorded no incident to carry the setting")
			}
			got := active.Before.Snap.Options
			if got.PublicDNS != tc.publicDNS || got.PublicDNSAuto != tc.auto {
				t.Errorf("incident options = %+v, want %q auto=%v", got, tc.publicDNS, tc.auto)
			}
		})
	}
}

func publicRowName(m *model) string {
	for _, p := range m.probes {
		if p.ID == diagnostic.ProbeDNSPublic {
			return p.Name
		}
	}
	return ""
}

// resolverTargets sets the DNS row's dialed resolver service addresses, which
// is what a change of nameserver looks like in a snapshot.
func resolverTargets(target string) func(map[diagnostic.ProbeID]diagnostic.ProbeResult) {
	return func(results map[diagnostic.ProbeID]diagnostic.ProbeResult) {
		dns := results[diagnostic.ProbeDNS]
		dns.ResolverTargets = []string{target}
		results[diagnostic.ProbeDNS] = dns
	}
}

func TestIncidentReportsAResolverTargetChangeAsEnvironmental(t *testing.T) {
	start := time.Date(2026, 9, 12, 9, 0, 0, 0, time.UTC)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch, m.width, m.height = true, 100, 40
	// The interface is held still, so the resolver targets are the only thing
	// about the path that moves between the two passes.
	recordWatchPass(&m, start, false, "wlan0", resolverTargets("192.168.1.1:53"))
	recordWatchPass(&m, start.Add(5*time.Second), true, "wlan0", resolverTargets("10.0.0.53:53"))

	selected, ok := m.incidents.Latest()
	if !ok {
		t.Fatal("no incident was recorded")
	}
	report := incidentReport(selected, 1, 1, start.Add(5*time.Second))
	environment, outcomes, found := strings.Cut(report, "Diagnostic outcome changes")
	if !found {
		t.Fatalf("incident report has no outcome section:\n%s", report)
	}
	if !strings.Contains(environment, "resolver target tried 10.0.0.53:53") ||
		!strings.Contains(environment, "resolver target tried 192.168.1.1:53") {
		t.Errorf("recorded path and configuration changes omit the resolver targets:\n%s", report)
	}
	if strings.Contains(outcomes, "resolver target tried") {
		t.Errorf("resolver targets are reported as diagnostic outcomes as well:\n%s", report)
	}
	if strings.Contains(report, "No recorded change in how this machine reaches the network") {
		t.Errorf("incident claims a steady environment while reporting a resolver change:\n%s", report)
	}
}

// The session's list is bounded: the eleventh incident drops the first, which
// slides every remaining one down a row. A viewer that held only the row
// number would then be showing a different failure than the one it was opened
// on, silently, while its header still claimed the old position.
func TestIncidentViewerFollowsTheIncidentPastTheRetentionBound(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch, m.width, m.height = true, 100, 12
	// Ten fills the list exactly, so the next one has to discard the oldest.
	for n := range 10 {
		recordIncidentCycle(&m, start, n)
	}
	m.openIncidentViewer()
	u, _ := m.handleIncidentKey(keyPress("left"))
	m = asModel(t, u)
	was, ok := m.selectedIncident()
	if !ok || m.incidentSelected != 8 {
		t.Fatalf("the viewer opened on incident %d of %d", m.incidentSelected, len(m.incidents.Incidents()))
	}
	m = sendKey(t, m, "e")
	u, _ = m.handleIncidentKey(keyPress("down"))
	m = asModel(t, u)
	offset := m.incidentVP.YOffset
	if offset == 0 {
		t.Fatal("the report fits the viewport, so scrolling cannot be observed")
	}

	if cmd := recordIncidentCycle(&m, start, 10); cmd != nil {
		t.Error("following a retained incident armed a notice")
	}
	if dropped := m.incidents.Dropped(); dropped != 1 {
		t.Fatalf("the retention bound discarded %d incidents, want 1", dropped)
	}
	now, _ := m.selectedIncident()
	if !now.Started.Equal(was.Started) {
		t.Errorf("the reader was moved from the incident at %s to the one at %s", was.Started, now.Started)
	}
	if m.incidentSelected != 7 {
		t.Errorf("the incident is on row %d after the list slid down one", m.incidentSelected)
	}
	// The header counts rows, so it has to agree with where the cursor is.
	view := m.incidentView()
	if !strings.Contains(view, "8 of 10") {
		t.Errorf("the header does not read 8 of 10:\n%s", view)
	}
	if m.notice != "" || strings.Contains(view, incidentDiscardedNotice) {
		t.Errorf("a retained incident moving rows reported a discard: %q", m.notice)
	}
	if m.incidentVP.YOffset != offset {
		t.Errorf("the same incident moved from line %d to line %d", offset, m.incidentVP.YOffset)
	}

	// It holds for as long as that incident is retained, and when the bound
	// finally discards the one being read the cursor stays in range.
	for n := 11; n < 20; n++ {
		recordIncidentCycle(&m, start, n)
		items := m.incidents.Incidents()
		if m.incidentSelected < 0 || m.incidentSelected >= len(items) {
			t.Fatalf("cycle %d: row %d of %d incidents", n, m.incidentSelected, len(items))
		}
		retained := slices.ContainsFunc(items, func(i incident.Incident) bool { return i.Started.Equal(was.Started) })
		if now, _ = m.selectedIncident(); now.Started.Equal(was.Started) != retained {
			t.Fatalf("cycle %d: the cursor is on the incident at %s, the one being read is retained=%v",
				n, now.Started, retained)
		}
	}
}

// When the bound discards the incident being read, nothing the reader pressed
// changed the selection, so the viewer has to say so and land somewhere it can
// name rather than on whichever incident slid into the old row.
func TestIncidentViewerReportsTheIncidentBeingReadWasDiscarded(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch, m.width, m.height = true, 100, 12
	for n := range 10 {
		recordIncidentCycle(&m, start, n)
	}
	m.openIncidentViewer()
	for range 9 {
		u, _ := m.handleIncidentKey(keyPress("left"))
		m = asModel(t, u)
	}
	m = sendKey(t, m, "e")
	u, _ := m.handleIncidentKey(keyPress("down"))
	m = asModel(t, u)
	was, _ := m.selectedIncident()
	if m.incidentSelected != 0 || m.incidentVP.YOffset == 0 || m.notice != "" {
		t.Fatalf("setup: row %d, line %d, notice %q", m.incidentSelected, m.incidentVP.YOffset, m.notice)
	}

	cmd := recordIncidentCycle(&m, start, 10)
	items := m.incidents.Incidents()
	if dropped := m.incidents.Dropped(); dropped != 1 {
		t.Fatalf("the retention bound discarded %d incidents, want 1", dropped)
	}
	if slices.ContainsFunc(items, func(i incident.Incident) bool { return i.Started.Equal(was.Started) }) {
		t.Fatalf("the incident at %s was not discarded", was.Started)
	}
	if !m.incidentViewing {
		t.Fatal("the viewer closed")
	}
	now, ok := m.selectedIncident()
	if !ok || m.incidentSelected != 0 || !now.Started.Equal(items[0].Started) {
		t.Fatalf("the viewer landed on row %d (%s), want the oldest kept at %s", m.incidentSelected, now.Started, items[0].Started)
	}
	view := m.incidentView()
	for _, want := range []string{"1 of 10", incidentDiscardedNotice, "✗ " + now.Started.UTC().Format("15:04:05")} {
		if !strings.Contains(view, want) {
			t.Errorf("the view is missing %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, was.Started.UTC().Format("15:04:05")) {
		t.Errorf("the view still shows the discarded incident:\n%s", view)
	}
	// A different incident opens at its top, as one chosen by key would.
	if m.incidentVP.YOffset != 0 {
		t.Errorf("the replacement incident opened at line %d", m.incidentVP.YOffset)
	}
	if cmd == nil {
		t.Fatal("the notice has no expiry")
	}
	u, _ = m.Update(noticeDoneMsg{deadline: m.noticeDeadline})
	if m = asModel(t, u); m.notice != "" || strings.Contains(m.incidentView(), incidentDiscardedNotice) {
		t.Errorf("the notice outlived its expiry: %q", m.notice)
	}
	u, _ = m.handleIncidentKey(keyPress("right"))
	if m = asModel(t, u); m.incidentSelected != 1 || !strings.Contains(m.incidentView(), "2 of 10") {
		t.Errorf("right after the discard selected row %d", m.incidentSelected)
	}
}

// connectionReadings sets, or clears, the readings the target row can only take
// off a connection it established. Clearing them is what a probe that stopped
// connecting produces, and it is the whole of the difference between the two
// passes below.
func connectionReadings(selected, source, iface string) func(map[diagnostic.ProbeID]diagnostic.ProbeResult) {
	return func(results map[diagnostic.ProbeID]diagnostic.ProbeResult) {
		target := results[diagnostic.ProbeTargetTCP]
		target.SelectedIP, target.Source, target.Iface = net.ParseIP(selected), net.ParseIP(source), iface
		results[diagnostic.ProbeTargetTCP] = target
	}
}

// The incident report must not answer "what moved when this broke" with the
// readings the break itself took away. A firewall that silently drops the
// handshake leaves the interface, the source address and the route exactly
// where they were; the probe simply has no socket left to read them off.
//
// A dial that times out is the shape that loses all three: the target row's
// fallback path lookup runs on a context the dial already spent, so it names
// nothing either. A refused dial answers early and keeps two of them.
func TestIncidentDoesNotReportReadingsLostWithTheSocketAsPathChanges(t *testing.T) {
	start := time.Date(2026, 9, 15, 6, 49, 21, 0, time.UTC)
	m := newModel(mustTarget(t, "192.168.1.1:9999"), false)
	m.watch, m.width, m.height = true, 100, 40
	recordWatchPass(&m, start, false, "enp1s0", connectionReadings("192.168.1.1", "192.168.1.10", "enp1s0"))
	recordWatchPass(&m, start.Add(5*time.Second), true, "enp1s0", connectionReadings("", "", ""))

	selected, ok := m.incidents.Latest()
	if !ok {
		t.Fatal("no incident was recorded")
	}
	report := incidentReport(selected, 1, 1, start.Add(5*time.Second))
	environment, outcomes, found := strings.Cut(report, "Diagnostic outcome changes")
	if !found {
		t.Fatalf("incident report has no outcome section:\n%s", report)
	}
	for _, reading := range []string{"selected address", "source address", "interface"} {
		if strings.Contains(environment, reading) {
			t.Errorf("a %s lost with the socket is reported as a path change:\n%s", reading, report)
		}
		if !strings.Contains(outcomes, reading) {
			t.Errorf("a %s lost with the socket is missing from the outcome evidence:\n%s", reading, report)
		}
	}
	if !strings.Contains(environment, "none recorded") {
		t.Errorf("path and configuration changes are not reported as empty:\n%s", report)
	}
	if !strings.Contains(report, "No recorded change in how this machine reaches the network") {
		t.Errorf("incident claims the environment moved when nothing did:\n%s", report)
	}
	if !strings.Contains(outcomes, "target_tcp changed from PASS to FAIL") {
		t.Errorf("the failure itself is missing from the outcome evidence:\n%s", report)
	}
}

// An open viewer is redrawn on every message Bubble Tea delivers, not only
// after a Watch pass, so an active incident's duration has to follow the
// clock there the same way the context strip does. Only m.now moves here; no
// pass is recorded between the two readings.
func TestIncidentViewerActiveDurationFollowsTheClock(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	onset := start.Add(5 * time.Second)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch, m.width, m.height = true, 100, 24 // the timeline and the first lines of the record
	recordWatchPass(&m, start, false, "wlan0")
	recordWatchPass(&m, onset, true, "wg0")
	m.openIncidentViewer()
	m = sendKey(t, sendKey(t, m, "e"), "home")
	if view := m.View(); !strings.Contains(view, "duration: 0s") {
		t.Fatalf("the viewer did not open at the onset duration:\n%s", view)
	}
	u, _ := m.handleIncidentKey(keyPress("down"))
	m = asModel(t, u)
	offset, selected := m.incidentVP.YOffset, m.incidentSelected
	if offset == 0 {
		t.Fatal("the report fits the viewport, so scrolling cannot be observed")
	}
	passes := m.incidents.Incidents()[0].Passes

	m.now = func() time.Time { return onset.Add(4 * time.Second) }
	view := m.View()
	if !strings.Contains(view, "duration: 4s") || strings.Contains(view, "duration: 0s") || !strings.Contains(view, "About 4s, 1 failed run") {
		t.Errorf("the viewer shows a stale duration four seconds after onset:\n%s", view)
	}
	if header := m.headerView(); !strings.Contains(header, "incident active for 4s") {
		t.Errorf("the context strip disagrees with the viewer: %s", header)
	}
	if got := m.incidents.Incidents()[0].Passes; got != passes {
		t.Fatalf("a Watch pass was recorded between readings: passes %d, want %d", got, passes)
	}
	// The rebuilt report keeps the reader's line, both on screen and in the
	// model the next keypress scrolls from.
	if want := fmt.Sprintf("lines %d-", offset+1); !strings.Contains(view, want) {
		t.Errorf("the redraw moved the reader off line %d:\n%s", offset+1, view)
	}
	if m.incidentVP.YOffset != offset || m.incidentSelected != selected {
		t.Errorf("the redraw moved the viewer: offset %d, row %d; want %d, %d",
			m.incidentVP.YOffset, m.incidentSelected, offset, selected)
	}
}

// In a narrow window the duration of a running incident wraps to one row more
// between two passes. Every key that leads to the end still reaches the last row,
// with the record closed and open, and esc leads back from there.
func TestIncidentViewerReachesTheEndOfARunningIncident(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	for _, open := range []bool{false, true} {
		m := newModel(mustTarget(t, "example.com:443"), false)
		m.watch, m.width, m.height = true, 20, 10
		recordWatchPass(&m, start, false, "wlan0")
		recordWatchPass(&m, start.Add(5*time.Second), true, "wg0")
		m.openIncidentViewer()
		if open {
			m = sendKey(t, m, "e")
		}
		if m.incidentRecord != open {
			t.Fatalf("the record is open: %v, want %v", m.incidentRecord, open)
		}
		before := m.incidentVP.TotalLineCount()
		m.now = func() time.Time { return start.Add(9 * time.Second) }
		for _, key := range []string{"end", "pgdown", "down"} {
			moved := m
			for range 200 {
				u, _ := moved.handleIncidentKey(keyPress(key))
				moved = asModel(t, u)
			}
			drawn := moved
			drawn.refreshIncidentViewport(false)
			if drawn.incidentVP.TotalLineCount() <= before {
				t.Fatalf("record open %v: the running duration takes no row more, so this test shows nothing", open)
			}
			if !drawn.incidentVP.AtBottom() {
				t.Errorf("record open %v, %s: row %d of %d is the last one shown", open, key, drawn.incidentVP.YOffset+drawn.incidentVP.Height, drawn.incidentVP.TotalLineCount())
			}
			if back := sendKey(t, moved, "esc"); back.incidentViewing {
				t.Errorf("record open %v, %s: esc does not lead back", open, key)
			}
		}
	}
}

func TestIncidentViewerRecoveredDurationStaysFixed(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch, m.width, m.height = true, 100, 40
	recordWatchPass(&m, start, false, "wlan0")
	recordWatchPass(&m, start.Add(5*time.Second), true, "wg0")
	recordWatchPass(&m, start.Add(15*time.Second), false, "wlan0")
	m.openIncidentViewer()
	m = sendKey(t, m, "e")
	if view := m.View(); !strings.Contains(view, "duration: 10s") {
		t.Fatalf("the recovered incident does not read 10s:\n%s", view)
	}
	m.now = func() time.Time { return start.Add(time.Minute) }
	if view := m.View(); !strings.Contains(view, "duration: 10s") || strings.Contains(view, "duration: 55s") {
		t.Errorf("a recovered incident's duration followed the clock:\n%s", view)
	}
}

func TestPortableIncidentCopyRetainsEvidenceWithoutIdentifiers(t *testing.T) {
	t.Setenv("TMUX", "")
	start := time.Date(2026, 12, 12, 14, 53, 21, 0, time.UTC)
	m := newModel(mustTarget(t, "private-target.invalid:443"), false)
	m.watch, m.width, m.height = true, 120, 70
	recordWatchPass(&m, start, false, "first-private-nic")
	recordWatchPass(&m, start.Add(5*time.Second), true, "second-private-nic")
	recordWatchPass(&m, start.Add(10*time.Second), true, "third-private-nic")
	recordWatchPass(&m, start.Add(15*time.Second), false, "first-private-nic")
	m.unobserved = []unobservedSpan{{from: start.Add(time.Second), to: start.Add(4 * time.Second)}}
	opened, _ := m.Update(keyMsg("i"))
	m = asModel(t, opened)
	if !m.incidentViewing {
		t.Fatal("incident viewer did not open")
	}
	for _, label := range []string{"copy summary", "save raw .ndoc"} {
		if !strings.Contains(m.View(), label) {
			t.Errorf("footer does not disclose %q", label)
		}
	}
	m = sendKey(t, m, "e")
	before := m.incidentVP.View()
	done := captureStderr(t)
	u, _ := m.Update(keyMsg("y"))
	p, ok := strings.CutPrefix(done(), "\x1b]52;c;")
	p, ended := strings.CutSuffix(p, "\a")
	b, err := base64.StdEncoding.DecodeString(p)
	if !strings.Contains(asModel(t, u).notice, "w saves raw .ndoc") {
		t.Error("copy success notice does not identify the raw save")
	}
	if !ok || !ended || err != nil {
		t.Fatal("missing real OSC 52 request")
	}
	for _, bad := range []string{
		start.Format(time.RFC3339), start.Add(time.Second).Format(time.RFC3339), start.Add(4 * time.Second).Format(time.RFC3339),
		start.Add(5 * time.Second).Format(time.RFC3339), start.Add(10 * time.Second).Format(time.RFC3339), start.Add(15 * time.Second).Format(time.RFC3339),
		"first-private-nic", "second-private-nic", "third-private-nic", "private-target.invalid",
	} {
		if strings.Contains(string(b), bad) {
			t.Errorf("clipboard includes %q", bad)
		}
	}
	for _, want := range []string{"failure onset verdict: service", "state: recovered", "elapsed after first observed failure: 10s", "failing passes: 2", "changes 5s after first failure:", "does not establish that one caused the other", "Privacy-reduced summary; review before sharing.", "Watch paused within the observation window; some changes may have gone unobserved."} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %q in %q", want, b)
		}
	}
	after := asModel(t, u).incidentVP.View()
	if before != after || !strings.Contains(after, "second-private-nic") || !strings.Contains(after, start.Add(time.Second).Format(time.RFC3339)) {
		t.Fatal("copy changed or removed details from the authorized local viewer")
	}
}

func TestWatchIncidentDisclosureFitsCompactTerminal(t *testing.T) {
	t.Setenv("TMUX", "")
	start := time.Date(2026, 12, 12, 14, 53, 21, 0, time.UTC)
	for _, width := range []int{32, 40} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			m := newModel(mustTarget(t, "private-target.invalid:443"), false)
			m.watch, m.width, m.height = true, width, 14
			recordWatchPass(&m, start, false, "first-private-nic")
			recordWatchPass(&m, start.Add(5*time.Second), true, "second-private-nic")
			recordWatchPass(&m, start.Add(15*time.Second), false, "first-private-nic")
			opened, _ := m.Update(keyMsg("i"))
			check := func(view string, labels ...string) {
				t.Helper()
				lines := strings.Split(view, "\n")
				if len(lines) > m.height {
					t.Errorf("view uses %d rows, terminal has %d", len(lines), m.height)
				}
				for _, line := range lines {
					if cells := ansi.StringWidth(line); cells > width {
						t.Errorf("line uses %d cells, terminal has %d: %q", cells, width, line)
					}
				}
				visible := strings.Join(strings.Fields(ansi.Strip(view)), " ")
				for _, label := range labels {
					if !strings.Contains(visible, label) {
						t.Errorf("visible view missing %q", label)
					}
				}
			}
			check(opened.View(), "y copy summary", "w save raw .ndoc")
			finish := captureStderr(t)
			copied, _ := opened.Update(keyMsg("y"))
			if !strings.HasPrefix(finish(), "\x1b]52;c;") {
				t.Fatal("no OSC 52 request from the viewer")
			}
			check(copied.View(), "copy requested (OSC 52)", "w saves raw .ndoc")
		})
	}
}

// TestIncidentTimelineDrawsWhatTheRunsSaw: the line on top of an incident has one
// mark for each run it tells about, and says where none looked.
func TestIncidentTimelineDrawsWhatTheRunsSaw(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	start := time.Date(2026, 8, 25, 12, 3, 41, 0, time.UTC)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	slowDNS := func(res map[diagnostic.ProbeID]diagnostic.ProbeResult) {
		r := res[diagnostic.ProbeDNS]
		r.Status = diagnostic.StatusWarn
		res[diagnostic.ProbeDNS] = r
	}
	watched := func() model {
		m := newModel(mustTarget(t, "example.com:443"), false)
		m.watch, m.width, m.height = true, 80, 40
		return m
	}
	draw := func(m model, width int) string {
		items := m.incidents.Incidents()
		drawn := strings.ReplaceAll(ansi.Strip(m.incidentTimeline(items[len(items)-1], width)), "\u00a0", " ")
		return regexp.MustCompile(` +(\n|$)`).ReplaceAllString(drawn, "$1")
	}

	recovered := watched()
	recordWatchPass(&recovered, at(0), false, "wlan0")
	recordWatchPass(&recovered, at(5), true, "wg0")
	recordWatchPass(&recovered, at(10), true, "wg0")
	recordWatchPass(&recovered, at(15), false, "wlan0")

	paused := watched()
	recordWatchPass(&paused, at(0), false, "wlan0", slowDNS)
	recordWatchPass(&paused, at(5), true, "wlan0")
	recordWatchPass(&paused, at(65), true, "wlan0")
	paused.unobserved = []unobservedSpan{{from: at(5), to: at(65)}}
	paused.now = func() time.Time { return at(70) }

	moved := watched() // the same failure over another connection
	recordWatchPass(&moved, at(0), false, "wlan0")
	recordWatchPass(&moved, at(5), true, "wlan0")
	recordWatchPass(&moved, at(65), true, "wg0")
	moved.unobserved, moved.now = paused.unobserved, paused.now

	worse := watched()
	recordWatchPass(&worse, at(0), false, "wlan0")
	recordWatchPass(&worse, at(5), true, "wlan0")
	recordWatchPass(&worse, at(65), true, "wlan0", func(res map[diagnostic.ProbeID]diagnostic.ProbeResult) {
		r := res[diagnostic.ProbeDNS]
		r.Status = diagnostic.StatusFail
		res[diagnostic.ProbeDNS] = r
	})
	worse.unobserved, worse.now = paused.unobserved, paused.now

	back := watched()
	recordWatchPass(&back, at(0), false, "wlan0")
	recordWatchPass(&back, at(5), true, "wlan0")
	recordWatchPass(&back, at(65), false, "wlan0")
	back.unobserved = []unobservedSpan{{from: at(5), to: at(65)}}

	before := watched()
	recordWatchPass(&before, at(0), false, "wlan0")
	recordWatchPass(&before, at(60), true, "wlan0")
	recordWatchPass(&before, at(65), false, "wlan0")
	before.unobserved = []unobservedSpan{{from: at(0), to: at(60)}}

	fresh := watched()
	recordWatchPass(&fresh, at(0), false, "wlan0")
	recordWatchPass(&fresh, at(60), true, "wlan0")
	fresh.unobserved = before.unobserved

	first := watched()
	recordWatchPass(&first, at(0), true, "wlan0")

	for _, tc := range []struct {
		name  string
		m     model
		width int
		want  string
	}{
		{"recovered", recovered, 80, `
✓ 12:03:41 UTC  The last full check passed
✗ 12:03:46 UTC  example.com did not answer
│               About 10s, 2 failed runs
│               Connection: wlan0 → wg0. That need not be the cause.
│
✓ 12:03:56 UTC  Passed again`},
		{"recovered, narrow", recovered, 30, `
✓ 12:03:41 UTC
│ The last full check passed
✗ 12:03:46 UTC
│ example.com did not answer
│ About 10s, 2 failed runs
│ Connection: wlan0 → wg0.
│ That need not be the cause.
│
✓ 12:03:56 UTC
  Passed again`},
		{"active, paused in between", paused, 80, `
! 12:03:41 UTC  The last full check passed, with a warning
✗ 12:03:46 UTC  example.com did not answer
│               About 1m5s with a pause, 2 failed runs
│
┊ 12:03:46 UTC  Not watched for 1m0s (paused)
│ 12:04:46 UTC  Watched again
·               No run has passed since`},
		{"another connection after the pause", moved, 80, `
✓ 12:03:41 UTC  The last full check passed
✗ 12:03:46 UTC  example.com did not answer
│               About 1m5s with a pause, 2 failed runs
│
┊ 12:03:46 UTC  Not watched for 1m0s (paused)
│ 12:04:46 UTC  Watched again
·               No run has passed since`},
		{"another failure after the pause", worse, 80, `
✓ 12:03:41 UTC  The last full check passed
✗ 12:03:46 UTC  example.com did not answer
│               About 1m5s with a pause, 2 failed runs
│
┊ 12:03:46 UTC  Not watched for 1m0s (paused)
✗ 12:04:46 UTC  Name lookup failed
·               No run has passed since`},
		{"paused until it had recovered, narrow", back, 30, `
✓ 12:03:41 UTC
│ The last full check passed
✗ 12:03:46 UTC
│ example.com did not answer
│ About 1m0s with a pause, 1
│ failed run
│
┊ 12:03:46 UTC
┊ Not watched for 1m0s
┊ (paused)
✓ 12:04:46 UTC
  The first run after the
  pause passed`},
		{"paused before it was seen", before, 80, `
✓ 12:03:41 UTC  The last full check passed
┊ 12:03:41 UTC  Not watched for 1m0s (paused)
✗ 12:04:41 UTC  example.com did not answer
│               About 5s after a pause, 1 failed run
│
✓ 12:04:46 UTC  Passed again`},
		{"just seen after a pause", fresh, 80, `
✓ 12:03:41 UTC  The last full check passed
┊ 12:03:41 UTC  Not watched for 1m0s (paused)
✗ 12:04:41 UTC  example.com did not answer
│               1 failed run after a pause
│
·               No run has passed since`},
		{"failing from the first run", first, 80, `
·               Not watched before this
✗ 12:03:41 UTC  example.com did not answer
│               1 failed run
│
·               No run has passed since`},
	} {
		if got := draw(tc.m, tc.width); got != strings.TrimPrefix(tc.want, "\n") {
			t.Errorf("%s:\n%s", tc.name, got)
		}
	}
}

// TestIncidentTimelineFitsItsWidth: no row is wider than the window, whatever an
// incident has to tell.
func TestIncidentTimelineFitsItsWidth(t *testing.T) {
	start := time.Date(2026, 8, 25, 23, 59, 50, 0, time.UTC)
	m := newModel(mustTarget(t, "example.com:443"), false)
	m.watch, m.width, m.height = true, 80, 40
	recordWatchPass(&m, start, false, "wlan0")
	recordWatchPass(&m, start.Add(5*time.Second), true, "wg0")
	recordWatchPass(&m, start.Add(15*time.Second), true, "wg1")
	recordWatchPass(&m, start.Add(25*time.Second), false, "wlan0")
	m.unobserved = []unobservedSpan{{from: start.Add(5 * time.Second), to: start.Add(15 * time.Second)}}
	for width := 1; width <= 120; width++ {
		for _, row := range strings.Split(m.incidentTimeline(m.incidents.Incidents()[0], width), "\n") {
			if cells := ansi.StringWidth(row); cells > max(width, 22) { // the mark and its time stay whole
				t.Errorf("width %d: %d cells: %q", width, cells, row)
			}
		}
	}
}

// TestIncidentTimelineNamesAFaultLikeTheResult: the words on the line are read
// back from the recorded run, and are the ones the result screen led with.
func TestIncidentTimelineNamesAFaultLikeTheResult(t *testing.T) {
	compared := 0
	for _, sc := range answerScenarios(t) {
		m := sc.build(t)
		if got, want := plainVerdict(m.snapshotOf()), plainHeadline(m); got != want {
			t.Errorf("%s: %q, want %q", sc.name, got, want)
		}
		compared++
	}
	if compared < 5 {
		t.Fatalf("only %d results compared", compared)
	}
}

// TestIncidentTitleNamesAPause: the title row says that nobody watched all the
// time, in every window, however far the reader scrolled. A stretch that is no
// time inside the incident changes neither the title nor the line.
func TestIncidentTitleNamesAPause(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	for _, tc := range []struct {
		name  string
		spans []unobservedSpan
		pause bool
	}{
		{"none", nil, false},
		{"before the failure", []unobservedSpan{{from: at(1), to: at(5)}}, true},
		{"while it failed", []unobservedSpan{{from: at(5), to: at(12)}}, true},
		{"without a length", []unobservedSpan{{from: at(7), to: at(7)}}, false},
		{"backwards", []unobservedSpan{{from: at(10), to: at(7)}}, false},
		{"without a start", []unobservedSpan{{to: at(7)}}, false},
		{"touching both ends", []unobservedSpan{{from: at(-2), to: at(0)}, {from: at(15), to: at(18)}}, false},
		{"later", []unobservedSpan{{from: at(18), to: at(20)}}, false},
		{"one of two", []unobservedSpan{{from: at(7), to: at(7)}, {from: at(8), to: at(9)}}, true},
	} {
		for _, size := range [][2]int{{80, 24}, {40, 8}, {32, 20}, {24, 5}} {
			m := newModel(mustTarget(t, "example.com:443"), false)
			m.watch, m.width, m.height = true, size[0], size[1]
			recordWatchPass(&m, at(0), false, "wlan0")
			recordWatchPass(&m, at(5), true, "wlan0")
			recordWatchPass(&m, at(15), false, "wlan0")
			m.unobserved = tc.spans
			m.now = func() time.Time { return at(20) }
			m.openIncidentViewer()
			if got := strings.Contains(m.incidentTimeline(m.incidents.Incidents()[0], 80), "Not watched for"); got != tc.pause {
				t.Errorf("%s: a pause on the line: %v", tc.name, got)
			}
			for _, key := range []string{"home", "end", "e", "end"} {
				m = sendKey(t, m, key)
				title, _, _ := strings.Cut(ansi.Strip(m.View()), "\n")
				if !strings.Contains(title, "1 of 1") || strings.Contains(title, " · unwatched time") != tc.pause {
					t.Errorf("%s, %dx%d, after %s: title %q", tc.name, size[0], size[1], key, title)
				}
			}
		}
	}
}

// TestIncidentTitleKeepsThePauseWhole: with less room the title gets shorter
// words. It never cuts the ones that say nobody watched.
func TestIncidentTitleKeepsThePauseWhole(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		incidents, width int
		want             string
	}{
		{1, 80, "Watch incidents  1 of 1 · unwatched time"},
		{1, 24, "1 of 1 · unwatched time"},
		{1, 20, "1 of 1 · unwatched"},
		{10, 80, "Watch incidents  10 of 10 · unwatched time"},
		{10, 25, "10 of 10 · unwatched time"},
		{10, 24, "10 of 10 · unwatched"},
		{10, 20, "10 of 10 · unwatched"},
	} {
		m := newModel(mustTarget(t, "example.com:443"), false)
		m.watch, m.width, m.height = true, tc.width, 5
		for n := range tc.incidents {
			recordIncidentCycle(&m, start, n)
		}
		last := start.Add(time.Duration(20*(tc.incidents-1)) * time.Second)
		m.unobserved = []unobservedSpan{{from: last.Add(6 * time.Second), to: last.Add(9 * time.Second)}}
		m.now = func() time.Time { return last.Add(20 * time.Second) }
		m.openIncidentViewer()
		for _, key := range []string{"home", "end"} {
			m = sendKey(t, m, key)
			if title, _, _ := strings.Cut(ansi.Strip(m.View()), "\n"); strings.TrimRight(title, " ") != tc.want {
				t.Errorf("%d incidents in %d columns, after %s: title %q, want %q", tc.incidents, tc.width, key, title, tc.want)
			}
		}
	}
}

// TestAnIncidentWithoutALengthHasNoPause: a clock that stands still or was set
// back leaves nothing between the first and the last run of an incident, so no
// pause reaches into it. The record still names every stretch it is given.
func TestAnIncidentWithoutALengthHasNoPause(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	for _, tc := range []struct {
		name          string
		before        int // -1 for none
		began, ended  int
		now           int
		pause, active bool
	}{
		{name: "no length", before: -1, began: 5, ended: 5, now: 20},
		{name: "backwards", before: -1, began: 5, ended: 3, now: 20},
		{name: "no length since the last good run", before: 5, began: 5, ended: 5, now: 20},
		{name: "backwards since the last good run", before: 5, began: 5, ended: 3, now: 20},
		{name: "no length and still failing", before: -1, began: 5, now: 5, active: true},
		{name: "backwards and still failing", before: -1, began: 5, now: 3, active: true},
		{name: "one second", before: -1, began: 5, ended: 6, now: 20, pause: true},
		{name: "one second and still failing", before: -1, began: 5, now: 6, active: true, pause: true},
	} {
		m := newModel(mustTarget(t, "example.com:443"), false)
		m.watch, m.width, m.height = true, 80, 24
		if tc.before >= 0 {
			recordWatchPass(&m, at(tc.before), false, "wlan0")
		}
		recordWatchPass(&m, at(tc.began), true, "wlan0")
		if !tc.active {
			recordWatchPass(&m, at(tc.ended), false, "wlan0")
		}
		m.unobserved = []unobservedSpan{{from: at(1), to: at(15)}}
		m.now = func() time.Time { return at(tc.now) }
		m.openIncidentViewer()
		i := m.incidents.Incidents()[0]
		title, _, _ := strings.Cut(ansi.Strip(m.View()), "\n")
		line := strings.Contains(m.incidentTimeline(i, 80), "Not watched for")
		if head := strings.Contains(title, " · unwatched time"); head != tc.pause || line != tc.pause {
			t.Errorf("%s: pause in the title %v and on the line %v, want %v", tc.name, head, line, tc.pause)
		}
		opened := sendKey(t, m, "e")
		if head, _, _ := strings.Cut(ansi.Strip(opened.View()), "\n"); !opened.incidentRecord || head != title {
			t.Errorf("%s: with the record open the title is %q, want %q", tc.name, head, title)
		}
		if note := unobservedNote(i, m.now(), m.unobserved); !strings.Contains(note, "Not observed while paused") {
			t.Errorf("%s: the record lost its note: %q", tc.name, note)
		}
	}
}

// TestIncidentTimelineNeverHidesAPause: a pause makes the duration uncertain, so in
// no window does the duration stand there without it.
func TestIncidentTimelineNeverHidesAPause(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 3, 41, 0, time.UTC)
	seen := 0
	for _, pause := range []bool{false, true} {
		for height := 8; height <= 24; height++ {
			m := newModel(mustTarget(t, "example.com:443"), false)
			m.watch, m.width, m.height = true, 40, height
			recordWatchPass(&m, start, false, "wlan0")
			recordWatchPass(&m, start.Add(5*time.Second), true, "wlan0")
			recordWatchPass(&m, start.Add(65*time.Second), false, "wlan0")
			if pause {
				m.unobserved = []unobservedSpan{{from: start.Add(5 * time.Second), to: start.Add(60 * time.Second)}}
			}
			m.openIncidentViewer()
			view := ansi.Strip(m.View())
			if !strings.Contains(view, "About 1m0s") {
				continue
			}
			if seen++; strings.Contains(view, "About 1m0s with a pause") != pause {
				t.Errorf("%d rows, paused %v:\n%s", height, pause, view)
			}
		}
	}
	if seen < 20 {
		t.Errorf("the duration was on only %d screens", seen)
	}
}

// TestIncidentRecordOpensOnRequest: the timeline stands alone until e asks for the
// record, which then starts in sight in every window, and e puts it away again.
func TestIncidentRecordOpensOnRequest(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	for _, size := range [][2]int{{100, 30}, {80, 24}, {40, 8}, {32, 20}} {
		m := newModel(mustTarget(t, "example.com:443"), false)
		m.watch, m.width, m.height = true, size[0], size[1]
		recordWatchPass(&m, start, false, "wlan0")
		recordWatchPass(&m, start.Add(5*time.Second), true, "wg0")
		recordWatchPass(&m, start.Add(10*time.Second), false, "wlan0")
		m = sendKey(t, m, "i")
		screen := func() string {
			view := ansi.Strip(m.View())
			if rows := strings.Count(view, "\n") + 1; rows > size[1] {
				t.Errorf("%dx%d: %d rows", size[0], size[1], rows)
			}
			return view
		}
		closed := screen()
		if !strings.Contains(closed, "e technical record") || strings.Contains(closed, incidentRecordTitle) || strings.Contains(strings.Join(m.incidentVP.lines, "\n"), "Changes at failure onset") {
			t.Errorf("%dx%d: the record is not folded:\n%s", size[0], size[1], closed)
		}
		m = sendKey(t, m, "e")
		if open := screen(); !strings.Contains(open, incidentRecordTitle) || !strings.Contains(open, "e hide record") {
			t.Errorf("%dx%d: e shows no record:\n%s", size[0], size[1], open)
		}
		m = sendKey(t, m, "e")
		if again := screen(); again != closed {
			t.Errorf("%dx%d: e does not lead back:\n%s", size[0], size[1], again)
		}
	}
}

// The hints under an incident may not push it off a short window, and whatever
// goes, the way back stays, and so does the record's key unless the window is
// both narrow and six rows high.
func TestIncidentHintsLeaveRoomForTheIncident(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	for _, incidents := range []int{1, 2} {
		m := newModel(mustTarget(t, "example.com:443"), false)
		m.watch, m.width, m.height = true, 100, 30
		for i := range 2*incidents + 1 {
			recordWatchPass(&m, start.Add(time.Duration(i)*5*time.Second), i%2 == 1, "wlan0")
		}
		m = sendKey(t, m, "i")
		for _, open := range []bool{false, true} {
			if open {
				m = sendKey(t, m, "e")
			}
			for width := 20; width <= 120; width++ {
				for height := 6; height <= 30; height++ {
					sized, _ := sized(t, m, width, height)
					view := ansi.Strip(sized.View())
					flat := strings.Join(strings.Fields(view), " ")
					if rows := strings.Count(view, "\n") + 1; rows > height || sized.incidentVP.Height < max(height/3, 3) {
						t.Errorf("%d incidents, record %v, %dx%d: %d rows, %d for the incident", incidents, open, width, height, rows, sized.incidentVP.Height)
					}
					if !strings.Contains(flat, "esc/q back") && !strings.Contains(flat, "esc back") || !strings.Contains(flat, "record") && (height > 6 || width >= 40) {
						t.Errorf("%d incidents, record %v, %dx%d: a key is missing:\n%s", incidents, open, width, height, view)
					}
				}
			}
		}
		if view := ansi.Strip(m.View()); strings.Contains(view, "←/→") != (incidents > 1) || !strings.Contains(view, "w save raw .ndoc") {
			t.Errorf("%d incidents: a tall window lacks a hint:\n%s", incidents, view)
		}
	}
}

// Where the window is too small to offer the record, its key does nothing: not
// at that size, and not once there is room again.
func TestIncidentRecordStaysAsItIsWhereItIsNotOffered(t *testing.T) {
	start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	vim, err := PresetKeymap("vim")
	if err != nil {
		t.Fatal(err)
	}
	own := clonePreset(defaultPreset)
	own[ctxList][actRestart] = []string{"e"} // the outage view keeps its own keys
	for preset, km := range map[string]Keymap{"default": {}, "vim": vim, "own": newKeymap(own)} {
		// A host named like the record is not an offer of it.
		m := newModel(mustTarget(t, "record.example:443"), false)
		m.keys = km
		m.watch, m.width, m.height = true, 100, 30
		for i := range 3 {
			recordWatchPass(&m, start.Add(time.Duration(i)*5*time.Second), i == 1, "wlan0")
		}
		m = sendKey(t, m, "i")
		for _, open := range []bool{false, true} {
			if open {
				m = sendKey(t, m, "e")
			}
			offered := 0
			for width := 20; width <= 60; width++ {
				for height := 3; height <= 9; height++ {
					small, _ := sized(t, m, width, height)
					before := ansi.Strip(small.View())
					after := sendKey(t, small, "e")
					large, _ := sized(t, after, 100, 30)
					said := strings.ReplaceAll(before, "record.example", "")
					if strings.Contains(said, "record\n") || strings.Contains(said, " record") {
						offered++
						if after.incidentRecord == open {
							t.Errorf("%s, record %v, %dx%d: the key is offered and does nothing:\n%s", preset, open, width, height, before)
						}
						continue
					}
					if after.incidentRecord != open || ansi.Strip(after.View()) != before {
						t.Errorf("%s, record %v, %dx%d: the key changed something unseen:\n%s", preset, open, width, height, before)
					}
					if back := sendKey(t, large, "esc"); !large.incidentViewing || back.incidentViewing {
						t.Errorf("%s, record %v, %dx%d: esc does not lead back after resizing", preset, open, width, height)
					}
				}
			}
			if offered == 0 {
				t.Errorf("%s, record %v: no size offered the key", preset, open)
			}
		}
	}
}
