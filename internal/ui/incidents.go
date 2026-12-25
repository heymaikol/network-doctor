package ui

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/compare"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/incident"
	ndoc "github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// recordIncident converts a completed Watch pass through the canonical
// snapshot builder, then hands it to the bounded incident state machine. The
// command it returns expires the notice it sets when the viewer's incident is
// discarded, and is nil otherwise.
func (m *model) recordIncident(at time.Time) tea.Cmd {
	s := diagnostic.BuildSnapshotWithDiagnosis(m.target, m.probes, m.results, m.diagnosis())
	// A healthy pass that straddles a route change is not evidence: its rows
	// describe two network states, so it could anchor a Before or close an
	// incident as Recovered. A failing one still records, because an incident
	// must not go unseen for a route change.
	if m.pass != nil && m.pass.Straddled() && incident.Classify(s) != incident.Failing {
		return nil
	}
	s.CreatedAt = at.UTC().Format(time.RFC3339)
	s.Tool = ndoc.Tool{Version: m.version, OS: runtime.GOOS, Arch: runtime.GOARCH}
	s.Options = ndoc.Options{
		ProbeTimeoutMs: diagnostic.ProbeTimeoutMs(m.probeTimeout),
		PublicDNS:      m.publicDNS, PublicDNSAuto: m.publicDNSAuto,
		Check: append([]string(nil), m.snapshotCheck...), Skip: append([]string(nil), m.snapshotSkip...),
	}
	if m.sources != nil {
		source := ndoc.Source{Interface: m.sources.Iface}
		if m.sources.IPv4 != nil {
			source.IPv4 = m.sources.IPv4.String()
		}
		if m.sources.IPv6 != nil {
			source.IPv6 = m.sources.IPv6.String()
		}
		s.Options.Source = &source
	}
	// Which incident the reader has open, rather than which row it sits on:
	// the retention bound drops the oldest from the front of a full list, and
	// that slides every later one down a row. An index alone would leave the
	// viewer showing a different failure than the one it was opened on, with
	// no keypress and no notice. Started is the identity, since it is what
	// opened the incident and nothing later moves it.
	reading := time.Time{}
	if selected, ok := m.selectedIncident(); ok && m.incidentViewing {
		reading = selected.Started
	}
	dropped := m.incidents.Dropped()
	m.incidents.Observe(at, s)
	items := m.incidents.Incidents()
	if !m.incidentViewing {
		m.incidentSelected = max(len(items)-1, 0)
		return nil
	}
	m.incidentSelected = min(m.incidentSelected, max(len(items)-1, 0))
	if row := slices.IndexFunc(items, func(i incident.Incident) bool { return i.Started.Equal(reading) }); row >= 0 {
		m.incidentSelected = row
	} else if m.incidents.Dropped() > dropped {
		// The bound discarded the one being read. Its neighbour in time is
		// the oldest kept, since the bound only ever drops from that end, and
		// the reader is told rather than left on whatever took its row. It is
		// a different incident, so it opens at the top like one chosen by key.
		m.incidentSelected = 0
		m.refreshIncidentViewport(true)
		return m.setNotice("incident discarded by the retention bound; showing the oldest one kept", false)
	}
	m.refreshIncidentViewport(false)
	return nil
}

func (m *model) incidentNow() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// incidentRecordTitle stands above everything a recorded incident holds. It opens
// with e, as the reasons on the result screen do: the timeline is the answer.
const incidentRecordTitle = "Technical record"

func (m *model) openIncidentViewer() {
	m.incidentViewing, m.incidentRecord = true, false
	m.incidentSelected = max(len(m.incidents.Incidents())-1, 0)
	m.incidentVP = newTextViewport(0, 0)
	m.refreshIncidentViewport(true)
}

func (m *model) selectedIncident() (incident.Incident, bool) {
	items := m.incidents.Incidents()
	if len(items) == 0 {
		return incident.Incident{}, false
	}
	at := min(max(m.incidentSelected, 0), len(items)-1)
	return items[at], true
}

func (m *model) refreshIncidentViewport(reset bool) {
	selected, ok := m.selectedIncident()
	if !ok {
		m.incidentViewing = false
		return
	}
	width := max(m.width, 1)
	offset := m.incidentVP.YOffset
	m.incidentVP.Width = width
	content := m.incidentTimeline(selected, width)
	if m.incidentRecord {
		report := incidentReport(selected, m.incidentSelected+1, len(m.incidents.Incidents()), m.observedNow()) +
			unobservedNote(selected, m.incidentNow(), m.unobservedSpans())
		content += "\n\n" + m.st.renderPanelTitle(incidentRecordTitle) + "\n" + wrapText(report, width)
	}
	m.incidentVP.SetContent(content)
	m.fitIncidentViewport()
	if reset {
		m.incidentVP.GotoTop()
	} else {
		m.incidentVP.SetYOffset(offset)
	}
}

func (m *model) incidentChrome() (string, string, bool) {
	count := fmt.Sprintf("%d of %d", m.incidentSelected+1, len(m.incidents.Incidents()))
	title := "Watch incidents  " + count
	if selected, ok := m.selectedIncident(); ok {
		if spans, _ := m.incidentPauses(selected); len(spans) > 0 {
			// Up here, because a short window scrolls the pause itself out of sight.
			title += " · unwatched time"
			for _, shorter := range []string{count + " · unwatched time", count + " · unwatched"} {
				if m.width > 0 && textWidth(title) > m.width {
					title = shorter
				}
			}
		}
	}
	header := m.st.renderTitle(title)
	if dropped := m.incidents.Dropped(); dropped > 0 {
		header += m.st.renderFaint(fmt.Sprintf("  ·  %d older discarded", dropped))
	}
	if m.width > 0 {
		header = truncateText(header, m.width, "")
	}
	return m.viewChrome(header, m.incidentFooter(), header)
}

func (m *model) incidentFooter() string {
	if m.notice != "" {
		return m.noticeAndExit()
	}
	return m.incidentKeys()
}

func (m *model) incidentKeys() string {
	record := "technical record"
	if m.incidentRecord {
		record = "hide record"
	}
	keys := []string{"↑/↓", "scroll", "pgup/pgdn", "page", "e", record, "y", "copy summary", "w", "save raw .ndoc", "esc/q", "back"}
	if len(m.incidents.Incidents()) > 1 {
		keys = append([]string{"←/→", "incident"}, keys...)
	}
	render := func(without ...string) string {
		var shown []string
		for i := 0; i < len(keys); i += 2 {
			if !slices.Contains(without, keys[i]) {
				shown = append(shown, keys[i], keys[i+1])
			}
		}
		return renderHelpKeys(&m.st, m.width, shown...)
	}
	// A short window keeps its rows for the incident. These hints go, in this
	// order, until the keys take no more than a third of it and leave three rows.
	spare := []string{"pgup/pgdn", "w", "y", "←/→", "↑/↓", "e"}
	for n := 0; ; n++ {
		footer := render(append([]string{"↑/↓", "pgup/pgdn"}, spare[:n]...)...)
		if m.incidentVP.TotalLineCount() > m.incidentRows(footer) {
			footer = render(spare[:n]...)
		}
		if n == len(spare) || m.height <= 0 || strings.Count(footer, "\n") < max(min(m.height/3, m.height-5), 1) {
			return footer
		}
	}
}

// incidentRows is how many rows the footer leaves for the incident.
func (m *model) incidentRows(footer string) int {
	if m.height <= 0 {
		return 20
	}
	// The header and line counter take one row each, plus the wrapped footer.
	return max(m.height-3-strings.Count(footer, "\n"), 1)
}

func (m *model) fitIncidentViewport() {
	rows := 20
	if m.height > 0 {
		rows = m.viewRows(m.incidentChrome())
	}
	m.incidentVP.fit(rows)
}

func (m model) incidentView() string {
	// An active incident's duration runs on the clock, so its cached report
	// goes stale between Watch passes while the context strip, which reads
	// the clock each frame, does not. Rebuilding it here keeps the two in
	// step. m is View's copy, so the stored scroll offset and selection are
	// untouched; a recovered incident's report is fixed and stays cached.
	if selected, ok := m.selectedIncident(); ok && selected.Active() {
		m.refreshIncidentViewport(false)
	}
	m.fitIncidentViewport()
	top, bottom, lines := m.incidentVP.YOffset+1, m.incidentVP.YOffset+m.incidentVP.Height, m.incidentVP.TotalLineCount()
	if bottom > lines {
		bottom = lines
	}
	if top > bottom {
		top = bottom
	}
	context := ""
	if top > 1 || bottom < lines {
		context = m.st.renderFaint(fmt.Sprintf("lines %d-%d of %d", top, bottom, lines))
	}
	if m.width > 0 {
		context = truncateText(context, m.width, "")
	}
	header, footer, full := m.incidentChrome()
	return m.viewFrame(header, m.incidentVP.View(), context, footer, full)
}

func (m model) handleIncidentKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.fitIncidentViewport()
	switch msg.String() {
	case "esc", "q", "i":
		m.incidentViewing = false
		return m, nil
	case "left", "h":
		if m.incidentSelected > 0 {
			m.incidentSelected--
			m.refreshIncidentViewport(true)
		}
	case "right", "l":
		if m.incidentSelected+1 < len(m.incidents.Incidents()) {
			m.incidentSelected++
			m.refreshIncidentViewport(true)
		}
	case "up", "k":
		m.incidentVP.ScrollUp(1)
	case "down", "j":
		// A running incident's duration can take a row more than at the last
		// pass, so the keys that lead to the end count its rows again first.
		m.refreshIncidentViewport(false)
		m.incidentVP.ScrollDown(1)
	case "pgup":
		m.incidentVP.PageUp()
	case "pgdown":
		m.refreshIncidentViewport(false)
		m.incidentVP.PageDown()
	case "home":
		m.incidentVP.GotoTop()
	case "end":
		m.refreshIncidentViewport(false)
		m.incidentVP.GotoBottom()
	case "e":
		// Only where the keys name it or the record's title shows: a short
		// window shows only the way out. A notice over the keys takes
		// nothing away. The incident itself may say "record" too.
		quiet := m
		quiet.notice = ""
		_, keys, _ := quiet.incidentChrome()
		if !strings.Contains(ansi.Strip(keys), "record") && !strings.Contains(ansi.Strip(quiet.incidentView()), incidentRecordTitle) {
			return m, nil // too small a window to offer it, so it changes nothing unseen
		}
		m.incidentRecord = !m.incidentRecord
		m.refreshIncidentViewport(true)
		if m.incidentRecord {
			// To its title, or a short window would not show that anything opened.
			selected, _ := m.selectedIncident()
			m.incidentVP.SetYOffset(strings.Count(m.incidentTimeline(selected, m.incidentVP.Width), "\n") + 2)
		}
	case "y":
		selected, _ := m.selectedIncident()
		text := portableIncidentReport(selected, m.incidentSelected+1, len(m.incidents.Incidents()), m.observedNow(),
			m.incidentNow(), m.unobservedSpans())
		notice, ok := requestCopy(text, "incident", "w", "raw .ndoc")
		return m, m.setNotice(notice, ok)
	case "w":
		selected, _ := m.selectedIncident()
		notice, ok := exportIncident(selected, m.incidentNow())
		return m, m.setNotice(notice, ok)
	}
	return m, nil
}

func incidentReport(i incident.Incident, position, total int, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Network Doctor incident %d of %d\n", position, total)
	state := "active"
	if !i.Active() {
		state = "recovered"
	}
	fmt.Fprintf(&b, "state: %s\nstarted: %s\nduration: %s\nfailing passes: %d\n", state,
		i.Started.UTC().Format(time.RFC3339), durationText(i.Duration(now)), i.Passes)
	if !i.Ended.IsZero() {
		fmt.Fprintf(&b, "recovered: %s\n", i.Ended.UTC().Format(time.RFC3339))
	}
	if i.Before == nil {
		b.WriteString("pre-failure state: unavailable; this watch session began during the failure\n")
	} else {
		fmt.Fprintf(&b, "pre-failure state: %s at %s\n", snapshotVerdict(i.Before.Snap), i.Before.At.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "failure onset: %s\n", snapshotVerdict(i.Onset.Snap))
	b.WriteString("\nChanges at failure onset\n")
	writeChanges(&b, "Recorded path and configuration changes", incident.Environment(i.OnsetChanges))
	writeChanges(&b, "Diagnostic outcome changes", incident.Outcome(i.OnsetChanges))
	b.WriteString("\nTemporal evidence\n  " + i.Note() + "\n")
	b.WriteString("\nDiagnosis\n  " + snapshotVerdict(i.Onset.Snap) + "\n")
	writeCausalEvidence(&b, i.Onset.Snap)

	b.WriteString("\nWhile failing\n")
	if i.StepsDropped > 0 {
		fmt.Fprintf(&b, "  %d older state changes discarded by the retention bound\n", i.StepsDropped)
	}
	if len(i.Steps) == 0 {
		b.WriteString("  No additional semantic state change was recorded.\n")
	}
	for _, step := range i.Steps {
		fmt.Fprintf(&b, "  %s\n", step.At.UTC().Format(time.RFC3339))
		for _, change := range step.Changes {
			b.WriteString("    - " + change.Summary + "\n")
		}
	}
	if i.During != nil {
		b.WriteString("  final failing state: " + snapshotVerdict(i.During.Snap) + "\n")
	}

	if i.Recovered != nil {
		b.WriteString("\nRecovery\n  " + snapshotVerdict(i.Recovered.Snap) + "\n")
		writeChanges(&b, "Changes when connectivity returned", i.RecoveryChanges)
	}
	return strings.TrimRight(b.String(), "\n")
}

func snapshotVerdict(s ndoc.Snapshot) string {
	if s.Diagnosis.Verdict == "" && s.Diagnosis.Summary == "" {
		if s.OK {
			return "ok"
		}
		return "not ok"
	}
	if s.Diagnosis.Summary == "" {
		return s.Diagnosis.Verdict
	}
	return s.Diagnosis.Verdict + ": " + s.Diagnosis.Summary
}

func writeChanges(b *strings.Builder, heading string, changes []compare.Change) {
	b.WriteString("  " + heading + ":\n")
	if len(changes) == 0 {
		b.WriteString("    none recorded\n")
		return
	}
	for _, change := range changes {
		b.WriteString("    - " + change.Summary + "\n")
	}
}

func writeCausalEvidence(b *strings.Builder, s ndoc.Snapshot) {
	if len(s.Diagnosis.Findings) == 0 || len(s.Diagnosis.Findings[0].CausalEvidence) == 0 {
		b.WriteString("  causal evidence: none recorded\n")
		return
	}
	b.WriteString("  causal evidence:\n")
	for _, evidence := range s.Diagnosis.Findings[0].CausalEvidence {
		b.WriteString("    - " + snapshotEvidenceLine(s, evidence) + "\n")
	}
}

func snapshotEvidenceLine(s ndoc.Snapshot, evidence ndoc.CausalEvidence) string {
	label, detail := evidence.Check, ""
	for _, check := range s.Checks {
		if check.ID == evidence.Check {
			if check.Name != "" {
				label = check.Name
			}
			detail = check.Detail
			break
		}
	}
	observation := evidence.Observation
	if detail != "" {
		observation = detail
	} else if evidence.Value != "" {
		observation += ": " + evidence.Value
	}
	switch evidence.Kind {
	case ndoc.EvidenceRuledOut:
		return "ruled out " + evidence.Candidate + " using " + label + ": " + observation
	case ndoc.EvidenceContradiction:
		return "against " + evidence.Candidate + " from " + label + ": " + observation
	case ndoc.EvidenceNotEvaluated:
		return label + " not evaluated: " + evidence.Reason
	default:
		return label + ": " + observation
	}
}

func durationText(d time.Duration) string {
	if d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}

var incidentWriteFile = writeFileExcl

func writeIncidentInDir(dir string, savedAt time.Time, data []byte) (string, error) {
	stem := "network-doctor-incident-" + savedAt.UTC().Format("20060102-150405.000")
	for n := 1; ; n++ {
		suffix := ""
		if n > 1 {
			suffix = fmt.Sprintf("-%d", n)
		}
		path, err := filepath.Abs(filepath.Join(dir, stem+suffix+ndoc.Extension))
		if err != nil {
			return "", err
		}
		err = incidentWriteFile(path, data, 0o600)
		if !errors.Is(err, fs.ErrExist) {
			return path, err
		}
	}
}

func exportIncident(i incident.Incident, savedAt time.Time) (string, bool) {
	data, err := ndoc.Encode(i.Artifact())
	if err != nil {
		return "save failed: " + err.Error(), false
	}
	path, err := writeIncidentInDir("", savedAt, data)
	if err != nil {
		home, homeErr := reportUserHomeDir()
		if homeErr != nil {
			return "save failed: " + homeErr.Error(), false
		}
		path, err = writeIncidentInDir(home, savedAt, data)
	}
	if err != nil {
		return "save failed: " + err.Error(), false
	}
	return "incident saved to " + path, true
}

// portableIncidentReport emits only numbers and known vocabulary. In particular,
// no report, check or comparison prose is allowed across the clipboard boundary.
func portableIncidentReport(i incident.Incident, position, total int, observedNow, wallNow time.Time, spans []unobservedSpan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Network Doctor incident %d of %d\nPrivacy-reduced summary; review before sharing.\n", position, total)
	state := "recovery not observed"
	if i.Recovered != nil && !i.Active() {
		state = "recovered"
	}
	fmt.Fprintf(&b, "state: %s\nelapsed after first observed failure: %s\nfailing passes: %d\n", state, durationText(i.Duration(observedNow)), i.Passes)
	if i.Before == nil {
		b.WriteString("pre-failure state: not observed\n")
	} else {
		fmt.Fprintf(&b, "pre-failure check verdict: %s\n", portableVerdict(i.Before.Snap))
	}
	fmt.Fprintf(&b, "failure onset verdict: %s\n", portableVerdict(i.Onset.Snap))
	b.WriteString(i.Note() + "\n")
	if i.StepsDropped > 0 {
		fmt.Fprintf(&b, "%d older state changes not retained\n", i.StepsDropped)
	}
	for _, step := range i.Steps {
		fmt.Fprintf(&b, "changes %s after first failure: %d\n", durationText(max(0, step.At.Sub(i.Started))), len(step.Changes))
	}
	if i.During != nil {
		fmt.Fprintf(&b, "last failing verdict: %s\n", portableVerdict(i.During.Snap))
	}
	if i.Recovered != nil && !i.Active() {
		fmt.Fprintf(&b, "recovery check verdict: %s\n", portableVerdict(i.Recovered.Snap))
	}
	start, end := incidentWindowStart(i), i.Ended
	if end.IsZero() {
		end = wallNow
	}
	for _, s := range spans {
		if s.from.Before(s.to) && start.Before(end) && spanOverlapsWindow(s, start, end) {
			b.WriteString("Watch paused within the observation window; some changes may have gone unobserved.\n")
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func portableVerdict(s ndoc.Snapshot) string {
	switch s.Diagnosis.Verdict {
	case diagnostic.VerdictOK:
		return diagnostic.VerdictOK
	case diagnostic.VerdictDegraded:
		return diagnostic.VerdictDegraded
	case diagnostic.VerdictDNS:
		return diagnostic.VerdictDNS
	case diagnostic.VerdictNetwork:
		return diagnostic.VerdictNetwork
	case diagnostic.VerdictService:
		return diagnostic.VerdictService
	case diagnostic.VerdictIncomplete:
		return diagnostic.VerdictIncomplete
	default:
		return "unavailable"
	}
}
