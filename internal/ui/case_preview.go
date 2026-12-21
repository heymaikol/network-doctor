package ui

import (
	tea "github.com/charmbracelet/bubbletea"
	"strconv"

	"net/netip"
	"strings"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	saved "github.com/heymaikol/network-doctor/v2/internal/snapshot"
	"github.com/heymaikol/network-doctor/v2/internal/textsafe"
)

type privateAction uint8

const privateCasePilot privateAction = 1

func casePilotID() actionID { return actionID{private: privateCasePilot} }

type casePilotStamp struct {
	gen                                                            int
	subject, host                                                  string
	port                                                           int
	proto                                                          diagnostic.Proto
	scope                                                          saved.DNSNameScope
	configuredStatus, compareStatus                                diagnostic.Status
	configuredCause, configuredDetail, compareCause, compareDetail string
	addrs                                                          []netip.Addr
}

func (m *model) retireCasePilot() {
	if m.casePilotEnabled && (m.actionsSelID == casePilotID() || m.casePilotPanel != 0) {
		m.casePilotPanel = 0
		m.casePilotRetired = true
		m.casePilotStamp = casePilotStamp{}
		m.casePilotEvidenceVP = textViewport{}
	}
}

func caseWorkbenchPilotDNSAdmission(m *model) bool {
	if m.target == nil || m.target.IP != nil || m.target.Proto != diagnostic.ProtoTLSHTTP || !strings.HasSuffix(m.target.Host, ".") || !m.allDone() || !m.chainRan() {
		return false
	}
	const scope = saved.DNSNameAbsolute
	configured, configuredOK := m.results[diagnostic.ProbeDNS]
	comparison, comparisonOK := m.results[diagnostic.ProbeDNSPublic]
	if scope != saved.DNSNameAbsolute || !configuredOK || configured.Status != diagnostic.StatusFail ||
		!comparisonOK || comparison.DNSNameScope != scope || comparison.Status != diagnostic.StatusPass ||
		len(comparison.Addrs) == 0 {
		return false
	}
	for _, tag := range [...]diagnostic.ProbeID{diagnostic.ProbeTargetTCP, diagnostic.ProbePMTU, diagnostic.ProbeTLS, diagnostic.ProbeHTTP, diagnostic.ProbeHTTPS} {
		r, ok := m.results[tag]
		if !ok || r.Status != diagnostic.StatusSkip || r.Dur != 0 || len(r.Attempts) != 0 ||
			r.HTTPStatusCode != 0 || len(r.Addrs) != 0 || r.SelectedIP != nil ||
			len(r.Routes) != 0 || r.Portal != nil || r.Families != nil {
			return false
		}
	}
	d := m.diagnosis()
	return len(d.Findings) == 1 && d.Findings[0].ID == diagnostic.DiagnosisSystemDNSFailure &&
		d.Focus() == diagnostic.ProbeDNS
}

func (m *model) casePilotEntryAvailable() bool {
	if !m.casePilotEnabled || m.casePilotRetired || !m.actionsOpen {
		return false
	}
	return m.width >= 80 && m.height >= 24 && !m.hasJob() &&
		!m.watch && !m.toolbox && !m.networkMap && !m.viewing &&
		!m.detailsViewing && !m.incidentViewing && !m.helping && !m.entering && !m.verifying &&
		!m.theming && m.confirmTool == nil && m.retestView == nil &&
		!m.retestInlineShown() && caseWorkbenchPilotDNSAdmission(m) &&
		casePilotSafeSubject(m.target.Raw, m.width-len("Target: ")) && m.casePilotHasAddresses()
}

// Restrict the private pilot to ordinary printable ASCII. Width is then
// deterministic and the isolated plain renderer cannot emit terminal controls.
func casePilotSafeSubject(s string, n int) bool {
	if len(s) == 0 || len(s) > n {
		return false
	}
	for _, r := range s {
		if r < 32 || r > 126 {
			return false
		}
	}
	return true
}

func (m *model) casePilotHasAddresses() bool {
	addrs := m.results[diagnostic.ProbeDNSPublic].Addrs
	if len(addrs) == 0 {
		return false
	}
	for _, ip := range addrs {
		if a, ok := netip.AddrFromSlice(ip); !ok || !a.Unmap().IsGlobalUnicast() {
			return false
		}
	}
	return true
}

func (m *model) makeCasePilotStamp() (casePilotStamp, bool) {
	if !m.casePilotEntryAvailable() {
		return casePilotStamp{}, false
	}
	d := m.results[diagnostic.ProbeDNS]
	c := m.results[diagnostic.ProbeDNSPublic]
	// Materialize typed addresses once when the row is explicitly selected.
	// The evidence View/scroll path compares them without formatting or
	// allocating a new address list for each key.
	addrs := make([]netip.Addr, len(c.Addrs))
	for i, ip := range c.Addrs {
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			return casePilotStamp{}, false
		}
		addrs[i] = a.Unmap()
	}
	return casePilotStamp{gen: m.generation, subject: m.target.Raw, host: m.target.Host, port: m.target.Port, proto: m.target.Proto,
		scope: c.DNSNameScope, configuredStatus: d.Status, compareStatus: c.Status, configuredCause: d.Cause,
		configuredDetail: d.Detail, compareCause: c.Cause, compareDetail: c.Detail, addrs: addrs}, true
}

func (m *model) casePilotReceiptCurrent() bool {
	s := m.casePilotStamp
	if s.subject == "" || !m.casePilotEntryAvailable() ||
		s.gen != m.generation || s.subject != m.target.Raw || s.host != m.target.Host ||
		s.port != m.target.Port || s.proto != m.target.Proto {
		return false
	}
	d, c := m.results[diagnostic.ProbeDNS], m.results[diagnostic.ProbeDNSPublic]
	if s.scope != c.DNSNameScope || s.configuredStatus != d.Status || s.compareStatus != c.Status ||
		s.configuredCause != d.Cause || s.configuredDetail != d.Detail ||
		s.compareCause != c.Cause || s.compareDetail != c.Detail || len(s.addrs) != len(c.Addrs) {
		return false
	}
	for i, ip := range c.Addrs {
		a, ok := netip.AddrFromSlice(ip)
		if !ok || a.Unmap() != s.addrs[i] {
			return false
		}
	}
	return true
}

func (m *model) casePilotView() string {
	if m.casePilotPanel == 3 {
		return m.casePilotStatsView()
	}
	target := "Target: " + m.casePilotStamp.subject
	const cellWidth = 36
	cell := func(s string, role func(string) string) string {
		// Figure cards contain only these fixed, printable ASCII labels.
		return role(s) + strings.Repeat(" ", cellWidth-len(s))
	}
	plain := func(s string) string { return s }
	pair := func(left, right string, leftRole, rightRole func(string) string) string {
		return cell(left, leftRole) + " | " + rightRole(right)
	}
	columns := []string{
		pair("WEBSITE YOU ENTERED", "NAME LOOKUP ONLY", m.st.renderPanelTitle, m.st.renderPanelTitle),
		pair("Website connection not tested", "Does not test website access", plain, plain),
		pair("Configured lookup failed", "Separate lookup: same name", m.st.renderFail, plain),
		pair("", "Returned an address", plain, plain),
	}
	frame := []string{m.st.renderPanelTitle("Case Workbench"), target}
	if m.casePilotPanel == 2 {
		frame[0] = m.st.renderPanelTitle("Case evidence")
		frame = append(frame, "", "Recorded evidence:", "")
		frame = append(frame, columns...)
		frame = append(frame, "", m.casePilotDNSObservation(),
			"Did not run: target TCP, path MTU, TLS, HTTP and HTTPS.")
		if keys := m.keys.label(ctxList, actCheckDetails); keys != "" {
			caption := keys + ": Selected check details"
			if casePilotSafeSubject(caption, m.width) {
				frame = append(frame, caption)
			}
		}
		frame = append(frame, "", "Right: Stats for Nerds   Esc: Back to case")
		return m.quitNoticeFooter(strings.Join(frame, "\n"))
	}
	frame = append(frame, "Couldn't look up this website. Cause not known.", "",
		m.st.renderPanelTitle("Try first:")+" Check the site name.", "Keep required VPN and DNS settings.", "")
	frame = append(frame, columns...)
	frame = append(frame, "", "> "+m.st.renderSel("Enter: Case evidence")+"   Esc: Back", m.st.renderFaint("Right arrow: Stats for Nerds (technical checks)"))
	return m.quitNoticeFooter(strings.Join(frame, "\n"))
}

// Report only an existing typed observation. A diagnostic detail string
// can contain configuration and location text; do not scrape it to invent
// a more specific DNS error code or copy it into this scoped panel.
func (m *model) casePilotDNSObservation() string {
	r := m.results[diagnostic.ProbeDNS]
	switch {
	case r.Cause == diagnostic.DNSCauseTimeout:
		return "Configured lookup: timed out."
	case r.Cause == diagnostic.DNSCauseTemporaryFailure:
		return "Configured lookup: temporary lookup error reported."
	case r.DNSNotFound:
		return "Configured lookup: no matching address reported."
	default:
		return "Configured lookup: no categorized reason reported."
	}
}

// WithCaseWorkbenchPreview opts the current interactive session into the
// scoped preview. It does not write a preference or change diagnostic policy.
func WithCaseWorkbenchPreview() Option {
	return func(m *model) { m.casePilotEnabled = true }
}

// Stats uses the exact stock local Details evidence rows, one selected
// check at a time. It never serializes, copies, exports, or runs a check.
func (m *model) refreshCasePilotStats() {
	row := *m
	row.explaining = false
	row.selected = m.casePilotStatIndex
	// Reuse the stock Details width shaping before the shared viewport
	// performs its final line clipping. No observation may be lost offscreen.
	body := wrapText(row.detailsContent(), m.width)
	nameRows := strings.Count(m.wrap(textsafe.Clean(m.probes[m.casePilotStatIndex].Name)), "\n") + 1
	m.casePilotEvidenceVP = newTextViewport(m.width, max(1, m.height-5-nameRows))
	m.casePilotEvidenceVP.SetContent(body)
}
func (m *model) casePilotStatsView() string {
	p := m.probes[m.casePilotStatIndex]
	title := "Stats for Nerds | check " + strconv.Itoa(m.casePilotStatIndex+1) + " of " + strconv.Itoa(len(m.probes))
	v := m.casePilotEvidenceVP
	top := min(v.YOffset+1, v.TotalLineCount())
	bottom := min(v.YOffset+v.Height, v.TotalLineCount())
	return title + "\n" + m.wrap(textsafe.Clean(p.Name)) + "\nLocal diagnostic details. Not a shareable report.\n" +
		v.View() + "\nLines " + strconv.Itoa(top) + "–" + strconv.Itoa(bottom) + " of " + strconv.Itoa(v.TotalLineCount()) +
		"\n" + m.quitNoticeFooter("Left/Right: check   Up/Down: scroll   Esc: Back")
}
func (m *model) handleCasePilotStatsNavigation(msg tea.KeyMsg) bool {
	delta := 0
	switch msg.Type {
	case tea.KeyRight:
		delta = 1
	case tea.KeyLeft:
		delta = -1
	case tea.KeyUp:
		m.casePilotEvidenceVP.ScrollUp(1)
	case tea.KeyDown:
		m.casePilotEvidenceVP.ScrollDown(1)
	case tea.KeyPgUp:
		m.casePilotEvidenceVP.PageUp()
	case tea.KeyPgDown:
		m.casePilotEvidenceVP.PageDown()
	case tea.KeyHome:
		m.casePilotEvidenceVP.GotoTop()
	case tea.KeyEnd:
		m.casePilotEvidenceVP.GotoBottom()
	default:
		return false
	}
	if at := m.casePilotStatIndex + delta; delta != 0 && at >= 0 && at < len(m.probes) {
		m.casePilotStatIndex = at
		m.refreshCasePilotStats()
	}
	return true
}
