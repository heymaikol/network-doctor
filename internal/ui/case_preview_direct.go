package ui

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	saved "github.com/heymaikol/network-doctor/v2/internal/snapshot"
	"github.com/heymaikol/network-doctor/v2/internal/textsafe"
)

type casePreview struct {
	inner              model
	firstHTTPSPrompt   *diagnostic.Target
	panel, beforeStats uint8
	stamp              casePilotStamp
	statIndex          int
	evidenceVP         textViewport
	pendingKeys        []string
	detailsReturn      *caseDetailsReturn
}

type caseDetailsReturn struct {
	stamp                   casePilotStamp
	selected, width, height int
	check                   diagnostic.ProbeID
}

const casePreviewKey = "C"
const casePreviewCue = "View as a case [Shift+C]"

// WithCasePreviewModel only wraps explicit opt-in sessions, leaving ordinary compact rendering untouched.
func WithCasePreviewModel(stock tea.Model) tea.Model {
	if m, ok := stock.(model); ok {
		return casePreview{inner: m}
	}
	return stock
}

// CasePreviewStockModel exposes the original model for cleanup and exit code checks.
func CasePreviewStockModel(final tea.Model) tea.Model {
	if p, ok := final.(casePreview); ok {
		return p.inner
	}
	return final
}
func (p casePreview) Init() tea.Cmd { return p.inner.Init() }
func (p casePreview) View() string {
	if p.panel != 0 && p.receiptCurrent() {
		p.inner.st.syncRenderer()
		return p.caseView()
	}
	stock := p.inner.View()
	if p.canAppendEntry(stock) {
		if strings.HasSuffix(stock, "\n") {
			return stock + casePreviewCue
		}
		return stock + "\n" + casePreviewCue
	}
	return stock
}
func (p *casePreview) canAppendEntry(stock string) bool {
	m := &p.inner
	if !p.entryAvailable() || m.notice == ctrlCNotice || len(m.pendingKeys) != 0 ||
		m.keys.isPrefix(ctxList, []string{casePreviewKey}) {
		return false
	}
	if _, found := m.keys.lookup(ctxList, []string{casePreviewKey}); found {
		return false
	}
	if _, found := m.toolForKey(casePreviewKey); found {
		return false
	}
	rows := strings.Split(strings.TrimSuffix(stock, "\n"), "\n")
	if stock == "" || len(rows) >= m.height {
		return false
	}
	for _, row := range rows {
		if textWidth(row) > m.width {
			return false
		}
	}
	return true
}
func (p casePreview) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if p.detailsReturn != nil {
		return p.updateBorrowedDetails(msg)
	}
	// Mirror stock's typing semantics, but pass each rune back through
	// the preview so a batch can enter Case or use its local controls.
	// Stock Help owns its whole message, and paste is never replayed.
	if k, ok := msg.(tea.KeyMsg); ok && k.Type == tea.KeyRunes && !k.Paste && len(k.Runes) > 1 && !p.inner.helping {
		var commands []tea.Cmd
		cur := tea.Model(p)
		for _, r := range k.Runes {
			var cmd tea.Cmd
			cur, cmd = cur.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
			commands = append(commands, cmd)
		}
		return cur, tea.Batch(commands...)
	}
	if k, ok := msg.(tea.KeyMsg); ok && p.panel == 0 && !k.Paste && k.String() == casePreviewKey && p.entryAvailable() && p.canAppendEntry(p.inner.View()) {
		if stamp, ok := p.makeStamp(); ok {
			p.panel, p.stamp = 1, stamp
			return p, nil
		}
	}
	if p.panel != 0 {
		switch m := msg.(type) {
		case tea.WindowSizeMsg:
			if p.inner.width != m.Width || p.inner.height != m.Height {
				p.close()
			}
		case probeDoneMsg:
			if p.inner.generation == m.gen {
				p.close()
			}
		case tea.KeyMsg:
			if m.Type == tea.KeyCtrlC || !p.receiptCurrent() {
				p.close()
				break
			}
			if m.Paste {
				return p, nil
			}
			// A key consumed by Case navigation interrupts a partial shortcut.
			prefix := p.pendingKeys
			p.pendingKeys = nil
			if m.Type == tea.KeyEsc {
				if p.panel == 3 {
					p.panel, p.evidenceVP = p.beforeStats, textViewport{}
				} else {
					p.panel--
					if p.panel == 0 {
						p.close()
					}
				}
				return p, nil
			}
			if p.panel == 3 && p.statsNavigation(m) {
				return p, nil
			}
			switch m.Type {
			case tea.KeyRight:
				p.beforeStats, p.panel = p.panel, 3
				p.statIndex = max(0, p.inner.answerRow())
				if p.stamp.https.accepted != nil {
					p.statIndex = p.stamp.https.row
				}
				p.refreshStats()
				return p, nil
			case tea.KeyEnter:
				if p.panel == 1 {
					p.panel = 2
				}
				return p, nil
			}
			routing := p.inner
			routing.pendingKeys = prefix
			act, pending := routing.resolveKey(ctxList, m.String())
			p.pendingKeys = pending
			switch act {
			case actCheckDetails:
				// Stats already shows Details for this check. The stock cursor may be elsewhere.
				if p.panel == 3 {
					return p, nil
				}
				return p.openStockCheckDetails()
			case actHelp, actQuit:
				p.close()
				next, cmd := p.inner.runAction(act)
				return p.receive(next, cmd)
			default:
				return p, nil
			}
		}
	}
	next, cmd := p.inner.Update(msg)
	// Trust the stock prompt's committed transition, not its draft input or
	// a requested (possibly deferred) restart. This one explicit website
	// question may follow an accepted general run, but never another target.
	if p.inner.generation == 0 && p.inner.target == nil && p.inner.entering &&
		!p.inner.watch && !p.inner.toolbox && p.inner.pending == nil {
		if key, ok := msg.(tea.KeyMsg); ok && key.Type == tea.KeyEnter && !key.Alt && !key.Paste {
			if m, ok := next.(model); ok && cmd != nil && !m.entering && m.starting &&
				m.generation == 1 && m.pending == nil && m.accepted == nil &&
				caseHTTPSNamedTarget(m.target) {
				p.firstHTTPSPrompt = m.target
			}
		}
	}
	return p.receive(next, cmd)
}
func (p casePreview) openStockCheckDetails() (tea.Model, tea.Cmd) {
	// The HTTPS receipt has its own scoped evidence and Stats. Only the DNS
	// receipt advertises the stock cursor handoff. A mapped Check Details key
	// must not silently open an unrelated stock row from the HTTPS receipt.
	if p.stamp.https.accepted != nil {
		return p, nil
	}
	m := p.inner
	var back *caseDetailsReturn
	// Only the Case evidence frame advertises this selected-check handoff.
	// Keep the other Case panels' previous stock leave behavior.
	if p.panel == 2 && p.canArmDetailsBack() && p.receiptCurrent() && m.actionAvailable(actCheckDetails) {
		back = &caseDetailsReturn{stamp: p.stamp, selected: m.selected,
			width: m.width, height: m.height, check: m.probes[m.selected].ID}
	}
	p.close()
	next, cmd := m.runAction(actCheckDetails) // stock owns the open and its feedback
	if opened, ok := next.(model); back != nil && ok && cmd == nil && opened.detailsViewing &&
		opened.bluetooth == nil && opened.notice == "" && back.matches(&opened) {
		p.detailsReturn = back
	}
	return p.receive(next, cmd)
}

func (p *casePreview) canArmDetailsBack() bool {
	m := &p.inner
	if m.notice != "" || m.pending != nil || len(m.pendingKeys) != 0 {
		return false
	}
	act, pending := m.resolveKey(ctxViewer, "esc")
	return len(pending) == 0 && (act == actBack || act == actClearFilter)
}

func (b *caseDetailsReturn) matches(m *model) bool {
	return m.width == b.width && m.height == b.height && m.generation == b.stamp.gen &&
		m.selected == b.selected && m.selected >= 0 && m.selected < len(m.probes) &&
		m.probes[m.selected].ID == b.check
}

func (p casePreview) updateBorrowedDetails(msg tea.Msg) (tea.Model, tea.Cmd) {
	prior, back := p.inner, p.detailsReturn
	// No preview key routing while stock Details owns the input. In
	// particular its entire batch, paste, chords and quit pass through.
	next, cmd := prior.Update(msg)
	m, ok := next.(model)
	if !ok {
		return next, cmd
	}
	p.inner = m
	k, key := msg.(tea.KeyMsg)
	// Any non-key mutation, geometry change, command or notice forfeits the
	// conditional handoff. The stock viewer or result remains available.
	if !key || k.Type == tea.KeyCtrlC || cmd != nil || prior.notice != "" || m.notice != "" ||
		!prior.detailsViewing || prior.bluetooth != nil || m.bluetooth != nil || !back.matches(&m) {
		p.detailsReturn = nil
		return p, cmd
	}
	if m.detailsViewing {
		return p, cmd
	}
	p.detailsReturn = nil
	// Observe a successful stock close, never implement or change the
	// viewer's Back binding. Non-Escape closes continue directly to stock.
	if k.Type == tea.KeyEsc && !k.Alt && !k.Paste && len(m.pendingKeys) == 0 {
		p.stamp = back.stamp
		if p.receiptCurrent() {
			p.panel = 2
		} else {
			p.close()
		}
	}
	return p, cmd
}

func (p casePreview) receive(next tea.Model, cmd tea.Cmd) (tea.Model, tea.Cmd) {
	if m, ok := next.(model); ok {
		p.inner = m
		if p.firstHTTPSPrompt != nil && (m.generation != 1 || m.target != p.firstHTTPSPrompt) {
			p.firstHTTPSPrompt = nil
		}
		if p.panel != 0 && !p.receiptCurrent() {
			p.close()
		}
		return p, cmd
	}
	return next, cmd
}
func (p *casePreview) close() {
	p.panel, p.beforeStats, p.statIndex = 0, 0, 0
	p.stamp, p.evidenceVP, p.pendingKeys = casePilotStamp{}, textViewport{}, nil
	p.detailsReturn = nil
}

type casePilotStamp struct {
	gen                                                            int
	subject, host                                                  string
	port                                                           int
	proto                                                          diagnostic.Proto
	scope                                                          saved.DNSNameScope
	configuredStatus, compareStatus                                diagnostic.Status
	configuredCause, configuredDetail, compareCause, compareDetail string
	addrs                                                          []netip.Addr
	https                                                          caseHTTPSObservation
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

func (p *casePreview) entryAvailable() bool {
	if !p.caseSurfaceAvailable() {
		return false
	}
	if p.dnsAvailable() {
		return true
	}
	_, ok := p.httpsObservation()
	return ok
}

func (p *casePreview) caseSurfaceAvailable() bool {
	m := &p.inner
	return m.width >= 80 && m.height >= 24 && !m.hasJob() && !m.actionsOpen && !m.watch && !m.toolbox &&
		!m.networkMap && !m.viewing && !m.detailsViewing && !m.incidentViewing && !m.helping &&
		!m.entering && !m.verifying && !m.theming && m.confirmTool == nil && m.retestView == nil &&
		!m.retestInlineShown()
}

func (p *casePreview) dnsAvailable() bool {
	m := &p.inner
	return caseWorkbenchPilotDNSAdmission(m) &&
		casePilotSafeSubject(m.target.Raw, m.width-len("Target: ")) && m.casePilotHasAddresses()
}

// caseHTTPSObservation is bound to the accepted in-memory run. Record only
// typed fresh replies, not diagnostic detail text or claims about page content.
type caseHTTPSObservation struct {
	accepted                    *acceptedRun
	http, https                 int
	httpDuration, httpsDuration time.Duration
	row                         int
}

func caseHTTPSNamedTarget(t *diagnostic.Target) bool {
	return t != nil && t.IP == nil && t.Proto == diagnostic.ProtoTLSHTTP && strings.HasPrefix(t.Raw, "https://")
}

func (p *casePreview) httpsObservation() (caseHTTPSObservation, bool) {
	m := &p.inner
	t := m.target
	// A non-quit stock notice is not rendered in Case footers. Keep stock
	// visible if there is any notice instead of guessing which ones matter.
	if m.notice != "" {
		return caseHTTPSObservation{}, false
	}
	// A Retest can complete without forming a pair. Admit only a launch
	// target or the one direct, first website prompt transition above.
	firstWebsite := m.generation == 0 || (m.generation == 1 && t == p.firstHTTPSPrompt)
	if !caseHTTPSNamedTarget(t) || !firstWebsite || m.accepted == nil || m.pass != nil ||
		m.pending != nil || m.retesting != nil || m.retestResult != nil ||
		!m.chainRan() || !m.allDone() {
		return caseHTTPSObservation{}, false
	}
	http, https := m.results[diagnostic.ProbeHTTP], m.results[diagnostic.ProbeHTTPS]
	httpCode, httpOK := http.FreshHTTPResponseCode()
	httpsCode, httpsOK := https.FreshHTTPResponseCode()
	if !httpOK || !httpsOK || httpCode < 200 || httpCode >= 300 ||
		httpsCode < 200 || httpsCode >= 300 ||
		!casePilotSafeSubject(t.Raw, m.width-len("Website: ")) {
		return caseHTTPSObservation{}, false
	}
	a := m.accepted
	at := a.snap.Target
	if at == nil || at.Raw != t.Raw || at.Host != t.Host || at.Port != t.Port ||
		at.Protocol != t.Proto.String() || at.PortExplicit != t.PortExplicit ||
		a.snap.Diagnosis.Verdict != diagnostic.VerdictOK || len(a.snap.Diagnosis.Findings) != 0 ||
		len(a.snap.Checks) != len(m.probes) {
		return caseHTTPSObservation{}, false
	}
	var seenHTTP bool
	row := -1
	for i, probe := range m.probes {
		r, ok := m.results[probe.ID]
		_, reused := r.ReusedFrom()
		check := &a.snap.Checks[i]
		if !ok || r.ID != probe.ID || !m.started[probe.ID] ||
			reused || r.Portal != nil || check.ID != string(probe.ID) {
			return caseHTTPSObservation{}, false
		}
		// A measured auxiliary N/A is not evidence that the target failed,
		// nor do we claim it proves proxy absence, a wired link, or browser
		// behavior. Other N/A rows leave the receipt ineligible.
		if (probe.ID == diagnostic.ProbeProxy || probe.ID == diagnostic.ProbeSSID) &&
			r.Status == diagnostic.StatusNA && check.Status == saved.StatusNA &&
			r.Dur > 0 && check.Ran && r.Cause == "" && check.Cause == "" &&
			r.Fix == "" && check.Fix == "" && r.HTTPStatusCode == 0 {
			continue
		}
		if r.Status != diagnostic.StatusPass || check.Status != saved.StatusPass {
			return caseHTTPSObservation{}, false
		}
		switch probe.ID {
		case diagnostic.ProbeHTTP, diagnostic.ProbeHTTPS:
			// The accepted run preserves the stable per-row comparison
			// code in facts; verify freshness from the typed live result.
			fact, recorded := a.facts[probe.ID]
			code, err := strconv.Atoi(fact.detailKey)
			if !recorded || err != nil || !fact.reusedFrom.IsZero() ||
				!check.Ran || code != r.HTTPStatusCode {
				return caseHTTPSObservation{}, false
			}
			if probe.ID == diagnostic.ProbeHTTP {
				seenHTTP = true
			} else {
				row = i
			}
		}
	}
	if !seenHTTP || row < 0 {
		return caseHTTPSObservation{}, false
	}
	d := m.diagnosis()
	if d.Verdict != diagnostic.VerdictOK || len(d.Findings) != 0 {
		return caseHTTPSObservation{}, false
	}
	return caseHTTPSObservation{accepted: a, http: httpCode, https: httpsCode,
		httpDuration: http.Dur, httpsDuration: https.Dur, row: row}, true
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

func (p *casePreview) makeStamp() (casePilotStamp, bool) {
	m := &p.inner
	if !p.caseSurfaceAvailable() {
		return casePilotStamp{}, false
	}
	if https, ok := p.httpsObservation(); ok {
		t := m.target
		return casePilotStamp{gen: m.generation, subject: t.Raw, host: t.Host,
			port: t.Port, proto: t.Proto, https: https}, true
	}
	if !p.dnsAvailable() {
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

func (p *casePreview) receiptCurrent() bool {
	m := &p.inner
	if !p.caseSurfaceAvailable() || m.target == nil {
		return false
	}
	s := p.stamp
	if s.subject == "" ||
		s.gen != m.generation || s.subject != m.target.Raw || s.host != m.target.Host ||
		s.port != m.target.Port || s.proto != m.target.Proto {
		return false
	}
	if s.https.accepted != nil {
		now, ok := p.httpsObservation()
		return ok && now == s.https
	}
	if !p.dnsAvailable() {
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

func (p *casePreview) caseView() string {
	m := &p.inner
	if p.panel == 3 {
		return p.statsView()
	}
	target := "Target: " + p.stamp.subject
	action := func(key, label string) string { return m.st.renderKey("["+key+"]") + " " + label }
	statsAction := action("Right", "Stats for Nerds")
	if p.stamp.https.accepted != nil {
		return p.httpsCaseView()
	}
	if p.panel == 2 {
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
		frame := []string{m.st.renderPanelTitle("Case evidence"), target, "", "Recorded evidence:", ""}
		frame = append(frame, columns...)
		frame = append(frame, "", m.casePilotDNSObservation(),
			"Did not run: target TCP, path MTU, TLS, HTTP and HTTPS.",
			"", statsAction)
		if keys := m.keys.label(ctxList, actCheckDetails); keys != "" && m.actionAvailable(actCheckDetails) {
			label := "Open " + m.probes[m.selected].Name + " in Check Details"
			caption := keys + ": " + label
			if casePilotSafeSubject(caption, m.width) {
				// Brackets are one column wider. Keep the original caption
				// when it just fits rather than hiding a valid shortcut.
				if casePilotSafeSubject("["+keys+"] "+label, m.width) {
					caption = action(keys, label)
				}
				frame = append(frame, caption)
				if p.canArmDetailsBack() {
					frame = append(frame, "Esc may return here if this Case is unchanged.")
				} else {
					frame = append(frame, "Leaving Check Details returns to results.")
				}
			}
		}
		frame = append(frame, action("Esc", "Back to case"))
		return m.quitNoticeFooter(strings.Join(frame, "\n"))
	}
	frame := []string{
		m.st.renderPanelTitle("Couldn't look up the website name."),
		target,
		m.st.renderPanelTitle("Next step: Check the site name."),
		"           Keep required VPN and DNS settings.",
		"",
		"Website connection not tested. Cause not known.",
		"",
		m.st.renderPanelTitle("NAME LOOKUP ONLY"),
		"  " + m.st.renderFail("✗") + " Usual lookup: failed",
		"  · Separate lookup: same name, returned an address",
		"",
		m.st.renderFaint("Case Workbench"),
		action("Enter", "Case evidence") + "   " + statsAction,
		action("Esc", "Back to results"),
	}
	return m.quitNoticeFooter(strings.Join(frame, "\n"))
}

func (p *casePreview) httpsCaseView() string {
	m := &p.inner
	s := p.stamp
	action := func(key, label string) string { return m.st.renderKey("["+key+"]") + " " + label }
	const untested = "Page contents, sign-in, and your browser session."
	var frame []string
	if p.panel == 2 {
		frame = []string{
			m.st.renderPanelTitle("Case evidence"), "Website: " + s.subject, "",
			m.st.renderPanelTitle("Observed"),
			"  HTTPS reply: " + strconv.Itoa(s.https.https),
			"  Separate HTTP reply: " + strconv.Itoa(s.https.http), "",
			m.st.renderPanelTitle("Not tested"),
			"  " + untested, "",
			action("Right", "Stats for Nerds"), action("Esc", "Back to case"),
		}
	} else {
		frame = []string{
			m.st.renderPanelTitle("Website reply recorded"), "Website: " + s.subject, "",
			m.st.renderPanelTitle("Observed"),
			"  The HTTPS check received a reply.", "",
			m.st.renderPanelTitle("Not tested"),
			"  " + untested, "",
			"No repair suggested by this result.", "",
			action("Enter", "Case evidence") + "   " + action("Right", "Stats for Nerds"),
			action("Esc", "Back to results"),
		}
		if keys := m.keys.label(ctxList, actCheckDetails); keys != "" && m.actionAvailable(actCheckDetails) {
			caption := "Use " + keys + " in results for Check Details."
			if casePilotSafeSubject(caption, m.width) {
				frame = append(frame, m.st.renderFaint(caption))
			}
		}
	}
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

// Stats uses the exact stock local Details evidence rows, one selected
// check at a time. It never serializes, copies, exports, or runs a check.
func (p *casePreview) refreshStats() {
	m := &p.inner
	row := *m
	row.explaining = false
	row.selected = p.statIndex
	// Reuse the stock Details width shaping before the shared viewport
	// performs its final line clipping. No observation may be lost offscreen.
	body := wrapText(row.detailsContent(), m.width)
	nameRows := strings.Count(m.wrap(textsafe.Clean(m.probes[p.statIndex].Name)), "\n") + 1
	p.evidenceVP = newTextViewport(m.width, max(1, m.height-5-nameRows))
	p.evidenceVP.SetContent(body)
}
func (p *casePreview) statsView() string {
	m := &p.inner
	probe := m.probes[p.statIndex]
	title := m.st.renderPanelTitle("Stats for Nerds") + " | check " + strconv.Itoa(p.statIndex+1) + " of " + strconv.Itoa(len(m.probes))
	v := p.evidenceVP
	back := "case"
	if p.beforeStats == 2 {
		back = "evidence"
	}
	footer := m.st.renderKey("[Left/Right]") + " change check"
	position := ""
	if v.maxYOffset() > 0 {
		footer += "   " + m.st.renderKey("[Up/Down]") + " scroll"
		bottom := min(v.YOffset+v.Height, v.TotalLineCount())
		position = "Lines " + strconv.Itoa(v.YOffset+1) + "–" + strconv.Itoa(bottom) + " of " + strconv.Itoa(v.TotalLineCount())
	}
	footer += "   " + m.st.renderKey("[Esc]") + " Back to " + back
	return title + "\nTarget: " + p.stamp.subject + "\n" + m.wrap(textsafe.Clean(probe.Name)) +
		"\nLocal diagnostic details. Not a shareable report.\n" +
		v.View() + "\n" + position + "\n" + m.quitNoticeFooter(footer)
}
func (p *casePreview) statsNavigation(msg tea.KeyMsg) bool {
	m := &p.inner
	delta := 0
	switch msg.Type {
	case tea.KeyRight:
		delta = 1
	case tea.KeyLeft:
		delta = -1
	case tea.KeyUp:
		p.evidenceVP.ScrollUp(1)
	case tea.KeyDown:
		p.evidenceVP.ScrollDown(1)
	case tea.KeyPgUp:
		p.evidenceVP.PageUp()
	case tea.KeyPgDown:
		p.evidenceVP.PageDown()
	case tea.KeyHome:
		p.evidenceVP.GotoTop()
	case tea.KeyEnd:
		p.evidenceVP.GotoBottom()
	default:
		return false
	}
	if at := p.statIndex + delta; delta != 0 && at >= 0 && at < len(m.probes) {
		p.statIndex = at
		p.refreshStats()
	}
	return true
}
