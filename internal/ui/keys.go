// Key handling and the actions keys dispatch: restarts, tool launches, and
// job selection/cancellation. Handlers take a value receiver and return the
// updated model; the action helpers take a pointer and mutate in place.

package ui

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/incident"
	"github.com/heymaikol/network-doctor/v2/internal/textsafe"
)

// resolveKey folds msg into whatever chord is already in flight and resolves
// the result in ctx. It returns the action to run (actNone for none) and the
// prefix still waiting for its next key.
func (m model) resolveKey(ctx keyContext, key string) (keyAction, []string) {
	seq := append(slices.Clone(m.pendingKeys), key)
	if act, ok := m.lookupKey(ctx, seq); ok {
		return act, nil
	}
	if m.keys.isPrefix(ctx, seq) {
		return actNone, seq
	}
	// The key that killed a chord still gets the turn it would have had alone.
	if len(m.pendingKeys) > 0 {
		if act, ok := m.lookupKey(ctx, []string{key}); ok {
			return act, nil
		}
		if m.keys.isPrefix(ctx, []string{key}) {
			return actNone, []string{key}
		}
	}
	return actNone, nil
}

// lookupKey is the keymap as dispatch sees it. Pause exists only in Watch Mode,
// so outside it the key is left unbound and falls through to the drill-down
// tool that owns it (ping on p), exactly as it did before the binding existed.
func (m *model) lookupKey(ctx keyContext, seq []string) (keyAction, bool) {
	act, ok := m.keys.lookup(ctx, seq)
	if act == actPause && !m.watch || (act == actBluetooth || act == actUpdate) && !m.actionAvailable(act) {
		return actNone, false
	}
	return act, ok
}

func (m *model) lookupSeq(ctx keyContext, seq string) (keyAction, bool) {
	act, ok := m.keys.lookupSeq(ctx, seq)
	if act == actPause && !m.watch || (act == actBluetooth || act == actUpdate) && !m.actionAvailable(act) {
		return actNone, false
	}
	return act, ok
}

// quit is the stop-everything path, reached by its binding and by the second
// Ctrl+C. Running jobs are cancelled first and the quit deferred until their
// terminal events land.
func (m model) quit() (tea.Model, tea.Cmd) {
	if m.jobsRunning() {
		m.cancelJobs() // non-blocking; quit after every terminal event
		m.pending = &pendingAction{kind: pendQuit}
		return m, m.setNotice("stopping jobs, then quitting", true)
	}
	m.clearCancel()
	m.verify.abandon()
	diagnostic.ReleaseProbes(m.probes)
	return m, tea.Quit
}

// routeKey hands a key to what owns the keyboard.
func (m *model) routeKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.helping {
		return m.handleHelpKey(msg)
	}
	// Runes read from stdin in one batch arrive as a single KeyMsg ("jjj"), which
	// matches no binding; replay them one at a time, so a fast chord and a
	// slow chord behave identically.
	if msg.Type == tea.KeyRunes && !msg.Paste && len(msg.Runes) > 1 {
		var cmds []tea.Cmd
		cur := tea.Model(*m)
		for _, r := range msg.Runes {
			var cmd tea.Cmd
			cur, cmd = cur.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
			cmds = append(cmds, cmd)
		}
		return cur, tea.Batch(cmds...)
	}
	// Ctrl+C while the confirm gate is up cancels the gate, not the app.
	if msg.Type == tea.KeyCtrlC && m.confirmTool != nil {
		return m.handleConfirmKey(msg)
	}
	if msg.Type == tea.KeyCtrlC {
		// Ctrl+C reaches quit directly rather than through the quit
		// binding: it is the terminal's own way out, and rebinding quit
		// must not take it away.
		if m.notice == ctrlCNotice && time.Now().Before(m.noticeDeadline) {
			return m.quit()
		}
		next := *m
		cmd := next.setNotice(ctrlCNotice, false)
		return next, cmd
	}
	if m.confirmTool != nil {
		return m.handleConfirmKey(msg)
	}
	if m.verifying {
		return m.handleVerifyKey(msg)
	}
	if m.theming {
		return m.handleThemeKey(msg)
	}
	if m.entering {
		return m.handlePromptKey(msg)
	}
	if m.incidentViewing {
		return m.handleIncidentKey(msg)
	}
	if m.retestView != nil {
		return m.handleRetestViewKey(msg)
	}
	if m.detailsViewing {
		return m.handleDetailsKey(msg)
	}
	if m.viewing {
		return m.handleViewKey(msg)
	}
	if m.actionsOpen {
		return m.handleActionsKey(msg)
	}
	return m.handleKey(msg)
}

func (m model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	act, pending := m.resolveKey(ctxList, msg.String())
	m.pendingKeys = pending
	if act == actNone {
		// A chord waiting for its next key owns the keyboard, or a tool hotkey would
		// fork a subprocess on the way to a movement key. A chord that just died is
		// not waiting: resolveKey has already given the key that killed it its turn.
		if len(pending) > 0 {
			return m, nil
		}
		// Tool hotkeys are checked after built-in actions.
		if tool, ok := m.toolForKey(msg.String()); ok {
			return m.runTool(tool)
		}
		return m, nil
	}
	return m.runAction(act)
}

// toolForKey is the tool half of dispatch: the tool a key runs, if any. Every
// caller resolves the built-in actions first, so a tool hotkey can never shadow one.
func (m model) toolForKey(key string) (Tool, bool) {
	for _, tool := range m.tools {
		if tool.Key == key {
			return tool, true
		}
	}
	return Tool{}, false
}

// runTool starts a tool, or holds it at the confirm gate when it is one of the
// active scans that has to show its command first. Both the hotkey and the
// Actions menu come through here, so neither can skip the gate.
func (m model) runTool(tool Tool) (tea.Model, tea.Cmd) {
	if tool.Confirm {
		t := tool // hold for the confirm gate; run happens on 'y'
		m.confirmTool = &t
		return m, nil
	}
	return m, m.launchTool(tool)
}

// openOutput shows what the selected tool wrote, from its last line on.
func (m *model) openOutput() {
	m.viewing, m.follow = true, true
	m.vp = newTextViewport(m.width, m.vpHeight())
	m.refreshViewport()
}

// runAction performs one resolved action. It is split from handleKey because a
// key is not the only way to ask for one: the Actions menu runs its selected
// row through this same switch rather than owning a dispatch of its own.
func (m model) runAction(act keyAction) (tea.Model, tea.Cmd) {
	switch act {
	case actQuit:
		return m.quit()
	case actRestart:
		if m.paused {
			return m, m.refusePaused()
		}
		// Open the restart prompt; an active job keeps streaming until Enter commits.
		m.entering, m.inputErr = true, ""
		ti := textinput.New()
		ti.Prompt = "Address: "
		ti.Placeholder = "example.com, or empty for a general check"
		ti.PromptStyle = m.st.key
		ti.PlaceholderStyle = m.st.faint
		if m.target != nil {
			ti.SetValue(m.target.Raw)
		}
		m.histIdx, m.histDraft = len(m.history), ""
		ti.Focus()
		ti.CursorEnd()
		m.input = ti
		return m, textinput.Blink
	case actRetest:
		return m.retest()
	case actNetworkMap:
		if m.networkMap {
			m.networkMap = false
			return m, nil
		}
		// A cached map always means the newest scan by start time, regardless
		// of which run tab currently selected or how the ring was reordered.
		if _, parked := (&m).newestJob(lanDiscoveryName); parked >= 0 {
			m.selectJob(parked)
		}
		if m.cur.name == lanDiscoveryName {
			m.networkMap = true
			return m, nil
		}
		return m.confirmLANDiscovery()
	case actRescanNetwork:
		return m.confirmLANDiscovery()
	case actCompareRetest:
		return m.openRetestCompare()
	case actExpand:
		// Presentation only: what the Checks panel draws, never
		// what ran, what the diagnosis concluded, or what the report carries.
		m.expanded = !m.expanded
		return m, nil
	case actExplain:
		d := m.diagnosis()
		if !m.allDone() {
			return m, m.setNotice("the explanation is ready when the checks finish", false)
		}
		if len(d.Findings) == 0 || len(d.Findings[0].Evidence) == 0 {
			if d.Verdict == diagnostic.VerdictOK {
				return m, m.setNotice("no problem found, so there is nothing to explain", true)
			}
			return m, m.setNotice("there is no explanation for this result", false)
		}
		return m.explainWhy()
	case actBluetooth:
		ctx, cancel := context.WithCancel(context.Background())
		view := &bluetoothView{cancel: cancel, text: "Reading local Bluetooth state..."}
		m.bluetooth = view
		m.openDetailsViewer()
		return m, func() tea.Msg {
			defer cancel()
			text, _ := diagnostic.Bluetooth(ctx, nil)
			return bluetoothMsg{view, text}
		}
	case actUpdate:
		m.updateHelp = true
		m.openDetailsViewer()
		return m, nil
	case actCheckDetails:
		if !m.actionAvailable(actCheckDetails) {
			no := "no check details are available here"
			if m.toolbox && !m.chainRan() {
				no = "no details yet: nothing was checked"
				if key := m.keys.label(ctxList, actRestart); key != "" {
					no = "no details yet: press " + key + " to check"
				}
			}
			return m, m.setNotice(no, false)
		}
		m.openDetailsViewer()
		return m, nil
	case actIncidents:
		if !m.watch {
			return m, m.setNotice("incident history is available in watch mode", false)
		}
		if len(m.incidents.Incidents()) == 0 {
			return m, m.setNotice("no incidents recorded", false)
		}
		m.openIncidentViewer()
		return m, nil
	case actPause:
		// lookupKey never resolves pause outside Watch Mode, so this guard is
		// only for the Actions menu's own route into runAction.
		if !m.watch {
			return m, nil
		}
		return m.toggleWatchPause()
	case actCancelJob:
		// On an opened device, esc is the way back to the device list before
		// it is anything else: the job it would otherwise cancel is the
		// finished scan that produced that list.
		if m.networkMap && m.svc.host != "" {
			m.svc = serviceChoice{}
			return m, nil
		}
		// Cancel only the focused job (tab picks which); quit remains the
		// nuke-everything path. The terminal event arrives as JobCanceled.
		if m.cur.active != nil && m.cur.active.cancel != nil {
			m.cur.active.cancel()
			return m, m.setNotice("canceling "+m.cur.name, true)
		}
		return m, nil
	case actSwitchJob:
		return m, m.switchJob()
	case actUp, actDown, actTop, actBottom:
		m.moveCursor(act)
		return m, nil
	case actOpen:
		// Two steps, because a device is not an endpoint: the first opens the
		// selected device and asks it which services it has, the second points
		// the checks at one of them.
		if m.networkMap {
			if m.svc.host != "" {
				return m.diagnoseService()
			}
			if hosts := m.networkHosts(); len(hosts) > 0 {
				m.mapSelected = min(m.mapSelected, len(hosts)-1)
				return m.openDevice(hosts[m.mapSelected])
			}
		}
		if !m.hasJob() {
			return m, m.setNotice("nothing to view yet", false)
		}
		m.openOutput()
		return m, nil
	case actCopy, actSave:
		if portalURL := m.selectedPortalURL(); portalURL != "" && act == actCopy {
			notice, ok := requestCopy(portalURL, "portal URL", "", "")
			return m, m.setNotice(notice, ok)
		}
		if !m.reportReady() {
			return m, m.setNotice("report not ready until checks finish", false)
		}
		notice, ok := exportReport(m.report(), act == actSave, m.keys.label(ctxList, actSave))
		return m, m.setNotice(notice, ok)
	case actVerifySSH:
		if !m.actionAvailable(actVerifySSH) {
			return m, nil
		}
		return m.openVerifySSH()
	case actTheme:
		// The picker is drawn where the help bar goes, so the run behind it
		// stays on screen: that screen is the preview.
		m.theming, m.themeWas = true, m.theme
		m.themeSel = themeIndex(m.theme.Name)
		return m, nil
	case actActions:
		m.actionsOpen = true
		m.selectRow(m.actionItems(), 0)
		return m, nil
	case actHelp:
		m.helping = true
		m.helpVP = newTextViewport(max(m.width, 1), 1)
		m.refreshHelpViewport(true)
		return m, nil
	}
	return m, nil
}

func (m model) confirmLANDiscovery() (tea.Model, tea.Cmd) {
	ip, cidr := m.discoveryNetwork()
	if cidr == "" {
		return m, m.setNotice("local private IPv4 network not available yet", false)
	}
	source, _ := netip.AddrFromSlice(ip.To4())
	var iface string
	if m.sources != nil {
		iface = m.sources.Iface
	}
	tool := lanDiscoveryTool(source, iface, cidr)
	// Fresh discovery, whether first scan or Rescan, uses one confirmation path.
	m.confirmTool = &tool
	return m, nil
}

// handleHelpKey reserves the viewer's movement keys while a clipped
// cheatsheet needs them. Every other key keeps the original close behavior.
func (m model) handleHelpKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.st.syncRenderer()
	if !m.helpCacheHit() {
		m.refreshHelpViewport(m.helpVP.TotalLineCount() == 0)
	}
	if !m.help.scrolls {
		m.helping = false
		m.help = helpCache{}
		m.helpVP = textViewport{}
		m.pendingKeys = nil
		return m, nil
	}
	act, pending := m.resolveKey(ctxViewer, msg.String())
	m.pendingKeys = pending
	if len(pending) > 0 {
		return m, nil
	}
	switch act {
	case actUp:
		m.helpVP.ScrollUp(1)
	case actDown:
		m.helpVP.ScrollDown(1)
	case actTop:
		m.helpVP.GotoTop()
	case actBottom:
		m.helpVP.GotoBottom()
	case actPageUp:
		m.helpVP.PageUp()
	case actPageDown:
		m.helpVP.PageDown()
	case actHalfPageUp:
		m.helpVP.HalfPageUp()
	case actHalfPageDown:
		m.helpVP.HalfPageDown()
	default:
		m.helping = false
		m.help = helpCache{}
		m.helpVP = textViewport{}
		m.pendingKeys = nil
	}
	return m, nil
}

// mapCursor is the network map's cursor and the length of the list it walks:
// the opened device's services when one is showing, the discovered devices
// otherwise. Returned as a pointer so the movement keys stay one branch rather
// than one per list.
func (m *model) mapCursor() (*int, int) {
	if m.svc.host != "" {
		return &m.svc.sel, len(m.svc.scan.Open)
	}
	return &m.mapSelected, len(m.cur.lanHosts)
}

// moveCursor moves the row in use, on the map or in the list of checks.
func (m *model) moveCursor(act keyAction) {
	m.explaining = false
	const everyRow = 1 << 16 // both stop at their ends
	delta := 1
	switch act {
	case actUp:
		delta = -1
	case actTop:
		delta = -everyRow
	case actBottom:
		delta = everyRow
	}
	if m.networkMap {
		m.moveMap(delta)
	} else {
		m.moveRow(delta)
	}
}

// moveMap walks the map's cursor by delta and clamps it at both ends.
func (m *model) moveMap(delta int) {
	at, n := m.mapCursor()
	*at = min(max(*at+delta, 0), max(n-1, 0))
}

// discoverServices is the seam the device step dials through, so the model's
// own tests can drive the whole flow without a network under them.
var discoverServices = diagnostic.DiscoverLANServices

// openDevice asks one discovered device which of the common service ports it
// answers on, so the endpoint the checks run against comes from the device
// rather than from a default port that has nothing to do with it.
func (m model) openDevice(row string) (tea.Model, tea.Cmd) {
	address, _, _ := strings.Cut(row, " ")
	peer, err := netip.ParseAddr(address)
	if err != nil || !peer.Is4() {
		return m, m.setNotice("invalid discovered IPv4 device", false)
	}
	wasTicking := m.spinnerActive()
	m.svc = serviceChoice{host: address, name: row, binding: m.cur.lanBinding}
	m.svcRequest++
	// The scan can be the first thing a --toolbox session does, before any
	// generation context exists, so initialize it lazily as launchTool does.
	if m.ctx == nil {
		m.ctx, m.cancel = context.WithCancel(context.Background())
	}
	ctx, gen, timeout := m.ctx, m.generation, m.probeTimeout
	job, binding, request := m.cur.lanID, m.svc.binding, m.svcRequest
	cmd := func() tea.Msg {
		scan, err := discoverServices(ctx, binding, peer, timeout)
		return lanServicesMsg{gen: gen, job: job, request: request, scan: scan, err: err}
	}
	if wasTicking {
		return m, cmd
	}
	return m, tea.Batch(cmd, m.spinner.Tick)
}

// diagnoseService restarts the checks against the selected service on the
// opened device. The endpoint is spelled the way a person would type it and
// re-parsed, so a service found here reaches the probe DAG through the same
// target grammar and the same protocol inference as one typed at the prompt.
func (m model) diagnoseService() (tea.Model, tea.Cmd) {
	if m.svc.err != "" {
		return m, nil
	}
	open := m.svc.scan.Open
	if len(open) == 0 {
		return m, m.setNotice("no service answered on "+m.svc.host+": press "+m.keys.label(ctxList, actRestart)+" to name a port yourself", false)
	}
	svc := open[min(m.svc.sel, len(open)-1)]
	t, err := m.svc.binding.ServiceTarget(svc, m.svc.host)
	if err != nil {
		return m, m.setNotice("invalid discovered target: "+err.Error(), false)
	}
	return m.restartWithTarget(t, true)
}

// moveRow walks the cursor delta rows through the Checks panel's row list and
// clamps it at both ends. It steps through that list rather than through
// m.probes, because a probe with no row of its own is not a place the cursor
// can stop: the Details panel would be left describing a row the reader cannot
// see or move off. A delta wider than the list is how top and bottom are spelled.
//
// The cursor stays an index into m.probes, so an empty list leaves it where it
// was rather than selecting row -1; the check list is empty for as long as the
// first probe takes to arrive.
func (m *model) moveRow(delta int) {
	rows := m.checkRows()
	if len(rows) == 0 {
		return
	}
	at := slices.Index(rows, m.selected)
	if at < 0 {
		at = 0 // cursor on a rowless probe: the row list is where it belongs
	}
	// At either end nothing moves, and nothing the reader cannot see is kept
	// about the key: the run still ends on what it found.
	if row := rows[min(max(at+delta, 0), len(rows)-1)]; row != m.selected {
		m.selected, m.selMoved = row, true
	}
}

// handleConfirmKey handles keys while an advanced tool's command is shown: 'y'
// runs it (deferred if a job is still live), esc cancels, and anything else is
// ignored, since a stray j/k mid-browse shouldn't silently eat the prompt.
func (m model) handleConfirmKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "y":
		tool := *m.confirmTool
		m.confirmTool = nil
		return m, m.launchTool(tool)
	case "esc", "ctrl+c":
		m.confirmTool = nil
	}
	return m, nil
}

// handleThemeKey drives the theme picker. Moving the cursor applies the
// highlighted theme at once, so the screen behind the picker is the preview;
// enter keeps it and writes the preference; esc puts back the theme that was
// active when the picker opened. Nothing here touches probes, results, or the
// diagnosis: the picker only repaints what is already on screen.
func (m model) handleThemeKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "up", "k":
		m.themeSel = max(m.themeSel-1, 0)
		m.setTheme(themes[m.themeSel])
	case "down", "j":
		m.themeSel = min(m.themeSel+1, len(themes)-1)
		m.setTheme(themes[m.themeSel])
	case "enter":
		m.theming = false
		if m.themePath == "" {
			return m, m.setNotice("Theme kept for this run only.", true)
		}
		if err := saveTheme(m.themePath, m.theme.Name); err != nil {
			return m, m.setNotice("Theme kept for this run; couldn't save it.", false)
		}
		return m, m.setNotice("theme: "+m.theme.Name, true)
	case "esc":
		m.theming = false
		m.setTheme(m.themeWas)
	}
	return m, nil
}

// handleViewKey handles keys while the output viewport is open. Everything not
// handled here scrolls the viewport; leaving the bottom disables follow mode.
func (m model) handleViewKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.filtering {
		switch msg.String() {
		case "esc":
			m.filtering = false
			m.filter = ""
			m.refreshViewport()
			return m, nil
		case "enter":
			m.filtering = false
			return m, nil
		}
		var cmd tea.Cmd
		m.filterInput, cmd = m.filterInput.Update(msg)
		m.filter = m.filterInput.Value()
		m.refreshViewport()
		return m, cmd
	}
	m.fitViewport(m.vpHeight()) // a page is what the reader sees
	act, pending := m.resolveKey(ctxViewer, msg.String())
	m.pendingKeys = pending
	switch act {
	case actClearFilter:
		if m.filter != "" {
			// A filter is cleared before the viewer is left, so the key that
			// removes it doesn't also throw away the output it was hiding.
			m.filter = ""
			m.refreshViewport()
			return m, nil
		}
		fallthrough
	case actBack:
		m.viewing = false
		m.filter = "" // a stale filter reopening as a blank screen reads as lost output
		return m, nil
	case actFilter:
		m.filtering = true
		ti := textinput.New()
		ti.Prompt = "/"
		ti.PromptStyle = m.st.key
		ti.SetValue(m.filter)
		ti.Focus()
		ti.CursorEnd()
		m.filterInput = ti
		m.refreshViewport()
		return m, textinput.Blink
	case actCopy:
		payload := strings.Join(m.visibleJobLines(), "\n")
		if strings.TrimSpace(payload) == "" {
			return m, m.setNotice("No visible output to copy", false)
		}
		notice, ok := requestCopy(payload, "output", m.keys.label(ctxViewer, actSave), "a file")
		return m, m.setNotice(notice, ok)
	case actSave:
		payload := strings.Join(m.visibleJobLines(), "\n")
		if strings.TrimSpace(payload) == "" {
			return m, m.setNotice("No visible output to save", false)
		}
		notice, ok := exportReport(payload, true, "")
		notice = strings.Replace(notice, "report saved", "output saved", 1)
		return m, m.setNotice(notice, ok)
	case actTop:
		m.vp.GotoTop()
		m.follow = false
		return m, nil
	case actBottom:
		m.vp.GotoBottom()
		m.follow = true
		return m, nil
	case actSwitchJob:
		return m, m.switchJob()
	// Scrolling reads follow back off the viewport rather than setting it:
	// any move that happens to land on the last line resumes following, and
	// the amount a key scrolls is the viewport's business, not this switch's.
	case actUp:
		m.vp.ScrollUp(1)
	case actDown:
		m.vp.ScrollDown(1)
	case actPageUp:
		m.vp.PageUp()
	case actPageDown:
		m.vp.PageDown()
	case actHalfPageUp:
		m.vp.HalfPageUp()
	case actHalfPageDown:
		m.vp.HalfPageDown()
	default:
		return m, nil
	}
	m.follow = m.vp.AtBottom()
	return m, nil
}

// explainsWith says whether key is, or starts, what explains the result.
func (m *model) explainsWith(key string) bool {
	return slices.ContainsFunc(m.explainSeqs(), func(seq string) bool {
		return splitSeq(seq)[0] == key
	})
}

// explainSeqs are all keys bound to the reasons. Those the list never gets to
// can still close them: another key may be free in the viewer.
func (m *model) explainSeqs() []string { return m.keys.resolved().keys[ctxList][actExplain] }

func (m *model) canBrowseDetails() bool {
	if m.bluetooth != nil || m.updateHelp || m.toolbox && !m.chainRan() || len(m.pendingKeys) > 0 {
		return false
	}
	if m.why != nil && (m.explainsWith("left") || m.explainsWith("right")) {
		return false // the key that opened the reasons closes them
	}
	return !m.keys.takes(ctxViewer, "left") && !m.keys.takes(ctxViewer, "right") && len(m.checkRows()) > 1
}

// resolveViewerKey is resolveKey for a view. The key that opened the reasons
// closes them too, unless the viewer uses it. Once a sequence for that has
// begun, its next key belongs to it and not to what the view does with it.
func (m *model) resolveViewerKey(key string) (keyAction, []string) {
	if m.why == nil {
		return m.resolveKey(ctxViewer, key)
	}
	if seq := append(slices.Clone(m.pendingKeys), key); !m.keys.takes(ctxViewer, seq[0]) {
		if act, _ := m.lookupKey(ctxList, seq); act == actExplain {
			return act, nil
		}
		if m.keys.startsSeq(ctxList, actExplain, seq) {
			return actNone, seq
		}
	}
	act, pending := m.resolveKey(ctxViewer, key)
	if act == actNone && len(pending) == 0 && len(m.pendingKeys) > 0 {
		alone := *m // the key that ended a sequence still has its own turn
		alone.pendingKeys = nil
		return alone.resolveViewerKey(key)
	}
	return act, pending
}

// The arrows browse checks only when both are free in the viewer keymap.
func (m model) handleDetailsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if (msg.Type == tea.KeyLeft || msg.Type == tea.KeyRight) && !msg.Alt && !msg.Paste && m.canBrowseDetails() {
		delta := 1
		if msg.Type == tea.KeyLeft {
			delta = -1
		}
		before := m.selected
		m.moveRow(delta)
		if m.selected == before {
			return m, nil
		}
		m.explaining = false
		m.refreshDetailsViewport(true)
		return m, nil
	}
	act, pending := m.resolveViewerKey(msg.String())
	m.pendingKeys = pending
	if len(pending) > 0 {
		return m, nil
	}
	if act == actClearFilter || act == actBack || act == actExplain {
		m.closeDetailsViewer()
		return m, nil
	}
	switch act {
	case actUp:
		m.detailsVP.ScrollUp(1)
	case actDown:
		m.detailsVP.ScrollDown(1)
	case actTop:
		m.detailsVP.GotoTop()
	case actBottom:
		m.detailsVP.GotoBottom()
	case actPageUp:
		m.detailsVP.PageUp()
	case actPageDown:
		m.detailsVP.PageDown()
	case actHalfPageUp:
		m.detailsVP.HalfPageUp()
	case actHalfPageDown:
		m.detailsVP.HalfPageDown()
	}
	return m, nil
}

// whyReturn is the result that Check details covers while it shows the reasons
// for want of room beside the answer.
type whyReturn struct {
	selected   int
	explaining bool
}

// explainWhy opens or closes the reasons for the result, and never without the
// reader seeing it. They open in place where the whole answer fits with the key
// that closes them. A smaller screen gets them in Check details, and leaving it
// brings the result back as it was, at that size and at any other.
func (m model) explainWhy() (tea.Model, tea.Cmd) {
	next, flipped := m, m
	flipped.reasons = !m.reasons
	// Where the account shows in any case, the key is only about the row, and
	// what the reader chose for the account waits. Otherwise it does what the
	// line beside the first step offers, also after the cursor moved on.
	if m.account() == accountBeside || flipped.answerBlockFor(true) == m.answerBlockFor(true) {
		next.explaining = !m.explaining
	} else {
		next.reasons = !m.reasons
		next.explaining = next.reasons
	}
	row := m.focusRow()
	if next.explaining && row >= 0 {
		next.selected = row
	}
	shown := false
	if next.reasons && !m.reasons {
		// The update notice may have a row of its own above the answer.
		screen := strings.TrimPrefix(next.screen(), next.updateLabel()+"\n")
		shown = strings.HasPrefix(screen, next.answerBlockFor(true)+"\n")
	} else {
		// A cursor that only moved to the row is not an answer to the key.
		still := m
		still.selected = next.selected
		shown = next.View() != still.View()
	}
	if shown && next.showsWholeReasons() {
		return next, nil
	}
	if row < 0 {
		return m, m.setNotice("window too small for the reasons", false)
	}
	next = m
	next.why = &whyReturn{m.selected, m.explaining}
	next.selected, next.explaining = row, true
	next.openDetailsViewer()
	return next, nil
}

// showsWholeReasons says whether the reasons beside the checks, where they stand
// there, end on the screen. The column is cut at the bottom without a word.
func (m *model) showsWholeReasons() bool { return m.wholeReasonsOn(m.View()) }

// wholeReasonsOn is showsWholeReasons for a screen already drawn.
func (m *model) wholeReasonsOn(screen string) bool {
	if m.whyRows() == nil {
		return true
	}
	var plan bodyLayout
	shown, hidden := m.compactRows()
	plan.init(m, false, shown, hidden)
	view := strings.Split(ansi.Strip(screen), "\n")
	at := -1
	for _, line := range plan.fitRightLines(0) {
		line = strings.TrimSpace(ansi.Strip(line))
		if at < 0 {
			at = slices.IndexFunc(view, func(row string) bool { return strings.Contains(row, line) })
		}
		if at < 0 || at >= len(view) || !strings.Contains(view[at], line) {
			return false
		}
		at++
	}
	return true
}

func (m *model) closeDetailsViewer() {
	// Browsing to another check ends the reasons, and the cursor stays there.
	if m.why != nil && m.explaining {
		m.selected, m.explaining = m.why.selected, m.why.explaining
	}
	m.why = nil
	if m.bluetooth != nil {
		m.bluetooth.cancel()
		m.bluetooth = nil
	}
	m.updateHelp = false
	m.detailsViewing = false
}

func (m *model) openDetailsViewer() {
	m.detailsViewing = true
	m.detailsVP = newTextViewport(max(m.width, 1), 1)
	m.refreshDetailsViewport(true)
}

// handlePromptKey handles keys while the restart prompt is open. Enter parses
// the line and restarts (deferred if a job is still running), esc closes, and
// everything else edits the input.
func (m model) handlePromptKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.entering = false
		return m, nil
	case "enter":
		t, err := parseRunArgs(m.input.Value())
		if err != nil {
			m.inputErr = err.Error()
			return m, nil
		}
		if v := strings.TrimSpace(m.input.Value()); v != "" {
			if n := len(m.history); n == 0 || m.history[n-1] != v {
				m.history = append(m.history, v)
				saveHistory(m.histPath, m.history)
			}
		}
		m.entering = false
		return m.restartWithTarget(t, true)
	case "up":
		if m.histIdx == 0 {
			return m, nil
		}
		if m.histIdx == len(m.history) {
			m.histDraft = m.input.Value()
		}
		previous := m.input.Value()
		m.histIdx--
		m.input.SetValue(m.history[m.histIdx])
		m.input.CursorEnd()
		if m.input.Value() != previous {
			m.inputErr = ""
		}
		return m, nil
	case "down":
		if m.histIdx >= len(m.history) {
			return m, nil
		}
		previous := m.input.Value()
		m.histIdx++
		if m.histIdx == len(m.history) {
			m.input.SetValue(m.histDraft)
		} else {
			m.input.SetValue(m.history[m.histIdx])
		}
		m.input.CursorEnd()
		if m.input.Value() != previous {
			m.inputErr = ""
		}
		return m, nil
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	m.inputErr = ""
	return m, cmd
}

// retest reruns the diagnosis the user is already looking at, which is the
// other half of remediation: act on the advice, then ask the same question
// again. It is deliberately the same restart path a new target takes, so a
// retest inherits the whole of it: the generation bump that makes the previous
// run's in-flight probe and job messages bounce, the cancellation of the
// generation context, the cleared results, and the deferral until a running
// tool's terminal event lands. What it does not do is ask for a target, so
// every part of the run configuration stays exactly as it was.
//
// The notice is set after the restart, since doRestart clears the last one on
// its way out, and it is the only thing on screen that says a second run
// started: the checks it reruns are the same ones that were already listed.
func (m model) retest() (tea.Model, tea.Cmd) {
	if m.paused {
		return m, m.refusePaused()
	}
	if m.watchSession != nil {
		// A retest asks for fresh evidence, not the last pass again.
		m.watchSession.Force()
	}
	base, deferred := m.accepted, m.jobsRunning()
	next, cmd := m.restartWithTarget(m.target, false)
	restarted, ok := next.(model)
	if !ok {
		return next, cmd
	}
	if deferred {
		// restartWithTarget queued the restart, so the retest is bound when that
		// restart runs (see runPending).
		p := *restarted.pending
		p.retest = true
		restarted.pending = &p
	}
	what := "the general checks"
	if restarted.target != nil {
		what = restarted.targetHP()
	}
	notice := restarted.setNotice("retesting "+what, true)
	if !deferred {
		restarted.retesting = &retestIntent{
			gen: restarted.generation, base: base, progressNoticeUntil: restarted.noticeDeadline,
		}
	}
	return restarted, tea.Batch(cmd, notice)
}

// restartWithTarget restarts the run against t. newQuestion says whether that
// is a different diagnostic question than the one on screen, which is the only
// thing separating a retest from a target switch: see applyTarget.
func (m model) restartWithTarget(t *diagnostic.Target, newQuestion bool) (tea.Model, tea.Cmd) {
	if m.paused {
		// A restart starts a pass, and no pass starts while paused.
		return m, m.refusePaused()
	}
	if m.jobsRunning() {
		m.cancelJobs()
		m.pending = &pendingAction{kind: pendRestart, target: t, newQuestion: newQuestion}
		return m, nil
	}
	m.applyTarget(t, newQuestion)
	return m, m.doRestart()
}

// parseRunArgs parses the restart prompt: at most one target, after an optional
// binary name, so that a pasted netdoc command line works too. An
// empty line means a general, targetless run.
func parseRunArgs(line string) (*diagnostic.Target, error) {
	fields := strings.Fields(line)
	if len(fields) > 0 && (fields[0] == "netdoc" || fields[0] == "network-doctor") {
		fields = fields[1:]
	}
	switch {
	case len(fields) == 0:
		return nil, nil
	case len(fields) > 1:
		return nil, errors.New("one target only, e.g. example.com:443")
	case strings.HasPrefix(fields[0], "-"):
		return nil, errors.New("flags aren't supported here: enter a target")
	}
	return diagnostic.ParseTarget(fields[0])
}

// applyTarget swaps the run target and rebuilds its probes. newQuestion is the
// watch session's lifecycle boundary, and it is the caller's to state.
//
// Everything below the target swap is the session: the per-probe pass history
// the sparklines are drawn from and the incidents recorded against it. All of
// it describes one diagnostic question, so asking a different one has to start
// it over, and a reader must never see a target's sparkline carry glyphs from
// the target before it. Asking the same question again is the opposite case: a
// retest restarts probe execution, and the session it is part of continues
// across it rather than being thrown away by it.
//
// The target carries any binding from the LAN snapshot that selected it.
// Retest keeps that target, and a manually parsed target starts without it.
// The configured sources, resolver, probe selection and timeout are fixed.
func (m *model) applyTarget(t *diagnostic.Target, newQuestion bool) {
	// The SSH panel belongs to the target it was opened for. A switch to another
	// target closes it, so it never shows or runs against the previous one. A
	// deferred restart reaches this point when its job ends.
	if m.verifying && m.verify.targetKey != verifyKey(t) {
		m.closeVerifyPanel()
	}
	m.target = t
	if newQuestion && m.watchSession != nil {
		// Nothing measured for the last target may answer for this one. The
		// replaced session stops following route changes before its successor
		// starts.
		m.watchSession.Close()
		m.watchSession = m.newWatchSession()
	}
	// Each run builds a graph of its own, so its target link is new. The graph
	// it replaces is released first: its rows may still be in flight.
	diagnostic.ReleaseProbes(m.probes)
	m.buildPass()
	m.analysisReady = false
	if !newQuestion {
		return
	}
	// The cursor is an index into the probe list, so it only has to go back to
	// the top when that list is rebuilt into a different one. It belongs below
	// the return rather than above it because a preserved session takes the
	// changed-row branch of focusTarget, which deliberately moves nothing when
	// a pass reports what the one before it did: a retest that reset the cursor
	// would leave it parked on the first row with nothing to put it back.
	m.selected = 0
	m.runHistory = map[diagnostic.ProbeID][]diagnostic.Status{}
	m.incidents = incident.Timeline{}
	// A new session observes nothing yet, so no earlier gap, pause span or last
	// pass carries over. The spans name the old target's incidents, which are gone.
	m.lastPassAt, m.gapFrom, m.gapTo = time.Time{}, time.Time{}, time.Time{}
	m.unobserved = nil
	m.published = nil
	m.accepted = nil
	m.retesting, m.retestResult = nil, nil
	m.incidentViewing, m.incidentSelected = false, 0
}

func (m model) runPending(p *pendingAction) (tea.Model, tea.Cmd) {
	switch p.kind {
	case pendQuit:
		m.clearCancel()
		m.verify.abandon()
		diagnostic.ReleaseProbes(m.probes)
		return m, tea.Quit
	case pendRestart:
		m.applyTarget(p.target, p.newQuestion)
		cmd := m.doRestart()
		if p.retest {
			// Read here, when the retest actually launches: a run accepted while
			// the retest waited is the run it repeats.
			m.retesting = &retestIntent{gen: m.generation, base: m.accepted}
		}
		return m, cmd
	}
	return m, nil
}

// doRestart is a full restart: the run starts over and the screen starts over
// with it. It is what the restart prompt, a retest and a deferred restart all
// take, because each of them is the user asking for a different run than the
// one on screen.
//
// A periodic watch pass is the one restart that is not that, and it calls
// restartRun alone. The split is the invariant: restartRun owns everything
// scoped to a generation, resetPresentation owns everything the reader is
// looking at, and a watch pass replaces the first without touching the second.
// It is a split rather than a list of fields to carry across, so a new piece of
// presentation state cannot be forgotten by a pass that never resets any.
func (m *model) doRestart() tea.Cmd {
	cmd := m.restartRun()
	m.resetPresentation()
	if m.viewing {
		m.refreshViewport()
	}
	return cmd
}

// restartRun bumps the generation (invalidating outstanding probe/job
// messages), clears the previous run's results, resets the context, and
// reschedules from the root. Everything it touches belongs to the run being
// replaced and to nothing else.
//
// Pending names belong to the old generation. Resolved labels live with each
// snapshot.
func (m *model) restartRun() tea.Cmd {
	wasTicking := m.spinnerActive()
	m.clearCancel()
	m.ctx = nil
	m.tools = toolsFor(m.target, runtime.GOOS, bindFor(m.sources))
	m.generation++
	m.results = map[diagnostic.ProbeID]diagnostic.ProbeResult{}
	m.refreshAnalysis()
	m.started = map[diagnostic.ProbeID]bool{}
	m.scheduler = nil
	m.starting = true
	for job := range m.jobs {
		job.lanPending = nil
	}
	if m.detailsViewing {
		m.refreshDetailsViewport(false)
	}
	gen := m.generation
	cmds := []tea.Cmd{func() tea.Msg { return scheduleMsg{gen: gen} }}
	if !wasTicking {
		cmds = append(cmds, m.spinner.Tick)
	}
	return tea.Batch(cmds...)
}

// resetPresentation clears what the screen was showing about the run that just
// ended: open modals and their typed contents, the last notice, an explanation
// of a diagnosis that is about to be recomputed, a cursor the user moved, the
// LAN map and the device opened on it, and the parked tool output.
func (m *model) resetPresentation() {
	m.selMoved = false
	m.explaining = false
	m.pending, m.confirmTool = nil, nil
	m.dropJobs()
	m.networkMap, m.mapSelected = false, 0
	m.svc = serviceChoice{}
	m.closeDetailsViewer()
	m.retestResult = nil
	m.retestView = nil
	m.notice = ""
}

func (m *model) nextToolID(key string) string {
	m.jobSeq++
	return fmt.Sprintf("%s-%d-%d", key, m.generation, m.jobSeq)
}

func (m *model) launchTool(tool Tool) tea.Cmd {
	// Refuse before stashing: stashJob clears the slot, so a late bail would
	// blank the pane the user is looking at. A missing binary spawns nothing,
	// so "not found" still gets through at the limit.
	if tool.Available && m.runningJobs() >= maxActiveJobs {
		return m.setNotice(fmt.Sprintf("%d tools already running: wait for one to finish", maxActiveJobs), false)
	}
	m.stashJob()
	m.networkMap = tool.Key == "v"
	if m.networkMap {
		// A fresh sweep replaces the device list, so whatever device was open
		// on the last one is not a row of this one.
		m.mapSelected, m.svc = 0, serviceChoice{}
	}
	if !tool.Available {
		m.jobSeq++
		m.cur.name, m.cur.status = tool.Name, JobFailed
		m.cur.lines, m.cur.dropped, m.cur.evicted = []string{tool.Bin + " not found: install it"}, 0, 0
		m.cur.dur = 0
		m.cur.display = tool.Name
		return nil
	}
	wasTicking := m.spinnerActive()
	args, env, display := tool.Build(m.target, m.selectedIP())
	id := m.nextToolID(tool.Key)
	// Toolbox mode: a tool can launch before the first 'r' creates the
	// generation context, so initialize it lazily, exactly as scheduleMsg does.
	if m.ctx == nil {
		m.ctx, m.cancel = context.WithCancel(context.Background())
	}
	var (
		j   *job
		cmd tea.Cmd
		err error
	)
	if tool.lanSource.IsValid() {
		m.cur.networkCIDR, m.cur.lanSource = tool.networkCIDR, tool.lanSource
		m.cur.lanID = id
		j, cmd = startLANScan(m.ctx, m.generation, id, tool)
	} else {
		j, cmd, err = startTool(m.ctx, m.generation, id, tool.Bin, args, env, tool.Timeout)
	}
	if err != nil {
		m.cur.name, m.cur.status = tool.Name, JobFailed
		m.cur.lines, m.cur.dropped, m.cur.evicted = []string{textsafe.Clean(err.Error())}, 0, 0
		m.cur.display, m.cur.dur = display, 0
		return nil
	}
	m.cur.active, m.cur.status = j, JobRunning
	m.cur.lines, m.cur.dropped, m.cur.evicted = nil, 0, 0
	if m.viewing {
		m.refreshViewport()
	}
	m.cur.name, m.cur.display, m.cur.start = tool.Name, display, time.Now()
	if !wasTicking {
		return tea.Batch(cmd, m.spinner.Tick)
	}
	return cmd
}
