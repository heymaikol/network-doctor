// The Actions menu: one list of what the run can do right now, so a reader who
// has not learned the keys can still find them. It owns no commands of its
// own. Every row is an action from the shared key table or a drill-down tool,
// it carries whatever key the active preset binds, and running one
// goes through the same dispatch the keyboard does.

package ui

import (
	"slices"
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// actionGroup is what an action acts on, and it is the menu's hierarchy: rows
// are sorted by it, and each run of one group is introduced by that group's
// heading.
//
// The order of the constants is the order of the menu, derived from how far
// the action is from the question a reader opens the menu with, "what do I do
// about this run?". The run itself answers it directly; the network it sits on
// is the next ring out; the external tools look closer still but cost a job to
// find out; the report is what you do once the answer is in hand; and the
// session is the application rather than the run at all. Nothing here is
// ordered by how the keys happen to be laid out.
type actionGroup int

const (
	// groupMove is navigation, and it is the zero value because it is what an
	// action that acts on nothing belongs to: the movement keys walk whatever
	// list is on screen. The menu never renders it, since moving the menu is
	// not something the menu offers to do, so it exists for the cheatsheet,
	// which does have to say how to move. Viewer-only actions keep the zero
	// value too: the cheatsheet's viewer section is one coherent list and is
	// not grouped.
	groupMove actionGroup = iota
	groupRun
	groupNetwork
	groupTools
	groupReport
	groupSession
)

// groupNames are the menu's headings. They are indented differently from the
// rows they introduce and carry no key column, so the hierarchy survives a
// terminal with no colour and a reader who never sees the bold.
var groupNames = [...]string{
	groupMove:    "Move",
	groupRun:     "This run",
	groupNetwork: "This network",
	groupTools:   "Drill down",
	groupReport:  "Report",
	groupSession: "Session",
}

// actionItem is one row of the Actions menu: what to call it, the key that
// runs it under the active preset, which action or tool it is, and the group
// it is filed under. A tool row leaves act zero; enter finds the tool by that
// key, the way the keyboard does.
//
// Every item is selectable. The headings are drawn from the group field at
// render time rather than being rows of their own, so there is nothing in the
// list the cursor has to learn to skip and nothing enter has to refuse.
type actionItem struct {
	name string
	// key is the label the row shows. It is empty for a tool whose hotkey a
	// built-in owns in this mode: the key would run the built-in, not the tool.
	key   string
	act   keyAction
	group actionGroup
	// hotkey is the tool's own key, which runs it. Enter finds the tool by it.
	hotkey  string
	private privateAction
}

// actionID names the logical action a row runs, which is what the cursor is
// attached to: the keyAction for a built-in, the hotkey for a drill-down tool,
// which carries none. The zero value names no action, so a cursor that was
// never anchored falls back to its row.
type actionID struct {
	act     keyAction
	key     string
	private privateAction
}

func (i actionItem) id() actionID {
	if i.private != 0 {
		return actionID{private: i.private}
	}
	if i.act != actNone {
		return actionID{act: i.act}
	}
	return actionID{key: i.hotkey}
}

// actionsRow is the row the cursor is on now. The list is rebuilt from live
// state, so checks finishing or a watch pass landing under an open menu can
// insert and remove rows above the cursor. Following the selected action
// rather than its index is what keeps the highlight, and enter with it, on the
// action the reader aimed at. The remembered row is only the fallback for when
// that action genuinely stops applying, clamped so it cannot point past the
// end.
func (m *model) actionsRow(items []actionItem) int {
	if m.actionsSelID != (actionID{}) {
		for i, item := range items {
			if item.id() == m.actionsSelID {
				return i
			}
		}
	}
	return min(max(m.actionsSel, 0), max(len(items)-1, 0))
}

// selectRow puts the cursor on row i and anchors it to that row's action, so
// the row and the action it names are always written together.
func (m *model) selectRow(items []actionItem, i int) {
	i = min(max(i, 0), max(len(items)-1, 0))
	old := m.actionsSelID
	m.actionsSel, m.actionsSelID = i, actionID{}
	if i < len(items) {
		m.actionsSelID = items[i].id()
	}
	if m.casePilotEnabled && m.actionsSelID != old {
		m.casePilotRetired = false
		m.casePilotStamp = casePilotStamp{}
		if m.actionsSelID == casePilotID() {
			m.casePilotStamp, _ = m.makeCasePilotStamp()
		}
	}
}

// actionAvailable reports whether act would do something in the current state.
// It is the single answer both the help bar and the Actions menu ask, so what
// a reader is offered cannot drift from what the key actually does.
func (m *model) actionAvailable(act keyAction) bool {
	switch act {
	case actOpen:
		// Mirrors the dispatch: on the map enter opens a device or diagnoses a
		// service, and only an empty device list leaves it free for the job pane.
		if m.networkMap {
			if m.svc.host != "" {
				return len(m.svc.scan.Open) > 0
			}
			if len(m.cur.lanHosts) > 0 {
				return true
			}
		}
		return m.hasJob()
	case actCancelJob:
		return m.networkMap && m.svc.host != "" || m.cur.active != nil
	case actSwitchJob:
		return len(m.otherJobs) > 0
	case actExplain:
		d := m.diagnosis()
		return m.allDone() && len(d.Findings) > 0 && len(d.Findings[0].Evidence) > 0
	case actCheckDetails:
		return !m.networkMap && m.selected >= 0 && m.selected < len(m.probes) && hasCheckRow(m.probes[m.selected].ID)
	case actBluetooth:
		return diagnostic.BluetoothSupported
	case actIncidents:
		return m.watch && len(m.incidents.Incidents()) > 0
	case actPause:
		return m.watch && m.pauseAvailable()
	case actCopy:
		return m.selectedPortalURL() != "" || m.reportReady()
	case actSave:
		return m.reportReady()
	case actRetest:
		// Offered once there is a finished run to rerun. Before that the chain
		// is either already running or waiting on the restart key, and a second
		// way to start it would only be a second name for restart.
		return m.allDone() && m.chainRan()
	case actRescanNetwork:
		j, _ := m.newestJob(lanDiscoveryName)
		return j != nil && j.active == nil
	case actCompareRetest:
		return m.retestResult != nil
	case actExpand:
		if m.expanded {
			return m.allDone()
		}
		_, hiddenPass, hiddenNA := m.compactRows()
		return hiddenPass+hiddenNA > 0
	case actVerifySSH:
		return m.target != nil && m.sshDetected()
	case actNetworkMap, actRestart, actActions, actTheme, actHelp, actQuit:
		return true
	}
	return false
}

// actionName is the menu's wording for a built-in action: the table's name,
// specialised where the action itself changes with what is on screen.
func (m *model) actionName(def actionDef) string {
	switch def.act {
	case actOpen:
		if m.networkMap {
			if m.svc.host != "" {
				return "Diagnose service"
			}
			if len(m.cur.lanHosts) > 0 {
				return "Open device"
			}
		}
	case actCancelJob:
		if m.networkMap && m.svc.host != "" {
			return "Back to devices"
		}
	case actNetworkMap:
		if m.networkMap {
			return "Back to checks"
		}
	case actCopy:
		if m.selectedPortalURL() != "" {
			return "Copy portal URL"
		}
	case actExpand:
		if m.expanded {
			return "Collapse checks"
		}
	case actPause:
		if m.paused {
			return "Resume watch"
		}
	}
	return def.menu
}

// actionGroupFor files a built-in under what it acts on. The group is the
// shared table's, so the menu and the cheatsheet file an action the same way
// and cannot drift. Two actions change what they act on with the screen, and
// both change their wording for the same reason, so this reads the same state
// actionName does: on the network map, enter walks the device list and esc
// steps back through it, which makes both of them map actions rather than
// actions on this run's own job pane.
func (m *model) actionGroupFor(act keyAction) actionGroup {
	switch act {
	case actOpen:
		if m.networkMap && (m.svc.host != "" || len(m.cur.lanHosts) > 0) {
			return groupNetwork
		}
	case actCancelJob:
		if m.networkMap && m.svc.host != "" {
			return groupNetwork
		}
	}
	return actionGroupOf(act)
}

// actionItems is what the current state can do: available built-ins and the
// drill-down tools whose binary is installed, sorted into the menu's groups.
// Built-ins require a list binding except for the explicitly menu-only Rescan.
//
// The sort is stable over the shared table's order, so within a group the rows
// keep the order the cheatsheet and help bar give them. That is what stops an
// action sliding around relative to its neighbours as other rows come and go:
// state can move a row between groups, never inside one.
func (m *model) actionItems() []actionItem {
	var items []actionItem
	for _, def := range actionDefs {
		// Rescan is intentionally menu-only. Every other built-in menu row
		// still requires a list-context binding.
		if def.menu == "" || (!menuOnly(def.act) && !m.keys.bound(ctxList, def.act)) || !m.actionAvailable(def.act) {
			continue
		}
		items = append(items, actionItem{
			name:  m.actionName(def),
			key:   m.keys.label(ctxList, def.act),
			act:   def.act,
			group: m.actionGroupFor(def.act),
		})
	}
	for _, tool := range m.tools {
		// The menu lists only tools it can run now.
		if !tool.Available {
			continue
		}
		items = append(items, actionItem{
			name:   strings.ToUpper(tool.Name[:1]) + tool.Name[1:],
			key:    m.toolLabel(tool.Key),
			hotkey: tool.Key,
			group:  groupTools,
		})
	}
	if m.casePilotEnabled {
		name := ""
		if m.casePilotEntryAvailable() && (m.actionsSelID != casePilotID() || m.casePilotReceiptCurrent()) {
			name = "View as a case"
		} else if m.actionsSelID == casePilotID() {
			name = "Case changed. Choose another action."
		}
		if name != "" {
			items = append(items, actionItem{name: name, group: groupRun, private: privateCasePilot})
		}
	}
	slices.SortStableFunc(items, func(a, b actionItem) int { return int(a.group) - int(b.group) })
	return items
}

// toolLabel is the key a drill-down row shows. A built-in that owns the key in
// this mode runs first, so the row shows none, and enter still runs the tool.
func (m *model) toolLabel(key string) string {
	if _, taken := m.lookupKey(ctxList, []string{key}); taken {
		return ""
	}
	return key
}

func (m *model) closeActions() {
	m.actionsOpen, m.actionsCompactOrigin, m.actionsCompactRetired = false, false, false
	if m.casePilotEnabled {
		m.casePilotRetired = false
		m.casePilotPanel, m.casePilotBeforeStats = 0, 0
		m.casePilotStatIndex = 0
		m.casePilotStamp = casePilotStamp{}
		m.casePilotEvidenceVP = textViewport{}
	}
}

// handleActionsKey drives the Actions menu. Enter runs the selected row and esc
// closes, as they do in the theme picker; everything else is resolved through
// the list bindings, so a reader who already knows a shortcut can press it here
// and get exactly what it does outside the menu.
func (m model) handleActionsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.casePilotEnabled && m.actionsSelID == casePilotID() {
		current := m.casePilotReceiptCurrent()
		if !current {
			m.retireCasePilot()
		}
		if m.casePilotPanel != 0 {
			if msg.Paste {
				return m, nil
			}
			if m.casePilotPanel == 3 {
				if msg.String() == "esc" {
					m.casePilotPanel = m.casePilotBeforeStats
					m.casePilotEvidenceVP = textViewport{}
					return m, nil
				}
				if m.handleCasePilotStatsNavigation(msg) {
					return m, nil
				}
			}
			switch msg.String() {
			case "right":
				m.casePilotBeforeStats, m.casePilotPanel = m.casePilotPanel, 3
				m.casePilotStatIndex = max(0, m.answerRow())
				m.refreshCasePilotStats()
				return m, nil
			case "esc":
				m.casePilotPanel--
				return m, nil
			case "enter":
				if m.casePilotPanel == 1 {
					m.casePilotPanel = 2
				}
				return m, nil
			}
			act, pending := m.resolveKey(ctxList, msg.String())
			m.pendingKeys = pending
			switch act {
			case actQuit, actHelp, actCheckDetails:
				m.closeActions()
				return m.runAction(act)
			case actActions:
				m.closeActions()
			}
			return m, nil
		}
		// An expired selection must never fall through to a stock item.
		if msg.Type == tea.KeyEnter {
			if !msg.Paste && current {
				m.pendingKeys = nil
				m.casePilotPanel = 1
			}
			return m, nil
		}
		if msg.String() == "esc" && !msg.Paste {
			m.casePilotRetired = false
			m.casePilotStamp = casePilotStamp{}
			m.actionsSelID = actionID{}
		}
	}
	if m.actionsCompact() || m.actionsCompactOrigin && m.actionsCompactSelectionExpired() {
		return m.handleCompactActionsKey(msg)
	}
	items := m.actionItems()
	last := max(len(items)-1, 0)
	// Resolve the selection against the list as it is right now, and re-anchor
	// it: dispatch below acts on this same resolved row, so what enter runs is
	// what the frame the reader is looking at has highlighted.
	sel := m.actionsRow(items)
	m.selectRow(items, sel)
	switch msg.String() {
	case "enter":
		m.pendingKeys = nil
		m.closeActions()
		if len(items) == 0 {
			return m, nil
		}
		item := items[sel]
		if item.private != 0 {
			return m, nil
		}
		if item.act == actNone {
			if tool, ok := m.toolForKey(item.hotkey); ok {
				return m.runTool(tool)
			}
			return m, nil
		}
		return m.runAction(item.act)
	case "esc":
		m.pendingKeys = nil
		m.closeActions()
		return m, nil
	}
	act, pending := m.resolveKey(ctxList, msg.String())
	m.pendingKeys = pending
	switch act {
	case actNone:
		if len(pending) > 0 {
			return m, nil // a chord owns the keyboard until it completes
		}
		if tool, ok := m.toolForKey(msg.String()); ok {
			m.closeActions()
			return m.runTool(tool)
		}
	case actActions:
		m.closeActions()
	case actUp:
		m.actionsCompactOrigin, m.actionsCompactRetired = false, false
		m.selectRow(items, sel-1)
	case actDown:
		m.actionsCompactOrigin, m.actionsCompactRetired = false, false
		m.selectRow(items, sel+1)
	case actTop:
		m.actionsCompactOrigin, m.actionsCompactRetired = false, false
		m.selectRow(items, 0)
	case actBottom:
		m.actionsCompactOrigin, m.actionsCompactRetired = false, false
		m.selectRow(items, last)
	default:
		m.closeActions()
		return m.runAction(act)
	}
	return m, nil
}

// actionsCompact transfers focus to a dedicated menu only at dimensions
// where the contextual verdict can push the ordinary menu off screen.
func (m *model) actionsCompact() bool {
	return m.height > 0 && m.height <= 12 || m.width > 0 && m.width < 29
}

// Compact labels are never clipped into ambiguity. If the minimum surface
// cannot fit, the same restricted state governs both rendering and input.
const compactActionFooter = "Up/Down  enter run  esc close"

func (m *model) actionsCompactSelectionExpired() bool {
	if m.actionsCompactRetired {
		return true
	}
	if m.actionsSelID == (actionID{}) {
		return false
	}
	items := m.actionItems()
	return len(items) == 0 || items[m.actionsRow(items)].id() != m.actionsSelID
}

// An authoritative scope change must not resurrect an old selection even
// when the same action name reappears on the next completed result.
func (m *model) retireCompactAction(force bool) {
	if !m.actionsOpen || (!m.actionsCompact() && !m.actionsCompactOrigin) ||
		m.actionsSelID == (actionID{}) || m.actionsCompactRetired {
		return
	}
	m.actionsCompactRetired = force || m.actionsCompactSelectionExpired()
}

func (m *model) compactActionsCanFit() bool {
	return (m.height <= 0 || m.height >= 5) && (m.width <= 0 || m.width >= 29)
}
func (m *model) compactActionRow(item actionItem) (string, bool) {
	name := "› " + item.name
	return name, m.width <= 0 || textWidth(name) <= m.width
}

func (m *model) compactActionsScreen() (view string, restricted bool) {
	if !m.actionsCompact() && (!m.actionsCompactOrigin || !m.actionsCompactSelectionExpired()) {
		return "", false
	}
	if m.notice == ctrlCNotice {
		if m.height > 0 && m.height < 3 {
			return m.truncateShortActions("Ctrl+C or esc"), true
		}
		budget := m.height - 2 // first verdict and final exit hint
		return clipLines(m.wrap(m.noticeView()), budget) + "\nesc close", true
	}
	if !m.compactActionsCanFit() {
		return m.truncateShortActions("esc close"), true
	}
	items := m.actionItems()
	sel := m.actionsRow(items)
	out := "Actions"
	if len(items) == 0 {
		return out + "\nNo actions available\n\nesc close", true
	}
	if m.actionsCompactRetired || items[sel].id() != m.actionsSelID {
		return out + "\nAction changed. Select again.\n\nUp/Down  esc close", true
	}
	// A previously selected preview cannot be activated after the terminal
	// moves into the compact Actions surface.
	if items[sel].private != 0 {
		return out + "\nCase unavailable here.\n\nUp/Down  esc close", true
	}

	out += "  " + strconv.Itoa(sel+1) + " of " + strconv.Itoa(len(items))
	row, fit := m.compactActionRow(items[sel])
	f := compactActionFooter
	if !fit {
		row = "› Selected action is too wide"
		f = "Up/Down  esc close"
	}
	return out + "\n" + row + "\n\n" + f, true
}

func (m *model) truncateShortActions(s string) string {
	if m.width <= 0 {
		return s
	}
	return truncateText(s, m.width, "")
}

func (m model) handleCompactActionsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.Paste {
		return m, nil
	}
	act, pending := m.resolveKey(ctxList, msg.String())
	m.pendingKeys = pending
	if msg.Type == tea.KeyEsc || act == actActions || act == actQuit {
		m.pendingKeys = nil
		m.closeActions()
		if act == actQuit {
			return m.runAction(act)
		}
		return m, nil
	}
	if !m.compactActionsCanFit() || m.notice == ctrlCNotice {
		return m, nil
	}
	items := m.actionItems()
	if len(items) == 0 {
		return m, nil
	}
	sel := m.actionsRow(items)
	if msg.Type == tea.KeyEnter {
		item := items[sel]
		if item.private != 0 || m.actionsCompactRetired || item.id() != m.actionsSelID {
			return m, nil // the remembered row is not authority to run its new occupant
		}
		if _, fit := m.compactActionRow(item); !fit {
			return m, nil
		}
		m.pendingKeys = nil
		m.closeActions()
		if item.act != actNone {
			return m.runAction(item.act)
		}
		if tool, ok := m.toolForKey(item.hotkey); ok {
			return m.runTool(tool)
		}
		return m, nil
	}
	switch act {
	case actUp:
		m.actionsCompactOrigin, m.actionsCompactRetired = false, false
		m.selectRow(items, sel-1)
	case actDown:
		m.actionsCompactOrigin, m.actionsCompactRetired = false, false
		m.selectRow(items, sel+1)
	case actTop:
		m.actionsCompactOrigin, m.actionsCompactRetired = false, false
		m.selectRow(items, 0)
	case actBottom:
		m.actionsCompactOrigin, m.actionsCompactRetired = false, false
		m.selectRow(items, len(items)-1)
	}
	return m, nil
}
