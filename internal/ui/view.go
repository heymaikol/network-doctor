// Rendering: the View tree and its helpers. View takes a value receiver so
// rendering works on a private copy and cannot mutate the caller's model;
// internal helpers take a read-only *model to avoid copying the struct per call.

package ui

import (
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

const spacePool = "                                                                                                                                                                                                                                                                "

const rulePool = "────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────"

func padSpaces(n int) string {
	if n <= 0 {
		return ""
	}
	if n <= len(spacePool) {
		return spacePool[:n]
	}
	return strings.Repeat(" ", n)
}

func repeatRule(n int) string {
	if n <= 0 {
		return ""
	}
	if n*3 <= len(rulePool) {
		return rulePool[:n*3]
	}
	return strings.Repeat("─", n)
}

// isNarrowUIRune reports whether r is one of the fixed single-cell symbols
// emitted by Network Doctor's own chrome and status glyphs.
func isNarrowUIRune(r rune) bool {
	if r >= 0x2800 && r <= 0x28ff { // Braille spinner frames (spinner.MiniDot)
		return true
	}
	switch r {
	case '\u00a0', '·', '–', '…', '›',
		'←', '↑', '→', '↓',
		'─', '│', '├', '└', '╭', '╮', '╰', '╯',
		'▸', '◆', '○', '●', '✓', '✗':
		return true
	}
	return false
}

// fastTextMetrics scans s in a single pass when s contains only printable
// ASCII, newlines, valid ECMA-48 CSI sequences, and known single-cell UI
// runes. ok is false for any other byte or rune (tabs, CR, VT/FF, C0 controls,
// CJK, emoji, combining marks, OSC/DCS, malformed CSI) so callers fall back to
// Lip Gloss / x/ansi for full Unicode and terminal semantics.
func fastTextMetrics(s string) (maxW, lines int, hasTrailingSpace, unclosedSGR, ok bool) {
	lines = 1
	curW := 0
	sgrOpen := false
	for i := 0; i < len(s); {
		b := s[i]
		if b >= 0x20 && b <= 0x7e {
			curW++
			i++
			continue
		}
		if b == '\n' {
			if i > 0 && s[i-1] == ' ' {
				hasTrailingSpace = true
			}
			if sgrOpen {
				unclosedSGR = true
			}
			if curW > maxW {
				maxW = curW
			}
			curW = 0
			lines++
			i++
			continue
		}
		if b == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			pStart := i + 2
			j := pStart
			for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
				j++
			}
			pEnd := j
			for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
				j++
			}
			if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7e {
				if s[j] == 'm' && pEnd == j {
					params := s[pStart:pEnd]
					sgrOpen = params != "" && params != "0"
				}
				i = j + 1
				continue
			}
		}
		if b >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			if r != utf8.RuneError && isNarrowUIRune(r) {
				curW++
				i += size
				continue
			}
		}
		return 0, 0, false, false, false
	}
	if len(s) > 0 && s[len(s)-1] == ' ' {
		hasTrailingSpace = true
	}
	if sgrOpen {
		unclosedSGR = true
	}
	if curW > maxW {
		maxW = curW
	}
	return maxW, lines, hasTrailingSpace, unclosedSGR, true
}

// textWidth matches lipgloss.Width while avoiding strings.Split and UAX#29
// grapheme segmentation on ASCII, standard CSI sequences and known single-cell
// UI glyphs. Any other rune or control sequence falls back to lipgloss.Width.
func textWidth(s string) int {
	if w, _, _, _, ok := fastTextMetrics(s); ok {
		return w
	}
	return lipgloss.Width(s)
}

func truncateText(s string, width int, tail string) string {
	if textWidth(s) <= width {
		return s
	}
	return ansi.Truncate(s, width, tail)
}

// clipLines keeps at most maxLines lines from the top of s without padding
// widths or re-scanning ANSI widths.
func clipLines(s string, maxLines int) string {
	if maxLines <= 0 {
		return s
	}
	seen := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			seen++
			if seen == maxLines {
				return s[:i]
			}
		}
	}
	return s
}

// hasEscapeOrC1 reports whether s contains an ESC introducer, a raw/UTF-8 C1
// control, or invalid UTF-8 bytes that could leave x/ansi's parser in a
// non-ground state across a newline boundary.
func hasEscapeOrC1(s string) bool {
	for i := 0; i < len(s); {
		b := s[i]
		if b == 0x1b {
			return true
		}
		if b < utf8.RuneSelf {
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			return true
		}
		if r >= 0x80 && r <= 0x9f {
			return true
		}
		i += size
	}
	return false
}

// writeFastWrapText matches wrapText's ansi.Wrap(s, width, "") + per-line
// TrimRight(" ") in a single pass for text that passed fastTextMetrics (printable
// ASCII, newlines, valid ECMA-48 CSI sequences, and single-cell UI runes).
// Every word stays a contiguous slice of s and spaces stay integer counters, so
// wrapping writes directly into dst without intermediate buffers or splits.
// When contPrefix is non-empty it is emitted after every newline.
func writeFastWrapText(dst *strings.Builder, s string, width int, contPrefix string) {
	wordStart, wordEnd, wordLen := -1, 0, 0
	spaceCount, deferredSpaces, curWidth := 0, 0, 0
	// bare: the word has no letter or digit yet. A line does not break after a
	// hyphen there, as in "--option".
	bare := true

	addSpace := func() {
		if spaceCount == 0 {
			return
		}
		curWidth += spaceCount
		deferredSpaces += spaceCount
		spaceCount = 0
	}
	flushDeferredSpaces := func() {
		if deferredSpaces > 0 {
			dst.WriteString(padSpaces(deferredSpaces))
			deferredSpaces = 0
		}
	}
	addWord := func() {
		if wordStart < 0 {
			return
		}
		addSpace()
		flushDeferredSpaces()
		curWidth += wordLen
		dst.WriteString(s[wordStart:wordEnd])
		wordStart, wordEnd, wordLen = -1, 0, 0
	}
	addNewline := func() {
		dst.WriteByte('\n')
		if contPrefix != "" {
			dst.WriteString(contPrefix)
		}
		curWidth = 0
		spaceCount = 0
		deferredSpaces = 0
	}
	appendWord := func(from, to int) {
		if wordStart < 0 {
			wordStart = from
		}
		wordEnd = to
	}
	// breakIfFull starts a new line for a word that does not fit. If only
	// spaces come before the word, it drops them instead.
	breakIfFull := func() {
		if curWidth+spaceCount+wordLen <= width {
			return
		}
		if curWidth > 0 {
			addNewline()
			return
		}
		spaceCount = 0
	}
	appendASCII := func(i int) {
		b := s[i]
		bare = bare && !unicode.IsLetter(rune(b)) && !unicode.IsNumber(rune(b))
		if curWidth == width {
			addNewline()
		}
		appendWord(i, i+1)
		wordLen++
		breakIfFull()
		if wordLen == width {
			addWord()
		}
	}

	for i := 0; i < len(s); {
		b := s[i]
		if b == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
				j++
			}
			for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
				j++
			}
			end := min(j+1, len(s))
			appendWord(i, end)
			i = end
			continue
		}
		if b >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			bare = bare && !unicode.IsLetter(r) && !unicode.IsNumber(r)
			if wordLen+1 > width {
				addWord()
			}
			appendWord(i, i+size)
			wordLen++
			breakIfFull()
			if wordLen == width {
				addWord()
			}
			i += size
			continue
		}
		switch b {
		case '\n':
			if wordLen == 0 {
				if curWidth+spaceCount > width {
					curWidth = 0
				} else {
					deferredSpaces += spaceCount
				}
				spaceCount = 0
			}
			addWord()
			addNewline()
			bare = true
		case ' ':
			addWord()
			spaceCount++
			bare = true
		case '-':
			if bare || curWidth+spaceCount+wordLen+1 > width {
				appendASCII(i)
				break
			}
			addSpace()
			addWord()
			flushDeferredSpaces()
			dst.WriteByte('-')
			curWidth++
		default:
			appendASCII(i)
		}
		i++
	}
	if wordLen == 0 {
		if curWidth+spaceCount > width {
			curWidth = 0
		} else {
			deferredSpaces += spaceCount
		}
		spaceCount = 0
	}
	addWord()
}

// wrapText is ansi.Wrap without the trailing space it leaves on a line it
// breaks after a word that exactly fills the width. That space costs the line a
// column it was never given, and a block padded out to it spills past the
// terminal it was wrapped for.
func wrapText(s string, width int) string {
	if width > 0 {
		if maxW, _, trailingSpace, _, ok := fastTextMetrics(s); ok {
			if !trailingSpace && maxW <= width {
				return s
			}
			var b strings.Builder
			b.Grow(len(s) + 16)
			writeFastWrapText(&b, s, width, "")
			return b.String()
		}
		// Fast-path multi-line text line by line when no ANSI or C1 escape
		// sequences can span lines, avoiding ansi.Wrap on lines that already fit.
		if strings.Contains(s, "\n") && !hasEscapeOrC1(s) {
			var b strings.Builder
			b.Grow(len(s) + 32)
			first := true
			for ln := range strings.SplitSeq(s, "\n") {
				if !first {
					b.WriteByte('\n')
				}
				first = false
				if maxW, _, trailingSpace, _, ok := fastTextMetrics(ln); ok {
					if !trailingSpace && maxW <= width {
						b.WriteString(ln)
						continue
					}
					writeFastWrapText(&b, ln, width, "")
					continue
				}
				wrapped := ansi.Wrap(ln, width, "")
				firstW := true
				for wl := range strings.SplitSeq(wrapped, "\n") {
					if !firstW {
						b.WriteByte('\n')
					}
					firstW = false
					b.WriteString(strings.TrimRight(wl, " "))
				}
			}
			return b.String()
		}
	}
	lines := strings.Split(ansi.Wrap(s, width, ""), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " ")
	}
	return strings.Join(lines, "\n")
}

// wrap reflows a full-width block that no panel is wrapping for us. Without
// it the terminal hard-wraps mid-word, and the extra display rows aren't in
// View's newline budget, so the renderer eats the top of the screen.
func (m *model) wrap(s string) string {
	if m.width <= 0 {
		return s
	}
	return wrapText(s, m.width)
}

// answerWrap reflows the answer block so a line indented to mark it
// subordinate keeps that indent when it wraps. Without it a long "Fix:"
// continues at column 0, where it reads as a new top-level statement rather
// than as the rest of the line above it, and the indent that carries the
// block's hierarchy on a monochrome terminal survives only on short lines.
//
// A line that already fits is returned exactly as it is, which is what keeps
// the pre-clipped evidence quote to the single row it was clipped to.
func (m *model) answerWrap(block string) string {
	if m.width <= 0 || textWidth(block) <= m.width {
		return block
	}
	var b strings.Builder
	b.Grow(len(block) + 32)
	first := true
	for line := range strings.SplitSeq(block, "\n") {
		if !first {
			b.WriteByte('\n')
		}
		first = false
		if w, _, _, _, ok := fastTextMetrics(line); ok {
			if w <= m.width {
				b.WriteString(line)
				continue
			}
			body := strings.TrimLeft(line, " ")
			indent := len(line) - len(body)
			if indent == 0 || m.width <= indent*2 {
				writeFastWrapText(&b, line, m.width, "")
				continue
			}
			pad := padSpaces(indent)
			b.WriteString(pad)
			writeFastWrapText(&b, body, m.width-indent, pad)
			continue
		}
		if lipgloss.Width(line) <= m.width {
			b.WriteString(line)
			continue
		}
		// The answer block writes its indent outside the styling, so it can be
		// lifted off here and put back on every row the content wraps to. The
		// content is then wrapped in the columns that are actually left, which
		// is what stops an indented line from being charged for its indent
		// twice and breaking a row earlier than the terminal requires.
		body := strings.TrimLeft(line, " ")
		indent := len(line) - len(body)
		if indent == 0 || m.width <= indent*2 {
			b.WriteString(wrapText(line, m.width))
			continue
		}
		pad := padSpaces(indent)
		b.WriteString(pad)
		b.WriteString(strings.ReplaceAll(wrapText(body, m.width-indent), "\n", "\n"+pad))
	}
	return b.String()
}

// answerBlock is the whole primary block: the verdict, the remedy under it and
// the diagnosis's next action, wrapped so every one of those lines keeps its
// indent. It is the answer to "what is wrong" and "what do I do", and the
// layout below it yields rows to it rather than the other way round.
//
// elaborate adds the plain-language lines a reader without networking
// vocabulary needs: what the finding means, what to try first, and how to
// hand the evidence to someone else. View drops them only when keeping them
// would push the results block off the screen. The headline stays either way,
// with the first step under it while the technical account is closed, and with
// the technical account otherwise.
func (m *model) answerBlock() string { return m.answerBlockFor(true) }

func (m *model) answerBlockFor(elaborate bool) string {
	keys, account := "", m.account()
	if elaborate || account == accountClosed {
		keys = m.stepKeys(account)
	}
	block := m.bannerWith(elaborate, keys, account)
	// The plain first step has the keys for asking again and for help next to
	// it. Neither is offered a second time below.
	stepped := keys != "" && strings.Contains(block, "\n  "+keys)
	if stepped && account == accountClosed {
		return m.answerWrap(block)
	}
	if rem := m.answerRemediation(!stepped); len(rem) > 0 {
		block += "\n" + strings.Join(rem, "\n")
	}
	if elaborate && !stepped && m.reportHelps() {
		block += "\n  " + m.st.renderFaint("Need help? Press ") + m.st.renderSel(m.keys.label(ctxList, actSave)) +
			m.st.renderFaint(" to save a report you can send to someone technical")
	}
	return m.answerWrap(block)
}

// reportHelps reports whether there is a problem to hand to someone else, and
// a key that saves it.
func (m *model) reportHelps() bool {
	if !m.allDone() || !m.chainRan() || !m.keys.bound(ctxList, actSave) || !m.actionAvailable(actSave) {
		return false
	}
	_, verdict := m.diagnose()
	return verdict != diagnostic.VerdictOK
}

// goodKeys is the line under a result with nothing to fix: what else there is
// to check. The general checks do not cover the one site a reader may have come
// for, or a device on this network. There is room here, so a narrow screen
// wraps the keys and loses none.
func (m *model) goodKeys() string {
	keys := make([]string, 0, 6)
	add := func(act keyAction, does string) {
		if m.keys.bound(ctxList, act) {
			keys = append(keys, "["+m.keys.label(ctxList, act)+"]", does)
		}
	}
	if !m.paused {
		if m.target == nil {
			add(actRestart, "check one website")
		} else {
			add(actRestart, "another address")
		}
	}
	if m.offersLocalDevices() {
		add(actNetworkMap, "find a device")
	}
	if !m.paused {
		add(actRetest, "retest")
	}
	if len(keys) == 0 {
		return ""
	}
	return strings.ReplaceAll(renderHelpKeys(&m.st, m.width-2, keys...), "\n", "\n  ")
}

// stepKeys is the line under the plain first step: how to ask again once it is
// done, what the answer rests on, and whom to turn to when it did not help.
// Empty when none has a key that works now: a paused run refuses a retest.
func (m *model) stepKeys(account techAccount) string {
	keys := make([]string, 0, 6)
	add := func(act keyAction, does string) { keys = append(keys, "["+m.keys.label(ctxList, act)+"]", does) }
	switch account {
	case accountOpen:
		add(actExplain, "hide why")
	case accountClosed:
		add(actExplain, "why")
	}
	if m.keys.bound(ctxList, actRetest) && !m.paused {
		add(actRetest, "retest")
	}
	if m.reportHelps() {
		add(actSave, "save a report")
	}
	if len(keys) == 0 {
		return ""
	}
	// One row: on a narrow screen the last keys give way before the meaning does.
	// The Actions menu has them too.
	line := renderHelpKeys(&m.st, m.width-2, keys...)
	for len(keys) > 2 && strings.Contains(line, "\n") {
		keys = keys[:len(keys)-2]
		line = renderHelpKeys(&m.st, m.width-2, keys...)
	}
	return line
}

// techAccount says how the technical account stands to the plain first step.
type techAccount int

const (
	accountBeside techAccount = iota // shown: the run is expanded, or no key opens it
	accountClosed
	accountOpen
)

func (m *model) account() techAccount {
	switch {
	case m.expanded || !m.keys.bound(ctxList, actExplain) || !m.actionAvailable(actExplain):
		return accountBeside
	case m.reasons:
		return accountOpen
	}
	return accountClosed
}

func (m *model) glyph(id diagnostic.ProbeID) string {
	_, ok := m.results[id]
	if !ok {
		if !m.started[id] {
			return m.st.renderFaint("·")
		}
		return m.spinner.View()
	}
	return m.st.renderStatusGlyph(m.shownStatus(id))
}

func probeGlyph(s diagnostic.Status) string {
	if s < diagnostic.StatusPass || s > diagnostic.StatusNA {
		return "?"
	}
	return [...]string{"✓", "!", "✗", "○", "–"}[s]
}

// networkLine shows the selected interface. An unavailable SSID is not
// evidence of Ethernet, and a Wi-Fi interface alone does not prove association.
func (m *model) networkLine() string {
	r, ok := m.results[diagnostic.ProbeIface]
	if !ok || r.Status != diagnostic.StatusPass {
		return ""
	}
	network, ok := m.results[diagnostic.ProbeSSID]
	if ok && network.Status == diagnostic.StatusPass && network.Network != "" {
		return "Wi-Fi: " + network.Network
	}
	if r.Iface == "" || !ok && r.Medium == diagnostic.LinkMediumUnknown {
		return ""
	}
	switch r.Medium {
	case diagnostic.LinkMediumWiFi:
		return "Wi-Fi interface: " + r.Iface
	case diagnostic.LinkMediumEthernet:
		return "Ethernet interface: " + r.Iface
	case diagnostic.LinkMediumTunnel:
		return "Tunnel interface: " + r.Iface
	default:
		return "Interface: " + r.Iface
	}
}

func (m model) View() string {
	if view := m.kept(); view != "" {
		return view
	}
	return m.draw()
}

func (m *model) draw() string { return ownColors(m.screen()) }

// ownColors makes every line set its own colors. Bubble Tea repaints only the
// lines that changed, so a line whose color is set in the line above it would
// keep the old one when only the color changes. Nothing is copied when no style
// crosses a line break.
func ownColors(s string) string {
	var b strings.Builder
	open, copied := "", 0
	for i := 0; i < len(s); {
		next := strings.IndexByte(s[i:], '\x1b')
		if open != "" {
			next = strings.IndexAny(s[i:], "\x1b\n")
		}
		if next < 0 {
			break
		}
		i += next
		if s[i] == '\n' {
			b.WriteString(s[copied:i])
			b.WriteString("\x1b[0m\n")
			b.WriteString(open)
			i++
			copied = i
			continue
		}
		start := i
		if i++; i == len(s) || s[i] != '[' {
			continue
		}
		for i++; i < len(s) && (s[i] < '@' || s[i] > '~'); i++ {
		}
		if i == len(s) || s[i] != 'm' {
			continue
		}
		i++
		if seq := s[start:i]; seq == "\x1b[0m" || seq == "\x1b[m" {
			open = ""
		} else {
			open += seq
		}
	}
	if copied == 0 && open == "" {
		return s
	}
	b.WriteString(s[copied:])
	if open != "" {
		b.WriteString("\x1b[0m")
	}
	return b.String()
}

func (m *model) screen() string {
	m.st.syncRenderer()
	if !m.analysisReady {
		m.refreshAnalysis()
	}
	if m.overlay() != "" && !m.overlayFits() {
		return m.smallView()
	}
	if m.helping {
		return m.helpOverlay()
	}
	if m.incidentViewing {
		return m.incidentView()
	}
	if m.retestView != nil {
		return m.retestCompareView()
	}
	if m.detailsViewing {
		return m.detailsView()
	}
	if m.viewing {
		return m.outputView()
	}
	if m.actionsOpen {
		if screen, restricted := m.compactActionsScreen(); restricted {
			verdict, _, _ := strings.Cut(m.wrap(m.banner()), "\n")
			return verdict + "\n" + clipLines(screen, m.height-1)
		}
	}
	if m.watch && m.height >= 7 && m.height <= 8 {
		if board, ok := m.watchObservationSwitchboard(); ok {
			return board
		}
	}
	if brief, ok := m.shortDNSActions(); ok {
		return brief
	}
	// The plain-language elaboration yields to the Actions menu while it is
	// open, to the inline summary of a completed retest, and to the Checks
	// section when keeping both would push that section off the screen: the
	// headline and the short answer under it stay either way. The summary
	// yields to nothing but the answer, so the elaboration never decides whether
	// it shows.
	elaborate := !m.actionsOpen && !m.summaryOnScreen()
	// If elaboration was already off, retrying would render the same layout.
	out, bodyKept := m.layout(elaborate)
	if bodyKept || !elaborate {
		return out
	}
	short, bodyKept := m.layout(false)
	// Where even the short answer leaves no room for the checks, the line on what
	// the result means stays if the target, the checks' one row and the keys still
	// fit under it.
	if !bodyKept && m.allDone() && m.account() == accountClosed && lipgloss.Height(m.answerBlockFor(true))+3 <= m.height {
		return out
	}
	return short
}

type shortDNSFields struct{ subject, details, actions string }

// shortDNSContent verifies receipt and fit before building any styled
// rows. The same scope also makes the retained lookup inspection visible.
func (m *model) shortDNSContent() (shortDNSFields, bool) {
	if m.height < 8 || m.width < 40 || !m.actionsCompact() || m.target == nil ||
		m.target.IP != nil || m.target.Proto != diagnostic.ProtoTLSHTTP || !m.allDone() ||
		!m.chainRan() || m.watch || m.toolbox || m.networkMap || m.hasJob() ||
		!m.keys.bound(ctxList, actActions) || !m.keys.bound(ctxList, actCheckDetails) {
		return shortDNSFields{}, false
	}
	d := m.diagnosis()
	if len(d.Findings) != 1 || d.Findings[0].ID != diagnostic.DiagnosisDNSFailure ||
		d.Focus() != diagnostic.ProbeDNS ||
		m.selected < 0 || m.selected >= len(m.probes) || m.probes[m.selected].ID != diagnostic.ProbeDNS {
		return shortDNSFields{}, false
	}
	dns := m.results[diagnostic.ProbeDNS]
	_, dnsReused := dns.ReusedFrom()
	ref := m.results[diagnostic.ProbeInternet]
	_, refReused := ref.ReusedFrom()
	if dns.Status != diagnostic.StatusFail || dns.Dur <= 0 || dnsReused ||
		ref.Status != diagnostic.StatusPass || ref.Dur <= 0 || refReused || ref.Cause != "" || ref.Portal != nil ||
		ref.Families == nil || (ref.Families.IPv4 != diagnostic.FamilyReachable && ref.Families.IPv6 != diagnostic.FamilyReachable) ||
		ref.Families.IPv4 == diagnostic.FamilyUnreachable || ref.Families.IPv6 == diagnostic.FamilyUnreachable {
		return shortDNSFields{}, false
	}
	for _, check := range m.probes {
		r, ok := m.results[check.ID]
		if !ok || r.Status == diagnostic.StatusWarn || (r.Status == diagnostic.StatusFail && check.ID != diagnostic.ProbeDNS) {
			return shortDNSFields{}, false
		}
	}
	for _, id := range [...]diagnostic.ProbeID{diagnostic.ProbeTargetTCP, diagnostic.ProbePMTU, diagnostic.ProbeTLS, diagnostic.ProbeHTTP, diagnostic.ProbeHTTPS} {
		r, ok := m.results[id]
		if !ok || r.Status != diagnostic.StatusSkip || r.Dur != 0 || len(r.Attempts) != 0 || r.HTTPStatusCode != 0 ||
			len(r.Addrs) != 0 || r.SelectedIP != nil || len(r.Routes) != 0 || r.Portal != nil || r.Families != nil {
			return shortDNSFields{}, false
		}
	}
	details := m.keys.label(ctxList, actCheckDetails)
	actions := m.keys.label(ctxList, actActions)
	subject := m.targetHP()
	if !casePilotSafeSubject(subject, m.width) ||
		strings.ContainsRune(details, '\n') || strings.ContainsRune(actions, '\n') ||
		textWidth(details)+textWidth(actions)+len(" details    actions")+1 > m.width {
		return shortDNSFields{}, false
	}
	if len("Target: ")+len(subject) <= m.width {
		subject = "Target: " + subject
	}
	return shortDNSFields{subject: subject, details: details, actions: actions}, true
}

func (m *model) shortDNSActions() (string, bool) {
	if m.notice != "" || m.actionsOpen || m.entering || m.helping || m.detailsViewing || m.expanded || m.explaining && !m.reasons ||
		m.retestView != nil || m.summaryOnScreen() || m.theming || m.verifying ||
		m.confirmTool != nil || len(m.pendingKeys) != 0 {
		return "", false
	}
	f, ok := m.shortDNSContent()
	if !ok {
		return "", false
	}
	keys := []string{f.details, "details", f.actions, "actions"}
	if retest := m.keys.label(ctxList, actRetest); retest != "" {
		keys = append(keys, retest, "retest")
	}
	if move := m.keys.pairLabel(ctxList, actUp, actDown); move != "" {
		keys = append(keys, move, "checks")
	}
	footer := renderHelpKeys(&m.st, m.width, keys...)
	for len(keys) > 4 && strings.ContainsRune(footer, '\n') {
		keys = keys[:len(keys)-2]
		footer = renderHelpKeys(&m.st, m.width, keys...)
	}
	lines := []string{
		m.st.renderStatusBold(diagnostic.StatusFail, probeGlyph(diagnostic.StatusFail)+" Couldn't look up this site's name"),
		f.subject,
		m.st.renderPanelTitle("Next step:") + " Check the site name.",
		"Keep required VPN and DNS settings.",
		"",
		"Website connection not tested.",
		"A separate test connection worked.",
	}
	if m.height > 8 {
		lines = append(lines, "")
	}
	out := strings.Join(append(lines, footer), "\n")
	return out, textWidth(out) <= m.width && lipgloss.Height(out) <= m.height
}

// layout is the main screen with the answer block elaborated or not, and
// whether the results block survived the height it was given.
func (m *model) layoutRows(elaborate bool) (string, bool) {
	deferred := m.toolbox && !m.chainRan()

	var shown []int
	var hidden hiddenRows
	if !m.networkMap {
		shown, hidden = m.compactRows()
	}

	// shrink re-renders the selected supporting region inside a row budget.
	// Both regions follow their existing cursor, so moving through a short
	// window never leaves the selection outside it.
	var bodyPlan bodyLayout
	shrink := func(rows int) string { return bodyPlan.render(m, deferred, rows, shown, hidden) }
	bodyFloor := bodyMinRows
	if m.networkMap {
		shrink = m.networkMapViewRows
		bodyFloor = mapMinRows
	}
	answer := m.answerBlockFor(elaborate) + "\n"
	// The blank row under a multi-line answer is the boundary between what the
	// run concluded and everything that merely supports it: the context strip,
	// the causal path and the sections are all about the block above them, and
	// without a gap the six of them read as one undifferentiated list. A
	// one-line answer has no parts to hold together, so it buys nothing there
	// and is not charged for one.
	gap := ""
	if strings.Contains(strings.TrimSuffix(answer, "\n"), "\n") {
		gap = "\n"
	}
	header := ""
	if h := m.headerView(); h != "" {
		header = h + "\n"
	}
	// The causal strip sits between the context and the body sections: it is about
	// the answer above it, not about the row the cursor is on. It is already
	// laid out to the terminal width, so it is not wrapped again.
	path := ""
	pathLast := m.height > 0 && m.target == nil
	if !pathLast {
		if p := m.pathView(); p != "" {
			path = p + "\n"
		}
	}
	strip := path
	help := m.renderHelpView(deferred)
	if m.entering {
		help = m.promptView(true)
	}
	if m.confirmTool != nil {
		help = m.confirmView()
	}
	if m.theming {
		help = m.themeView()
	}
	if m.verifying {
		help = m.verifyView()
	}
	// The inline summary of a completed manual retest sits under the answer. It is
	// shown only for a finished run, never over the Network Map, and only with the
	// rows the body floor and the help line leave free. It yields before the path
	// does, and the Actions menu is budgeted around it.
	inline := ""
	if m.summaryOnScreen() {
		// A height of 0 means the size is not known yet, and the layout clamps nothing
		// then, so the summary takes its full budget.
		room := retestInlineMaxRows
		if m.height > 0 {
			// The summary takes only the rows left once the answer, the Checks section
			// at its floor and the footer are placed. The footer is counted as it
			// renders: a retest notice or a wrapped help bar takes more than one row.
			floor := strings.Count("\n"+shrink(bodyFloor)+"\n\n", "\n")
			footer := strings.Count(help+"\n", "\n")
			room = min(room, m.height-strings.Count(answer+gap+header+path, "\n")-floor-footer-1)
		}
		if room >= 1 {
			inline = strings.Join(m.retestInlineLines(m.width, room), "\n") + "\n"
		}
	}
	if m.actionsOpen {
		// The answer and the header outrank the menu, so it is given the rows
		// they leave rather than pushing them off the top of the screen.
		help = m.actionsView(m.height - strings.Count(answer+gap+header+path+inline, "\n"))
	}
	ordinaryHelp := !m.entering && m.confirmTool == nil && !m.theming && !m.verifying && !m.actionsOpen
	if ordinaryHelp && inline == "" && m.height > 0 && !m.networkMap && !m.watch && !m.hasJob() {
		if boxes := m.pathBoxes(); boxes != "" {
			path = "\n" + boxes + "\n"
		}
	}
	tail := help + "\n"
	bodyExtra := 2
	if m.networkMap {
		bodyExtra = 0
	}
	topLines := strings.Count(answer, "\n") + strings.Count(gap, "\n") +
		strings.Count(header, "\n") + strings.Count(path, "\n") + strings.Count(inline, "\n")
	tailLines := strings.Count(tail, "\n")

	minAvail := 0
	if m.entering && m.hasJob() {
		minAvail = 5
	}

	var body string
	bodyH := 0
	bodyKept := true

	if m.height <= 0 {
		body = shrink(0)
		if body != "" {
			bodyH = lipgloss.Height(body)
		}
	} else {
		// Lower bound on the unconstrained body's display height. When it
		// already exceeds the available rows, skip the unconstrained render
		// and jump straight to the budgeted render.
		minFull, hasFloor := 0, false
		if m.networkMap {
			if !m.st.panel.GetInline() && m.st.panel.GetMaxHeight() == 0 && m.st.panel.GetTransform() == nil {
				vFrame := m.st.panelVerticalFrame()
				if m.svc.host != "" {
					n := len(m.svc.scan.Open)
					minFull = vFrame + 2 + n
					hasFloor = n > 0 && vFrame+3 >= bodyFloor
				} else {
					n := len(m.cur.lanHosts)
					minFull = vFrame + 3 + n
					hasFloor = n > 0 && vFrame+3 >= bodyFloor
				}
			}
		} else {
			n := len(shown)
			if hidden != (hiddenRows{}) {
				n++
			}
			minFull = 2 + n
			hasFloor = n > 0
		}

		shrinkTarget := func() int { return m.height - topLines - tailLines - 1 - bodyExtra }
		maxBody := func() int { return shrinkTarget() - minAvail }
		availWith := func(h int) int { return shrinkTarget() - h }
		rendered := false
		tryFull := func() {
			if !rendered && minFull <= maxBody() {
				body = shrink(0)
				rendered = true
				if body != "" {
					bodyH = lipgloss.Height(body)
				}
			}
		}
		tryFull()
		overflows := func() bool {
			if !rendered {
				return true
			}
			if body == "" {
				return m.height-topLines-tailLines-1 < minAvail
			}
			return availWith(bodyH) < minAvail
		}
		// Without a site the path only sums up the Checks list, so it comes last:
		// it takes rows that the list, a menu and the footer leave free, or none.
		leftover := func() {
			if !pathLast || path != "" {
				return
			}
			rows := m.drawPath(nil)
			if topLines += rows; overflows() {
				topLines -= rows
			} else if rows > 0 {
				path = m.pathView() + "\n"
			}
		}
		leftover()
		if m.entering && m.confirmTool == nil && overflows() {
			// The forms cheatsheet yields first: drop it when the view would
			// overflow, or when it would starve a live job pane below jobView's
			// 5-row minimum. m.height == 0 means size unknown, so keep the forms.
			tail = m.promptView(false) + "\n"
			tailLines = strings.Count(tail, "\n")
			tryFull()
		}
		// Short-terminal degradation contract: the answer and essential target
		// context stay pinned; full help chrome compacts first; substantial regions
		// window around their cursor; the causal strip and visual separator yield
		// before the selected evidence; and the final height clamp can only cut from
		// the bottom. The Check details view keeps the complete selected evidence
		// reachable when even the smallest body cannot share the screen.
		// The picture may take rows from the text beside the list, which Check
		// details has in full, but never a check.
		readable := func() bool {
			bodyPlan.init(m, deferred, shown, hidden)
			return bodyPlan.readable(m, maxBody())
		}
		if path != strip && overflows() && !readable() {
			topLines += strings.Count(strip, "\n") - strings.Count(path, "\n")
			path = strip
			tryFull()
			leftover()
		}
		if ordinaryHelp && overflows() {
			// The short key list leaves out help and quit, so it has to save a row.
			if short := m.compactHelpView(deferred) + "\n"; strings.Count(short, "\n") < tailLines {
				tail = short
				tailLines = strings.Count(tail, "\n")
				tryFull()
			}
		}
		needsBodyFit := func() bool {
			if !rendered {
				return true
			}
			return body != "" && availWith(bodyH) < minAvail
		}
		applyShrink := func(target int) {
			if s := shrink(target); s != "" {
				body, bodyH, rendered = s, lipgloss.Height(s), true
			}
		}
		// Step A: shrink body to the available budget (at least bodyFloor).
		// Skip doomed bodyFloor renders while maxBody() < bodyFloor; if
		// dropping inline or a 2-row path crosses past bodyFloor, evaluate
		// bodyFloor first to keep exact layout parity with the eager sequence.
		deferredFloor := false
		if needsBodyFit() {
			if hasFloor && maxBody() < bodyFloor {
				deferredFloor = true
			} else {
				applyShrink(max(maxBody(), bodyFloor))
			}
		}
		// The inline summary of a retest is supporting detail. It yields once the
		// Checks section is at its floor, so it never costs the section its heading
		// and its first row.
		if needsBodyFit() && inline != "" {
			topLines -= strings.Count(inline, "\n")
			inline = ""
			if deferredFloor && maxBody() >= bodyFloor {
				deferredFloor = false
				applyShrink(bodyFloor)
			}
		}
		// The path summarizes the answer, so it yields before selected evidence.
		if needsBodyFit() && path != "" {
			topLines -= strings.Count(path, "\n")
			path = ""
			if deferredFloor && maxBody() > bodyFloor {
				applyShrink(bodyFloor)
			}
		}
		if needsBodyFit() && (!hasFloor || maxBody() >= bodyFloor) {
			applyShrink(max(maxBody(), bodyFloor))
		}
		// The blank separator carries hierarchy but no information, so it yields
		// before a selected check or map row does.
		if needsBodyFit() && gap != "" {
			topLines -= strings.Count(gap, "\n")
			gap = ""
		}
		if needsBodyFit() && (!hasFloor || maxBody() >= bodyFloor) {
			applyShrink(max(maxBody(), bodyFloor))
		}
		if needsBodyFit() {
			body, bodyH, bodyKept = "", 0, false
			if ordinaryHelp {
				tail = m.collapsedRegionHelp(deferred, m.height-topLines) + "\n"
				tailLines = strings.Count(tail, "\n")
			}
		}
	}

	// Adaptive tail: the job pane gets whatever rows the rest doesn't use.
	// avail is a budget in newlines: jobView's output must add at most avail
	// of them, or the view exceeds the terminal and the renderer cuts the top.
	fixedLines := topLines
	if body != "" {
		fixedLines += bodyH + bodyExtra
	}
	avail := m.height - fixedLines - tailLines - 1
	job := m.jobView(avail)
	if m.networkMap && m.cur.name == lanDiscoveryName {
		job = ""
	}
	var b strings.Builder
	b.Grow(len(answer) + len(gap) + len(header) + len(path) + len(inline) + len(body) + len(job) + len(tail) + 4)
	b.WriteString(answer)
	b.WriteString(gap)
	b.WriteString(header)
	b.WriteString(path)
	b.WriteString(inline)
	if body != "" {
		if m.networkMap {
			// The panel border already separates the map from its context. It
			// does not need the two blank rows the unboxed Checks body uses.
			b.WriteString(body)
			b.WriteByte('\n')
		} else {
			// Blank rows above and below: with no border around the sections,
			// the space is what holds the block off the context strip over it
			// and off the job pane under it.
			b.WriteByte('\n')
			b.WriteString(body)
			b.WriteString("\n\n")
		}
	}
	b.WriteString(job)
	b.WriteString(tail)
	return m.clipLayout(b.String(), tail), bodyKept
}

// clipLayout cuts a layout that ends in tail to the window.
func (m *model) clipLayout(out, tail string) string {
	if m.height <= 0 {
		return out
	}
	// Last resort: a terminal too short for the banner, the header and the
	// help bar together. The top stays, which is where the verdict and the
	// guidance under it live. What was just opened, or what the last key
	// answered, takes the rows it needs under them, because a prompt or a
	// question nobody can see still owns the keyboard. Only the ordinary
	// help bar goes.
	answer := ""
	switch {
	case m.actionsOpen:
	case len(m.pendingKeys) > 0:
		answer = m.chordHint(truncateText("press the next key", max(m.width, 1), "…"))
	case m.notice != "":
		answer = m.noticeView()
	}
	opened := m.entering || m.confirmTool != nil || m.theming || m.verifying || m.actionsOpen || m.networkMap
	if strings.Count(out, "\n") >= m.height && m.height > 1 && (opened || answer != "") {
		foot := clipLines(strings.TrimSuffix(tail, "\n"), m.height-1)
		if !opened {
			foot = clipLines(answer, max(m.height/4, 1))
		}
		out = clipLines(strings.TrimSuffix(out, tail), m.height-lipgloss.Height(foot)) + "\n" + foot
	}
	out = clipLines(out, m.height)
	if m.height == 1 && answer != "" {
		out = clipLines(answer, 1) // for as long as it stands
	}
	return out
}

// bodyMinRows is the shortest useful results block: the Checks heading with
// its rule, and one probe row. Below that the block is dropped rather than
// rendered as a heading with nothing under it.
const bodyMinRows = 3

// summaryOnScreen is the one predicate for the inline retest summary and for the
// answer elaboration that yields to it. The retest's own run must be on screen,
// the run must be finished, and the Network Map must not be open. On the map the
// summary is never drawn, so the elaboration stays.
func (m *model) summaryOnScreen() bool {
	return m.retestInlineShown() && m.allDone() && !m.networkMap
}

// retestInlineMaxRows caps the inline summary of a completed manual retest, so a
// long list of moved checks cannot take the screen. The full list is in the
// Actions menu.
const retestInlineMaxRows = 6

// A constrained map needs its two border rows, title, freshness line and the
// selected host or service. Below this it yields whole rather than leaving an
// open border or an invisible cursor.
const mapMinRows = 5

// consequenceLabel marks a failed row the diagnosis has already explained as
// downstream of the failure it blames. It is spelled out rather than left to
// the dimmed glyph, because colour alone is not a distinction every reader or
// every terminal can see.
const consequenceLabel = "consequence"

// changedLabel marks a row whose status is not what it was in the previous
// completed watch pass, so a pass that differs reads as an event rather than
// as the same table drawn again. It is a word for the same reason the
// consequence label is: colour alone is not a distinction every reader or
// every terminal can see. A recovery earns it exactly as a new failure does.
const changedLabel = "changed"

// detailsMinWidth is the narrowest the Details section is allowed to be beside
// the Checks section. Below it the evidence lines wrap into unreadable stubs.
// It is columns of text: the sections are not boxed, so nothing is spent on a
// frame or on padding inside one.
const detailsMinWidth = 36

// checksWidth is the Checks section's usual width beside Details, wide enough
// for the longest probe name a targeted run draws plus its marker, glyph and
// watch sparkline. A row that comes to more than that, whether from a long
// target name, a grown sparkline or a label, claims the columns it needs, up
// to what Details is guaranteed.
const checksWidth = 36

// bodyGutter is the blank columns between the two sections in the side-by-side
// layout. Two is enough to read them apart without a rule between them, and it
// is all the body spends on separating them.
const bodyGutter = 2

// sectionRuleMaxWidth keeps a section boundary visible without turning the
// supporting-evidence headings into a terminal-wide visual band.
const sectionRuleMaxWidth = 12

// The orientation headings. Every region the cursor can be in opens with one
// of these, and a region nested inside another names the one it is nested in,
// so "where am I" is answered by the screen rather than by remembering which
// key was pressed to get here. They are words rather than colours or glyphs:
// a monochrome terminal has to carry the same answer.
const (
	mapTitle     = "Network map"
	viewerTitle  = "Full output"
	detailsTitle = "Check details"
	jobPaneTitle = "Tool output"
)

// ruleTitle names the block under it on the rule that already separated it,
// so the heading costs no row of its own. The job pane is the one region that
// is drawn without a panel border to hang a title on, and it is the region
// most easily mistaken for the full-output viewer, which opens with the same
// command row.
func (m *model) ruleTitle(name string) string {
	label := m.st.renderPanelTitle(name)
	gap := m.width - textWidth(label) - 1
	if m.width <= 0 || gap < 1 {
		return label
	}
	return label + " " + m.st.renderFaint(repeatRule(gap))
}

// labelRight sets label against the right edge of a row in a section width
// columns wide, the way the network map pairs its title with the shared
// domain. A row too long to share its line keeps the label on a second one,
// still at the right edge, rather than dropping it or cutting the probe name.
// The pair stays one row as far as the section is concerned, so it scrolls as
// one and the block's budget prices both of its display rows.
func labelRight(row, label string, width int) string {
	labelW := textWidth(label)
	if gap := width - textWidth(row) - labelW; gap > 0 {
		return row + padSpaces(gap) + label
	}
	if width > 0 {
		if w, lines, _, unclosedSGR, ok := fastTextMetrics(label); ok && lines == 1 && !unclosedSGR && w <= width {
			return row + "\n" + padSpaces(width-w) + label
		}
	}
	return row + "\n" + lipgloss.NewStyle().Width(width).Align(lipgloss.Right).Render(label)
}

// targetHP is the target endpoint as host:port; JoinHostPort brackets IPv6
// literals so the rendered endpoint reads back as the same target.
func (m *model) targetHP() string {
	return net.JoinHostPort(m.target.ScopedHost(), strconv.Itoa(m.target.Port))
}

// headerView is the context strip under the banner. The complete target,
// current session/event and active-pass groups always remain. Recovered state,
// incident count and network identity follow in that priority order only while
// the strip stays within three rows. Groups wrap only at their boundaries.
func (m *model) headerView() string {
	var groups, optional []string
	if m.target != nil {
		groups = append(groups, m.targetHP())
	}
	if m.watch {
		latest, hasLatest := m.incidents.Latest()
		session, record, incidentOptional := watchHeaderChips(m.watchPauseState(), m.watchInterval(), latest, hasLatest, len(m.incidents.Incidents()))
		optional = append(optional, incidentOptional...)
		groups = append(groups, strings.Join(session, "  ·  "))
		if len(record) > 0 {
			groups = append(groups, strings.Join(record, "  ·  "))
		}
	}
	// Progress is about the pass in flight, so it goes away with the pass: a
	// finished run says so with its verdict, and "12/12 complete" under it
	// would be the same fact a second time. No count claims a probe that is
	// only waiting on a dependency, and "running" is left off entirely while
	// nothing is dispatched rather than rounded up to look busy.
	if m.chainRan() && !m.allDone() {
		done, running := m.runProgress()
		progress := []string{fmt.Sprintf("%d/%d complete", done, len(m.probes))}
		if running > 0 {
			progress = append(progress, fmt.Sprintf("%d running", running))
		}
		groups = append(groups, strings.Join(progress, "  ·  "))
	}
	if n := m.networkLine(); n != "" {
		optional = append(optional, n)
	}
	notice := m.updateLatest != "" && !m.noNotice
	if len(groups) == 0 && len(optional) == 0 && !notice {
		return ""
	}
	if m.width <= 0 {
		if notice {
			optional = append(optional, m.updateLabel())
		}
		return m.st.renderFaint(strings.Join(append(groups, optional...), "  │  "))
	}
	sep := m.st.renderFaint("  │  ")
	styled := make([]string, len(groups), len(groups)+len(optional))
	for i, part := range groups {
		styled[i] = m.st.renderFaint(part)
	}
	out := joinChips(m.width, sep, styled)
	kept := len(styled)
	for _, part := range optional {
		styled = append(styled, m.st.renderFaint(part))
		candidate := joinChips(m.width, sep, styled)
		if lipgloss.Height(candidate) > 3 {
			break
		}
		out, kept = candidate, len(styled)
	}
	if !notice {
		return out
	}
	// The update notice takes the wording that adds no row, where one does.
	rows := 1
	if out != "" {
		rows = lipgloss.Height(out)
	}
	with := joinChips(m.width, sep, append(styled[:kept:kept], m.updateLabel()))
	if lipgloss.Height(with) > rows {
		with = joinChips(m.width, sep, append(styled[:kept:kept], m.updateTag()))
	}
	if lipgloss.Height(with) > 3 {
		return out
	}
	return with
}

// bodyView renders the Checks section and, beside it, the Details section when
// there is anything to put in one. They stack vertically when the terminal is
// too narrow for two columns. rows caps the block's display height; 0 means no
// cap. A capped block scrolls its probe list rather than being clipped from the
// bottom, because a clipped section ends on a row that does not say it was cut.
//
// Neither section is padded out to the other's height: each is as tall as its
// own content, and the block is as tall as the taller of the two.
func (m *model) bodyView(deferred bool, rows int) string {
	shown, hidden := m.compactRows()
	var plan bodyLayout
	return plan.render(m, deferred, rows, shown, hidden)
}

// bodyLayout memoizes budget-independent body computations across the one or
// more render attempts a single layout() call makes (for example tryFull
// followed by applyShrink). It lives strictly on layout's stack so there is no
// cross-frame cache state to invalidate.
type bodyLayout struct {
	initDone        bool
	deferred        bool
	shown           []int
	sel             int
	collateral      map[diagnostic.ProbeID]bool
	changed         string
	consequence     string
	bothLabels      string
	selMarker       string
	collateralGlyph string
	hasCollapsed    bool
	collapsedRow    string
	totalItems      int

	stacked      bool
	leftW        int
	rightW       int
	head         string
	items        []string
	itemsDone    []bool
	rightRows    []string
	rightLines   []string
	rightRowEnds []int
	rightWrapped int
}

func (p *bodyLayout) init(m *model, deferred bool, shown []int, hidden hiddenRows) {
	if p.initDone {
		return
	}
	p.initDone = true
	p.deferred = deferred
	p.shown = shown
	p.sel = max(slices.Index(shown, m.selected), 0)
	p.collateral = m.currentAnalysis().collateral
	p.changed = m.st.renderFaint(changedLabel)
	p.consequence = m.st.renderFaint(consequenceLabel)
	p.bothLabels = p.changed + "  " + p.consequence
	p.selMarker = m.st.renderSel("› ")
	p.collateralGlyph = m.st.renderFaint(probeGlyph(diagnostic.StatusFail))
	p.hasCollapsed = hidden != hiddenRows{}
	if p.hasCollapsed {
		p.collapsedRow = m.renderCollapsedChecksRow(hidden)
	}
	p.totalItems = len(shown)
	if p.hasCollapsed {
		p.totalItems++
	}

	if m.width < 80 {
		p.stacked = true
		w := m.width
		if w <= 0 {
			w = 24
		}
		p.leftW = w
		p.rightW = w
		p.head = sectionHeadRow(&m.st, m.st.renderPanelTitle("Checks"), w)
		p.rightRows = sectionHeadInPlace(&m.st, m.detailRows(deferred, w), w)
		return
	}

	// want is the width the widest Checks row would need to stay on one line,
	// measured from the row as it will be drawn: marker, glyph, probe name and
	// watch sparkline are all in it already, and a label is a gap and a word
	// more. Measuring the whole row is the point. A width taken from the label
	// alone leaves every unlabelled row to wrap against the section's usual
	// width while the Details section beside it still has columns to spare.
	leftW := checksWidth
	maxLeftW := max(m.width-detailsMinWidth-bodyGutter, checksWidth)
	want := 0
	spinnerW := -1
	for _, i := range shown {
		probe := m.probes[i]
		var w int
		if deferred {
			w = 4 + textWidth(probe.Name)
		} else {
			gw := 1
			if !p.collateral[probe.ID] {
				if _, ok := m.results[probe.ID]; !ok && m.started[probe.ID] {
					if spinnerW < 0 {
						spinnerW = textWidth(m.spinner.View())
					}
					gw = spinnerW
				}
			}
			w = 2 + gw + 1 + textWidth(probe.Name)
			if m.watch {
				if n := len(m.runHistory[probe.ID]); n > 0 {
					w += 2 + min(n, 8)
				}
			}
			lblW := 0
			if m.changedRow(probe.ID) {
				lblW = len(changedLabel)
			}
			if p.collateral[probe.ID] {
				if lblW > 0 {
					lblW += 2 + len(consequenceLabel)
				} else {
					lblW = len(consequenceLabel)
				}
			}
			if lblW > 0 {
				w += 1 + lblW
			}
		}
		if w > want {
			want = w
			if want >= maxLeftW {
				want = maxLeftW
				break
			}
		}
	}
	if want < maxLeftW && p.hasCollapsed {
		want = max(want, textWidth(p.collapsedRow))
	}
	if want > leftW {
		// A long target name, a watch sparkline or a label pushes the widest
		// row past the section's usual width, and a row that wraps costs the
		// block a display row its budget never saw coming. Take the columns
		// those rows ask for, but never out of the width the Details section
		// is guaranteed beside them: a terminal with nothing to spare takes
		// the wrap instead.
		leftW = min(want, maxLeftW)
	}
	p.leftW = leftW
	p.rightW = max(m.width-leftW-bodyGutter, detailsMinWidth)
	p.head = sectionHeadRow(&m.st, m.st.renderPanelTitle("Checks"), p.leftW)
	p.rightRows = sectionHeadInPlace(&m.st, m.detailRows(deferred, p.rightW), p.rightW)
}

func (p *bodyLayout) fitRightLines(rows int) []string {
	if len(p.rightRows) == 0 {
		return nil
	}
	if p.rightRowEnds == nil {
		p.rightLines = make([]string, 0, len(p.rightRows)+4)
		p.rightRowEnds = make([]int, len(p.rightRows))
	}
	// Wrap lazily only as many rightRows as needed to reach rows (or all rows
	// when rows <= 0), avoiding work on detail rows truncated on short screens.
	for p.rightWrapped < len(p.rightRows) && (rows <= 0 || len(p.rightLines) < rows) {
		i := p.rightWrapped
		p.rightLines = appendColumnRow(p.rightLines, p.rightW, p.rightRows[i])
		p.rightRowEnds[i] = len(p.rightLines)
		p.rightWrapped++
	}
	if rows <= 0 {
		return p.rightLines
	}
	kept := p.rightWrapped
	for i := range p.rightWrapped {
		if p.rightRowEnds[i] > rows {
			kept = i
			break
		}
	}
	if kept < 2 || len(sectionBody(p.rightRows[:kept])) == 0 {
		return nil
	}
	return p.rightLines[:p.rightRowEnds[kept-1]]
}

func (p *bodyLayout) itemAt(m *model, j int) string {
	if p.itemsDone == nil {
		p.items = make([]string, p.totalItems)
		p.itemsDone = make([]bool, p.totalItems)
	}
	if p.itemsDone[j] {
		return p.items[j]
	}
	// hangIndent is the marker and glyph a probe row opens with, so a
	// continuation indented by it lands under the probe name.
	const hangIndent = 4
	w := p.leftW
	hang := func(row string) string {
		if w <= hangIndent*2 || textWidth(row) <= w {
			return row
		}
		indent := padSpaces(hangIndent)
		return strings.ReplaceAll(wrapText(row, w-hangIndent), "\n", "\n"+indent)
	}
	var row string
	if j == len(p.shown) {
		row = hang(p.collapsedRow)
	} else {
		i := p.shown[j]
		probe := m.probes[i]
		if p.deferred {
			row = hang(m.st.renderFaint("  · " + probe.Name))
		} else {
			marker, name := "  ", probe.Name
			if i == m.selected {
				marker, name = p.selMarker, m.st.renderSel(name)
			}
			// A collateral failure keeps its glyph and its Fail status; only the
			// red comes off it, so the row still carrying red is the one the
			// reader has something to do about.
			glyph := m.glyph(probe.ID)
			if p.collateral[probe.ID] {
				glyph = p.collateralGlyph
			}
			var hist []diagnostic.Status
			if m.watch {
				hist = m.runHistory[probe.ID]
				if len(hist) > 8 {
					hist = hist[len(hist)-8:]
				}
			}
			var rb strings.Builder
			need := len(marker) + len(glyph) + 1 + len(name)
			if len(hist) > 0 {
				need += 2
				for _, st := range hist {
					need += len(m.st.renderStatusGlyph(st))
				}
			}
			rb.Grow(need)
			rb.WriteString(marker)
			rb.WriteString(glyph)
			rb.WriteByte(' ')
			rb.WriteString(name)
			if len(hist) > 0 {
				rb.WriteString("  ")
				for _, st := range hist {
					rb.WriteString(m.st.renderStatusGlyph(st))
				}
			}
			row = hang(rb.String())
			isChanged := m.changedRow(probe.ID)
			isCollateral := p.collateral[probe.ID]
			switch {
			case isChanged && isCollateral:
				row = labelRight(row, p.bothLabels, w)
			case isChanged:
				row = labelRight(row, p.changed, w)
			case isCollateral:
				row = labelRight(row, p.consequence, w)
			}
		}
	}
	p.items[j] = row
	p.itemsDone[j] = true
	return row
}

func (p *bodyLayout) checksRowsAt(m *model, budget int) []string {
	if budget > 0 {
		return windowItems(&m.st, p.head, p.totalItems, p.sel, budget, p.leftW, func(j int) string {
			return p.itemAt(m, j)
		})
	}
	out := make([]string, 0, p.totalItems+1)
	out = append(out, p.head)
	for j := range p.totalItems {
		out = append(out, p.itemAt(m, j))
	}
	return out
}

// readable reports whether a body of that many rows still has every check, and
// beside the list the first of its text. Stacked, both share the rows, so
// anything less than all of them costs a check.
func (p *bodyLayout) readable(m *model, rows int) bool {
	if p.stacked || rows < boxesBodyMin {
		return false
	}
	return lipgloss.Height(strings.Join(p.checksRowsAt(m, 0), "\n")) <= rows &&
		(len(p.rightRows) == 0 || p.fitRightLines(rows) != nil)
}

func (p *bodyLayout) render(m *model, deferred bool, rows int, shown []int, hidden hiddenRows) string {
	p.init(m, deferred, shown, hidden)
	if p.stacked {
		w := p.leftW
		stack := func(left []string, rightLines []string) string {
			leftStr := strings.Join(columnLines(w, left), "\n")
			if len(rightLines) == 0 {
				return leftStr
			}
			// A blank row between them: stacked, the gap is what says where
			// one section ends and the next begins.
			return leftStr + "\n\n" + strings.Join(rightLines, "\n")
		}
		if rows <= 0 {
			return stack(p.checksRowsAt(m, 0), p.fitRightLines(0))
		}
		// Stacked, the gap row is the only chrome to pay for. Details keeps at
		// most half of what is left, so a long attempt list cannot squeeze the
		// checks out, and it gives its section up entirely when the two of them
		// still do not fit. Whether they fit is measured rather than predicted:
		// a probe row that wraps costs a display row no row count can see
		// coming.
		inner := rows - 1
		if right := p.fitRightLines(max(inner/2, 1)); len(right) > 0 {
			both := stack(p.checksRowsAt(m, inner-len(right)), right)
			if lipgloss.Height(both) <= rows {
				return both
			}
		}
		// Checks on its own, so there is no gap row to pay for.
		return fitBlock(stack(p.checksRowsAt(m, rows), nil), rows)
	}

	leftRows := p.checksRowsAt(m, rows)
	left := columnLines(p.leftW, leftRows)
	right := p.fitRightLines(rows)
	if len(right) == 0 {
		return fitBlock(strings.Join(left, "\n"), rows)
	}
	return fitBlock(joinColumns(left, p.leftW, padSpaces(bodyGutter), right, p.rightW), rows)
}

func appendColumnRow(out []string, width int, r string) []string {
	if maxW, lines, _, unclosedSGR, ok := fastTextMetrics(r); ok && !unclosedSGR && maxW <= width {
		if lines == 1 {
			return append(out, r+padSpaces(width-maxW))
		}
		for part := range strings.SplitSeq(r, "\n") {
			out = append(out, part+padSpaces(width-textWidth(part)))
		}
		return out
	}
	if fast, ok := appendWrappedColumnFast(out, r, width); ok {
		return fast
	}
	// cellbuf.Wrap can leave a trailing space on the line that breaks at a
	// hyphen, and lipgloss then pads the whole block out to that over-wide
	// line, so a "Run: ifconfig -a" row would spill a column past the
	// section at any width. Trim and cap that edge, then pad to the requested
	// width so layout geometry does not depend on visible section chrome.
	wrapped := lipgloss.NewStyle().Width(width).Render(r)
	for l := range strings.SplitSeq(wrapped, "\n") {
		l = strings.TrimRight(l, " ")
		w := textWidth(l)
		if w > width {
			l = ansi.Cut(l, 0, width)
			w = textWidth(l)
		}
		out = append(out, l+padSpaces(width-w))
	}
	return out
}

// columnLines lays a section out in its own width, wrapping rows that exceed
// width and padding every display line to exactly width columns.
func columnLines(width int, rows []string) []string {
	if width <= 0 {
		return rows
	}
	out := make([]string, 0, len(rows)+2)
	for _, r := range rows {
		out = appendColumnRow(out, width, r)
	}
	return out
}

// joinColumns joins two already width-padded line slices side by side with a
// top-aligned gutter, matching lipgloss.JoinHorizontal(lipgloss.Top, ...).
func joinColumns(left []string, leftW int, gutter string, right []string, rightW int) string {
	n := max(len(left), len(right))
	if n == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(n * (leftW + len(gutter) + rightW + 16))
	leftBlank := padSpaces(leftW)
	rightBlank := padSpaces(rightW)
	for i := range n {
		if i > 0 {
			b.WriteByte('\n')
		}
		if i < len(left) {
			b.WriteString(left[i])
		} else {
			b.WriteString(leftBlank)
		}
		b.WriteString(gutter)
		if i < len(right) {
			b.WriteString(right[i])
		} else {
			b.WriteString(rightBlank)
		}
	}
	return b.String()
}

func sectionHeadRow(st *styles, title string, width int) string {
	if width <= 0 {
		return title
	}
	return truncateText(title, width, "…") + "\n" + st.renderFaint(repeatRule(min(width, sectionRuleMaxWidth)))
}

// sectionHead pins a section's title over a short rule. The rule is a
// character rather than a colour, so the boundary survives NO_COLOR and a
// monochrome terminal without competing with the answer above it.
//
// Title and rule are one entry in the row list: the windowing keeps the pair
// whole, and the block's budget prices both of its display rows. The title is
// cut to the column rather than wrapped inside it, so that pair is always
// exactly two rows and the two sections' rules stay on one line.
func sectionHead(st styles, rows []string, width int) []string {
	if len(rows) == 0 || width <= 0 {
		return rows
	}
	out := slices.Clone(rows)
	out[0] = sectionHeadRow(&st, out[0], width)
	return out
}

func sectionHeadInPlace(st *styles, rows []string, width int) []string {
	if len(rows) == 0 || width <= 0 {
		return rows
	}
	rows[0] = sectionHeadRow(st, rows[0], width)
	return rows
}

// whyRows are the reasons for the result while they stand in for the details
// of the check it names, or nil.
func (m *model) whyRows() []string {
	if !m.explaining || m.selected < 0 || m.selected != m.answerRow() {
		return nil
	}
	if why := m.whyLines(); len(why) > 1 {
		return why[1:]
	}
	return nil
}

// detailRows is the Details section: its title row followed by the evidence for
// the cursor row, or nil when there is no evidence to show. A heading with
// nothing under it is left out rather than drawn empty, and it comes back the
// moment the cursor row has something to say.
func (m *model) detailRows(deferred bool, width int) []string {
	if deferred {
		hint := "Run checks to see details."
		if m.keys.label(ctxList, actRestart) == "" {
			hint = "Nothing was checked yet." // no key starts them
		}
		return []string{m.st.renderPanelTitle("Details"), m.st.renderFaint(hint)}
	}
	// No row to describe: --check and --skip can between them select nothing
	// at all, and a run with no checks has no evidence to lay out.
	if m.selected < 0 || m.selected >= len(m.probes) {
		return nil
	}
	probe := m.probes[m.selected]
	if why := m.whyRows(); why != nil {
		return sectionBody(append([]string{m.st.renderPanelTitle("Why: " + probe.Name)}, why...))
	}
	rows := make([]string, 0, 12)
	rows = append(rows, m.st.renderPanelTitle("Details: "+probe.Name))
	appendRow := func(s string) {
		if !strings.Contains(s, "\n") {
			rows = append(rows, s)
			return
		}
		for part := range strings.SplitSeq(s, "\n") {
			rows = append(rows, part)
		}
	}
	// The full screen has the room to say which part is which, where there is
	// more than one.
	parts := false
	heading := func(title string) {
		if m.detailsViewing {
			rows, parts = append(rows, "", m.st.renderPanelTitle(title)), true
		}
	}
	if r, ok := m.results[probe.ID]; ok {
		// Outcome first, always: the status word and the finding it belongs to
		// are what the reader came for, and everything under them is read in
		// their light. It is unconditional so that the inline section and the
		// full-screen viewer open on the same sentence, and so that a warning
		// with a long elaboration under it cannot be mistaken for a failure.
		// The answer block above quotes this finding too on the one row the
		// diagnosis focuses, clipped to a single line; that is a pointer into
		// this section rather than a second copy of it, and the remedy it
		// carries is still never repeated here.
		appendRow(m.outcomeLine(probe.ID, r))
		// Then what the row cannot say about itself: a failure the diagnosis
		// has already accounted for under another row is not a second problem,
		// and a row that prints only its own error reads like one. The causal
		// call is Collateral's, the same one the Checks marker is drawn from.
		if line := m.consequenceLine(probe.ID, r.Status); line != "" {
			appendRow(line)
		}
		// A working http:// proxy row keeps its earned status, so its advice
		// would otherwise never be shown: the cleartext observation is the one
		// non-failing result that carries a line worth reading.
		// The answered row keeps its hint here whenever the answer block gave
		// the diagnosis's action instead of it, which is the one thing the
		// quote above did leave out.
		//
		// On that row the hint, the remediation and the measurements belong to the
		// technical account. While it is closed the plain next step is the advice
		// on screen, and Check details has the rest.
		answered := m.selected == m.answerRow()
		rem, advised := m.remediation()
		quiet := answered && !m.detailsViewing && m.account() == accountClosed
		if quiet { // an answer without a first step, such as a sign-in page, closes nothing
			plain, _, _ := m.verdictWords(m.watchPauseState())
			quiet = plain.TryFirst != ""
		}
		advised = advised && answered && !quiet
		fix := !quiet && (!answered || advised) && (r.Status == diagnostic.StatusFail || r.Status == diagnostic.StatusWarn || r.ConnectCleartext) && r.Fix != ""
		if fix || advised {
			heading("What to do")
		}
		if fix {
			appendRow(m.st.renderSkip("Fix: ") + r.Fix)
		}
		// The remediation belongs to the diagnosis rather than to any one row,
		// so it is shown on the row the diagnosis focuses and nowhere else:
		// repeated under every cursor position it would read as advice about
		// whatever row the reader happened to land on. It goes here, above the
		// per-attempt evidence, because a run with sixteen connection attempts
		// must not push the one actionable block off the section.
		if advised {
			if rem.Why != "" && !m.detailsViewing {
				appendRow(m.st.renderFaint(rem.Why))
			}
			for _, step := range rem.Steps {
				appendRow("· " + step)
			}
			if rem.Expect != "" {
				appendRow(m.st.renderFaint("Expect: " + rem.Expect))
			}
		}
		if m.detailsViewing && probe.ID == diagnostic.ProbeDNS {
			if _, ok := m.shortDNSContent(); ok {
				if rem, advised := m.remediation(); advised {
					if command := rem.CommandLine(); command != "" {
						appendRow("Read-only inspection:")
						appendRow(command)
					}
				}
			}
		}
		if advised && rem.Why != "" && m.detailsViewing {
			heading("Why")
			appendRow(rem.Why)
		}
		// The mechanics last, under a word that says what they are. Nothing is
		// dropped: measurements a probe reported the same outcome for are said
		// once with a count and the list of everything that had it, which is a
		// rearrangement of the record rather than a cut of it. They are grouped
		// and labelled so that the interpretation above them is the part a
		// reader meets first, and so that a row with sixteen connection
		// attempts still reads as one block of measurements rather than as the
		// section itself. They wait in Check details too while the account is
		// closed, and so do those of a check that found nothing wrong, unless an
		// earlier Watch pass measured it, which its result line does not say.
		_, reused := r.ReusedFrom()
		fine := r.Status == diagnostic.StatusPass && !reused && !m.detailsViewing && !m.expanded && m.keys.bound(ctxList, actCheckDetails) && m.allDone()
		if !quiet && !fine {
			for _, line := range observedLines(r, width) {
				if line == observedTitle && parts {
					heading(observedTitle)
					continue
				}
				appendRow(m.st.renderFaint(line))
			}
		}
	} else if m.started[probe.ID] {
		appendRow(m.spinner.View() + m.st.renderFaint(" checking…"))
	} else {
		appendRow(m.st.renderFaint("Waiting to run."))
	}
	if history := m.historyLine(probe.ID); history != "" {
		appendRow(history)
	}
	for len(rows) > 1 && rows[len(rows)-1] == "" {
		rows = rows[:len(rows)-1]
	}
	return sectionBody(rows)
}

// observedTitle labels the measurements a check collected, which is the last
// of the three things a selected row says: what happened, what it means, and
// then what was measured. It is a word rather than a rule or a colour, because
// the order has to survive a monochrome terminal and a 36-column section.
const observedTitle = "Observed"

// outcomeLine is a result's status word and the finding it belongs to. The
// status word stands alone when a probe recorded no prose, which is what a
// replayed or synthetic result can look like; "PASS:" with nothing after the
// colon is a line that promises a sentence it does not have.
func (m *model) outcomeLine(id diagnostic.ProbeID, r diagnostic.ProbeResult) string {
	st := m.shownStatus(id)
	line := m.st.renderStatus(st, st.String())
	if r.Detail == "" {
		return line
	}
	return line + ": " + r.Detail
}

// consequenceLine names the failure a downstream row is already explained by,
// and "" for every other row. It is the same causal call the Checks section's
// "consequence" marker is drawn from, said in a sentence: the marker is over
// in the other section and the full-screen viewer has no marker at all, so a
// selected row that carries only its own error would read as an independent
// problem in both places.
//
// It states the relation and stops. Which check to fix, and how, belong to the
// answer block, and repeating either here would be a second diagnosis.
func (m *model) consequenceLine(id diagnostic.ProbeID, status diagnostic.Status) string {
	// Only a failure is ever downstream of another one.
	if status != diagnostic.StatusFail {
		return ""
	}
	if !m.currentAnalysis().collateral[id] {
		return ""
	}
	blamed := m.diagnosis().Blamed
	if blamed == "" {
		return m.st.renderFaint("Consequence of another failing check, not a separate problem.")
	}
	return m.st.renderFaint("Consequence of " + m.probeLabel(blamed) + " failing, not a separate problem.")
}

// observedLines is everything a probe measured, as the Observed block: the
// label, then the measurements under it. Empty when the probe recorded no
// measurements at all, so no labelled block is drawn over nothing.
//
// Measurements that a probe reported the same outcome for are said once, with
// a count and the list of everything that had it, rather than once per line: a
// row that tried sixteen addresses and was refused by fifteen of them is one
// fact about fifteen addresses, and fifteen copies of one sentence bury the
// sixteenth line that is not a copy. Nothing is dropped to do it. Every
// address, every destination and every timing is still in the block, so the
// grouping is a rearrangement of the record rather than a summary standing in
// for one, and the full-screen viewer needs nothing extra to be complete.
func observedLines(r diagnostic.ProbeResult, width int) []string {
	var out []string
	sampled, reused := r.ReusedFrom()
	if reused {
		out = append(out, "  reused, measured "+sampled.UTC().Format("15:04:05")+" UTC")
	}
	if r.Portal != nil && r.Portal.RedirectURL != "" {
		out = append(out, "  portal "+r.Portal.RedirectURL)
	}
	if r.Source != nil {
		out = append(out, "  src "+r.Source.String()+" "+r.Iface)
	}
	out = append(out, observedRunLines(routeRuns(r.Routes), "destinations", width)...)
	out = append(out, observedRunLines(attemptRuns(r.Attempts, !reused), "addresses", width)...)
	if len(out) == 0 {
		return nil
	}
	return append([]string{observedTitle}, out...)
}

// observedRun is a run of consecutive measurements a probe reported the same
// outcome for. Members are in the order they were measured, and only
// neighbours are ever grouped, so the block never reorders the sequence: the
// address families are contiguous in a recorded run, and a family that stopped
// working part-way through stays two runs rather than becoming one.
type observedRun struct {
	outcome string   // what the probe reported, for every member of this run
	solo    string   // the whole line, for a run that has just one member
	members []string // one short entry per measurement, in measured order
}

// appendRun adds one measurement, extending the open run when it reported the
// same outcome and starting a new one when it did not.
func appendRun(runs []observedRun, outcome, solo, member string) []observedRun {
	if n := len(runs); n > 0 && runs[n-1].outcome == outcome {
		runs[n-1].members = append(runs[n-1].members, member)
		return runs
	}
	return append(runs, observedRun{outcome: outcome, solo: solo, members: []string{member}})
}

// routeRuns are the operating system's route decisions, grouped by the path
// they selected. Destinations that leave by the same interface and next hop
// are one answer about several addresses; a destination the platform could not
// answer for is left out entirely rather than drawn as a row of empty fields.
func routeRuns(routes []diagnostic.RouteDecision) []observedRun {
	var runs []observedRun
	for _, route := range routes {
		summary := route.Summary()
		if summary == "" {
			continue
		}
		destination := route.Destination.String()
		runs = appendRun(runs, summary, "route "+destination+": "+summary, destination)
	}
	return runs
}

// attemptRuns are the connection attempts, grouped by what came back. timed says
// whether the attempts were measured by the pass on screen. A reused row's
// attempts carry no time, so they are listed by address alone rather than as 0ms.
func attemptRuns(attempts []diagnostic.Attempt, timed bool) []observedRun {
	if len(attempts) == 0 {
		return nil
	}
	runs := make([]observedRun, 0, 2)
	var buf [64]byte
	for _, a := range attempts {
		ip := a.IP.String()
		outcome := attemptOutcomeWithIP(a, ip)
		member := ip
		if timed {
			b := append(buf[:0], ip...)
			b = append(b, ' ')
			b = strconv.AppendInt(b, diagnostic.Ms(a.Dur), 10)
			b = append(b, 'm', 's')
			member = string(b)
		}
		if n := len(runs); n > 0 && runs[n-1].outcome == outcome {
			runs[n-1].members = append(runs[n-1].members, member)
			continue
		}
		runs = append(runs, observedRun{outcome: outcome, solo: member + " " + outcome, members: []string{member}})
	}
	return runs
}

func attemptOutcomeWithIP(a diagnostic.Attempt, ip string) string {
	if a.Err == nil {
		return "ok"
	}
	text := a.Err.Error()
	cut := strings.Index(text, ": ")
	if cut < 0 || !strings.Contains(text[:cut], ip) {
		return text
	}
	if rest := text[cut+2:]; strings.TrimSpace(rest) != "" {
		return rest
	}
	return text
}

// attemptOutcome is what one connection attempt reported, with the leading
// part of the error that only restates this attempt's own address taken back
// off. Go spells a dial failure as "dial tcp6 [addr]:port: reason", so the
// address is already the first thing on the line: left in, it pushes the
// reason off the end of a narrow column, and it makes two addresses that
// failed for the same reason read as two unrelated failures.
//
// Only that one shape is recognised, and it is recognised from the attempt's
// own address rather than by matching a pattern: the cut is the text's first
// ": ", taken only when this attempt's address is in front of it, so an error
// that names the address somewhere later in a sentence keeps all of its text.
// An address family that writes ":" without a following space, which is every
// IPv6 literal, cannot move that cut.
func attemptOutcome(a diagnostic.Attempt) string {
	return attemptOutcomeWithIP(a, a.IP.String())
}

// observedRunLines draws the runs: a lone measurement as the single line it
// has always been, and a repeated outcome as that outcome said once with a
// count, over the list of every measurement that had it. noun names what is
// being counted, because a count with no noun reads as a line number.
func observedRunLines(runs []observedRun, noun string, width int) []string {
	total := 0
	for _, run := range runs {
		total += len(run.members)
	}
	var out []string
	for _, run := range runs {
		if len(run.members) == 1 {
			out = append(out, "  "+run.solo)
			continue
		}
		out = append(out, "  "+run.outcome+" ("+observedCount(len(run.members), total, noun)+")")
		out = append(out, packEntries(run.members, width, "    ")...)
	}
	return out
}

// observedCount says how much of the record one run accounts for. It is words
// and digits rather than a colour or a glyph, so it survives a monochrome
// terminal, and it names the total whenever the run is not the whole of it:
// "15 of 16" is the reading that says the sixteenth was something else.
func observedCount(n, total int, noun string) string {
	if n == total {
		return fmt.Sprintf("%d %s", n, noun)
	}
	return fmt.Sprintf("%d of %d %s", n, total, noun)
}

// observedListMinWidth floors the width the grouped member list is packed to,
// for the first render before a terminal size is known and for a column too
// narrow to hold an entry at all. Below it the list packs one entry per line,
// which is what it would have done anyway.
const observedListMinWidth = 24

// packEntries lays entries out as a comma list, breaking to a new line at
// width rather than per entry. Every entry is kept, in order.
func packEntries(entries []string, width int, indent string) []string {
	if len(entries) == 0 {
		return []string{indent}
	}
	width = max(width, observedListMinWidth)
	out := make([]string, 0, max(len(entries)/2, 1))
	var b strings.Builder
	b.Grow(width + 8)
	b.WriteString(indent)
	for i, entry := range entries {
		extra := 0
		if i < len(entries)-1 {
			extra = 1
		}
		switch {
		case b.Len() == len(indent):
			b.WriteString(entry)
		case b.Len()+1+len(entry)+extra <= width:
			b.WriteByte(' ')
			b.WriteString(entry)
		default:
			out = append(out, b.String())
			b.Reset()
			b.WriteString(indent)
			b.WriteString(entry)
		}
		if extra == 1 {
			b.WriteByte(',')
		}
	}
	return append(out, b.String())
}

func (m *model) whyLines() []string {
	d := m.diagnosis()
	if len(d.Findings) == 0 || len(d.Findings[0].Evidence) == 0 {
		return nil
	}
	finding := d.Findings[0]
	lines := []string{"Why?"}
	// Confidence leads, because it qualifies everything under it: the same
	// evidence list reads differently once the reader knows whether it settled
	// the question or merely narrowed it. It appears only here, in the view
	// somebody opened to ask why, and never on the probe table.
	if label := confidenceLine(finding.Confidence); label != "" {
		lines = append(lines, "Confidence", "  "+label)
	}
	sections := []struct {
		kind  diagnostic.EvidenceKind
		title string
	}{
		{diagnostic.EvidenceSupport, "Evidence"},
		{diagnostic.EvidenceRuledOut, "Ruled out"},
		{diagnostic.EvidenceContradiction, "Against alternatives"},
		{diagnostic.EvidenceNotEvaluated, "Not evaluated"},
	}
	for _, section := range sections {
		start := len(lines)
		for _, evidence := range finding.Evidence {
			if evidence.Kind != section.kind {
				continue
			}
			if len(lines) == start {
				lines = append(lines, section.title)
			}
			lines = append(lines, "  "+m.causalEvidenceLine(evidence))
		}
	}
	return lines
}

// confidenceLine states how strongly the evidence below supports the
// conclusion, in the word and a short sentence of what that word means here. No
// percentage and no bar: the four values are epistemic categories, and drawing
// one as a quantity would invent a precision netdoc never claimed. Empty for a
// finding that carries no assessment, which is a finding from an artifact
// written before there was one.
func confidenceLine(c diagnostic.Confidence) string {
	switch c {
	case diagnostic.ConfidenceHigh:
		return "HIGH: specific evidence, with no alternative left open"
	case diagnostic.ConfidenceMedium:
		return "MEDIUM: the best explanation, with an ambiguity unresolved"
	case diagnostic.ConfidenceLow:
		return "LOW: the failure is named, its cause barely narrowed"
	case diagnostic.ConfidenceInsufficientEvidence:
		return "INSUFFICIENT EVIDENCE: this run cannot say what caused it"
	}
	return ""
}

func (m *model) causalEvidenceLine(e diagnostic.CausalEvidence) string {
	observation := m.observationLine(e)
	switch e.Kind {
	case diagnostic.EvidenceRuledOut:
		return "✓ " + diagnosisLabel(e.Candidate) + ": " + observation
	case diagnostic.EvidenceContradiction:
		return "! " + diagnosisLabel(e.Candidate) + ": " + observation
	case diagnostic.EvidenceNotEvaluated:
		return "○ " + m.probeLabel(e.Check) + ": " + notEvaluatedLabel(e.Reason)
	default:
		return evidenceGlyph(e.Observation) + " " + observation
	}
}

func evidenceGlyph(observation diagnostic.ObservationID) string {
	switch observation {
	case diagnostic.ObservationStatusPass, diagnostic.ObservationDNSAnswers,
		diagnostic.ObservationFamilyReachable, diagnostic.ObservationAddressSucceeded,
		diagnostic.ObservationRouteDirect:
		return "✓"
	case diagnostic.ObservationStatusWarn, diagnostic.ObservationClockOffset,
		diagnostic.ObservationRouteTunneled, diagnostic.ObservationRoutePathDiffers,
		diagnostic.ObservationRouteNextHopDiffers, diagnostic.ObservationRouteTableDiffers,
		diagnostic.ObservationRouteFamilySplit, diagnostic.ObservationRouteInterfaceMTU:
		// A tunnel, a split path, another router, another routing table, and a
		// narrow link are observations about the path, not failures of the row
		// that recorded them.
		return "!"
	case diagnostic.ObservationStatusSkip, diagnostic.ObservationStatusNA:
		return "○"
	default:
		return "✗"
	}
}

// routeTunnelNamed reports whether the operating system itself called this
// row's route out of iface an encapsulating device, as opposed to the link
// merely looking like one. It is the difference between a sentence netdoc may
// state and one it may only suggest.
func routeTunnelNamed(r diagnostic.ProbeResult, iface string) bool {
	return slices.ContainsFunc(r.Routes, func(route diagnostic.RouteDecision) bool {
		return route.Iface == iface && route.Tunnel == diagnostic.TunnelKnown
	})
}

func (m *model) observationLine(e diagnostic.CausalEvidence) string {
	name := m.probeLabel(e.Check)
	r, ok := m.results[e.Check]
	switch e.Observation {
	case diagnostic.ObservationStatusPass:
		return name + " passed"
	case diagnostic.ObservationStatusWarn:
		return name + " worked with a warning"
	case diagnostic.ObservationStatusFail:
		if ok && r.Detail != "" {
			return name + ": " + r.Detail
		}
		return name + " failed"
	case diagnostic.ObservationCause:
		if ok && r.Detail != "" {
			return name + ": " + r.Detail
		}
		return name + " identified the failure"
	case diagnostic.ObservationDNSAnswers:
		if e.Value != "" {
			return name + " returned " + e.Value
		}
		return name + " returned an address"
	case diagnostic.ObservationDNSNotFound:
		return name + " returned no A/AAAA records"
	case diagnostic.ObservationCaptivePortal:
		return name + " was intercepted by a network sign-in page"
	case diagnostic.ObservationTimeout:
		return name + " timed out"
	case diagnostic.ObservationClockOffset:
		return name + " measured a material clock offset"
	case diagnostic.ObservationStatusDowngraded:
		return name + " failed before another working path reduced its severity"
	case diagnostic.ObservationFamilyReachable:
		return name + " reached " + familyDestination(e.Check) + " over " + addressFamilyLabel(e.Value)
	case diagnostic.ObservationFamilyFailed:
		return name + " could not reach " + familyDestination(e.Check) + " over " + addressFamilyLabel(e.Value)
	case diagnostic.ObservationAddressSucceeded:
		return name + " reached " + e.Value
	case diagnostic.ObservationAddressFailed:
		return name + " could not reach " + e.Value
	case diagnostic.ObservationRouteTunneled:
		// How sure this sentence may sound is the row's own tunnel state. The
		// operating system naming the device an encapsulating kind is a fact
		// to repeat; a link that merely has the shape of a tunnel is a guess,
		// and a mobile broadband modem has the same shape.
		if e.Value == "" {
			return name + " left through a tunnel"
		}
		if ok && routeTunnelNamed(r, e.Value) {
			return name + " left through the tunnel " + e.Value
		}
		return name + " left over " + e.Value + ", which has the shape of a tunnel"
	case diagnostic.ObservationRouteDirect:
		// The counterpart claim, and a weaker one than it reads: nothing
		// classified this link as encapsulating, which is not the same as
		// having established that nothing encapsulates it. A VPN that presents
		// an ordinary Ethernet device lands here.
		if e.Value != "" {
			return name + " left over " + e.Value + ", which is not reported as a tunnel"
		}
		return name + " left over a link that is not reported as a tunnel"
	case diagnostic.ObservationRouteUnreachable:
		if e.Value != "" {
			return name + " has no route to " + e.Value
		}
		return name + " has no route to its destination"
	case diagnostic.ObservationRoutePathDiffers:
		if e.Value != "" {
			return name + " takes a different path from the target traffic on " + e.Value
		}
		return name + " takes a different path from the target traffic"
	case diagnostic.ObservationRouteNextHopDiffers:
		// The same link, a different router. The value names the other path's
		// next hop, which is the whole point: the interface names agreeing is
		// what made the two look like one path.
		if e.Value != "" {
			return name + " left through a next hop other than " + e.Value
		}
		return name + " left through a different next hop"
	case diagnostic.ObservationRouteTableDiffers:
		// A routing domain, and nothing about what sent the flow there. A rule,
		// a mark, a VRF, and an application policy all look identical from a
		// route lookup, so none of them is named.
		return name + " was routed out of a routing table that general traffic did not use"
	case diagnostic.ObservationRouteFamilySplit:
		return name + " reaches IPv4 and IPv6 over materially different routes"
	case diagnostic.ObservationRouteInterfaceMTU:
		// The link's own MTU against the general path's link MTU. Neither side
		// is a measured path MTU, and this never says it is.
		if e.Value != "" {
			return name + " left over " + e.Value + ", whose link MTU is smaller than the general path's"
		}
		return name + " left over a link whose MTU is smaller than the general path's"
	case diagnostic.ObservationStatusSkip:
		return name + " was skipped"
	case diagnostic.ObservationStatusNA:
		return name + " did not apply"
	}
	return name + " supplied evidence"
}

// familyDestination is what a row's family observation is about. The egress
// row dials its own fixed reference endpoints and never the target, so its
// success in a family is not the target answering in it.
func familyDestination(check diagnostic.ProbeID) string {
	if check == diagnostic.ProbeInternet {
		return "its reference endpoints"
	}
	return "the target"
}

func addressFamilyLabel(value string) string {
	switch value {
	case "ipv4":
		return "IPv4"
	case "ipv6":
		return "IPv6"
	}
	return value
}

func (m *model) probeLabel(id diagnostic.ProbeID) string {
	for _, probe := range m.probes {
		if probe.ID == id {
			return probe.Name
		}
	}
	switch id {
	case diagnostic.ProbeInternet:
		return "Egress to the reference endpoints"
	case diagnostic.ProbeTargetTCP:
		return "Target TCP connection"
	case diagnostic.ProbeDNS:
		return "System DNS"
	case diagnostic.ProbeDNSPublic:
		return "Independent DNS"
	}
	return "Relevant check"
}

func diagnosisLabel(id diagnostic.DiagnosisID) string {
	switch id {
	case diagnostic.DiagnosisOffline:
		return "General network outage"
	case diagnostic.DiagnosisDNSFailure:
		return "General DNS failure"
	case diagnostic.DiagnosisDNSNameNotFound:
		return "Missing DNS record"
	case diagnostic.DiagnosisSystemDNSFailure:
		return "Configured resolver problem"
	case diagnostic.DiagnosisLocalDeviceUnreachable:
		return "Device unreachable"
	case diagnostic.DiagnosisTargetUnreachable:
		return "Destination unreachable"
	case diagnostic.DiagnosisLocalEgressFailure:
		return "This machine's general network path"
	case diagnostic.DiagnosisDirectEgressBlocked:
		return "Direct egress blocked"
	case diagnostic.DiagnosisIPv4TargetUnreachable:
		return "IPv4 target connectivity"
	case diagnostic.DiagnosisIPv6TargetUnreachable:
		return "IPv6 target connectivity"
	case diagnostic.DiagnosisPartialReachability:
		return "Partial endpoint reachability"
	case diagnostic.DiagnosisTLSClockSkew:
		return "Wrong local clock"
	case diagnostic.DiagnosisTLSTCPUnreachable:
		return "TLS endpoint unreachable"
	case diagnostic.DiagnosisTLSHandshakeFailure:
		return "TLS handshake problem"
	}
	return "Alternative explanation"
}

func notEvaluatedLabel(reason diagnostic.NotEvaluatedReason) string {
	switch reason {
	case diagnostic.NotEvaluatedPrerequisite:
		return "a prerequisite failed"
	case diagnostic.NotEvaluatedNotSelected:
		return "the check was not selected"
	case diagnostic.NotEvaluatedNotApplicable:
		return "the check did not apply"
	case diagnostic.NotEvaluatedIncomplete:
		return "the check did not complete"
	}
	return "no observation was available"
}

// remediation is this run's structured next action, and false when the
// diagnosis supports none: an unfinished run, a healthy one, or a verdict
// about no single conclusion. It reads the model's one diagnosis, so the
// advice cannot point somewhere the banner and the cursor do not.
func (m *model) remediation() (diagnostic.Remediation, bool) {
	return diagnostic.Remediate(m.diagnosis(), m.results, runtime.GOOS)
}

// answerRemediation is the acted-on half of the diagnosis's next action: what
// to do, the command that inspects it, and the key that asks the question
// again, unless retest is false because the plain first step has shown it. It
// is part of the answer block rather than of the Details section,
// because "what do I do" is half of what the whole screen exists to answer,
// and beside the probe table it read as a footnote to whichever row the
// cursor happened to be on. Nil when the diagnosis supports no action.
//
// The elaboration stays in Details (see remediationBlock): why this action,
// the ways to carry it out, and what success looks like are all background to
// the three lines here, and a reader who wants them has a section to open.
//
// The command is shown, never run. netdoc is a diagnostic tool, and a
// remediation command is a thing to read and decide about, which is also why
// it is only ever a read-only inspection of local state.
func (m *model) answerRemediation(retest bool) []string {
	rem, ok := m.remediation()
	if !ok {
		return nil
	}
	// Indented by the same two columns as Fix and Next: everything under the
	// verdict sentence is subordinate to it, and the indent is what says so on
	// a terminal that renders no colour and no weight at all.
	lines := []string{"  " + m.st.renderSkip("Do: ") + rem.Action}
	if line := rem.CommandLine(); line != "" {
		lines = append(lines, "  "+m.st.renderFaint("Run: ")+line)
	}
	// The payoff line: the advice is only half a workflow without the way to
	// ask the same question again. Dropped when the action has no key, since a
	// custom keymap is free to leave it unbound, and while a pause refuses it.
	if rem.ID == diagnostic.RemedySignInToPortal {
		return append(lines, "  Unsure? Verify with the operator.")
	}
	if retest && m.keys.bound(ctxList, actRetest) && !m.paused {
		lines = append(lines, "  "+m.st.renderFaint("Then press ")+m.st.renderSel(m.keys.label(ctxList, actRetest))+
			m.st.renderFaint(" to retest"))
	}
	return lines
}

// remediationBlock is the Details half of the same remediation, newline
// terminated and empty when there is nothing to advise: why the action is the
// right one, the ways to carry it out, and what confirms it worked. It is
// progressive disclosure rather than a screen of its own, and it deliberately
// repeats none of the three lines the answer block is already showing at the
// top of the screen, because a section that says again what the answer said
// reads as a second, competing answer.
func (m *model) remediationBlock() string {
	rem, ok := m.remediation()
	if !ok {
		return ""
	}
	return m.formatRemediationBlock(rem)
}

func (m *model) formatRemediationBlock(rem diagnostic.Remediation) string {
	var b strings.Builder
	if rem.Why != "" {
		b.WriteString(m.st.renderFaint(rem.Why) + "\n")
	}
	for _, step := range rem.Steps {
		b.WriteString("· " + step + "\n")
	}
	if rem.Expect != "" {
		b.WriteString(m.st.renderFaint("Expect: "+rem.Expect) + "\n")
	}
	return b.String()
}

// sectionBody drops a section that has a title and nothing readable under it.
// Emptiness is measured on the text with its styling stripped, because a row
// of spaces or escape sequences alone still draws an orphaned heading.
func sectionBody(rows []string) []string {
	if len(rows) < 2 {
		return nil
	}
	for _, row := range rows[1:] {
		if strings.TrimSpace(ansi.Strip(row)) != "" {
			return rows
		}
	}
	return nil
}

// fitBlock is bodyView's last word on its own row budget: a block that still
// does not fit is dropped, because View counts the rows it hands back and a
// block clipped from the bottom ends on a row that does not say it was cut.
func fitBlock(block string, rows int) string {
	if rows > 0 && lipgloss.Height(block) > rows {
		return ""
	}
	return block
}

// displayRows is what rows cost on screen once a section width columns wide has
// wrapped them. Budgeting in logical rows instead undercounts every row that
// wraps, which is how a narrow terminal used to overflow its own row budget.
func displayRows(rows []string, width int) int {
	total := 0
	for _, r := range rows {
		total += rowCost(r, width)
	}
	return total
}

// rowCost is what one row costs on screen once a section width columns wide has
// wrapped it. A single line (or newline-separated lines) without tabs or
// carriage returns whose display width fits in width never wraps; anything else
// renders through Lip Gloss so wrapping stays pinned to the renderer itself.
func rowCost(row string, width int) int {
	if width <= 0 {
		return 1
	}
	if maxW, lines, _, _, ok := fastTextMetrics(row); ok && maxW <= width {
		return lines
	}
	if lines, ok := countWrappedFast(row, width); ok {
		return lines
	}
	return lipgloss.Height(lipgloss.NewStyle().Width(width).Render(row))
}

// fitRows keeps the longest prefix of rows that costs at most n display rows.
func fitRows(rows []string, n, width int) []string {
	spent := 0
	for i, r := range rows {
		if spent += rowCost(r, width); spent > n {
			return rows[:i]
		}
	}
	return rows
}

// windowRows fits a section's rows into n display rows in a section width
// columns wide. rows[0] is the section title and stays pinned; the list below
// it scrolls so that sel, an index into that list, is always on screen. A
// truncated list spends its last row saying how many it hid, since nothing
// else in the section admits that it goes on.
func windowRows(st styles, rows []string, sel, n, width int) []string {
	if len(rows) < 2 {
		return rows // a bare title has nothing to scroll
	}
	return windowItems(&st, rows[0], len(rows)-1, sel, n, width, func(i int) string { return rows[i+1] })
}

// windowItems applies windowRows over total lazy items produced by itemAt,
// formatting only items that can fit around sel when total exceeds n.
func windowItems(st *styles, head string, total, sel, n, width int, itemAt func(int) string) []string {
	if total <= 0 {
		return []string{head}
	}
	headCost := rowCost(head, width)
	// Every item costs at least 1 display row. Only materialize all items when
	// the entire list might still fit inside n.
	if headCost+total <= n {
		all := make([]string, 0, total+1)
		all = append(all, head)
		spent := headCost
		fits := true
		for i := range total {
			item := itemAt(i)
			all = append(all, item)
			spent += rowCost(item, width)
			if spent > n {
				fits = false
				break
			}
		}
		if fits {
			return all
		}
	}
	sel = min(max(sel, 0), total-1)
	selRow := itemAt(sel)
	// The cursor row is not optional: a window that drops it to keep inside the
	// budget shows the reader a row they did not select, or no rows at all. So
	// it is spent first and the rest grows outward from it, downward first. A
	// cursor row that overruns the budget on its own leaves fitBlock to drop
	// the block, which beats a section pointing at the wrong row.
	budget := n - headCost - rowCost(selRow, width)
	lo, hi := sel, sel+1
	// The "… N more" line costs rows of its own, priced at the widest count it
	// could carry, and it yields to the last row the list can still show: a
	// section with the cursor in it beats one that only says how much it is
	// hiding.
	cost := rowCost(st.renderFaint(fmt.Sprintf("… %d more", total)), width)
	marker := budget >= cost
	if marker {
		budget -= cost
	}
	var above []string
	below := []string{selRow}
	for grow := true; grow; {
		grow = false
		if hi < total {
			item := itemAt(hi)
			if c := rowCost(item, width); c <= budget {
				budget -= c
				below = append(below, item)
				hi++
				grow = true
			}
		}
		if lo == 0 {
			continue
		}
		item := itemAt(lo - 1)
		if c := rowCost(item, width); c <= budget {
			budget -= c
			above = append(above, item)
			lo--
			grow = true
		}
	}
	shown := make([]string, 0, 1+len(above)+len(below)+1)
	shown = append(shown, head)
	for i := len(above) - 1; i >= 0; i-- {
		shown = append(shown, above[i])
	}
	shown = append(shown, below...)
	if hidden := total - (hi - lo); marker && hidden > 0 {
		shown = append(shown, st.renderFaint(fmt.Sprintf("… %d more", hidden)))
	}
	return shown
}

func (m *model) historyLine(id diagnostic.ProbeID) string {
	history := m.runHistory[id]
	if len(history) == 0 {
		return ""
	}
	failed := 0
	for _, status := range history {
		if status == diagnostic.StatusFail {
			failed++
		}
	}
	return m.st.renderFaint("History: ") + m.statusSparkline(id, 0) +
		m.st.renderFaint(fmt.Sprintf("  ·  failed %d of %d runs", failed, len(history)))
}

func (m *model) statusSparkline(id diagnostic.ProbeID, limit int) string {
	history := m.runHistory[id]
	if limit > 0 && len(history) > limit {
		history = history[len(history)-limit:]
	}
	if len(history) == 0 {
		return ""
	}
	totalLen := 0
	for _, status := range history {
		totalLen += len(m.st.renderStatusGlyph(status))
	}
	var spark strings.Builder
	spark.Grow(totalLen)
	for _, status := range history {
		spark.WriteString(m.st.renderStatusGlyph(status))
	}
	return spark.String()
}

func (m *model) selectedPortalURL() string {
	if m.selected < 0 || m.selected >= len(m.probes) {
		return ""
	}
	r := m.results[m.probes[m.selected].ID]
	if r.Portal == nil {
		return ""
	}
	return r.Portal.RedirectURL
}

func (m *model) networkHosts() []string {
	hosts := make([]string, 0, len(m.cur.lanHosts))
	for _, observation := range m.cur.lanHosts {
		host := observation.IP.String()
		name := m.cur.lanNames[host]
		if name.sshAlias {
			host += " (SSH alias: " + name.label + ")"
		} else if name.label != "" {
			host += " (" + name.label + ")"
		}
		hosts = append(hosts, host)
	}
	return hosts
}

// serviceChooserView renders observed connection attempts on common service
// ports. Only successful connections offer an endpoint to diagnose.
func (m *model) serviceChooserView() string { return m.serviceChooserViewRows(0) }

func (m *model) serviceChooserViewRows(rows int) string {
	fixed := []string{m.st.renderPanelTitle(mapTitle + " · Services on " + m.svc.name)}
	scan := m.svc.scan
	// Two things a reader cannot see from the list itself: the device is a row
	// of the snapshot rather than a live connection, and enter here does not
	// inspect the service, it points this run's checks at it.
	origin := "From the snapshot"
	if !m.cur.start.IsZero() {
		origin += " captured " + durationText(m.mapAge(m.cur.start.Add(m.cur.dur))) + " ago"
	}
	if m.svc.done && len(scan.Open) > 0 {
		origin += " · " + m.keys.label(ctxList, actOpen) + " restarts the checks against the selected service"
	}
	fixed = append(fixed, m.st.renderFaint(origin))
	openCount := 0
	switch {
	case !m.svc.done:
		fixed = append(fixed, m.spinner.View()+m.st.renderFaint(" checking common service ports…"))
	case m.svc.err != "":
		fixed = append(fixed, m.svc.err)
	case len(scan.Open) > 0:
		openCount = len(scan.Open)
	default:
		summary := "No service connection attempts were recorded."
		switch {
		case scan.Refused > 0:
			summary = fmt.Sprintf("No connection succeeded. %d of %d attempts were refused.", scan.Refused, scan.Checked())
		case scan.Silent > 0:
			summary = fmt.Sprintf("None of the %d ports checked accepted or explicitly refused a connection.", scan.Checked())
		}
		fixed = append(fixed,
			m.st.renderFaint("└─ "+summary),
			m.st.renderFaint("Press "+m.keys.label(ctxList, actRestart)+" to name a port yourself."))
	}
	branchMid, branchEnd := m.st.renderFaint("├─ "), m.st.renderFaint("└─ ")
	dot := m.st.renderPass("●")
	selMarker := m.st.renderSel("› ")
	itemAt := func(i int) string {
		svc := scan.Open[i]
		branch := branchMid
		if i == openCount-1 {
			branch = branchEnd
		}
		row := fmt.Sprintf("%-5d %s", svc.Port, svc.Name)
		marker := "  "
		if i == m.svc.sel {
			marker, row = selMarker, m.st.renderSel(row)
		}
		return marker + branch + dot + " " + row
	}
	return m.mapPanelItems(fixed, fixed, openCount, m.svc.sel, rows, itemAt)
}

// snapshotLine says what the device list under it is: a scan running now, or
// cached evidence from one that already finished, how old that evidence is,
// and how the scan ended. The first two words carry the live-or-cached answer
// on their own, so a monochrome terminal and a reader who has never met the
// job model are told the same thing as everyone else.
func (m *model) snapshotLine(hosts bool) string {
	if m.cur.active != nil {
		return "Live scan · started " + durationText(m.mapAge(m.cur.start)) + " ago"
	}
	if m.cur.start.IsZero() {
		// No measurement was ever taken: the binary was missing, or the launch
		// itself failed. Naming a capture time here would invent one.
		return "Cached snapshot · scan " + m.cur.status.String()
	}
	at := m.cur.start.Add(m.cur.dur)
	when := durationText(m.mapAge(at)) + " ago (" + at.Format("2006-01-02 15:04:05 MST") + ")"
	if m.cur.status == JobDone {
		line := "Cached snapshot · captured " + when
		if m.cur.lanLimited {
			line += " · discovery methods unavailable"
		}
		return line
	}
	line := "Cached snapshot · scan " + m.cur.status.String() + " " + when
	if hosts {
		line += " · partial results"
	}
	return line
}

// mapAge is how long ago t was, floored at zero: a clock that stepped backwards
// must not report a capture from the future.
func (m *model) mapAge(t time.Time) time.Duration { return max(m.incidentNow().Sub(t), 0) }

// lastSuccessfulScan is the newest completed LAN scan other than the one on
// screen. It exists for the states where the displayed scan is not one: while a
// fresh sweep runs, and after one fails, is canceled, or times out, the earlier
// evidence is still in the ring, and the map says so rather than leaving the
// reader to guess whether it was thrown away.
func (m *model) lastSuccessfulScan() *jobState {
	if m.cur.name == lanDiscoveryName && m.cur.active == nil && m.cur.status == JobDone {
		return nil // the displayed scan is the successful one
	}
	var newest *jobState
	for j := range m.jobs {
		if j == &m.cur || j.name != lanDiscoveryName || j.status != JobDone {
			continue
		}
		if newest == nil || j.start.After(newest.start) {
			newest = j
		}
	}
	return newest
}

// networkMapView renders hosts found by the LAN scan, or the services of the
// device opened from it.
func (m *model) networkMapView() string { return m.networkMapViewRows(0) }

func appendAddr(buf []byte, ip netip.Addr) []byte {
	if !ip.IsValid() {
		return append(buf, "invalid IP"...)
	}
	return ip.AppendTo(buf)
}

func (m *model) networkMapViewRows(rows int) string {
	if m.svc.host != "" {
		return m.serviceChooserViewRows(rows)
	}
	lanHosts := m.cur.lanHosts
	// SSH aliases are user labels, even when they contain dots.
	// lanNames keys are always a subset of lanHosts, so scanning lanNames
	// directly avoids formatting every discovered IP on every redraw while
	// staying order-independent (lowercase equality or mismatch to "").
	commonDomain := ""
	firstRaw := ""
	seenDomain := false
	if len(lanHosts) > 0 && len(m.cur.lanNames) > 0 {
		for _, name := range m.cur.lanNames {
			if name.label == "" || name.sshAlias {
				continue
			}
			if _, domain, ok := strings.Cut(name.label, "."); ok {
				if !seenDomain {
					firstRaw = domain
					commonDomain = strings.ToLower(domain)
					seenDomain = true
				} else if domain != firstRaw {
					if !strings.EqualFold(firstRaw, domain) {
						commonDomain = ""
						break
					}
					if lower := strings.ToLower(domain); lower < commonDomain {
						commonDomain = lower
					}
				}
			}
		}
	}

	panelWidth := m.st.panelFitWidth(m.width)
	title := m.st.renderPanelTitle(mapTitle + ": " + lanDiscoveryName + " · " + m.cur.networkCIDR)
	if commonDomain != "" {
		domain := m.st.renderFaint("Domain: " + commonDomain)
		contentWidth := panelWidth - m.st.panel.GetHorizontalPadding()
		title = labelRight(title, domain, contentWidth)
	}
	full := make([]string, 2, 5)
	full[0] = title
	full[1] = m.st.renderFaint(m.snapshotLine(len(lanHosts) > 0))
	fixed := full[:2:2]
	if prev := m.lastSuccessfulScan(); prev != nil {
		full = append(full, m.st.renderFaint("Earlier successful scan from "+durationText(m.mapAge(prev.start.Add(prev.dur)))+" ago is still in the job list ("+m.keys.label(ctxList, actSwitchJob)+")"))
	}
	thisDevice := m.st.renderSel("◆") + " This device"
	if m.watch {
		thisDevice += " now"
		if current, _ := m.discoveryNetwork(); current != nil {
			thisDevice += " " + current.String()
		}
	} else if m.cur.lanSource.IsValid() {
		thisDevice += " " + m.cur.lanSource.String()
	}
	full = append(full, thisDevice)

	if len(lanHosts) == 0 {
		switch {
		case m.cur.active != nil:
			full = append(full, m.spinner.View()+m.st.renderFaint(" discovering devices…"))
		case m.cur.status != JobDone:
			full = append(full, m.st.renderFail("└─ Discovery "+m.cur.status.String()))
		default:
			full = append(full, m.st.renderFaint("└─ No device evidence recorded"))
		}
	}
	branchMid, branchEnd := m.st.renderFaint("├─ "), m.st.renderFaint("└─ ")
	evConfirmed := m.st.renderPass("●") + " reachable"
	evCached := m.st.renderFaint("○ cached neighbor")
	selMarker := m.st.renderSel("› ")
	spinnerView := ""
	itemAt := func(i int) string {
		obs := lanHosts[i]
		var ipBuf [48]byte
		addrBytes := appendAddr(ipBuf[:0], obs.IP)
		name := m.cur.lanNames[string(addrBytes)]
		branch := branchMid
		if i == len(lanHosts)-1 {
			branch = branchEnd
		}
		evidence := evCached
		if obs.Evidence.Confirmed() {
			evidence = evConfirmed
		}
		var suffixA, suffixB, suffixC string
		switch {
		case name.sshAlias:
			suffixA, suffixB, suffixC = " (SSH alias: ", name.label, ")"
		case name.label != "":
			label := name.label
			if commonDomain != "" {
				if short, domain, ok := strings.Cut(label, "."); ok && strings.EqualFold(domain, commonDomain) {
					label = short
				}
			}
			suffixA, suffixB, suffixC = " (", label, ")"
		case m.cur.lanPending[string(addrBytes)] || m.cur.active != nil:
			if spinnerView == "" {
				spinnerView = m.spinner.View()
			}
			suffixA, suffixB = " ", spinnerView
		}
		if i == m.mapSelected {
			var hb strings.Builder
			hb.Grow(len(addrBytes) + len(suffixA) + len(suffixB) + len(suffixC))
			hb.Write(addrBytes)
			hb.WriteString(suffixA)
			hb.WriteString(suffixB)
			hb.WriteString(suffixC)
			host := m.st.renderSel(hb.String())
			return selMarker + branch + evidence + " " + host
		}
		var b strings.Builder
		b.Grow(2 + len(branch) + len(evidence) + 1 + len(addrBytes) + len(suffixA) + len(suffixB) + len(suffixC))
		b.WriteString("  ")
		b.WriteString(branch)
		b.WriteString(evidence)
		b.WriteByte(' ')
		b.Write(addrBytes)
		b.WriteString(suffixA)
		b.WriteString(suffixB)
		b.WriteString(suffixC)
		return b.String()
	}
	return m.mapPanelItems(full, fixed, len(lanHosts), m.mapSelected, rows, itemAt)
}

// mapPanelItems renders a full device or service panel when it fits. Under a
// row budget it pins the orientation and freshness/context lines, then windows
// the selectable rows around the existing cursor. The cursor remains the source
// of truth; moving the window never changes selection.
func (m *model) mapPanelItems(full, fixed []string, itemCount, sel, rows int, itemAt func(int) string) string {
	panelWidth := m.st.panelFitWidth(m.width)
	contentWidth := max(panelWidth-m.st.panel.GetHorizontalPadding(), 1)
	render := func(content []string) string {
		return m.st.renderPanel(panelWidth, content)
	}
	// Joined rows keep their explicit line breaks; skip the full render
	// when even the count of entries exceeds the viewport.
	preservesRows := !m.st.panel.GetInline() && m.st.panel.GetMaxHeight() == 0 && m.st.panel.GetTransform() == nil
	if rows <= 0 || !preservesRows || len(full)+itemCount <= rows {
		complete := make([]string, len(full), len(full)+itemCount)
		copy(complete, full)
		for i := range itemCount {
			complete = append(complete, itemAt(i))
		}
		if view := render(complete); rows <= 0 || lipgloss.Height(view) <= rows {
			return view
		}
	}
	budget := rows - m.st.panelVerticalFrame()
	if itemCount == 0 {
		return fitBlock(render(fitRows(full, budget, contentWidth)), rows)
	}
	fixedRows := displayRows(fixed, contentWidth)
	if fixedRows >= budget {
		return ""
	}
	sel = min(max(sel, 0), itemCount-1)
	itemBudget := budget - fixedRows
	// Reuse the Checks windowing rule with an empty pinned row. Charging and
	// then removing that row lets the same display-width accounting keep the
	// selected map item and the textual hidden-count marker inside itemBudget.
	window := windowItems(&m.st, "", itemCount, sel, itemBudget+1, contentWidth, func(i int) string {
		row := itemAt(i)
		if i == sel {
			row = labelRight(row, fmt.Sprintf("%d of %d", sel+1, itemCount), contentWidth)
		}
		return row
	})
	content := make([]string, 0, len(fixed)+len(window)-1)
	content = append(content, fixed...)
	content = append(content, window[1:]...)
	return fitBlock(render(content), rows)
}

func (m *model) discoveryNetwork() (net.IP, string) {
	for _, id := range []diagnostic.ProbeID{diagnostic.ProbeInternet, diagnostic.ProbeProxy, diagnostic.ProbeTargetTCP} {
		ip := m.results[id].Source
		if v4 := ip.To4(); v4 != nil && ip.IsPrivate() {
			if m.sources != nil && !ip.Equal(m.sources.IPv4) {
				continue
			}
			// The source /24 caps the sweep even on a larger interface prefix.
			return ip, v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
		}
	}
	return nil, ""
}

// joinChips joins styled chips with sep, normally wrapping at chip boundaries.
// A chip wider than the terminal wraps on its own rather than overrunning it.
func joinChips(width int, sep string, chips []string) string {
	if len(chips) == 0 {
		return ""
	}
	sepW := textWidth(sep)
	var b strings.Builder
	curW := 0
	curHasNL := false
	curEmpty := true
	hasLine := false
	for _, c := range chips {
		if width > 0 {
			c = wrapText(c, width)
		}
		cHasNL := strings.ContainsRune(c, '\n')
		cW := textWidth(c)
		switch {
		case curEmpty:
			if c != "" {
				if hasLine {
					b.WriteByte('\n')
				}
				b.WriteString(c)
				curW, curHasNL, curEmpty, hasLine = cW, cHasNL, false, true
			}
		case curHasNL || cHasNL:
			if c != "" {
				b.WriteByte('\n')
				b.WriteString(c)
				curW, curHasNL, curEmpty = cW, cHasNL, false
			} else {
				curW, curHasNL, curEmpty = 0, false, true
			}
		case curW+sepW+cW <= width:
			b.WriteString(sep)
			b.WriteString(c)
			curW += sepW + cW
		default:
			if c != "" {
				b.WriteByte('\n')
				b.WriteString(c)
				curW, curHasNL, curEmpty = cW, cHasNL, false
			} else {
				curW, curHasNL, curEmpty = 0, false, true
			}
		}
	}
	return b.String()
}

// fitPanelWidth returns the Lip Gloss width that fits a bordered style in the
// terminal. Style.Width includes padding but excludes borders and margins.
func fitPanelWidth(style lipgloss.Style, terminalWidth int) int {
	return max(terminalWidth-style.GetHorizontalBorderSize()-style.GetHorizontalMargins(), 0)
}

// helpKeys renders key/description pairs as a dim help bar with the keys
// highlighted, e.g. "r restart  ·  q quit", wrapped at pair boundaries.
func helpKeys(st styles, width int, kv ...string) string {
	return renderHelpKeys(&st, width, kv...)
}

func renderHelpKeys(st *styles, width int, kv ...string) string {
	if len(kv) < 2 {
		return ""
	}
	if st.matchesRenderer() && width > 0 {
		if out, ok := renderHelpKeysFast(st, width, kv); ok {
			return out
		}
	}
	parts := make([]string, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		parts = append(parts, st.renderKey(kv[i])+" "+st.renderFaint(kv[i+1]))
	}
	return joinChips(width, st.renderFaint("  ·  "), parts)
}

func renderHelpKeysFast(st *styles, width int, kv []string) (string, bool) {
	const sepText = "  ·  "
	const sepW = 5
	pairs := len(kv) / 2
	var widthsBuf [16]int
	widths := widthsBuf[:0]
	if pairs > len(widthsBuf) {
		widths = make([]int, 0, pairs)
	}
	kFix := len(st.keySpan.prefix) + len(st.keySpan.suffix)
	fFix := len(st.faintSpan.prefix) + len(st.faintSpan.suffix)
	need := 0
	for i := 0; i+1 < len(kv); i += 2 {
		k, v := kv[i], kv[i+1]
		if k == "" || v == "" {
			return "", false
		}
		kw, kLines, kTrail, kUnclosed, kOK := fastTextMetrics(k)
		vw, vLines, vTrail, vUnclosed, vOK := fastTextMetrics(v)
		cW := kw + 1 + vw
		if !kOK || !vOK || kLines != 1 || vLines != 1 || kTrail || vTrail || kUnclosed || vUnclosed || cW > width {
			return "", false
		}
		widths = append(widths, cW)
		need += kFix + len(k) + 1 + fFix + len(v)
	}
	if pairs > 1 {
		need += (pairs - 1) * (fFix + len(sepText))
	}
	var b strings.Builder
	b.Grow(need)
	curW := 0
	for p := range pairs {
		cW := widths[p]
		if p > 0 {
			if curW+sepW+cW <= width {
				b.WriteString(st.faintSpan.prefix)
				b.WriteString(sepText)
				b.WriteString(st.faintSpan.suffix)
				curW += sepW
			} else {
				b.WriteByte('\n')
				curW = 0
			}
		}
		b.WriteString(st.keySpan.prefix)
		b.WriteString(kv[2*p])
		b.WriteString(st.keySpan.suffix)
		b.WriteByte(' ')
		b.WriteString(st.faintSpan.prefix)
		b.WriteString(kv[2*p+1])
		b.WriteString(st.faintSpan.suffix)
		curW += cW
	}
	return b.String(), true
}

// confirmView replaces the help bar with the pending advanced tool's exact
// command and a run/cancel gate, so the scan is always shown before it runs.
func (m *model) confirmView() string {
	return m.focusView(m.confirmText(), 0, min(fitPanelWidth(m.st.focusPanel, m.width), 76), askKeys...)
}

func (m *model) confirmText() string {
	_, _, display := m.confirmTool.Build(m.target, m.selectedIP())
	if m.confirmTool.Bin != "" {
		display = "$ " + display
	}
	return m.st.panelTitle.Render("Run "+m.confirmTool.Name+"?") + "\n" +
		m.st.faint.Render("Actively probes the shown scope, and may trip intrusion detection.") + "\n" +
		display
}

// Keep the cursor on the address row when the full prompt has already yielded.
func (m *model) shortAddress(line string) string {
	width := min(fitPanelWidth(m.st.focusPanel, m.width), 76) - m.st.focusPanel.GetHorizontalPadding()
	label := textWidth(m.input.Prompt)
	room := width - label
	total := textWidth(line)
	if total <= width || room < 5 {
		return line
	}
	value := m.input.Value()
	if value == "" {
		input := m.input
		input.Placeholder = "empty for a general check"
		return input.View()
	}
	// The editor counts runes, but the terminal scrolls by display cells.
	cursor := textWidth(string([]rune(value)[:m.input.Position()]))
	// Reserve two ellipses and a wide cell under the cursor.
	left := min(cursor-(room-4)/2, total-width+2)
	if left > 0 {
		line = m.st.renderKey(m.input.Prompt) + "…" + ansi.TruncateLeft(line, label+left, "")
	}
	return truncateText(line, width, "…")
}

// promptView is the panel that asks for an address, shown in place of the help
// bar and titled like the action that opens it. withForms adds what to type;
// View drops that when the terminal is too short (the input and any job pane
// always outrank it).
func (m *model) promptView(withForms bool) string {
	field := m.input.View()
	if !withForms {
		field = m.shortAddress(field)
	}
	body := m.st.panelTitle.Render("Check another address") + "\n" + field
	if withForms {
		body += "\n\n" + m.st.faint.Render(promptForms)
	}
	if m.inputErr != "" {
		body += "\n" + m.st.fail.Render("✗ "+m.inputErr)
	}
	return m.focusView(body, 1, min(fitPanelWidth(m.st.focusPanel, m.width), 76), promptKeys...)
}

// promptForms says what to type. It names the forms most people need; --help
// lists the whole grammar, and a rejected line says what was wrong with it.
const promptForms = `Type a website or device, such as example.com or 192.0.2.1.
Leave it empty to check the connection in general.
Other services: example.com:8022 or ssh://example.com.`

// themeView is the theme picker. It is drawn where the help bar goes, like the
// confirm gate, rather than as a full-screen overlay: the
// checks, banner and panels stay visible, and moving the cursor repaints them
// in the highlighted theme, which is the whole point of previewing one.
func (m *model) themeView() string {
	names := 0
	for _, t := range themes {
		names = max(names, lipgloss.Width(t.Name))
	}
	var b strings.Builder
	b.WriteString(m.st.panelTitle.Render("Theme") + "\n")
	for i, t := range themes {
		marker, name := "  ", t.Name
		if i == m.themeSel {
			marker, name = m.st.sel.Render("\u203a "), m.st.sel.Render(t.Name)
		}
		pad := strings.Repeat(" ", names-lipgloss.Width(t.Name)+2)
		own := newStyles(t)
		sample := own.renderStatusGlyph(diagnostic.StatusPass) + " " + own.renderStatusGlyph(diagnostic.StatusWarn) + " " + own.renderStatusGlyph(diagnostic.StatusFail)
		b.WriteString(marker + name + pad + sample + "  " + m.st.faint.Render(t.About) + "\n")
	}
	return m.focusView(strings.TrimRight(b.String(), "\n"), 1+m.themeSel, fitPanelWidth(m.st.focusPanel, m.width), themeKeys...)
}

// menuHeadings is how many group labels the window items[first:first+n) draws:
// one for the group it opens in and one wherever the group changes inside it.
// The menu's height budget has to pay for them alongside the rows.
func menuHeadings(items []actionItem, first, n int) int {
	count := 0
	for i := first; i < min(first+n, len(items)); i++ {
		if i == first || items[i].group != items[i-1].group {
			count++
		}
	}
	return count
}

// actionsView is the Actions menu (space): what the run can do right now, each
// row carrying the key that does it. Like the theme picker and the confirm
// gate it is drawn where the help bar goes rather than as an overlay, so the
// checks, banner and panels stay on screen behind it. The list is windowed to
// the terminal rather than allowed to push the verdict off the top of it, and
// the cursor row is marked as well as coloured, since colour alone is not a
// distinction every terminal or every reader has.
func (m *model) actionsView(avail int) string {
	items := m.actionItems()
	sel := m.actionsRow(items)
	keyWidth := 0
	for _, item := range items {
		keyWidth = max(keyWidth, lipgloss.Width(item.key))
	}
	footer := m.quitNoticeAbove(m.chordHint(renderHelpKeys(&m.st, m.width, m.keys.pairLabel(ctxList, actUp, actDown), "select", "enter", "run", "esc", "close")))
	// At a group boundary, use following rows of that group when they
	// fit. Otherwise the extra heading can crowd out every label.
	windowStart := func(n int) int {
		first := max(sel-n+1, 0)
		for first < sel && first+n < len(items) && items[first].group != items[sel].group && items[first+n].group == items[sel].group {
			first++
		}
		return first
	}
	// What is left for the list once the panel's own two borders, its title
	// and the footer under it are paid for. Headings come out of the same
	// budget as the rows they introduce, so the window shrinks until both fit.
	rows, labeled := len(items), true
	if m.height > 0 {
		budget := max(avail-3-lipgloss.Height(footer), 1)
		rows = min(rows, budget)
		// ponytail: a walk down from the whole list, at most one step per row
		// and a handful of groups, rather than solving for the window.
		for rows > 1 {
			headings := menuHeadings(items, windowStart(rows), rows)
			if rows+headings <= budget && rows >= 2*headings {
				break
			}
			rows--
		}
		// A heading earns its line by introducing rows. On a terminal short
		// enough that the labels would outnumber what they label two to one,
		// the menu drops them and spends every line it has on actions.
		if labeled = rows >= 2*menuHeadings(items, windowStart(rows), rows); !labeled {
			rows = min(len(items), budget)
		}
	}
	first := windowStart(rows)
	var b strings.Builder
	b.WriteString(m.st.panelTitle.Render("Actions"))
	if rows < len(items) {
		b.WriteString(m.st.faint.Render(fmt.Sprintf("  %d of %d", sel+1, len(items))))
	}
	b.WriteString("\n")
	for i := first; i < min(first+rows, len(items)); i++ {
		item := items[i]
		// The group the window opens in is labelled too, so a menu scrolled
		// into the middle of a group still says which one it is in.
		if labeled && (i == first || items[i-1].group != item.group) {
			b.WriteString(m.st.faint.Render(groupNames[item.group]) + "\n")
		}
		marker, key, name := "  ", m.st.key.Render(item.key), item.name
		if i == sel {
			marker, key, name = m.st.sel.Render("\u203a "), m.st.sel.Render(item.key), m.st.sel.Render(item.name)
		}
		pad := strings.Repeat(" ", max(keyWidth-lipgloss.Width(item.key), 0)+2)
		b.WriteString(marker + key + pad + name + "\n")
	}
	if len(items) == 0 {
		b.WriteString(m.st.faint.Render("nothing to do yet: the checks are still running") + "\n")
	}
	w := min(fitPanelWidth(m.st.focusPanel, m.width), 56)
	return m.st.focusPanel.Width(w).Render(strings.TrimRight(b.String(), "\n")) + "\n" + footer
}

// helpView is the bottom bar. It teaches the region on screen, never the whole
// keyboard: a chip earns its place only by answering one of three questions a
// reader has about what is in front of them right now, which is how do I move
// here, what does the primary key do to the thing I have selected, and how do
// I leave. Every other binding, including the ones the bar used to carry into
// screens they had nothing to do with, is one keypress away in the Actions
// menu and written out in full behind the help key, so the tail naming those
// two plus quit is the only part of the bar that is the same on every screen.
//
// The rule is what stops the bar growing back: an action is never added here
// because it is useful, only because the region on screen cannot be operated
// without knowing it.
func (m model) helpView(deferred bool) string { return m.renderHelpView(deferred) }

func (m *model) renderHelpView(deferred bool) string {
	hosts := 0
	if m.networkMap && m.svc.host == "" {
		hosts = len(m.cur.lanHosts)
	}
	// Every chip is looked up in the selected preset.
	var kv []string
	add := func(label, desc string) {
		if label != "" {
			kv = append(kv, label, desc)
		}
	}
	addAction := func(act keyAction) {
		help, ok := actionHelpFor(ctxList, act)
		if ok {
			add(m.keys.label(ctxList, act), help.bar)
		}
	}
	// Rescan is deliberately menu-only. On the map the bar spends its Actions
	// chip saying where a fresh snapshot lives, rather than growing a second
	// key for it, so "how do I refresh this" is answered where the keys are.
	addActions := func() {
		desc := "actions"
		if m.networkMap && m.actionAvailable(actRescanNetwork) {
			desc = "actions: rescan"
		}
		add(m.keys.label(ctxList, actActions), desc)
	}
	switch {
	case m.networkMap && m.svc.host != "":
		// An opened device is two levels deep, so both ways out are named:
		// leaving is what the reader came here needing, and a bar that showed
		// only one of them would make the other look unavailable.
		if len(m.svc.scan.Open) > 0 {
			add(m.keys.pairLabel(ctxList, actUp, actDown), "select service")
			add(m.keys.label(ctxList, actOpen), "diagnose it")
		}
		add(m.keys.label(ctxList, actCancelJob), "devices")
		add(m.keys.label(ctxList, actNetworkMap), "checks")
	case m.networkMap:
		if hosts > 0 {
			add(m.keys.pairLabel(ctxList, actUp, actDown), "select device")
			if m.selectedMapServiceAddressValid() {
				add(m.keys.label(ctxList, actOpen), "check ports")
			}
		}
		add(m.keys.label(ctxList, actNetworkMap), "checks")
	case deferred:
		// Nothing has run, so there is no region to move in: the bar's job is
		// to say what starts one.
		add(m.keys.label(ctxList, actRestart), "run the checks")
		if len(m.tools) > 0 {
			kv = append(kv, "letter", "runs that tool")
		}
		if m.actionAvailable(actOpen) {
			add(m.keys.label(ctxList, actOpen), "full output")
		}
		if m.actionAvailable(actSwitchJob) {
			addAction(actSwitchJob)
		}
	default:
		if help, ok := actionHelpFor(ctxList, actUp); ok {
			add(m.checkMoveKeys(), help.bar)
		}
		// The only key that acts on the selected check. enter is not it: it
		// opens the focused job's output, which is a different region and is
		// there whether or not a check is selected, so without this chip the
		// bar answers how to move and how to leave but never what the primary
		// key does to the thing under the cursor. Availability is the same
		// selection test the compact bar uses, so the route to selected
		// evidence stops appearing and disappearing with the terminal height.
		if m.actionAvailable(actCheckDetails) {
			addAction(actCheckDetails)
		}
		// What enter does here. The Tool output pane shows a tail, so once a
		// job exists the screen is already carrying output the reader cannot
		// read all of, and the route to the rest was named only by the bars a
		// short terminal swaps in: the tall window showed the pane and said
		// nothing. The predicate is the dispatch's own, so the chip cannot
		// promise a key that would do something else, and it is the job's
		// existence rather than the pane's visibility, which the layout takes
		// away and gives back as rows come and go.
		if m.actionAvailable(actOpen) {
			addAction(actOpen)
		}
	}
	addActions()
	addAction(actHelp)
	addAction(actQuit)
	help := m.chordHint(renderHelpKeys(&m.st, m.width, kv...))
	if notice := m.noticeView(); notice != "" {
		return notice + "\n" + help
	}
	return help
}

// compactHelpView keeps only the controls needed to navigate the region on
// screen and reach the Actions menu. It replaces the full help bar only under
// height pressure, so convenience commands spend no rows that could carry
// selected evidence.
func (m *model) compactHelpView(deferred bool) string {
	var kv []string
	add := func(label, desc string) {
		if label != "" {
			kv = append(kv, label, desc)
		}
	}
	switch {
	case m.networkMap && m.svc.host != "":
		add(m.keys.pairLabel(ctxList, actUp, actDown), "select service")
		if len(m.svc.scan.Open) > 0 {
			add(m.keys.label(ctxList, actOpen), "diagnose it")
		}
		add(m.keys.label(ctxList, actCancelJob), "devices")
		add(m.keys.label(ctxList, actNetworkMap), "checks")
	case m.networkMap:
		if len(m.cur.lanHosts) > 0 {
			add(m.keys.pairLabel(ctxList, actUp, actDown), "select device")
			if m.selectedMapServiceAddressValid() {
				add(m.keys.label(ctxList, actOpen), "check ports")
			}
		}
		add(m.keys.label(ctxList, actNetworkMap), "checks")
	case deferred:
		add(m.keys.label(ctxList, actRestart), "run the checks")
		add(m.keys.label(ctxList, actActions), "actions")
		add(m.keys.label(ctxList, actHelp), "help")
	default:
		add(m.checkMoveKeys(), "select")
		if m.actionAvailable(actCheckDetails) {
			add(m.keys.label(ctxList, actCheckDetails), "details")
		}
		if m.hasJob() {
			add(m.keys.label(ctxList, actOpen), "full output")
		} else {
			add(m.keys.label(ctxList, actActions), "actions")
		}
	}
	help := m.chordHint(renderHelpKeys(&m.st, m.width, kv...))
	if notice := m.noticeView(); notice != "" {
		return notice + "\n" + help
	}
	return help
}

// collapsedRegionHelp swaps in a richer footer only for Discovery, which
// explicitly has no job pane and can give it the full remaining row budget.
func (m *model) collapsedRegionHelp(deferred bool, rows int) string {
	if !deferred && m.networkMap && m.cur.name == lanDiscoveryName {
		if footer := m.narrowMapSelection(rows); footer != "" {
			return footer
		}
	}
	return m.hiddenRegionHelp(deferred)
}

// shortMapLine is the folded map where the whole line does not fit. What stands
// last gets cut, so the keys go first, and the rest is added by importance: the
// row, its state, its name, how to move. A device's name is its row on the map,
// which starts with the address. That stays out: part of one is no address.
func (m *model) shortMapLine(back keyAction, move, row, name, state string) string {
	const sep = " · "
	row = strings.TrimSuffix(row, ": ")
	exit := m.shortLabel(back, m.width-textWidth(" back"+sep+row+sep+state)) + " back"
	if m.svc.host == "" {
		name = ""
	} else if len(m.svc.scan.Open) == 0 {
		_, name, _ = strings.Cut(name, " ")
		name = strings.TrimSpace(name)
	}
	room := m.width - textWidth(exit+sep+row+sep+state)
	if room < 0 {
		return exit + sep + row
	}
	if name != "" && room >= min(textWidth(": "+name), 8) {
		row += truncateText(": "+name, room, "…")
	}
	if textWidth(exit+sep+move+row+sep+state) > m.width {
		move = ""
	}
	return exit + sep + move + row + sep + state
}

// shortLabel names the keys of an action in at most room columns: all of them, or
// else the first that fits by itself, or else the shortest.
func (m *model) shortLabel(a keyAction, room int) string {
	label := m.keys.label(ctxList, a)
	if textWidth(label) <= room {
		return label
	}
	for _, key := range m.keys.keysFor(ctxList, a) {
		if key = displaySeq(key); textWidth(key) <= room {
			return key
		} else if textWidth(key) < textWidth(label) {
			label = key
		}
	}
	return label
}

// hiddenRegionHelp replaces a region that cannot fit with a one-line account
// of its current cursor and the keys that still operate it. The content stays
// navigable without asking the reader to move an invisible selection.
func (m *model) hiddenRegionHelp(deferred bool) string {
	if deferred {
		return m.compactHelpView(true)
	}
	if m.networkMap {
		state := "Live"
		if m.cur.active == nil {
			state = "Cached"
			if m.cur.status != JobDone {
				state += " " + m.cur.status.String()
			}
		}
		var prefix, item string
		back := actNetworkMap
		if m.svc.host != "" {
			open := m.svc.scan.Open
			if len(open) > 0 {
				sel := min(max(m.svc.sel, 0), len(open)-1)
				prefix = fmt.Sprintf("%s · Service %d/%d: ", mapTitle, sel+1, len(open))
				item = fmt.Sprintf("%d/%s", open[sel].Port, open[sel].Name)
			} else {
				prefix, item = mapTitle+" · Services: ", m.svc.name
			}
			back = actCancelJob
		} else {
			if n := len(m.cur.lanHosts); n > 0 {
				sel := min(max(m.mapSelected, 0), n-1)
				prefix = fmt.Sprintf("%s · Device %d/%d: ", mapTitle, sel+1, n)
				item = m.cur.lanHosts[sel].IP.String()
			} else {
				prefix = mapTitle
			}
		}
		sep := " · "
		move, exit := m.keys.pairLabel(ctxList, actUp, actDown)+" move"+sep, m.keys.label(ctxList, back)+" back"
		// Measured with the hint it may lack, so that one device and two get
		// their address at the same width.
		short := m.width > 0 && textWidth(prefix+item+sep+state+sep+move+exit) > m.width
		if _, n := m.mapCursor(); n < 2 {
			move = ""
		}
		help := prefix + item + sep + state + sep + move + exit
		if short {
			help = m.shortMapLine(back, move, strings.TrimPrefix(prefix, mapTitle+sep), item, state)
		}
		if len(m.pendingKeys) > 0 {
			// A half-typed chord takes the place of a message, not of the way out.
			line := m.chordHint(help)
			if m.width > 0 && (strings.Contains(line, "\n") || textWidth(line) > m.width) {
				line = m.chordHint(m.shortLabel(back, m.width-textWidth(" back")) + " back")
			}
			return line
		}
		notice := m.noticeView()
		if m.width > 0 {
			// One by one: cut together, a long notice takes the way out with it.
			notice, help = truncateText(notice, m.width, "…"), truncateText(help, m.width, "…")
		}
		if notice != "" {
			help = notice + "\n" + help
		}
		return help
	}

	var context string
	var kv []string
	add := func(label, desc string) {
		if label != "" {
			kv = append(kv, label, desc)
		}
	}
	rows := m.checkRows()
	at := slices.Index(rows, m.selected)
	if at >= 0 {
		context = fmt.Sprintf("Check %d/%d: %s", at+1, len(rows), m.probes[m.selected].Name)
	}
	add(m.checkMoveKeys(), "move")
	if m.actionAvailable(actCheckDetails) {
		add(m.keys.label(ctxList, actCheckDetails), "details")
	}
	if m.hasJob() {
		add(m.keys.label(ctxList, actOpen), "full output")
	} else {
		add(m.keys.label(ctxList, actActions), "actions")
	}
	nav := renderHelpKeys(&m.st, m.width, kv...)
	sep := m.st.renderFaint("  ·  ")
	if m.width > 0 {
		room := m.width - textWidth(nav) - textWidth(sep)
		if room < 8 || strings.Contains(nav, "\n") {
			room = m.width // the keys go to the next row
		}
		context = truncateText(context, room, "…")
	}
	help := m.chordHint(joinChips(m.width, sep, []string{m.st.renderFaint(context), nav}))
	if notice := m.noticeView(); notice != "" {
		return notice + "\n" + help
	}
	return help
}

// narrowMapSelection offers an alternate orientation row when the smallest
// Map panel has already yielded. It does not advertise or gate network actions.
// Keep the full source and time cue first and use this alternate only when
// both the source cue and device row are guaranteed to fit.
func (m *model) narrowMapSelection(rows int) string {
	if rows < 2 || m.width < 1 || m.width > 48 || m.svc.host != "" || m.notice != "" || len(m.pendingKeys) != 0 || len(m.cur.lanHosts) == 0 {
		return ""
	}
	obs := m.cur.lanHosts[min(max(m.mapSelected, 0), len(m.cur.lanHosts)-1)]
	if !obs.IP.IsValid() {
		return ""
	}
	// The fallback is useful only when both the complete provenance and
	// selected row will be drawn. Otherwise retain the stock one-line cue.
	cue := m.wrap(m.snapshotLine(true))
	if strings.Count(cue, "\n")+2 > rows {
		return ""
	}
	const sep = " · "
	ip := obs.IP.String()
	evidence := "Unverified"
	if obs.Evidence.Confirmed() {
		evidence = "Replied"
	}
	// One usable binding is enough. An earlier configured binding which is
	// too long for the whole selection yields to a shorter valid alternative.
	fallback := ""
	for _, key := range m.keys.keysFor(ctxList, actNetworkMap) {
		row := displaySeq(key) + " checks" + sep + ip
		if textWidth(row) > m.width {
			continue
		}
		if full := row + sep + evidence; textWidth(full) <= m.width {
			if marked := "Map" + sep + full; textWidth(marked) <= m.width {
				full = marked
			}
			return cue + "\n" + full
		}
		if fallback == "" {
			fallback = row
		}
	}
	if fallback != "" {
		return cue + "\n" + fallback
	}
	return ""
}

// chordHint prefixes the help bar with a half-typed chord, as vim's showcmd
// does, so the first key of one does not look like a dropped keypress.
func (m *model) chordHint(help string) string {
	if len(m.pendingKeys) == 0 {
		return help
	}
	began := m.st.renderKey(displaySeq(strings.Join(m.pendingKeys, " ")) + "…")
	first, _, _ := strings.Cut(help, "\n")
	if m.width > 0 && textWidth(began)+5+textWidth(first) > m.width {
		return truncateText(began, m.width, "…") + "\n" + help // never at the cost of a key
	}
	return began + m.st.renderFaint("  ·  ") + help
}

type helpCacheKey struct {
	width          int
	height         int
	keymapHash     uint64
	toolsHash      uint64
	toolsLen       int
	watch          bool
	pauseAvailable bool
	bluetooth      bool
	update         bool
	networkMap     bool
	svcOpen        bool
	hasLANHosts    bool
	renderer       *lipgloss.Renderer
	colorProfile   int
	darkBg         bool
	keySpan        textStyle
	faintSpan      textStyle
	titleSpan      textStyle
}

type helpCache struct {
	key        helpCacheKey
	valid      bool
	scrolls    bool
	fullView   string
	scrollFoot string
}

func helpToolsHash(tools []Tool) uint64 {
	h := fnvAddUint64(fnvOffset64, uint64(len(tools)))
	for _, t := range tools {
		h = fnvAddString(h, t.Key)
		h = fnvAddString(h, t.Name)
	}
	return h
}

func (m *model) currentHelpCacheKey() (helpCacheKey, bool) {
	if !m.st.matchesRenderer() {
		return helpCacheKey{}, false
	}
	return helpCacheKey{
		width:          m.width,
		height:         m.height,
		keymapHash:     m.keys.resolved().hash,
		toolsHash:      helpToolsHash(m.tools),
		toolsLen:       len(m.tools),
		watch:          m.watch,
		pauseAvailable: m.pauseAvailable(),
		bluetooth:      m.actionAvailable(actBluetooth),
		update:         m.actionAvailable(actUpdate),
		networkMap:     m.networkMap,
		svcOpen:        m.svc.host != "",
		hasLANHosts:    len(m.cur.lanHosts) > 0,
		renderer:       m.st.spanRenderer,
		colorProfile:   m.st.spanProfile,
		darkBg:         m.st.spanDarkBg,
		keySpan:        m.st.keySpan,
		faintSpan:      m.st.faintSpan,
		titleSpan:      m.st.panelTitleSpan,
	}, true
}

func (m *model) helpCacheHit() bool {
	if !m.help.valid {
		return false
	}
	if m.help.scrolls && m.helpVP.TotalLineCount() == 0 {
		return false
	}
	key, ok := m.currentHelpCacheKey()
	return ok && m.help.key == key
}

// helpBound reports whether a key in this mode resolves to act. A binding that
// only one mode answers, such as pause in Watch Mode, is not listed elsewhere.
func (m *model) helpBound(ctx keyContext, act keyAction) bool {
	// Pause is listed only once a check can be paused, so the sheet never names a
	// key that the session would refuse.
	if act == actPause && !m.pauseAvailable() {
		return false
	}
	for _, seq := range m.keys.keysFor(ctx, act) {
		var got keyAction
		var ok bool
		if seq == " " || isSimpleKeyToken(seq) {
			got, ok = m.lookupSeq(ctx, seq)
		} else {
			got, ok = m.lookupKey(ctx, splitSeq(seq))
		}
		if ok && got == act {
			return true
		}
	}
	return false
}

// helpTextWidth is the room a column of the sheet needs beside its keys.
const helpTextWidth = 24

// helpContent is generated from the same actions and bindings used by dispatch.
func (m *model) helpContent() string {
	var labels [numContexts][numKeyActions]string
	keyWidth := 8
	for _, def := range actionDefs {
		for ctx := range def.help {
			lbl := m.keys.label(ctx, def.act)
			labels[ctx][def.act] = lbl
			keyWidth = max(keyWidth, textWidth(lbl))
		}
	}
	// A description wraps in its own column, with a hanging indent, rather than
	// running past the terminal: the display rows the terminal would hard-wrap
	// it into are not in MaxHeight's accounting, so they would push the bottom
	// of the sheet off the screen. A terminal narrower than that indent falls
	// back to wrapping the whole row.
	indentLen := 2 + keyWidth + 2
	indent := padSpaces(indentLen)
	// With room for it the sheet is two columns: the keys of the run, and beside
	// them the tools and the keys of a long output. All of it is then in view on
	// most screens, where one column took two or three pages.
	const gutter = "  "
	width := m.width
	col := (m.width - len(gutter)) / 2
	two := col >= indentLen+helpTextWidth
	if two {
		width = col
	}
	writeRow := func(dst *strings.Builder, k, desc string) {
		keyPad := padSpaces(max(keyWidth-textWidth(k), 0) + 2)
		if width > 0 && width <= indentLen {
			dst.WriteString(wrapText("  "+m.st.renderKey(k)+keyPad+m.st.renderFaint(desc), width))
			dst.WriteByte('\n')
			return
		}
		wrapped := wrapText(desc, width-indentLen)
		dst.WriteString("  ")
		m.st.writeSpan(dst, m.st.keySpan, k, &m.st.key)
		dst.WriteString(keyPad)
		if !strings.Contains(wrapped, "\n") {
			m.st.writeSpan(dst, m.st.faintSpan, wrapped, &m.st.faint)
		} else {
			first := true
			for ln := range strings.SplitSeq(wrapped, "\n") {
				if !first {
					dst.WriteByte('\n')
					dst.WriteString(indent)
				}
				first = false
				m.st.writeSpan(dst, m.st.faintSpan, ln, &m.st.faint)
			}
		}
		dst.WriteByte('\n')
	}
	// Both sections are generated from the same table dispatch indexes.
	listed := func(ctx keyContext, def actionDef) (actionHelp, bool) {
		help, ok := def.help[ctx]
		if !ok || !m.helpBound(ctx, def.act) {
			return actionHelp{}, false
		}
		return help, true
	}
	var b, right strings.Builder
	b.Grow(4096)
	beside := &b
	if two {
		beside = &right
	}
	title := m.wrap(m.st.renderPanelTitle("Keys")) + "\n"
	// The list context is sectioned by the same groups the Actions menu is
	// sorted into, so the sheet and the menu teach one hierarchy rather than
	// two orders of the same keys. It is also what separates the drill-down
	// tools from the built-in actions: as one flat list they read as more
	// vocabulary to learn rather than as the installed binaries they are.
	for group := range groupNames {
		dst := &b
		if actionGroup(group) == groupTools {
			dst = beside
		}
		wroteHeader := false
		writeGroupHeader := func() {
			if !wroteHeader {
				wroteHeader = true
				dst.WriteString(m.wrap(m.st.renderFaint(groupNames[group])))
				dst.WriteByte('\n')
			}
		}
		for _, def := range actionDefs {
			help, ok := listed(ctxList, def)
			if !ok || m.actionGroupFor(def.act) != actionGroup(group) {
				continue
			}
			writeGroupHeader()
			writeRow(dst, labels[ctxList][def.act], help.details)
		}
		if actionGroup(group) == groupTools {
			for _, tool := range m.tools {
				writeGroupHeader()
				// In Watch Mode a built-in key resolves before a tool hotkey, so
				// the tool has no key there and only the Actions menu reaches it.
				if _, builtIn := m.lookupSeq(ctxList, tool.Key); builtIn {
					writeRow(dst, "", tool.Name+" (in Actions)")
					continue
				}
				writeRow(dst, tool.Key, tool.Name)
			}
		}
	}
	if beside.Len() > 0 {
		beside.WriteByte('\n')
	}
	beside.WriteString(m.wrap(m.st.renderPanelTitle("Output viewer")))
	beside.WriteByte('\n')
	for _, def := range actionDefs {
		if help, ok := listed(ctxViewer, def); ok {
			writeRow(beside, labels[ctxViewer][def.act], help.details)
		}
	}
	if !two {
		return title + b.String()
	}
	var sheet strings.Builder
	sheet.Grow(b.Len() + 2*right.Len() + 2048)
	sheet.WriteString(title)
	for l, r := b.String(), right.String(); l != "" || r != ""; {
		var row, next string
		row, l, _ = strings.Cut(l, "\n")
		next, r, _ = strings.Cut(r, "\n")
		sheet.WriteString(row)
		sheet.WriteString(padSpaces(col - textWidth(row) + len(gutter)))
		sheet.WriteString(next)
		sheet.WriteByte('\n')
	}
	return sheet.String()
}

func (m *model) helpScrollFooter() string {
	var kv []string
	addPair := func(a, b keyAction, desc string) {
		if label := m.keys.pairLabel(ctxViewer, a, b); label != "" {
			kv = append(kv, label, desc)
		}
	}
	addPair(actUp, actDown, "scroll")
	addPair(actPageUp, actPageDown, "page")
	addPair(actHalfPageUp, actHalfPageDown, "half page")
	addPair(actTop, actBottom, "top/bottom")
	return renderHelpKeys(&m.st, m.width, append(kv, "other key", "close")...)
}

func (m *model) helpFullView() string {
	return m.helpContent() + "\n" + renderHelpKeys(&m.st, m.width, "any key", "close")
}

func (m *model) helpScrolls() bool {
	m.st.syncRenderer()
	if m.helpCacheHit() {
		return m.help.scrolls
	}
	return m.height > 0 && strings.Count(m.helpFullView(), "\n")+1 > m.height
}

func (m *model) refreshHelpViewport(reset bool) {
	m.st.syncRenderer()
	if m.helpCacheHit() {
		if reset && m.help.scrolls {
			m.helpVP.GotoTop()
		}
		return
	}
	key, cacheable := m.currentHelpCacheKey()
	content := m.helpContent()
	fullView := content + "\n" + renderHelpKeys(&m.st, m.width, "any key", "close")
	scrolls := m.height > 0 && strings.Count(fullView, "\n")+1 > m.height
	if !scrolls {
		m.helpVP = newTextViewport(max(m.width, 1), 1)
		m.help = helpCache{
			key:      key,
			valid:    cacheable,
			scrolls:  false,
			fullView: fullView,
		}
		return
	}
	offset := m.helpVP.YOffset
	foot := m.helpScrollFooter()
	m.helpVP.Width = max(m.width, 1)
	m.helpVP.Height = m.height - 1 - lipgloss.Height(foot)
	if m.helpVP.Height < viewMinRows-2 {
		foot = renderHelpKeys(&m.st, m.width, m.keys.pairLabel(ctxViewer, actUp, actDown), "scroll", "other key", "close")
		if lipgloss.Height(foot) > 1 {
			foot = renderHelpKeys(&m.st, m.width, "other key", "close")
		}
		m.helpVP.Height = max(m.height-1, 1)
		content = strings.TrimRight(content, "\n") // or a window of two rows ends empty
	}
	m.helpVP.SetContent(content)
	if reset {
		m.helpVP.GotoTop()
	} else {
		m.helpVP.SetYOffset(offset)
	}
	m.help = helpCache{
		key:        key,
		valid:      cacheable,
		scrolls:    true,
		scrollFoot: foot,
	}
}

// helpOverlay shows the complete sheet when it fits, otherwise the same
// viewport controls used by the output and incident viewers reveal every row.
func (m model) helpOverlay() string {
	m.st.syncRenderer()
	if !m.helpCacheHit() {
		m.refreshHelpViewport(m.helpVP.TotalLineCount() == 0)
	}
	if !m.help.scrolls {
		return m.help.fullView
	}
	total := m.helpVP.TotalLineCount()
	top := m.helpVP.YOffset + 1
	// The first key of two that waits may take a row of the sheet.
	foot := m.chordHint(m.help.scrollFoot)
	rows := m.height - lipgloss.Height(foot)
	if rows < 1 {
		return foot // two rows, and both name keys
	}
	if m.helpVP.Height+1+lipgloss.Height(m.help.scrollFoot) > m.height {
		return clipLines(m.helpVP.View(), rows) + "\n" + foot
	}
	bottom := min(m.helpVP.YOffset+min(m.helpVP.Height, rows-1), total)
	context := fmt.Sprintf("lines %d-%d of %d", min(top, bottom), bottom, total)
	if m.width > 0 && len(context) > m.width {
		context = ansi.Truncate(context, m.width, "")
	}
	return clipLines(m.helpVP.View(), rows-1) + "\n" + m.st.renderFaint(context) + "\n" + foot
}

func (m *model) detailsHeader() string {
	if m.updateHelp {
		return m.wrap(m.st.panelTitle.Render("Update available: " + m.updateLatest))
	}
	if m.bluetooth != nil {
		return m.st.panelTitle.Render("Bluetooth adapters · local snapshot")
	}
	rows := m.checkRows()
	name, at, total := "selected check", 0, len(rows)
	if m.selected >= 0 && m.selected < len(m.probes) {
		name = m.probes[m.selected].Name
		at = slices.Index(rows, m.selected) + 1
	}
	title := detailsTitle
	if m.why != nil && m.whyRows() != nil {
		title = "Why"
	}
	return m.st.panelTitle.Render(fmt.Sprintf("%s: %s · check %d of %d", title, name, at, total))
}

func (m *model) detailsContent() string {
	if m.updateHelp {
		return wrapText(m.updateText(), max(m.width, 1))
	}
	if m.bluetooth != nil {
		return wrapText(m.bluetooth.text, max(m.width, 1))
	}
	rows := m.detailRows(m.toolbox && !m.chainRan(), max(m.width, 1))
	if len(rows) > 0 {
		rows = rows[1:]
	}
	if m.why != nil && m.whyRows() != nil {
		// No room for the technical account beside the result, so what it says
		// and advises stands here with the reasons.
		_, summary, portal := m.verdictWords(m.watchPauseState())
		account := []string{m.st.renderFaint("Technical: " + summary)}
		if detail := m.results[m.probes[m.selected].ID].Detail; !strings.Contains(ansi.Strip(strings.Join(m.whyRows(), "\n")), detail) {
			account = append(account, m.st.renderFaint("Evidence: "+detail)) // whole, because this view scrolls
		}
		var advice []string
		if _, advised := m.remediation(); advised {
			for _, line := range m.answerRemediation(false) {
				advice = append(advice, strings.TrimPrefix(line, "  "))
			}
		} else if fix := m.results[m.probes[m.selected].ID].Fix; fix != "" {
			advice = append(advice, m.st.renderFaint("Fix: "+fix))
		}
		if exit, _ := m.overlayExit(); exit != "" && !portal {
			if next, ok := strings.CutPrefix(m.nextStep(m.probes[m.selected].ID), "Next: "); ok {
				advice = append(advice, "Next: "+exit+", then "+next) // the key does nothing in here
			}
		}
		if len(advice) > 0 {
			account = append(append(account, "", m.st.renderPanelTitle("What to do")), advice...)
		}
		for _, row := range rows {
			if !strings.HasPrefix(row, " ") { // a title: Confidence, Evidence, Ruled out
				account, row = append(account, ""), m.st.renderPanelTitle(row)
			}
			account = append(account, row)
		}
		rows = account
	}
	// Use the same reading as the inline section, including any rows the
	// compact result deferred to this viewer.
	if len(rows) == 0 {
		rows = []string{m.st.faint.Render("Nothing to show yet.")}
	}
	return lipgloss.NewStyle().Width(max(m.width, 1)).Render(strings.Join(rows, "\n"))
}

func (m *model) detailsFooter() string {
	var kv []string
	addPair := func(a, b keyAction, desc string) {
		if label := m.keys.pairLabel(ctxViewer, a, b); label != "" {
			kv = append(kv, label, desc)
		}
	}
	addPair(actUp, actDown, "scroll")
	addPair(actPageUp, actPageDown, "page")
	addPair(actTop, actBottom, "top/bottom")
	if exit, does := m.overlayExit(); exit != "" {
		kv = append(kv, exit, does)
	}
	return m.chordHint(renderHelpKeys(&m.st, m.width, kv...))
}

func (m *model) refreshDetailsViewport(reset bool) {
	offset := m.detailsVP.YOffset
	m.detailsVP.Width = max(m.width, 1)
	m.fitDetailsViewport()
	m.detailsVP.SetContent(m.detailsContent())
	if reset {
		m.detailsVP.GotoTop()
	} else {
		m.detailsVP.SetYOffset(offset)
	}
}

func (m *model) detailsChrome() (string, string, bool) {
	return m.viewChrome(m.wrap(m.detailsHeader()), m.quitNoticeAbove(m.detailsFooter()), m.detailsHeader())
}

// fitDetailsViewport gives the text the rows that the title, the keys and a
// message leave.
func (m *model) fitDetailsViewport() {
	rows := 20
	if m.height > 0 {
		rows = m.viewRows(m.detailsChrome())
	}
	m.detailsVP.fit(rows)
}

func (m *model) detailsView() string {
	m.fitDetailsViewport() // a started key can take a row as well
	total := m.detailsVP.TotalLineCount()
	top := min(m.detailsVP.YOffset+1, total)
	bottom := min(m.detailsVP.YOffset+m.detailsVP.Height, total)
	context := fmt.Sprintf("lines %d-%d of %d", min(top, bottom), bottom, total)
	if m.width > 0 {
		context = ansi.Truncate(context, m.width, "")
	}
	context = m.st.renderFaint(context)
	if m.canBrowseDetails() {
		hint := m.st.renderKey("←/→") + " change check"
		if textWidth(context)+textWidth(hint) < m.width {
			context = labelRight(context, hint, m.width)
		}
	}
	header, footer, full := m.detailsChrome()
	return m.viewFrame(header, m.detailsVP.View(), context, footer, full)
}

func (m *model) noticeView() string {
	if m.notice == "" {
		return ""
	}
	if m.notice == ctrlCNotice {
		return m.st.warn.Render("! " + m.notice)
	}
	if m.notice == watchStartGuidance {
		return m.notice
	}
	if m.noticeOK {
		return m.st.pass.Render("✓ " + m.notice)
	}
	return m.st.fail.Render("✗ " + m.notice)
}

// quitNoticeAbove puts the armed-quit notice over the keys of what has the
// keyboard. They still work, so they stay on screen.
func (m *model) quitNoticeAbove(footer string) string {
	if m.notice == ctrlCNotice {
		return m.wrap(m.noticeView()) + "\n" + footer
	}
	return footer
}

// quitNoticeFooter shows the armed-quit notice in place of the keys, where the
// rows are counted and there is none to spare: the next Ctrl+C quits the whole
// program, and that must not go unseen. The keys come back as it clears.
func (m *model) quitNoticeFooter(footer string) string {
	if m.notice == ctrlCNotice {
		return m.wrap(m.noticeView())
	}
	return footer
}

// banner is the full-width guidance block under the header: what is happening,
// what it means in plain English, and, on a failure, what to do about it and
// which tool to reach for next.
func (m model) banner() string { return m.bannerFor(true) }

func (m *model) bannerFor(elaborate bool) string {
	account := m.account()
	return m.bannerWith(elaborate, m.stepKeys(account), account)
}

func (m *model) bannerWith(elaborate bool, keys string, account techAccount) string {
	if m.toolbox && !m.chainRan() {
		restart := m.keys.label(ctxList, actRestart)
		actions := m.keys.label(ctxList, actActions)
		switch {
		case restart == "" && actions == "":
			return "Network toolbox"
		case restart == "":
			return m.st.renderSel(actions + " browse tools")
		case actions == "":
			return m.st.renderKey(restart) + " start checks"
		}
		return m.st.renderSel(actions+" browse tools") + " · " + m.st.renderKey(restart) + " start checks"
	}
	// A paused run never shows the spinner: no new pass starts while paused. A
	// run with no confirmed pass has no verdict to show. A pass that started
	// before the pause and is still finishing gets its finishing line above the
	// last confirmed verdict, drawn from m.published and never from the partial
	// results of the pass in flight.
	w := m.watchPauseState()
	if m.paused {
		if w.lastPassAt.IsZero() {
			return m.pausedText(w, watchPausedBanner(w))
		}
		if !m.allDone() {
			finishing := m.pausedText(w, watchPausedBanner(w))
			if !m.confirmedPlan() {
				return finishing
			}
			done := *m
			done.results = m.published
			done.analysisReady = false
			done.refreshAnalysis()
			verdict := done.verdictBanner(elaborate, w, keys, account)
			if !w.finishing {
				return verdict // nothing runs, and the note in it names the way back
			}
			return finishing + "\n" + verdict
		}
	}
	if !m.allDone() {
		return m.spinner.View() + " Checking your connection" + m.activity() + "…"
	}
	return m.verdictBanner(elaborate, w, keys, account)
}

// verdictWords is what the answer says before any of it is laid out: the plain
// words, the diagnosis's own sentence, and whether a sign-in page is the cause.
func (m *model) verdictWords(w watchPause) (plain diagnostic.Explanation, summary string, portal bool) {
	a := m.currentAnalysis()
	verdict := a.diagnosis.Verdict
	plain, summary = a.explanation, a.diagnosis.Summary
	if verdict == diagnostic.VerdictNetwork {
		portal = len(a.diagnosis.Findings) > 0 && a.diagnosis.Findings[0].ID == diagnostic.DiagnosisCaptivePortal
		if portal {
			plain.TryFirst = "" // One trust-first action below, independent of geometry.
		}
	}
	if label, code, reused := m.httpAnswer(verdict); code != 0 {
		plain.Headline = fmt.Sprintf("%s answered with status %d", label, code)
		plain.Meaning = "Something answered. This did not test whether the app works."
		switch {
		case code == 511:
			plain.Headline = "This network may need you to sign in (511)"
			plain.Meaning = "The network may have answered instead of the site."
			plain.TryFirst = "Open a web page in your browser to check for a sign-in. Sign in only if you know this network."
		case code >= 500:
			// A gateway can send 502 or 504 for a site it never reached, so
			// name the error and not who is at fault.
			plain.Headline = fmt.Sprintf("Connected, but got an error (%d)", code)
			if label == "HTTP on port 80" { // HTTPS was not checked
				plain.Headline = fmt.Sprintf("Connected, but port 80 answered with an error (%d)", code)
			}
			plain.Meaning = "Your connection reached a server, which answered with an error."
			plain.TryFirst = "Open it in your browser. If you see an error there too, try again later."
		}
		summary = fmt.Sprintf("HEAD / received %s %d; application health was not tested.", label, code)
		switch {
		case reused:
			plain.Headline = fmt.Sprintf("Earlier %s answer: status %d", label, code)
			plain.Meaning = "Watch reused an earlier HEAD response. It did not test whether the app works."
			plain.TryFirst = ""
			summary = fmt.Sprintf("No new %s response was measured in this pass.", label)
		case w.paused:
			plain.Headline = "Last completed pass: " + plain.Headline
			summary = "Last completed pass: " + summary
			plain.TryFirst = ""
		}
	}
	return plain, summary, portal
}

// verdictBanner is the banner for a run whose verdict is shown: the answer, the
// note that qualifies it while paused, and the guidance under it. w is the pause
// state the note is drawn from. keys and account are the live run's, whose checks
// can still be running when the verdict is the last pass's.
func (m *model) verdictBanner(elaborate bool, w watchPause, keys string, account techAccount) string {
	verdict := m.currentAnalysis().diagnosis.Verdict
	st := m.answerStatus(verdict)
	plain, summary, portal := m.verdictWords(w)
	// Bold as well as coloured: the panel titles under this sentence are bold,
	// and the answer must not be the lighter of the two. A terminal that
	// renders no attributes at all drops both together, which is why the
	// hierarchy is carried by position, by the glyph and by the labels below,
	// and never by weight alone.
	//
	// The plain-language answer leads, for a reader with no networking
	// vocabulary, and the diagnosis's own technical sentence follows it as
	// the first line of evidence for a reader who has it.
	lines := make([]string, 0, 8)
	headline := m.st.renderStatusBold(st, probeGlyph(st)+" "+plain.Headline)
	// The verdict is from the last completed pass while paused, so the note sits
	// under the headline where it qualifies that verdict in every layout. Where a
	// long name fills the screen, the way back goes first: two rows hold it.
	note := watchVerdictNote(w)
	if back, rest, ok := strings.Cut(note, ". "); ok && m.height > 0 && strings.Count(m.answerWrap(headline), "\n")+3 > m.height {
		lines, note = append(lines, "  "+m.pausedText(w, back+".")), rest
	}
	lines = append(lines, headline)
	if note != "" {
		lines = append(lines, "  "+m.pausedText(w, note))
	}
	step := plain.TryFirst != "" && (elaborate || account == accountClosed)
	if step {
		lines = append(lines, "  "+m.st.renderPanelTitle("Next step:")+" "+plain.TryFirst)
	}
	if elaborate {
		meaning := plain.Meaning
		switch n := plain.Unexplained; {
		case n == 1:
			meaning += " 1 other failed check, marked ✗ below, is not explained by this."
		case n > 1:
			meaning += fmt.Sprintf(" %d other failed checks, marked ✗ below, are not explained by this.", n)
		}
		if meaning != "" {
			lines = append(lines, "  "+strings.TrimSpace(meaning))
		}
		if keys := m.goodKeys(); keys != "" && !step && m.answerRow() < 0 {
			lines = append(lines, "  "+keys)
		}
	}
	// A gap parts what a beginner acts on from the technical account.
	if step && keys != "" {
		lines = append(lines, "  "+keys)
		if account == accountClosed {
			return strings.Join(lines, "\n")
		}
		lines = append(lines, "")
	}
	// The endpoint is already on the short context row. Retain the limit of a
	// successful header-only check instead of the duplicate healthy summary.
	if !elaborate && verdict == diagnostic.VerdictOK && m.compactReplyLimit() {
		lines = append(lines, "  The page and sign-in were not tested.")
	} else if verdict != diagnostic.VerdictOK || summary != m.diagnosis().Summary || len(m.probes) == 0 || m.expanded || !m.keys.bound(ctxList, actExpand) {
		// The diagnosis of a good result only says again what the marks show, so it
		// waits for the expanded run. What an answer's status leaves open is no
		// repetition, and stays.
		lines = append(lines, "  "+m.st.renderFaint("Technical: "+summary))
	}
	// All three lines under the verdict follow the row the diagnosis blames
	// rather than the first failing row: a path MTU black hole fails TLS but
	// the evidence and the remedy are both on the Path MTU row, and a "Fix:"
	// taken from one row with a "Next:" taken from another sends the reader
	// two ways at once.
	i := m.answerRow()
	if i < 0 {
		return strings.Join(lines, "\n")
	}
	blamed := m.probes[i].ID
	// The row's own hint is shown here only when the diagnosis reached no
	// action of its own. Where it did, the two say the same thing one level
	// apart ("lower the interface MTU" against "Try a lower MTU on the path"),
	// and two adjacent lines of the same instruction make the primary answer
	// longer without making it say more. The hint is not dropped: it carries
	// the dates, names and commands only the probe held, so it moves down to
	// that row's Details, which is the row the cursor is already parked on.
	//
	// This is structural rather than a judgement about particular wordings.
	// Every diagnosis that blames a row also reaches a remediation about it,
	// so the pair appears together or not at all.
	_, advised := m.remediation()
	if fix := m.results[blamed].Fix; fix != "" && !advised {
		lines = append(lines, "  "+m.st.renderFaint("Fix: "+fix))
	}
	if !portal {
		if next := m.nextStep(blamed); next != "" {
			lines = append(lines, "  "+next)
		}
	}
	// The evidence comes last, because it is what supports the answer rather
	// than what the reader does about it. One row: it is quoted here to save
	// the reader a trip to the Checks panel for the "why", not to reproduce
	// the panel, and the cursor is already parked on the row that holds the
	// whole of it.
	if line, _ := m.evidenceLine(m.results[blamed].Detail); line != "" {
		lines = append(lines, m.st.renderFaint(line))
	}
	return strings.Join(lines, "\n")
}

// activity is what the run is doing now, in words that need no networking
// vocabulary: the first probe in chain order that has started and not
// reported. Empty between probes and for a probe with no phrase of its own.
func (m *model) activity() string {
	for _, p := range m.probes {
		if _, done := m.results[p.ID]; done || !m.started[p.ID] {
			continue
		}
		host := "the target"
		if m.target != nil {
			host = m.target.Host
		}
		switch p.ID {
		case diagnostic.ProbeIface:
			return ": this computer's network connection"
		case diagnostic.ProbeInternet, diagnostic.ProbeQUIC:
			return ": reaching the internet"
		case diagnostic.ProbeProxy:
			return ": the proxy"
		case diagnostic.ProbeDNS, diagnostic.ProbeDNSPublic, diagnostic.ProbeDNSEncrypted:
			return ": looking up names"
		case diagnostic.ProbeTargetTCP:
			return ": reaching " + host
		case diagnostic.ProbePMTU:
			return ": larger transfers to " + host
		case diagnostic.ProbeTLS:
			return ": the secure connection to " + host
		case diagnostic.ProbeHTTP, diagnostic.ProbeHTTPS, diagnostic.ProbeSSH, diagnostic.ProbeSMTP:
			return ": the service at " + host
		}
	}
	return ""
}

// offersLocalDevices opens the local-device workflow to a reader with
// no failure to chase. A finished targetless run on a private network has
// nothing else to suggest, and finding another device is the part of netdoc
// least likely to be stumbled upon. False everywhere else, including on a
// machine with no private IPv4 network to sweep, where the key would only
// answer that there is nothing to map.
func (m *model) offersLocalDevices() bool {
	if m.target != nil || m.networkMap {
		return false
	}
	_, cidr := m.discoveryNetwork()
	return cidr != ""
}

// evidenceLine is the answer block's quote of a probe's finding, clipped to one
// terminal row, plus whether the whole finding fit inside it. The clip is what
// holds the evidence to one line however long a probe's detail runs: some of
// them are a paragraph, and supporting evidence that reflows into six rows
// crowds out the answer it is supporting. The Details panel reads the second
// return to decide whether it still has the rest of that finding to add. Empty
// detail yields an empty line, and the caller drops it rather than labelling
// nothing.
func (m *model) evidenceLine(detail string) (line string, whole bool) {
	if detail == "" {
		return "", true
	}
	line = "  Evidence: " + detail
	if m.width <= 0 {
		return line, true
	}
	clipped := truncateText(line, m.width, "…")
	return clipped, clipped == line
}

// compactReplyLimit is presentation only. A replayed reply or an unmeasured
// companion response is not eligible for the one-shot short overview.
func (m *model) compactReplyLimit() bool {
	if m.height < 7 || m.height > 8 || m.width < 60 || m.target == nil ||
		m.target.Proto != diagnostic.ProtoTLSHTTP || m.watch || m.toolbox || m.networkMap || m.hasJob() ||
		m.actionsOpen || m.entering || m.confirmTool != nil || m.theming || m.verifying ||
		m.retestInlineShown() {
		return false
	}
	http, httpOK := m.results[diagnostic.ProbeHTTP].FreshHTTPResponseCode()
	https, httpsOK := m.results[diagnostic.ProbeHTTPS].FreshHTTPResponseCode()
	return httpOK && httpsOK && http >= 200 && http < 300 && https >= 200 && https < 300
}

// answerRow is the probe row the answer block above the panels is quoting: the
// row the finished diagnosis blames, and -1 when the run is unfinished or the
// diagnosis blames no row. The Details panel reads it to avoid printing the
// same finding twice, a few rows apart, in two different places.
func (m *model) answerRow() int {
	if !m.allDone() {
		return -1
	}
	return m.focusRow()
}

// probeOrder is the run's probe IDs in DAG order, which is what the diagnosis
// reads. It deliberately reports nothing about which row failed: the blamed
// row is the diagnosis's call alone, and focusRow is the only place that asks.
func (m *model) probeOrder() []diagnostic.ProbeID {
	return m.currentAnalysis().order
}

// verdictStatus is the presentation severity of a finished run, and the
// diagnosis verdict is the only thing that decides it. A degraded verdict may
// legitimately carry a failed row (QUIC blocked while TCP carries the traffic,
// encrypted DNS blocked while plain DNS resolves), so painting the banner red
// for any failed row would contradict the sentence printed next to it.
func verdictStatus(verdict string) diagnostic.Status {
	switch verdict {
	case diagnostic.VerdictOK:
		return diagnostic.StatusPass
	case diagnostic.VerdictDegraded:
		return diagnostic.StatusWarn
	}
	return diagnostic.StatusFail
}

// focusRow is the probe row a finished run should put the cursor on and take
// its drill-down from: the row the diagnosis blames, which is the row the
// verdict names when it names one and otherwise the first failing row. -1 when
// the run blames no row at all.
//
// The choice is the diagnosis's, not this function's: it asks for the blamed
// row and only maps it to a list index. The first-failure scan that remains is
// about the list rather than the diagnosis, for the case where the blamed probe
// has no row to put a cursor on.
func (m *model) focusRow() int {
	blamed := m.diagnosis().Blamed
	first := -1
	for i, probe := range m.probes {
		// A probe with no row cannot be the row to send the reader to, and
		// putting the cursor there would leave the Details panel describing a
		// row the list does not offer.
		if !hasCheckRow(probe.ID) {
			continue
		}
		if probe.ID == blamed {
			return i
		}
		if first < 0 && m.results[probe.ID].Status == diagnostic.StatusFail {
			first = i
		}
	}
	return first
}

// changedRow reports whether a probe's status differs from the one it reported
// in the previous completed watch pass.
//
// It answers only for a pass that has finished. While the next one runs the
// rows on screen are that pass's partial results, and the history still
// describes the pass before them, so a marker placed then would label a row
// for a comparison it is not part of. Completion to the next restart is
// exactly the window where the two are the same thing.
//
// The history is the single source of truth: recordRun already appends one
// status per probe per pass, so the previous pass is the entry before the last
// one and there is no second copy of it to keep in step.
func (m *model) changedRow(id diagnostic.ProbeID) bool {
	if !m.watch || !m.allDone() {
		return false
	}
	history := m.runHistory[id]
	return len(history) >= 2 && history[len(history)-1] != history[len(history)-2]
}

// changedFocus is the row a completed watch pass sends the cursor to: the
// first changed row in probe order that is not already explained as downstream
// of another one, and otherwise the first changed row. -1 when the pass
// changed nothing, which is what leaves an identical pass's cursor where the
// reader last saw it instead of yanking it back to the same verdict every few
// seconds.
//
// Downstream is read off what the run already decided rather than from a
// second diagnosis: the failures Collateral has already marked as the same
// outage seen again. The rest is probe order, which is the DAG's own order, so
// a rung that went down is already ahead of everything that never got to run
// behind it. That is what puts the cursor on DNS rather than on the target
// connect DNS took down with it.
func (m *model) changedFocus() int {
	collateral := m.currentAnalysis().collateral
	first := -1
	for i, probe := range m.probes {
		if !hasCheckRow(probe.ID) || !m.changedRow(probe.ID) {
			continue
		}
		if first < 0 {
			first = i
		}
		if collateral[probe.ID] {
			continue
		}
		return i
	}
	return first
}

// focusTarget is the row a completed run puts the cursor on. Outside watch
// mode, and on a watch pass with nothing yet to compare against, that is the
// row the diagnosis blames, which is what a single run has always done. Once a
// previous pass exists, a watch pass moves the cursor only for a change, so
// the ordinary case of nothing happening is a screen that holds still.
//
// recordRun appends one status per probe per pass, so any row's history length
// says whether there is a baseline at all, and a target switch clears the map
// so the first pass after it starts over without one.
func (m *model) focusTarget() int {
	if !m.watch || len(m.probes) == 0 || len(m.runHistory[m.probes[0].ID]) < 2 {
		return m.focusRow()
	}
	return m.changedFocus()
}

// compactRows is the Checks panel's default row set: of the probes that have a
// row at all (see checkRows), the indices worth reading, and how many rows
// that left behind. A finished run keeps every Fail and Warn, every Skip that
// no other row explains, the row the diagnosis blames
// (a path MTU black hole rests on a Warn, so severity alone would drop the one
// row the verdict sends the reader to), and the cursor row (the Details panel
// is showing it, and a panel describing a row the list does not offer is worse
// than the row it costs). Everything else is one summary line. Nothing is
// hidden while the run is still going, while the reader has expanded the list,
// or when the expand action has no key to reach it by.
//
// A check that could not run because its prerequisite failed says nothing the
// failed row does not say, and one failed name lookup skips six of them.
//
// N/A rows collapse alongside the passing ones: an unset proxy or an
// unreachable second-opinion resolver is not something to act on, and the
// Checks panel answers what needs attention. Their evidence is not lost,
// because the cursor still walks every row and a hidden row the cursor lands
// on comes back with the Details panel that describes it.
//
// The blamed row comes from focusRow, so the list and the banner cannot
// disagree about which row matters. Every row the diagnosis can name today is
// also a Warn, so that clause currently keeps nothing the severity test would
// have dropped; it stays because the row worth reading is the diagnosis's
// call, not a severity comparison made over here.
func (m *model) compactRows() (shown []int, hidden hiddenRows) {
	all := m.checkRows()
	if m.expanded || !m.allDone() || !m.keys.bound(ctxList, actExpand) {
		return all, hidden
	}
	blamed := m.focusRow()
	for _, i := range all {
		probe := m.probes[i]
		// A row that changed this watch pass stays on screen whatever it
		// changed to: a check that just came back is the news of the pass, and
		// collapsing it because passing rows collapse would hide the one line
		// the reader was waiting for. It collapses again on the next pass that
		// leaves it alone, and none of this touches the expand state.
		if i == blamed || i == m.selected || m.changedRow(probe.ID) {
			shown = append(shown, i)
			continue
		}
		switch status := m.shownStatus(probe.ID); {
		case status == diagnostic.StatusPass:
			hidden.pass++
		case status == diagnostic.StatusNA:
			hidden.na++
		case status == diagnostic.StatusSkip && m.prerequisiteFailed(probe):
			hidden.skip++
		default:
			shown = append(shown, i)
		}
	}
	return shown, hidden
}

// hiddenRows counts the rows compactRows left out, by what they say.
type hiddenRows struct{ pass, na, skip int }

// prerequisiteFailed says whether a check could not run because of another
// row: a failed one, which always has its row, or one skipped itself.
func (m *model) prerequisiteFailed(p diagnostic.Probe) bool {
	return slices.ContainsFunc(p.Deps, func(id diagnostic.ProbeID) bool {
		s := m.results[id].Status
		return s == diagnostic.StatusFail || s == diagnostic.StatusSkip
	})
}

// hasCheckRow reports whether a probe is worth a row in the Checks panel.
//
// The Wi-Fi probe is not. Its whole result is the network name, and the
// context strip under the banner already prints that name from the same
// result ("Wi-Fi: homewifi"), so the row is the same fact a second time. It
// carries no actionable finding to lose either: the probe reports Pass with
// the name or N/A without it, never a Warn or a Fail, and the interface row
// beside it is the one that speaks when the link itself is the problem. The
// probe keeps running: the context strip, the report, and the JSON output all
// read its result.
func hasCheckRow(id diagnostic.ProbeID) bool { return id != diagnostic.ProbeSSID }

// checkRows is the probe indices the Checks panel offers as rows, in probe
// order. It is also the list the cursor walks: an index that is not in here is
// a cursor position with no row under it and a Details panel describing
// something the reader cannot see.
func (m *model) checkRows() []int {
	rows := make([]int, 0, len(m.probes))
	for i, probe := range m.probes {
		if hasCheckRow(probe.ID) {
			rows = append(rows, i)
		}
	}
	return rows
}

// checkMoveKeys are the keys that select another check, or "" where there is no
// other row to select: a hint for them would name keys that do nothing.
func (m *model) checkMoveKeys() string {
	rows := 0
	for i := range m.probes {
		if hasCheckRow(m.probes[i].ID) {
			if rows++; rows == 2 {
				return m.keys.pairLabel(ctxList, actUp, actDown)
			}
		}
	}
	return ""
}

// collapsedChecksRow is the one line the hidden rows are worth. It counts what
// compactRows actually hid, never how many rows passed: the blamed row and the
// cursor row pass too and are still on screen. The counts are named apart,
// because "passed" is a claim about the network, "skipped" says that a check
// did not run, and "N/A" that the question has no answer here.
//
// It sits in the marker column rather than indented with the probe rows,
// which is also what keeps it inside the columns the Checks section has:
// a row that wraps costs the section a second display row, and the block has
// a row budget to stay inside. That budget is why the mixed wording is the
// terse one and why "N/A" is not spelled out.
func (m model) collapsedChecksRow(hidden hiddenRows) string {
	return m.renderCollapsedChecksRow(hidden)
}

func (m *model) renderCollapsedChecksRow(hidden hiddenRows) string {
	passed := "passed"
	if hidden.skip > 0 && hidden.pass > 0 && hidden.na > 0 {
		passed = "ok" // three counts have to fit the row
	}
	var parts []string
	add := func(n int, what string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, what))
		}
	}
	add(hidden.skip, "skipped")
	add(hidden.pass, passed)
	add(hidden.na, "N/A")
	summary := strings.Join(parts, ", ")
	if len(parts) == 1 {
		other := " other checks "
		if strings.HasPrefix(summary, "1 ") {
			other = " other check "
		}
		summary = strings.Replace(summary, " ", other, 1)
	}
	return m.st.renderFaint(fmt.Sprintf("· %s (%s expand)", summary, m.keys.label(ctxList, actExpand)))
}

// probeNextTool maps a blamed probe to the tool hotkey that best
// investigates it.
var probeNextTool = map[diagnostic.ProbeID]string{
	diagnostic.ProbeInternet:  "p",
	diagnostic.ProbeDNS:       "d",
	diagnostic.ProbeTargetTCP: "t",
	diagnostic.ProbePMTU:      "t",
	diagnostic.ProbeTLS:       "c",
	diagnostic.ProbeHTTP:      "c",
	diagnostic.ProbeHTTPS:     "c",
	diagnostic.ProbeSSH:       "t",
	diagnostic.ProbeSMTP:      "t",
}

// nextStep suggests the tool key worth pressing after a failure, e.g.
// "Next: press d for DNS lookup (dig)". Where a built-in action owns the tool's
// key in this mode, the key cannot run the tool: in Watch Mode p pauses, so the
// hint names the Actions menu instead. Empty when no tool applies or could work,
// the binary is missing, or the menu has no key to name.
func (m *model) nextStep(id diagnostic.ProbeID) string {
	key, ok := probeNextTool[id]
	if !ok {
		return ""
	}
	// Ping needs an address, and the name lookup did not find one.
	if key == "p" && m.target != nil && m.target.IP == nil && m.results[diagnostic.ProbeDNS].Status == diagnostic.StatusFail {
		return ""
	}
	for _, t := range m.tools {
		if t.Key != key || !t.Available {
			continue
		}
		if _, builtIn := m.lookupKey(ctxList, []string{key}); builtIn {
			menu := m.keys.label(ctxList, actActions)
			if menu == "" {
				return ""
			}
			return "Next: press " + m.st.renderSel(menu) + " for the Actions menu, then run " + t.Name + " (" + t.Bin + ")"
		}
		return "Next: press " + m.st.renderSel(key) + " for " + t.Name + " (" + t.Bin + ")"
	}
	return ""
}

// jobStatusLine is the "name: status" line for the selected run: a live
// spinner + timer while running, the total duration once it has finished. It
// is the selected run's tab in the strip below, and the strip is what the job
// pane and the output viewer both draw.
func (m *model) jobStatusLine() string {
	s := m.st.renderFaint(m.cur.name+": ") + m.st.renderJobStatus(m.cur.status, m.cur.status.String())
	if m.cur.active != nil {
		return s + " " + m.spinner.View() + m.st.renderFaint(fmt.Sprintf(" %.0fs", time.Since(m.cur.start).Seconds()))
	}
	if m.cur.dur > 0 && m.cur.dur < time.Second {
		s += m.st.renderFaint(fmt.Sprintf(" · %dms", m.cur.dur.Milliseconds()))
	} else if m.cur.dur >= time.Second {
		s += m.st.renderFaint(fmt.Sprintf(" · %.0fs", m.cur.dur.Seconds()))
	}
	if answer := toolAnswer(&m.cur); answer != "" {
		s += m.st.renderFaint(" · ") + answer
	}
	return s
}

// jobTabNameWidth caps a parked run's name in the strip, so one long tool name
// cannot crowd every other tab off the row. Every built-in tool name but the
// longest fits whole.
const jobTabNameWidth = 14

// jobGlyphs is a run's lifecycle in one character, indexed by JobStatus and
// drawn from the alphabet the probe rows already use. A cancelled run takes
// the skip glyph, which is what cancelling one amounts to, and a run that ran
// out of its budget takes the warn glyph rather than a second failure mark, so
// the strip tells a timeout from a failure without asking the reader to see
// colour.
var jobGlyphs = [...]string{"·", "…", "✓", "✗", "○", "!"}

// jobGlyph is how far a run got: the shared spinner while it is still
// streaming, else its terminal glyph in that status's colour.
func (m *model) jobGlyph(j *jobState) string {
	if j.active != nil {
		return m.spinner.View()
	}
	if j.status < 0 || int(j.status) >= len(jobGlyphs) {
		return "?"
	}
	return m.st.renderJobStatus(j.status, jobGlyphs[j.status])
}

// jobStrip is the row of runs the job pane and the output viewer share, in the
// ring order tab walks: the selected run first, keeping the whole status line,
// then the parked ones as name + glyph chips. So tab selects the chip
// immediately right of the selected run, and switching rotates the row left.
// A lone run is the status line and nothing else, which leaves the "›" marker
// as the sign that there is anywhere to switch to. Only the selected run
// spells its status out, so no run's state is written twice on one row.
func (m *model) jobStrip() string {
	line := m.jobStatusLine()
	if !m.hasJob() || len(m.otherJobs) == 0 {
		return line
	}
	line = m.st.renderSel("› ") + line

	chips := make([]string, len(m.otherJobs))
	for i := range m.otherJobs {
		chips[i] = m.st.renderFaint(truncateText(m.otherJobs[i].name, jobTabNameWidth, "…")) +
			" " + m.jobGlyph(&m.otherJobs[i])
	}
	sep := m.st.renderFaint("  ·  ")
	used, sepW := textWidth(line), textWidth(sep)

	// Fill from the left in ring order, so the chips a narrow terminal keeps
	// are the ones tab reaches first, dropping one at a time until the row
	// fits with the counter for whatever is left over. Re-measuring the whole
	// row per drop keeps one definition of "does it fit", and maxParkedJobs
	// bounds how often it can run.
	n := len(chips)
	for m.width > 0 && n > 0 && jobStripWidth(used, sepW, chips, n) > m.width {
		n--
	}
	for _, c := range chips[:n] {
		line += sep + c
	}
	// The counter is the only sign the ring carries on past the last chip, so
	// it yields only to a terminal too narrow for the selected run itself.
	if hidden := len(chips) - n; hidden > 0 && (m.width <= 0 || jobStripWidth(used, sepW, chips, n) <= m.width) {
		line += sep + m.st.renderFaint(fmt.Sprintf("+%d", hidden))
	}
	return line
}

// jobStripWidth is the display width of the strip carrying the first n chips,
// counting the "+N" counter whenever that leaves any of them hidden.
func jobStripWidth(used, sepW int, chips []string, n int) int {
	total := used
	for _, c := range chips[:n] {
		total += sepW + textWidth(c)
	}
	if hidden := len(chips) - n; hidden > 0 {
		total += sepW + textWidth(fmt.Sprintf("+%d", hidden))
	}
	return total
}

// viewerHeader is the viewer's heading, the command line and the run status
// above the viewport, wrapped: nothing else reflows them, and vpHeight has to
// know how many rows they cost.
//
// The heading is what says which screen this is. Without it the viewer opens
// on the same "$ command" row the job pane on the main screen opens with, and
// the two are then told apart only by what is missing from one of them, which
// is not something a reader can check before pressing a key.
func (m *model) viewerHeader() string {
	return m.wrap(m.st.renderPanelTitle(viewerTitle)) + "\n" +
		m.wrap(m.st.renderTitle("$ "+m.cur.display)) + "\n" + m.wrap(m.jobStrip())
}

// outputView is the full-screen scrollable output viewer (Enter).
func (m *model) outputView() string {
	header, footer, full := m.outputChrome()
	if m.height > 0 {
		m.fitViewport(m.viewRows(header, footer, full))
	}
	// The context line is budgeted at exactly one row, so trim it rather than
	// wrap it, since a long filter is the usual way it outgrows the terminal.
	ctx := m.vpContext()
	if m.width > 0 {
		ctx = truncateText(ctx, m.width, "")
	}
	return m.viewFrame(header, m.vp.View(), m.st.renderFaint(ctx), footer, full)
}

func (m *model) outputChrome() (string, string, bool) {
	return m.viewChrome(m.viewerHeader(), m.viewerFooter(), m.jobGlyph(&m.cur)+" "+m.st.renderTitle("$ "+m.cur.display))
}

func (m *model) viewerFooter() string {
	if m.filtering {
		return m.filterInput.View() + "\n" + m.quitNoticeAbove(renderHelpKeys(&m.st, m.width, "enter", "apply", "esc", "clear"))
	}
	if m.notice != "" {
		return m.noticeAndExit()
	}
	var kv []string
	add := func(label, desc string) {
		if label != "" {
			kv = append(kv, label, desc)
		}
	}
	addAction := func(act keyAction) {
		if help, ok := actionHelpFor(ctxViewer, act); ok {
			add(m.keys.label(ctxViewer, act), help.bar)
		}
	}
	addPair := func(a, b keyAction) {
		if help, ok := actionHelpFor(ctxViewer, a); ok {
			add(m.keys.pairLabel(ctxViewer, a, b), help.bar)
		}
	}
	addPair(actUp, actDown)
	addPair(actPageUp, actPageDown)
	addPair(actHalfPageUp, actHalfPageDown)
	addPair(actTop, actBottom)
	addAction(actFilter)
	if len(m.otherJobs) > 0 {
		addAction(actSwitchJob)
	}
	addAction(actCopy)
	addAction(actSave)
	// With a filter applied the two exits do different things, so they stop
	// sharing a chip and say which is which.
	if m.filter != "" {
		addAction(actClearFilter)
		addAction(actBack)
		return m.chordHint(renderHelpKeys(&m.st, m.width, kv...))
	}
	add(m.keys.pairLabel(ctxViewer, actClearFilter, actBack), "back")
	return m.chordHint(renderHelpKeys(&m.st, m.width, kv...))
}

// vpContext is the viewport position line, in wrapped display-line numbers:
// "lines 420–450 of 500 · 37 older lines discarded · following".
func (m *model) vpContext() string {
	total := m.vp.TotalLineCount()
	top := m.vp.YOffset + 1
	bot := m.vp.YOffset + m.vp.Height
	if bot > total {
		bot = total
	}
	if top > bot {
		top = bot
	}
	s := fmt.Sprintf("lines %d–%d of %d", top, bot, total)
	if m.filter != "" {
		s += " · filter: " + m.filter
	}
	if m.cur.evicted > 0 {
		s += fmt.Sprintf(" · %d older lines discarded", m.cur.evicted)
	}
	if m.cur.dropped > 0 {
		s += fmt.Sprintf(" · %d dropped (channel overflow)", m.cur.dropped)
	}
	if m.cur.active != nil {
		if m.follow {
			s += " · following"
		} else {
			s += " · follow paused, scroll to bottom to resume"
		}
	}
	return s
}

// jobTitle is the command in the job pane.
func (m *model) jobTitle() string {
	return m.wrap(m.st.renderTitle("$ " + m.cur.display))
}

// jobView renders the job pane with an adaptive tail: avail is the screen
// height left over for this pane; unknown height falls back to jobTailLines.
func (m *model) jobView(avail int) string {
	if !m.hasJob() {
		return ""
	}
	if m.height > 0 && avail < 5 {
		return "" // not even rule+title+status+note fit, so drop the pane
	}
	title := m.jobTitle()
	status := m.wrap(m.jobStrip())
	// Where the title and status alone leave no room for the rule, context note
	// and trailing blank, each is cut to one row, so that a long answer cannot
	// push the footer off the screen.
	if m.height > 0 && m.width > 0 && 3+lipgloss.Height(title)+lipgloss.Height(status) > avail {
		status = truncateText(m.jobStrip(), m.width, "…")
		if 3+lipgloss.Height(title)+1 > avail {
			title = truncateText(m.st.renderTitle("$ "+m.cur.display), m.width, "…")
		}
	}
	tailN := jobTailLines
	if m.height > 0 {
		// rule, context note, trailing blank, plus however many rows the
		// title and status took after wrapping.
		tailN = avail - 3 - lipgloss.Height(title) - lipgloss.Height(status)
		if tailN < 0 {
			tailN = 0
		}
	}
	var b strings.Builder
	b.WriteString(m.ruleTitle(jobPaneTitle))
	b.WriteByte('\n')
	b.WriteString(title)
	b.WriteByte('\n')
	b.WriteString(status)
	b.WriteByte('\n')

	shown := m.cur.lines
	if len(shown) > tailN {
		shown = shown[len(shown)-tailN:]
	}
	for _, ln := range shown {
		// Truncate rather than wrap: tool output routinely runs past the
		// terminal, and every extra display row is a row tailN never budgeted
		// for. The pane already offers enter to scroll for the whole line.
		if m.width > 0 {
			ln = truncateText(ln, m.width, "")
		}
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	older := len(m.cur.lines) - len(shown) + m.cur.evicted
	if older > 0 || m.cur.dropped > 0 {
		var notes []string
		if older > 0 {
			notes = append(notes, fmt.Sprintf("… %d earlier lines, enter to scroll", older))
		}
		if m.cur.dropped > 0 {
			notes = append(notes, fmt.Sprintf("%d dropped (channel overflow)", m.cur.dropped))
		}
		b.WriteString(m.st.renderFaint("(" + strings.Join(notes, " · ") + ")"))
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	return b.String()
}
