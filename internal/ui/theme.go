// Themes are values, never package state: a model owns its palette and the
// styles derived from it, so two models, or two parallel tests, cannot repaint
// each other. Only presentation lives here. Every status keeps its glyph and
// its word, so no theme makes colour the sole carrier of meaning, and the
// default theme is the 16 ANSI colours netdoc has always used, which follow
// whatever the user's terminal is set to.

package ui

import (
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/textsafe"
)

// Theme is one palette. Muted is the secondary-text colour, and a nil one
// means "no colour at all, use the terminal's own faint attribute", which is
// what the default theme does and what keeps it readable on a terminal whose
// background netdoc cannot know.
type Theme struct {
	Name  string
	About string

	Accent lipgloss.TerminalColor
	Border lipgloss.TerminalColor
	Pass   lipgloss.TerminalColor
	Fail   lipgloss.TerminalColor
	Warn   lipgloss.TerminalColor
	Skip   lipgloss.TerminalColor
	Muted  lipgloss.TerminalColor
}

// themes are the built-in palettes in picker order. The first is the default,
// and it is exactly the palette netdoc shipped before the picker existed.
// The rest use adaptive colours, since a terminal's background is a user
// setting rather than something to assume.
var themes = []Theme{
	{
		Name:   "terminal",
		About:  "your terminal's own 16 colours",
		Accent: lipgloss.Color("6"),
		Border: lipgloss.Color("8"),
		Pass:   lipgloss.Color("2"),
		Fail:   lipgloss.Color("1"),
		Warn:   lipgloss.Color("3"),
		Skip:   lipgloss.Color("3"),
	},
	{
		Name:   "harbor",
		About:  "cool teal and slate",
		Accent: lipgloss.AdaptiveColor{Light: "#0e6f78", Dark: "#5fd7d7"},
		Border: lipgloss.AdaptiveColor{Light: "#93a2ab", Dark: "#4c5c66"},
		Pass:   lipgloss.AdaptiveColor{Light: "#0f6b52", Dark: "#5fd7a4"},
		Fail:   lipgloss.AdaptiveColor{Light: "#a12a2a", Dark: "#ff8787"},
		Warn:   lipgloss.AdaptiveColor{Light: "#8a5f00", Dark: "#f0c674"},
		Skip:   lipgloss.AdaptiveColor{Light: "#5f6b73", Dark: "#a8b4bc"},
		Muted:  lipgloss.AdaptiveColor{Light: "#6b757c", Dark: "#8a949c"},
	},
	{
		Name:   "ember",
		About:  "warm amber and rust",
		Accent: lipgloss.AdaptiveColor{Light: "#9a4a10", Dark: "#ffaf5f"},
		Border: lipgloss.AdaptiveColor{Light: "#b09a8a", Dark: "#6b5548"},
		Pass:   lipgloss.AdaptiveColor{Light: "#4a6b12", Dark: "#b8d75f"},
		Fail:   lipgloss.AdaptiveColor{Light: "#a02020", Dark: "#ff7b72"},
		Warn:   lipgloss.AdaptiveColor{Light: "#8a5a00", Dark: "#ffd75f"},
		Skip:   lipgloss.AdaptiveColor{Light: "#75665c", Dark: "#c0aa9a"},
		Muted:  lipgloss.AdaptiveColor{Light: "#7a6a5f", Dark: "#a8968a"},
	},
	{
		Name:   "contrast",
		About:  "high contrast, with dim text at full strength",
		Accent: lipgloss.AdaptiveColor{Light: "#00308f", Dark: "#00ffff"},
		Border: lipgloss.AdaptiveColor{Light: "#000000", Dark: "#ffffff"},
		Pass:   lipgloss.AdaptiveColor{Light: "#005f00", Dark: "#00ff5f"},
		Fail:   lipgloss.AdaptiveColor{Light: "#870000", Dark: "#ff5f5f"},
		Warn:   lipgloss.AdaptiveColor{Light: "#5f3f00", Dark: "#ffd700"},
		Skip:   lipgloss.AdaptiveColor{Light: "#5f00af", Dark: "#d7afff"},
		Muted:  lipgloss.AdaptiveColor{Light: "#000000", Dark: "#ffffff"},
	},
	{
		Name:   "monochrome",
		About:  "no colours, with bold and faint emphasis",
		Accent: lipgloss.NoColor{},
		Border: lipgloss.NoColor{},
		Pass:   lipgloss.NoColor{},
		Fail:   lipgloss.NoColor{},
		Warn:   lipgloss.NoColor{},
		Skip:   lipgloss.NoColor{},
	},
}

var defaultTheme = themes[0]

// themeIndex is the one place a stored name is matched. An unknown, obsolete,
// or malformed one lands on the default, since a preference file is
// convenience state and never a reason to refuse to draw.
func themeIndex(name string) int {
	for i, t := range themes {
		if t.Name == name {
			return i
		}
	}
	return 0
}

func resolveTheme(name string) Theme { return themes[themeIndex(name)] }

// textStyle caches the SGR prefix and suffix of a plain text lipgloss.Style so
// single-line spans avoid lipgloss's per-call margin/width/grapheme pipeline.
type textStyle struct {
	prefix, suffix string
}

func newTextStyle(s lipgloss.Style) textStyle {
	const sentinel = "x"
	prefix, suffix, ok := strings.Cut(s.Render(sentinel), sentinel)
	if !ok {
		return textStyle{}
	}
	return textStyle{prefix: prefix, suffix: suffix}
}

func (ts textStyle) render(text string, fallback *lipgloss.Style) string {
	if strings.ContainsAny(text, "\n\r\t") {
		return fallback.Render(text)
	}
	if ts.prefix == "" && ts.suffix == "" {
		return text
	}
	return ts.prefix + text + ts.suffix
}

func isAdaptiveColor(c lipgloss.TerminalColor) bool {
	switch c.(type) {
	case lipgloss.AdaptiveColor, lipgloss.CompleteAdaptiveColor:
		return true
	}
	return false
}

func themeHasAdaptive(t Theme) bool {
	return isAdaptiveColor(t.Accent) || isAdaptiveColor(t.Border) ||
		isAdaptiveColor(t.Pass) || isAdaptiveColor(t.Fail) ||
		isAdaptiveColor(t.Warn) || isAdaptiveColor(t.Skip) ||
		isAdaptiveColor(t.Muted)
}

// styles is one theme rendered into the styles the views draw with, built once
// per theme change rather than per frame. Style fields are treated as immutable
// after newStyles; cached SGR spans validate the active Lip Gloss renderer,
// color profile, and (for adaptive themes) light/dark background before use.
type styles struct {
	pass, fail, skip, warn, faint lipgloss.Style
	title, sel, key               lipgloss.Style
	panel, focusPanel, panelTitle lipgloss.Style
	spinner                       lipgloss.Style
	status                        map[fmt.Stringer]lipgloss.Style

	passSpan, failSpan, skipSpan, warnSpan, faintSpan textStyle
	titleSpan, selSpan, keySpan, panelTitleSpan       textStyle
	panelBorder                                       textStyle
	panelBorderV                                      string
	panelBorderFG                                     lipgloss.TerminalColor
	spanRenderer                                      *lipgloss.Renderer
	spanProfile                                       int
	spanDarkBg                                        bool
	spanAdaptive                                      bool
	initialized                                       bool
	statusSpan, statusBoldSpan                        [5]textStyle
	statusGlyph                                       [5]string
	jobStatusSpan                                     [6]textStyle
}

// matchesRenderer reports whether the cached SGR prefixes match the active
// Lip Gloss default renderer, color profile, and (for adaptive themes)
// light/dark background. Pure read-only so shared styles values stay race-free.
func (s *styles) matchesRenderer() bool {
	if !s.initialized {
		return false
	}
	r := lipgloss.DefaultRenderer()
	if s.spanRenderer != r || s.spanProfile != int(r.ColorProfile()) {
		return false
	}
	if s.spanAdaptive && s.spanDarkBg != r.HasDarkBackground() {
		return false
	}
	return true
}

// syncRenderer refreshes cached SGR prefixes on a private styles copy (such as
// View's value copy) whenever the global Lip Gloss renderer, color profile, or
// background changed after newStyles ran.
func (s *styles) syncRenderer() {
	if !s.initialized || s.matchesRenderer() {
		return
	}
	s.populateSpans()
}

func (s *styles) populateSpans() {
	r := lipgloss.DefaultRenderer()
	s.spanRenderer = r
	s.spanProfile = int(r.ColorProfile())
	if s.spanAdaptive {
		s.spanDarkBg = r.HasDarkBackground()
	}
	s.passSpan = newTextStyle(s.pass)
	s.failSpan = newTextStyle(s.fail)
	s.skipSpan = newTextStyle(s.skip)
	s.warnSpan = newTextStyle(s.warn)
	s.faintSpan = newTextStyle(s.faint)
	s.titleSpan = newTextStyle(s.title)
	s.selSpan = newTextStyle(s.sel)
	s.keySpan = newTextStyle(s.key)
	s.panelTitleSpan = newTextStyle(s.panelTitle)
	s.panelBorder = newTextStyle(lipgloss.NewStyle().Foreground(s.panelBorderFG))
	s.panelBorderV = s.panelBorder.render("│", nil)
	for st := diagnostic.StatusPass; st <= diagnostic.StatusNA; st++ {
		base := s.status[st]
		s.statusSpan[st] = newTextStyle(base)
		s.statusBoldSpan[st] = newTextStyle(base.Bold(true))
		s.statusGlyph[st] = s.statusSpan[st].render(probeGlyph(st), &base)
	}
	for st := JobQueued; st <= JobTimedOut; st++ {
		if base, ok := s.status[st]; ok {
			s.jobStatusSpan[st] = newTextStyle(base)
		}
	}
	s.initialized = true
}

func (s *styles) isDefaultPanel() bool {
	noCol := lipgloss.NoColor{}
	return s.matchesRenderer() &&
		s.panel.Value() == "" &&
		s.panel.GetBorderStyle() == lipgloss.RoundedBorder() &&
		s.panel.GetBorderTop() &&
		s.panel.GetBorderBottom() &&
		s.panel.GetBorderLeft() &&
		s.panel.GetBorderRight() &&
		s.panel.GetBorderTopForeground() == s.panelBorderFG &&
		s.panel.GetBorderRightForeground() == s.panelBorderFG &&
		s.panel.GetBorderBottomForeground() == s.panelBorderFG &&
		s.panel.GetBorderLeftForeground() == s.panelBorderFG &&
		s.panel.GetBorderTopBackground() == noCol &&
		s.panel.GetBorderRightBackground() == noCol &&
		s.panel.GetBorderBottomBackground() == noCol &&
		s.panel.GetBorderLeftBackground() == noCol &&
		s.panel.GetForeground() == noCol &&
		s.panel.GetBackground() == noCol &&
		!s.panel.GetBold() &&
		!s.panel.GetFaint() &&
		!s.panel.GetItalic() &&
		!s.panel.GetUnderline() &&
		!s.panel.GetStrikethrough() &&
		!s.panel.GetReverse() &&
		!s.panel.GetBlink() &&
		!s.panel.GetInline() &&
		s.panel.GetMaxHeight() == 0 &&
		s.panel.GetMaxWidth() == 0 &&
		s.panel.GetHeight() == 0 &&
		s.panel.GetTransform() == nil &&
		s.panel.GetAlignHorizontal() == lipgloss.Left &&
		s.panel.GetHorizontalMargins() == 0 &&
		s.panel.GetVerticalMargins() == 0 &&
		s.panel.GetPaddingTop() == 0 &&
		s.panel.GetPaddingBottom() == 0 &&
		s.panel.GetPaddingLeft() == 1 &&
		s.panel.GetPaddingRight() == 1
}

// panelFitWidth returns fitPanelWidth(s.panel, terminalWidth) without calling
// Lip Gloss's grapheme-scanning border-edge width getters on the default panel.
func (s *styles) panelFitWidth(terminalWidth int) int {
	if s.isDefaultPanel() {
		return max(terminalWidth-2, 0)
	}
	return fitPanelWidth(s.panel, terminalWidth)
}

// panelVerticalFrame returns s.panel.GetVerticalFrameSize() without invoking
// Lip Gloss's grapheme-scanning border getters on the default panel.
func (s *styles) panelVerticalFrame() int {
	if s.isDefaultPanel() {
		return 2
	}
	return s.panel.GetVerticalFrameSize()
}

// renderPanel matches s.panel.Width(panelWidth).Render(strings.Join(content, "\n"))
// for the standard RoundedBorder + Padding(0, 1) panel when every line fits
// inside the panel's inner width. Profiling showed Lip Gloss's applyBorder and
// repeated per-line grapheme scans dominated LAN map renders; any non-default
// style property or overflowing/exotic line falls back to Lip Gloss, and byte
// parity across all themes and color profiles is pinned in render_parity_test.go.
func (s *styles) renderPanel(panelWidth int, content []string) string {
	if panelWidth >= 3 && len(content) > 0 && s.isDefaultPanel() {
		contentWidth := panelWidth - 2
		var b strings.Builder
		b.Grow((len(content) + 2) * (panelWidth + 16))
		b.WriteString(s.panelBorder.prefix)
		b.WriteString("╭")
		b.WriteString(repeatRule(panelWidth))
		b.WriteString("╮")
		b.WriteString(s.panelBorder.suffix)
		ok := true
		for _, row := range content {
			maxW, lines, _, unclosedSGR, fastOK := fastTextMetrics(row)
			if !fastOK || unclosedSGR || maxW > contentWidth {
				ok = false
				break
			}
			if lines == 1 {
				b.WriteByte('\n')
				b.WriteString(s.panelBorderV)
				b.WriteByte(' ')
				b.WriteString(row)
				b.WriteString(padSpaces(contentWidth - maxW + 1))
				b.WriteString(s.panelBorderV)
				continue
			}
			for line := range strings.SplitSeq(row, "\n") {
				w := textWidth(line)
				b.WriteByte('\n')
				b.WriteString(s.panelBorderV)
				b.WriteByte(' ')
				b.WriteString(line)
				b.WriteString(padSpaces(contentWidth - w + 1))
				b.WriteString(s.panelBorderV)
			}
		}
		if ok {
			b.WriteByte('\n')
			b.WriteString(s.panelBorder.prefix)
			b.WriteString("╰")
			b.WriteString(repeatRule(panelWidth))
			b.WriteString("╯")
			b.WriteString(s.panelBorder.suffix)
			return b.String()
		}
	}
	return s.panel.Width(panelWidth).Render(strings.Join(content, "\n"))
}

func (s *styles) renderSpan(ts textStyle, text string, fallback *lipgloss.Style) string {
	if !s.matchesRenderer() {
		return fallback.Render(text)
	}
	return ts.render(text, fallback)
}

func (s *styles) writeSpan(dst *strings.Builder, ts textStyle, text string, fallback *lipgloss.Style) {
	if !s.matchesRenderer() || strings.ContainsAny(text, "\n\r\t") {
		dst.WriteString(fallback.Render(text))
		return
	}
	dst.WriteString(ts.prefix)
	dst.WriteString(text)
	dst.WriteString(ts.suffix)
}

func (s *styles) renderPass(text string) string  { return s.renderSpan(s.passSpan, text, &s.pass) }
func (s *styles) renderFail(text string) string  { return s.renderSpan(s.failSpan, text, &s.fail) }
func (s *styles) renderSkip(text string) string  { return s.renderSpan(s.skipSpan, text, &s.skip) }
func (s *styles) renderWarn(text string) string  { return s.renderSpan(s.warnSpan, text, &s.warn) }
func (s *styles) renderFaint(text string) string { return s.renderSpan(s.faintSpan, text, &s.faint) }
func (s *styles) renderTitle(text string) string { return s.renderSpan(s.titleSpan, text, &s.title) }
func (s *styles) renderSel(text string) string   { return s.renderSpan(s.selSpan, text, &s.sel) }
func (s *styles) renderKey(text string) string   { return s.renderSpan(s.keySpan, text, &s.key) }
func (s *styles) renderPanelTitle(text string) string {
	return s.renderSpan(s.panelTitleSpan, text, &s.panelTitle)
}

func (s *styles) renderStatus(st diagnostic.Status, text string) string {
	if s.matchesRenderer() && st >= diagnostic.StatusPass && st <= diagnostic.StatusNA && !strings.ContainsAny(text, "\n\r\t") {
		return s.statusSpan[st].render(text, nil)
	}
	return s.status[st].Render(text)
}

func (s *styles) renderStatusBold(st diagnostic.Status, text string) string {
	if s.matchesRenderer() && st >= diagnostic.StatusPass && st <= diagnostic.StatusNA && !strings.ContainsAny(text, "\n\r\t") {
		return s.statusBoldSpan[st].render(text, nil)
	}
	return s.status[st].Bold(true).Render(text)
}

// writeEdge writes the parts as one span: a failure or a warning bold in its
// colour and everything else faint, so the eye goes to what went wrong.
func (s *styles) writeEdge(dst *strings.Builder, st diagnostic.Status, parts ...string) {
	loud := st == diagnostic.StatusFail || st == diagnostic.StatusWarn
	if !s.matchesRenderer() {
		style := s.faint
		if loud {
			style = s.status[st].Bold(true)
		}
		dst.WriteString(style.Render(strings.Join(parts, "")))
		return
	}
	span := s.faintSpan
	if loud {
		span = s.statusBoldSpan[st]
	}
	dst.WriteString(span.prefix)
	for _, p := range parts {
		dst.WriteString(p)
	}
	dst.WriteString(span.suffix)
}

func (s *styles) renderStatusGlyph(st diagnostic.Status) string {
	if st < diagnostic.StatusPass || st > diagnostic.StatusNA {
		return "?"
	}
	if s.matchesRenderer() {
		if g := s.statusGlyph[st]; g != "" {
			return g
		}
	}
	return s.status[st].Render(probeGlyph(st))
}

func (s *styles) renderJobStatus(st JobStatus, text string) string {
	if s.matchesRenderer() && st >= 0 && int(st) < len(s.jobStatusSpan) && !strings.ContainsAny(text, "\n\r\t") {
		return s.jobStatusSpan[st].render(text, nil)
	}
	return s.status[st].Render(text)
}

func newStyles(t Theme) styles {
	faint := lipgloss.NewStyle().Faint(true)
	if t.Muted != nil {
		faint = lipgloss.NewStyle().Foreground(t.Muted)
	}
	s := styles{
		pass:       lipgloss.NewStyle().Foreground(t.Pass),
		fail:       lipgloss.NewStyle().Foreground(t.Fail),
		skip:       lipgloss.NewStyle().Foreground(t.Skip),
		warn:       lipgloss.NewStyle().Foreground(t.Warn).Bold(true),
		faint:      faint,
		title:      lipgloss.NewStyle().Bold(true),
		sel:        lipgloss.NewStyle().Bold(true).Foreground(t.Accent),
		key:        lipgloss.NewStyle().Foreground(t.Accent),
		panel:      lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(t.Border).Padding(0, 1),
		panelTitle: lipgloss.NewStyle().Bold(true).Foreground(t.Accent),
		spinner:    lipgloss.NewStyle().Foreground(t.Accent),
	}
	s.focusPanel = s.panel.BorderForeground(t.Accent) // input focus lives here
	s.status = map[fmt.Stringer]lipgloss.Style{
		diagnostic.StatusPass: s.pass, diagnostic.StatusWarn: s.warn,
		diagnostic.StatusFail: s.fail, diagnostic.StatusSkip: s.skip, diagnostic.StatusNA: s.faint,
		JobDone: s.pass, JobFailed: s.fail, JobTimedOut: s.fail, JobCanceled: s.skip,
	}
	s.panelBorderFG = t.Border
	s.spanAdaptive = themeHasAdaptive(t)
	s.populateSpans()
	return s
}

// defaultStyles is the palette a model gets before any preference is read, and
// the one the package's own tests compare against.
var defaultStyles = newStyles(defaultTheme)

// The theme preference persists as one line beside the target history, under
// the same config-directory policy. A missing or unreadable preference
// falls back to the default. A failed save never interrupts a diagnosis.
func loadTheme(path string) Theme {
	if path == "" {
		return defaultTheme
	}
	// #nosec G304 -- production passes the current-user preference path; this unprivileged read may follow a caller-selected symlink, and the one line it consumes is sanitized and then matched against the built-in names.
	b, err := os.ReadFile(path)
	if err != nil {
		return defaultTheme
	}
	return resolveTheme(strings.TrimSpace(textsafe.Clean(string(b))))
}

func saveTheme(path, name string) error {
	if path == "" {
		return nil
	}
	return writeConfigFile(path, name+"\n")
}
