package ui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// textViewport is a lightweight vertical scroll viewport matching the subset of
// bubbles/viewport behavior used by netdoc's five read-only viewers (Output,
// Incident, Retest, Help, Details) without full-content width scans on
// SetContent or double lipgloss rendering on every frame.
//
// lines holds an immutable display-line slice (len == cap when populated by
// SetLines or compaction) and tail buffers small incremental appends via
// full-slice expressions so value-copied Bubble Tea models never alias or
// mutate another copy's lines, while streaming output stays O(1) amortized with
// strictly bounded memory.
type textViewport struct {
	Width   int
	Height  int
	YOffset int

	lines []string
	tail  []string
}

const viewportMaxTail = 64

func newTextViewport(width, height int) textViewport {
	return textViewport{
		Width:  width,
		Height: height,
	}
}

func (v textViewport) TotalLineCount() int {
	return len(v.lines) + len(v.tail)
}

func (v textViewport) maxYOffset() int {
	return max(0, v.TotalLineCount()-v.Height)
}

func (v textViewport) AtTop() bool {
	return v.YOffset <= 0
}

func (v textViewport) AtBottom() bool {
	return v.YOffset >= v.maxYOffset()
}

func (v *textViewport) SetYOffset(n int) {
	v.YOffset = clampInt(n, 0, v.maxYOffset())
}

// fit gives the text the rows that the title, the keys and a message leave
// now. A reader at the end stays there while a row comes and goes.
func (v *textViewport) fit(rows int) {
	end := v.YOffset > 0 && v.AtBottom()
	v.Height = rows
	v.SetYOffset(v.YOffset)
	if end {
		v.GotoBottom()
	}
}

func (v *textViewport) GotoTop() {
	if v.AtTop() {
		return
	}
	v.SetYOffset(0)
}

func (v *textViewport) GotoBottom() {
	v.SetYOffset(v.maxYOffset())
}

func (v *textViewport) ScrollDown(n int) {
	if v.AtBottom() || n == 0 || v.TotalLineCount() == 0 {
		return
	}
	v.SetYOffset(v.YOffset + n)
}

func (v *textViewport) ScrollUp(n int) {
	if v.AtTop() || n == 0 || v.TotalLineCount() == 0 {
		return
	}
	v.SetYOffset(v.YOffset - n)
}

func (v *textViewport) PageDown() {
	if v.AtBottom() {
		return
	}
	v.ScrollDown(v.Height)
}

func (v *textViewport) PageUp() {
	if v.AtTop() {
		return
	}
	v.ScrollUp(v.Height)
}

func (v *textViewport) HalfPageDown() {
	if v.AtBottom() {
		return
	}
	v.ScrollDown(v.Height / 2)
}

func (v *textViewport) HalfPageUp() {
	if v.AtTop() {
		return
	}
	v.ScrollUp(v.Height / 2)
}

func (v *textViewport) SetContent(s string) {
	if strings.Contains(s, "\r\n") {
		s = strings.ReplaceAll(s, "\r\n", "\n")
	}
	v.SetLines(strings.Split(s, "\n"))
}

func (v *textViewport) SetLines(lines []string) {
	if len(lines) == 0 {
		v.lines = nil
	} else {
		v.lines = lines[:len(lines):len(lines)]
	}
	v.tail = nil
	if v.YOffset > v.TotalLineCount()-1 {
		v.GotoBottom()
	}
}

func (v *textViewport) AppendLines(more ...string) {
	if len(more) == 0 {
		return
	}
	if len(v.tail)+len(more) <= viewportMaxTail {
		v.tail = append(v.tail[:len(v.tail):len(v.tail)], more...)
		return
	}
	merged := make([]string, 0, len(v.lines)+len(v.tail)+len(more))
	merged = append(merged, v.lines...)
	merged = append(merged, v.tail...)
	merged = append(merged, more...)
	v.lines = merged[:len(merged):len(merged)]
	v.tail = nil
}

func (v *textViewport) DropFront(n int) {
	if n <= 0 {
		return
	}
	if n < len(v.lines) {
		v.lines = v.lines[n:]
		return
	}
	n -= len(v.lines)
	v.lines = nil
	if n < len(v.tail) {
		v.tail = v.tail[n:]
		return
	}
	v.tail = nil
}

func (v textViewport) lineAt(i int) string {
	if i < len(v.lines) {
		return v.lines[i]
	}
	return v.tail[i-len(v.lines)]
}

func (v textViewport) View() string {
	w, h := v.Width, v.Height
	total := v.TotalLineCount()
	var top, bottom int
	if total > 0 {
		top = max(0, v.YOffset)
		bottom = clampInt(v.YOffset+h, top, total)
	}
	visCount := bottom - top

	if w <= 0 || h <= 0 {
		return renderViewportSlow(v, top, bottom, w, h)
	}

	// Fast path: render visible lines directly into one pre-sized builder when
	// every visible line fits within w and has no complex Unicode or unclosed SGR.
	// Any visible line that needs truncation or full Unicode/ANSI layout drops
	// into renderViewportSlow, which still touches only the <= h visible lines.
	var b strings.Builder
	b.Grow(h * (w + 1))
	blank := padSpaces(w)
	for i := 0; i < visCount; i++ {
		ln := v.lineAt(top + i)
		maxW, nLines, _, unclosedSGR, ok := fastTextMetrics(ln)
		if !ok || nLines != 1 || unclosedSGR || maxW > w {
			return renderViewportSlow(v, top, bottom, w, h)
		}
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(ln)
		if maxW < w {
			b.WriteString(padSpaces(w - maxW))
		}
	}
	for i := visCount; i < h; i++ {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(blank)
	}
	return b.String()
}

func renderViewportSlow(v textViewport, top, bottom, w, h int) string {
	visCount := bottom - top
	var joined string
	if visCount > 0 {
		var b strings.Builder
		for i := 0; i < visCount; i++ {
			if i > 0 {
				b.WriteByte('\n')
			}
			ln := v.lineAt(top + i)
			if w != 0 && textWidth(ln) > w {
				ln = ansi.Cut(ln, 0, w)
			}
			b.WriteString(ln)
		}
		joined = b.String()
	}
	return lipgloss.NewStyle().
		Width(w).
		Height(h).
		MaxHeight(h).
		MaxWidth(w).
		Render(joined)
}

func clampInt(v, low, high int) int {
	if high < low {
		low, high = high, low
	}
	return min(high, max(low, v))
}
