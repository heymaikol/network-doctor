// The tool-output ring buffer and the viewport that displays it: appends,
// eviction accounting, the viewer filter, and re-render sizing.

package ui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// appendJobLine appends one output line to the ring buffer, counting evictions
// separately from channel-overflow drops (jobDropped) so the viewport context
// line stays accurate.
func (m *model) appendJobLine(text string) {
	oldLen := len(m.cur.lines)
	var evictedLine string
	if oldLen == maxJobLines {
		evictedLine = m.cur.lines[0]
	}
	m.cur.appendLine(text)
	// Only correct the offset when the evicted line was actually visible: under
	// a filter that hides it, the filtered view lost nothing at the top.
	if len(m.cur.lines) == oldLen && m.viewing && !m.follow && matchesFilter(evictedLine, m.filter) {
		h := rowCost(evictedLine, m.width)
		m.vp.SetYOffset(m.vp.YOffset - h)
	}
}

func (j *jobState) appendLine(text string) {
	j.lines = append(j.lines, text)
	if n := len(j.lines) - maxJobLines; n > 0 {
		j.evicted += n
		j.lines = j.lines[n:]
	}
}

// visibleJobLines is the selected run's output after the viewer filter:
// what the viewport shows and what 'y' copies.
func (m *model) visibleJobLines() []string {
	return filterLines(m.cur.lines, m.filter)
}

// filterLines keeps the lines containing f, case-insensitively; an empty f
// keeps everything.
func filterLines(lines []string, f string) []string {
	if f == "" {
		return lines
	}
	var out []string
	for _, ln := range lines {
		if matchesFilter(ln, f) {
			out = append(out, ln)
		}
	}
	return out
}

// matchesFilter reports whether ln survives the viewer filter; an empty filter
// matches everything.
func matchesFilter(ln, f string) bool {
	return f == "" || strings.Contains(strings.ToLower(ln), strings.ToLower(f))
}

// jobContent renders the interleaved stream wrapped to the viewport width.
// Line numbers in the context line refer to these wrapped display lines.
func (m *model) jobContent() string {
	w := m.width
	lines := m.visibleJobLines()
	if len(lines) == 0 {
		empty := "(no output yet)"
		if m.filter != "" {
			empty = "(no lines match)"
		}
		return lipgloss.NewStyle().Width(w).Render(m.st.renderFaint(empty))
	}
	if w <= 0 {
		return strings.Join(lines, "\n")
	}
	totalLen := len(lines)
	for _, ln := range lines {
		totalLen += len(ln)
	}
	var b strings.Builder
	b.Grow(totalLen)
	for i, ln := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		if maxW, nLines, _, unclosedSGR, ok := fastTextMetrics(ln); ok && nLines == 1 && !unclosedSGR && maxW <= w {
			b.WriteString(ln)
		} else {
			b.WriteString(lipgloss.NewStyle().Width(w).Render(ln))
		}
	}
	return b.String()
}

// refreshViewport resizes and re-renders the open viewport, sticking to the
// tail in follow mode.
// Every appended line rebuilds the whole content instead of appending to it.
// The ring buffer caps at maxJobLines, so the join and wrap stay bounded, and
// the rebuild is cheap next to the terminal redraw it feeds, and an incremental
// path would have to re-derive the same wrapping anyway to keep the context
// line's display-line numbers honest.
func (m *model) refreshViewport() {
	m.vp.Width, m.vp.Height = m.width, m.vpHeight()
	m.vp.SetContent(m.jobContent())
	if m.follow {
		m.vp.GotoBottom()
	}
}

func (m *model) vpHeight() int {
	if m.height <= 0 {
		return 20
	}
	// header above, one context line below, then the footer
	h := m.height - lipgloss.Height(m.viewerHeader()) - 1 - lipgloss.Height(m.viewerFooter())
	if h < 3 {
		h = 3
	}
	return h
}
