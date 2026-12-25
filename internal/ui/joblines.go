// The tool-output ring buffer and the viewport that displays it: appends,
// eviction accounting, the viewer filter, and re-render sizing.

package ui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// appendJobLine appends one output line to the ring buffer, counting evictions
// separately from channel-overflow drops (jobDropped) so the viewport context
// line stays accurate. It returns the evicted line (if any) and whether an
// eviction occurred so an open viewport can update incrementally.
func (m *model) appendJobLine(text string) (string, bool) {
	oldLen := len(m.cur.lines)
	var evictedLine string
	if oldLen == maxJobLines {
		evictedLine = m.cur.lines[0]
	}
	m.cur.appendLine(text)
	didEvict := len(m.cur.lines) == oldLen && oldLen == maxJobLines
	// Only correct the offset when the evicted line was actually visible: under
	// a filter that hides it, the filtered view lost nothing at the top.
	if didEvict && m.viewing && !m.follow && matchesFilter(evictedLine, m.filter) {
		h := jobLineRows(evictedLine, m.width)
		m.vp.SetYOffset(m.vp.YOffset - h)
	}
	return evictedLine, didEvict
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

// jobLineRows returns the exact number of display rows appendWrappedJobLine
// emits for ln at viewport width w, including multi-line strings when w <= 0.
func jobLineRows(ln string, w int) int {
	if w <= 0 {
		return strings.Count(ln, "\n") + 1
	}
	return rowCost(ln, w)
}

func (m *model) activeJobID() string {
	if m.cur.active == nil {
		return ""
	}
	return m.cur.active.id
}

func appendWrappedJobLine(dst []string, ln string, w int) []string {
	if w <= 0 {
		if !strings.ContainsAny(ln, "\r\n") {
			return append(dst, ln)
		}
		if strings.Contains(ln, "\r\n") {
			ln = strings.ReplaceAll(ln, "\r\n", "\n")
		}
		for part := range strings.SplitSeq(ln, "\n") {
			dst = append(dst, part)
		}
		return dst
	}
	if maxW, nLines, _, unclosedSGR, ok := fastTextMetrics(ln); ok && nLines == 1 && !unclosedSGR && maxW <= w {
		return append(dst, ln)
	}
	rendered := lipgloss.NewStyle().Width(w).Render(ln)
	for part := range strings.SplitSeq(rendered, "\n") {
		dst = append(dst, part)
	}
	return dst
}

// jobWrappedLines renders the interleaved stream wrapped to the viewport width
// as a display-line slice, avoiding an intermediate full-buffer join/re-split.
// Line numbers in the context line refer to these wrapped display lines.
func (m *model) jobWrappedLines() ([]string, bool) {
	w := m.width
	lines := m.visibleJobLines()
	if len(lines) == 0 {
		empty := "(no output yet)"
		if m.filter != "" {
			empty = "(no lines match)"
		}
		rendered := lipgloss.NewStyle().Width(w).Render(m.st.renderFaint(empty))
		return strings.Split(rendered, "\n"), true
	}
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		out = appendWrappedJobLine(out, ln, w)
	}
	return out, false
}

// refreshViewport resizes and re-renders the open viewport, sticking to the
// tail in follow mode.
func (m *model) refreshViewport() {
	m.vp.Width, m.vp.Height = m.width, m.vpHeight()
	lines, empty := m.jobWrappedLines()
	m.vp.SetLines(lines)
	m.vpSynced = true
	m.vpEmpty = empty
	m.vpJobID = m.activeJobID()
	m.vpWidth = m.width
	m.vpFilter = m.filter
	m.vpRawLen = len(m.cur.lines)
	m.vpEvicted = m.cur.evicted
	if m.follow {
		m.vp.GotoBottom()
	}
}

// syncViewportOnAppend updates the open output viewport incrementally for a
// newly appended line instead of re-wrapping the entire ring buffer. Any
// mismatch against the last full sync falls back to refreshViewport.
func (m *model) syncViewportOnAppend(evictedLine string, didEvict bool, text string) {
	expectedLen := m.vpRawLen + 1
	expectedEvicted := m.vpEvicted
	if didEvict {
		expectedLen = m.vpRawLen
		expectedEvicted = m.vpEvicted + 1
	}
	if !m.vpSynced || m.vpJobID != m.activeJobID() || m.vpWidth != m.width || m.vpFilter != m.filter ||
		len(m.cur.lines) != expectedLen || m.cur.evicted != expectedEvicted {
		m.refreshViewport()
		return
	}
	m.vp.Width, m.vp.Height = m.width, m.vpHeight()
	if m.vpEmpty {
		if matchesFilter(text, m.filter) {
			lines := appendWrappedJobLine(nil, text, m.width)
			m.vp.SetLines(lines)
			m.vpEmpty = false
		}
	} else {
		if didEvict && matchesFilter(evictedLine, m.filter) {
			m.vp.DropFront(jobLineRows(evictedLine, m.width))
		}
		if matchesFilter(text, m.filter) {
			if m.width <= 0 && !strings.ContainsAny(text, "\r\n") {
				m.vp.AppendLines(text)
			} else if m.width > 0 {
				if maxW, nLines, _, unclosedSGR, ok := fastTextMetrics(text); ok && nLines == 1 && !unclosedSGR && maxW <= m.width {
					m.vp.AppendLines(text)
				} else {
					m.vp.AppendLines(appendWrappedJobLine(nil, text, m.width)...)
				}
			} else {
				m.vp.AppendLines(appendWrappedJobLine(nil, text, m.width)...)
			}
		}
		if m.vp.TotalLineCount() == 0 {
			m.refreshViewport()
			return
		}
	}
	m.vpRawLen = len(m.cur.lines)
	m.vpEvicted = m.cur.evicted
	if m.follow {
		m.vp.GotoBottom()
	} else {
		m.vp.SetYOffset(m.vp.YOffset)
	}
}

func (m *model) vpHeight() int {
	if m.height <= 0 {
		return 20
	}
	// header above, one context line below, then the footer
	return m.viewRows(m.outputChrome())
}

// fitViewport is for what changes the rows of the output without changing its
// lines: a filter that was applied, a started key.
func (m *model) fitViewport(rows int) {
	m.vp.fit(rows)
	if m.follow {
		m.vp.GotoBottom()
	}
}
