package ui

import (
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/muesli/termenv"
)

// referenceHelpContent builds the uncached Lip Gloss reference output using
// per-line faint styling after wrapping (closing SGR per wrapped line so
// scrolled continuation lines keep styling and stay on textViewport's fast path).
func referenceHelpContent(m *model) string {
	keyWidth := 8
	for _, def := range actionDefs {
		for ctx := range def.help {
			keyWidth = max(keyWidth, lipgloss.Width(m.keys.label(ctx, def.act)))
		}
	}
	indent := strings.Repeat(" ", 2+keyWidth+2)
	width, col := m.width, (m.width-2)/2
	two := col >= len(indent)+helpTextWidth
	if two {
		width = col
	}
	row := func(k, desc string) string {
		prefix := "  " + m.st.key.Render(k) + strings.Repeat(" ", max(keyWidth-lipgloss.Width(k), 0)+2)
		if width > 0 && width <= len(indent) {
			return wrapText(prefix+m.st.faint.Render(desc), width) + "\n"
		}
		lines := strings.Split(wrapText(desc, width-len(indent)), "\n")
		for i, ln := range lines {
			lines[i] = m.st.faint.Render(ln)
		}
		return prefix + strings.Join(lines, "\n"+indent) + "\n"
	}
	listed := func(ctx keyContext, def actionDef) (actionHelp, bool) {
		help, ok := def.help[ctx]
		if !ok || !m.helpBound(ctx, def.act) {
			return actionHelp{}, false
		}
		return help, true
	}
	title := m.wrap(m.st.panelTitle.Render("Keys")) + "\n"
	var b, right strings.Builder
	beside := &b
	if two {
		beside = &right
	}
	for group := range groupNames {
		var rows strings.Builder
		for _, def := range actionDefs {
			help, ok := listed(ctxList, def)
			if !ok || m.actionGroupFor(def.act) != actionGroup(group) {
				continue
			}
			rows.WriteString(row(m.keys.label(ctxList, def.act), help.details))
		}
		if actionGroup(group) == groupTools {
			for _, tool := range m.tools {
				if _, builtIn := m.lookupKey(ctxList, []string{tool.Key}); builtIn {
					rows.WriteString(row("", tool.Name+" (in Actions)"))
					continue
				}
				rows.WriteString(row(tool.Key, tool.Name))
			}
		}
		if rows.Len() == 0 {
			continue
		}
		dst := &b
		if actionGroup(group) == groupTools {
			dst = beside
		}
		dst.WriteString(m.wrap(m.st.faint.Render(groupNames[group])) + "\n" + rows.String())
	}
	if beside.Len() > 0 {
		beside.WriteString("\n")
	}
	beside.WriteString(m.wrap(m.st.panelTitle.Render("Output viewer")) + "\n")
	for _, def := range actionDefs {
		if help, ok := listed(ctxViewer, def); ok {
			beside.WriteString(row(m.keys.label(ctxViewer, def.act), help.details))
		}
	}
	if !two {
		return title + b.String()
	}
	l, r := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n"), strings.Split(strings.TrimSuffix(right.String(), "\n"), "\n")
	var joined strings.Builder
	for i := range max(len(l), len(r)) {
		var a, c string
		if i < len(l) {
			a = l[i]
		}
		if i < len(r) {
			c = r[i]
		}
		joined.WriteString(a + strings.Repeat(" ", col-lipgloss.Width(a)+2) + c + "\n")
	}
	return title + joined.String()
}

func referenceHelpOverlay(m model) string {
	full := referenceHelpContent(&m) + "\n" + renderHelpKeys(&m.st, m.width, "any key", "close")
	if m.height <= 0 || lipgloss.Height(full) <= m.height {
		return full
	}
	foot := m.helpScrollFooter()
	if m.height < lipgloss.Height(foot)+2 {
		// This parity matrix changes list bindings only; its viewer is
		// default or Vim. Custom viewer chord cases live in the focused
		// compact Help tests, not in this independent reference.
		compact := ""
		if m.height > 1 {
			switch {
			case m.width >= lipgloss.Width("↓ scroll  ·  Esc close"):
				compact = m.st.key.Render("↓") + " " + m.st.faint.Render("scroll") +
					m.st.faint.Render("  ·  ") + m.st.key.Render("Esc") + " " + m.st.faint.Render("close")
			case m.width >= lipgloss.Width("Esc close"):
				compact = m.st.key.Render("Esc") + " " + m.st.faint.Render("close")
			}
		}
		rows := m.height
		if compact != "" {
			rows--
		}
		vp := newTextViewport(max(m.width, 1), rows)
		vp.SetContent(referenceHelpContent(&m))
		vp.SetYOffset(m.helpVP.YOffset)
		if compact != "" {
			return vp.View() + "\n" + compact
		}
		return vp.View()
	}
	vp := newTextViewport(max(m.width, 1), max(m.height-1-lipgloss.Height(foot), 1))
	vp.SetContent(referenceHelpContent(&m))
	vp.SetYOffset(m.helpVP.YOffset)
	total := vp.TotalLineCount()
	top := vp.YOffset + 1
	bottom := min(vp.YOffset+vp.Height, total)
	context := fmt.Sprintf("lines %d-%d of %d", min(top, bottom), bottom, total)
	if m.width > 0 {
		context = ansi.Truncate(context, m.width, "")
	}
	return vp.View() + "\n" + m.st.faint.Render(context) + "\n" + foot
}

func withTestRenderer(t *testing.T, prof termenv.Profile, dark bool) *lipgloss.Renderer {
	t.Helper()
	orig := lipgloss.DefaultRenderer()
	r := lipgloss.NewRenderer(io.Discard)
	r.SetColorProfile(prof)
	r.SetHasDarkBackground(dark)
	lipgloss.SetDefaultRenderer(r)
	t.Cleanup(func() { lipgloss.SetDefaultRenderer(orig) })
	return r
}

func TestHelpOverlayParity(t *testing.T) {
	r := withTestRenderer(t, termenv.TrueColor, true)

	vimKM, err := PresetKeymap("vim")
	if err != nil {
		t.Fatal(err)
	}
	customPreset := clonePreset(defaultPreset)
	customPreset[ctxList][actQuit] = []string{"g  q"}
	customPreset[ctxList][actRestart] = []string{"ctrl+r", "r"}
	customKM := newKeymap(customPreset)

	tgt, err := diagnostic.ParseTarget("example.com:443")
	if err != nil {
		t.Fatal(err)
	}

	profiles := []termenv.Profile{termenv.Ascii, termenv.ANSI, termenv.ANSI256, termenv.TrueColor}
	keyGeoms := [][2]int{{120, 60}, {80, 24}, {10, 16}}
	allGeoms := [][2]int{{0, 0}, {120, 60}, {100, 40}, {80, 24}, {80, 16}, {20, 16}, {10, 16}, {5, 12}}

	checkParity := func(label string, m model, geoms [][2]int) {
		t.Helper()
		for _, g := range geoms {
			m.width, m.height = g[0], g[1]
			if got, want := m.helpOverlay(), referenceHelpOverlay(m); got != want {
				t.Fatalf("cold helpOverlay mismatch (%s geom=%dx%d)\ngot:\n%q\nwant:\n%q",
					label, g[0], g[1], got, want)
			}
			u, _ := m.Update(keyMsg("?"))
			hm := asModel(t, u)
			if got, want := hm.View(), ownColors(referenceHelpOverlay(hm)); got != want {
				t.Fatalf("warm helpOverlay mismatch (%s geom=%dx%d)\ngot:\n%q\nwant:\n%q",
					label, g[0], g[1], got, want)
			}
			if hm.height > 0 && hm.height < lipgloss.Height(hm.helpScrollFooter())+2 && hm.helpScrolls() {
				frame := hm.View()
				if lipgloss.Height(frame) > hm.height {
					t.Fatalf("compact Help overflows height (%s geom=%dx%d): %q", label, g[0], g[1], frame)
				}
				for _, row := range strings.Split(frame, "\n") {
					if lipgloss.Width(row) > hm.width {
						t.Fatalf("compact Help overflows width (%s geom=%dx%d): %q", label, g[0], g[1], row)
					}
				}
				moved, cmd := hm.Update(keyPress("down"))
				dm := asModel(t, moved)
				if cmd != nil || !dm.helping || dm.helpVP.YOffset <= hm.helpVP.YOffset {
					t.Fatalf("compact Help lost its stock Down binding (%s geom=%dx%d)", label, g[0], g[1])
				}
				back, cmd := dm.Update(keyPress("esc"))
				if cmd != nil || asModel(t, back).helping {
					t.Fatalf("compact Help lost Esc close (%s geom=%dx%d)", label, g[0], g[1])
				}
			}
			if hm.helpScrolls() {
				u, _ = hm.Update(keyPress("pgdown"))
				sm := asModel(t, u)
				if got, want := sm.View(), ownColors(referenceHelpOverlay(sm)); got != want {
					t.Fatalf("scrolled helpOverlay mismatch (%s geom=%dx%d)\ngot:\n%q\nwant:\n%q",
						label, g[0], g[1], got, want)
				}
			}
		}
	}

	makeModel := func(th Theme, km Keymap) model {
		m := newModel(tgt, false)
		m.keys = km
		if th.Name == "zero" {
			m.st = styles{}
		} else {
			m.theme = th
			m.st = newStyles(th)
		}
		m.tools = []Tool{
			{Key: "p", Name: "ping"},
			{Key: "d", Name: "dig"},
		}
		// Exercise watch mode with pause available (collides with 'p' tool key).
		m.watch = true
		m.begun = true
		m.networkMap = true
		m.cur.lanHosts = []diagnostic.LANObservation{{IP: netip.MustParseAddr("192.168.1.10")}}
		m.svc.host = "192.168.1.10"
		return m
	}

	// Full geometry matrix under TrueColor with default and custom keymaps.
	r.SetColorProfile(termenv.TrueColor)
	r.SetHasDarkBackground(true)
	for _, km := range []Keymap{{}, vimKM, customKM} {
		checkParity(fmt.Sprintf("TrueColor/default/km=%x", km.resolved().hash), makeModel(defaultTheme, km), allGeoms)
	}

	// All profiles x all themes (plus zero styles) x light/dark on adaptive themes.
	allThemes := append(append([]Theme(nil), themes...), Theme{Name: "zero"})
	for _, prof := range profiles {
		r.SetColorProfile(prof)
		for _, th := range allThemes {
			darkOpts := []bool{true}
			if themeHasAdaptive(th) {
				darkOpts = []bool{true, false}
			}
			for _, dark := range darkOpts {
				r.SetHasDarkBackground(dark)
				checkParity(fmt.Sprintf("prof=%s dark=%v theme=%s", prof.Name(), dark, th.Name), makeModel(th, Keymap{}), keyGeoms)
			}
		}
	}

	// Also verify stripped text matches pre-optimization style-before-wrap
	// output verbatim (same wrapping breakpoints and hanging indentation), and
	// that wrapped lines close their SGR per line so scrolled views keep styling.
	t.Run("WrappedLinesKeepClosedSGRAndExactText", func(t *testing.T) {
		r.SetColorProfile(termenv.TrueColor)
		r.SetHasDarkBackground(true)
		m := makeModel(resolveTheme("harbor"), Keymap{})
		m.width, m.height = 34, 24
		got := m.helpContent()
		// Original style-before-wrap text check.
		keyWidth := 8
		for _, def := range actionDefs {
			for ctx := range def.help {
				keyWidth = max(keyWidth, lipgloss.Width(m.keys.label(ctx, def.act)))
			}
		}
		indent := strings.Repeat(" ", 2+keyWidth+2)
		var sample string
		for _, def := range actionDefs {
			if def.act == actOpen {
				sample = def.help[ctxList].details
				break
			}
		}
		if sample == "" || lipgloss.Width(sample) <= m.width-len(indent) {
			t.Fatalf("expected actOpen ctxList description wider than %d cols to exercise wrapping, got %q", m.width-len(indent), sample)
		}
		wantWrapped := ansi.Strip(strings.ReplaceAll(wrapText(m.st.faint.Render(sample), m.width-len(indent)), "\n", "\n"+indent))
		if !strings.Contains(ansi.Strip(got), wantWrapped) {
			t.Fatalf("wrapped description text changed:\nwant substring:\n%q\nin:\n%q", wantWrapped, ansi.Strip(got))
		}
		for i, ln := range strings.Split(got, "\n") {
			if _, _, _, unclosed, ok := fastTextMetrics(ln); !ok || unclosed {
				t.Fatalf("help line %d (%q) failed fastTextMetrics (ok=%v unclosed=%v)", i, ln, ok, unclosed)
			}
		}
	})
}

func TestHelpOverlayCacheInvalidation(t *testing.T) {
	r := withTestRenderer(t, termenv.TrueColor, true)

	tgt, err := diagnostic.ParseTarget("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	m := newModel(tgt, true)
	m.watch = true
	m.width, m.height = 120, 60
	m.tools = []Tool{{Key: "p", Name: "ping"}, {Key: "t", Name: "traceroute"}}

	u, _ := m.Update(keyMsg("?"))
	hm := asModel(t, u)
	if !hm.help.valid || !hm.helpCacheHit() {
		t.Fatal("expected help cache to be valid and hitting after opening '?'")
	}

	// Each step re-primes the cache, verifies a cache hit, applies one isolated
	// mutation, asserts that single mutation misses the cache, and verifies
	// View() matches the uncached reference byte for byte.
	assertInvalidates := func(label string, mutate func()) {
		t.Helper()
		hm.refreshHelpViewport(false)
		if !hm.helpCacheHit() {
			t.Fatalf("%s: expected primed cache hit before mutation", label)
		}
		mutate()
		if hm.helpCacheHit() {
			t.Fatalf("%s: mutation failed to invalidate helpCache", label)
		}
		if got, want := hm.View(), ownColors(referenceHelpOverlay(hm)); got != want {
			t.Fatalf("%s: View() after invalidation diverged from reference\ngot:\n%q\nwant:\n%q", label, got, want)
		}
	}

	assertInvalidates("width change", func() { hm.width = 100 })
	assertInvalidates("pauseAvailable flip", func() { hm.begun = true })
	assertInvalidates("watch toggle", func() { hm.watch = false })
	assertInvalidates("watch restore", func() { hm.watch = true })
	assertInvalidates("tools mutated same len", func() {
		hm.tools = []Tool{{Key: "d", Name: "dig"}, {Key: "n", Name: "nmap"}}
	})
	vimKM, err := PresetKeymap("vim")
	if err != nil {
		t.Fatal(err)
	}
	assertInvalidates("keymap swap", func() { hm.keys = vimKM })
	assertInvalidates("networkMap enable", func() { hm.networkMap = true })
	assertInvalidates("lanHosts discovered", func() {
		hm.cur.lanHosts = []diagnostic.LANObservation{{IP: netip.MustParseAddr("10.0.0.5")}}
	})
	assertInvalidates("open service on map", func() { hm.svc.host = "10.0.0.5" })
	assertInvalidates("theme switch to harbor", func() {
		harbor := resolveTheme("harbor")
		hm.theme = harbor
		hm.st = newStyles(harbor)
	})
	assertInvalidates("adaptive dark->light flip", func() { r.SetHasDarkBackground(false) })
	assertInvalidates("color profile flip to Ascii", func() { r.SetColorProfile(termenv.Ascii) })
	assertInvalidates("color profile flip to TrueColor", func() { r.SetColorProfile(termenv.TrueColor) })
	assertInvalidates("global renderer swap", func() {
		r2 := lipgloss.NewRenderer(io.Discard)
		r2.SetColorProfile(termenv.TrueColor)
		r2.SetHasDarkBackground(false)
		lipgloss.SetDefaultRenderer(r2)
		r = r2
	})
	assertInvalidates("height shrink to scrolling", func() { hm.height = 16 })
	assertInvalidates("height grow to fitting", func() { hm.height = 60 })

	// Verify cache release on both fitting and scrolling close paths.
	hm.refreshHelpViewport(false)
	u, _ = hm.Update(keyMsg("x"))
	closedFit := asModel(t, u)
	if closedFit.helping || closedFit.help.valid || closedFit.help.fullView != "" || closedFit.help.scrollFoot != "" || closedFit.helpVP.TotalLineCount() != 0 {
		t.Fatalf("closing fitting help did not release cache: helping=%v valid=%v full=%d foot=%d vp=%d",
			closedFit.helping, closedFit.help.valid, len(closedFit.help.fullView), len(closedFit.help.scrollFoot), closedFit.helpVP.TotalLineCount())
	}

	closedFit.width, closedFit.height = 80, 16
	u, _ = closedFit.Update(keyMsg("?"))
	scrollOpen := asModel(t, u)
	if !scrollOpen.help.valid || !scrollOpen.help.scrolls || scrollOpen.helpVP.TotalLineCount() == 0 {
		t.Fatalf("expected valid scrolling help cache, got valid=%v scrolls=%v vp=%d",
			scrollOpen.help.valid, scrollOpen.help.scrolls, scrollOpen.helpVP.TotalLineCount())
	}
	u, _ = scrollOpen.Update(keyMsg("x"))
	closedScroll := asModel(t, u)
	if closedScroll.helping || closedScroll.help.valid || closedScroll.help.fullView != "" || closedScroll.help.scrollFoot != "" || closedScroll.helpVP.TotalLineCount() != 0 {
		t.Fatalf("closing scrolling help did not release cache: helping=%v valid=%v full=%d foot=%d vp=%d",
			closedScroll.helping, closedScroll.help.valid, len(closedScroll.help.fullView), len(closedScroll.help.scrollFoot), closedScroll.helpVP.TotalLineCount())
	}
}

func BenchmarkRenderHelpOverlay(b *testing.B) {
	b.Run("OpenAndRenderFit", func(b *testing.B) {
		base := renderBenchModel(b)
		base.width, base.height = 120, 60
		key := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}}
		b.ReportAllocs()
		for b.Loop() {
			u, _ := base.Update(key)
			_ = u.View()
		}
	})

	b.Run("OpenAndRenderScroll", func(b *testing.B) {
		base := renderBenchModel(b)
		base.width, base.height = 80, 24
		key := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}}
		b.ReportAllocs()
		for b.Loop() {
			u, _ := base.Update(key)
			_ = u.View()
		}
	})

	b.Run("RedrawFit", func(b *testing.B) {
		base := renderBenchModel(b)
		base.width, base.height = 120, 60
		u, _ := base.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
		b.ReportAllocs()
		for b.Loop() {
			_ = u.View()
		}
	})

	b.Run("ScrollStep", func(b *testing.B) {
		base := renderBenchModel(b)
		base.width, base.height = 80, 24
		u, _ := base.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
		down, up := tea.KeyMsg{Type: tea.KeyDown}, tea.KeyMsg{Type: tea.KeyUp}
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			k := down
			if i%2 == 1 {
				k = up
			}
			u, _ = u.Update(k)
			_ = u.View()
		}
	})

	b.Run("Resize", func(b *testing.B) {
		base := renderBenchModel(b)
		base.width, base.height = 100, 50
		u, _ := base.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
		tall := tea.WindowSizeMsg{Width: 100, Height: 50}
		short := tea.WindowSizeMsg{Width: 80, Height: 24}
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			msg := short
			if i%2 == 1 {
				msg = tall
			}
			u, _ = u.Update(msg)
			_ = u.View()
		}
	})
}
