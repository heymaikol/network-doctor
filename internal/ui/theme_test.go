package ui

import (
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/muesli/termenv"
)

func TestBuiltInThemesAndMonochromeContract(t *testing.T) {
	want := []string{"terminal", "harbor", "ember", "contrast", "monochrome"}
	var got []string
	seen := map[string]bool{}
	for i, th := range themes {
		got = append(got, th.Name)
		if th.Name == "" || th.About == "" || seen[th.Name] {
			t.Errorf("theme %d invalid or duplicate: %+v", i, th)
		}
		seen[th.Name] = true
		if resolveTheme(th.Name).Name != th.Name || themeIndex(th.Name) != i {
			t.Errorf("theme %q failed self-resolution at index %d", th.Name, i)
		}
		for name, c := range map[string]lipgloss.TerminalColor{
			"accent": th.Accent, "border": th.Border, "pass": th.Pass,
			"fail": th.Fail, "warn": th.Warn, "skip": th.Skip,
		} {
			if c == nil {
				t.Errorf("theme %q missing %s color", th.Name, name)
			}
		}
	}
	if !slices.Equal(got, want) || defaultTheme.Name != want[0] {
		t.Fatalf("built-in themes = %v (default %q), want %v", got, defaultTheme.Name, want)
	}

	// Monochrome uses NoColor everywhere while keeping bold/faint emphasis and distinct glyphs/labels.
	mono := resolveTheme("monochrome")
	s := newStyles(mono)
	for name, st := range map[string]lipgloss.Style{
		"pass": s.pass, "fail": s.fail, "skip": s.skip, "warn": s.warn,
		"sel": s.sel, "key": s.key, "panelTitle": s.panelTitle, "spinner": s.spinner,
	} {
		if st.GetForeground() != (lipgloss.NoColor{}) {
			t.Errorf("monochrome %s has foreground %#v", name, st.GetForeground())
		}
	}
	if s.panel.GetBorderTopForeground() != (lipgloss.NoColor{}) || s.focusPanel.GetBorderTopForeground() != (lipgloss.NoColor{}) {
		t.Error("monochrome panel border has color")
	}
	if !s.title.GetBold() || !s.sel.GetBold() || !s.panelTitle.GetBold() || !s.warn.GetBold() || !s.faint.GetFaint() {
		t.Error("monochrome lost bold/faint emphasis")
	}

	m := newModel(mustTarget(t, "example.com:443"), false)
	m.setTheme(mono)
	prompt := sendKey(t, m, "r")
	if prompt.input.PlaceholderStyle.GetForeground() != (lipgloss.NoColor{}) {
		t.Error("monochrome address placeholder has a foreground color")
	}
	for status := diagnostic.StatusPass; status <= diagnostic.StatusNA; status++ {
		label := probeGlyph(status) + " " + status.String()
		if ansi.Strip(m.st.status[status].Render(label)) != label {
			t.Errorf("monochrome altered status %s", status)
		}
	}
	seenGlyph := map[string]JobStatus{}
	for status := JobQueued; status <= JobTimedOut; status++ {
		run := jobState{name: "job", status: status}
		if status == JobRunning {
			run.active = &job{}
		}
		g := ansi.Strip(m.jobGlyph(&run))
		if other, duplicate := seenGlyph[g]; g == "" || duplicate {
			t.Errorf("job status %s glyph %q missing or collides with %s", status, g, other)
		}
		seenGlyph[g] = status
		m.cur = run
		if !strings.Contains(ansi.Strip(m.jobStatusLine()), status.String()) {
			t.Errorf("job status line missing %s", status)
		}
	}
}

// Check the readable contrast, not a frozen set of hex strings. These
// reference backgrounds do not constrain a user's terminal color settings.
func TestContrastThemeKeepsTextReadable(t *testing.T) {
	th := resolveTheme("contrast")
	for name, color := range map[string]lipgloss.TerminalColor{
		"accent": th.Accent, "border": th.Border, "pass": th.Pass, "fail": th.Fail,
		"warn": th.Warn, "skip": th.Skip, "muted": th.Muted,
	} {
		c, ok := color.(lipgloss.AdaptiveColor)
		if !ok {
			t.Errorf("%s is not adaptive: %v", name, color)
			continue
		}
		for _, v := range []struct {
			side, hex  string
			background float64
		}{
			{"light", c.Light, 1}, {"dark", c.Dark, 0},
		} {
			x, err := strconv.ParseUint(strings.TrimPrefix(v.hex, "#"), 16, 24)
			if err != nil || len(v.hex) != 7 || v.hex[0] != '#' {
				t.Errorf("%s %s has invalid sRGB color %q", name, v.side, v.hex)
				continue
			}
			channel := func(shift uint) float64 {
				s := float64((x>>shift)&255) / 255
				if s <= 0.04045 {
					return s / 12.92
				}
				return math.Pow((s+0.055)/1.055, 2.4)
			}
			lum := 0.2126*channel(16) + 0.7152*channel(8) + 0.0722*channel(0)
			if ratio := (max(lum, v.background) + 0.05) / (min(lum, v.background) + 0.05); ratio < 7 {
				t.Errorf("%s %s contrast %.2f:1, want at least 7:1", name, v.side, ratio)
			}
		}
	}
	if newStyles(th).faint.GetFaint() {
		t.Error("high contrast mode dims secondary text")
	}
}

func TestThemePersistenceFallbackAndIsolation(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Unreadable, missing, unknown, empty, or noisy preference files fall back to default; escape bytes sanitized.
	for _, path := range []string{
		"",
		dir,
		filepath.Join(dir, "absent"),
		write("unknown", "solarized\n"),
		write("empty", ""),
		write("garbled", "\x1b[31msolarized\x00\n"),
		write("noise", strings.Repeat("x", 4096)),
	} {
		if got := loadTheme(path); got.Name != defaultTheme.Name {
			t.Errorf("loadTheme(%q) = %q, want %q", path, got.Name, defaultTheme.Name)
		}
	}
	if got := loadTheme(write("escapes", "\x1b[31mharbor\x00\n")); got.Name != "harbor" {
		t.Errorf("sanitized escape preference = %q, want harbor", got.Name)
	}

	// Saved preference restores on startup, trims whitespace, syncs spinner, and stays isolated per model.
	path := filepath.Join(dir, "netdoc", "theme")
	if err := saveTheme(path, "harbor"); err != nil {
		t.Fatal(err)
	}
	if loadTheme(path).Name != "harbor" {
		t.Fatal("saveTheme/loadTheme round-trip failed")
	}
	if err := os.WriteFile(path, []byte("  ember  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewWithSelection(nil, nil, false, false, "", "test", "", false, diagnostic.ProbeSelection{}, WithThemeFile(path)).(model)
	plain := newModel(nil, false)
	if m.theme.Name != "ember" || m.spinner.Style.GetForeground() != m.st.spinner.GetForeground() {
		t.Fatalf("startup restore failed: theme=%q", m.theme.Name)
	}
	if plain.theme.Name != defaultTheme.Name || !reflect.DeepEqual(plain.st, defaultStyles) {
		t.Error("one model's theme leaked into another model")
	}
	if err := saveTheme("", "harbor"); err != nil { // no-op when persistence disabled
		t.Fatal(err)
	}
}

func TestThemePickerAndVisibleContentParity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netdoc", "theme")
	m := NewWithSelection(mustTarget(t, "example.com:443"), nil, false, false, "", "test", "", false,
		diagnostic.ProbeSelection{}, WithThemeFile(path)).(model)
	m.width, m.height = 100, 40
	m.now = func() time.Time { return time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC) }
	doneResults(&m, diagnostic.ProbeDNS)
	diagnostic.Finalize(m.results)

	wantResults, wantDiag, wantOrder, wantRows, wantSel, wantReport := maps.Clone(m.results), m.diagnosis(), m.probeOrder(), m.checkRows(), m.selected, m.report()
	before := m.theme

	// T opens picker, j/k/arrows preview and clamp, esc restores without writing file.
	m = pressed(t, m, keyPress("T"))
	if !m.theming || m.themeSel != 0 || !strings.Contains(ansi.Strip(m.View()), "monochrome") {
		t.Fatal("T did not open theme picker")
	}
	step := func(k string) { m = asModel(t, must(m.handleThemeKey(keyPress(k)))) }
	step("down")
	if m.theme.Name != themes[1].Name {
		t.Fatalf("down preview = %q, want %q", m.theme.Name, themes[1].Name)
	}
	step("up")
	step("up") // clamps at 0
	if m.themeSel != 0 {
		t.Errorf("up past top = %d", m.themeSel)
	}
	for range len(themes) + 1 {
		step("j")
	}
	if m.themeSel != len(themes)-1 {
		t.Errorf("j past bottom = %d", m.themeSel)
	}
	step("esc")
	if m.theming || m.theme.Name != before.Name || !reflect.DeepEqual(m.st, newStyles(before)) {
		t.Fatal("esc did not restore previous theme and styles")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("esc wrote preference file: %v", err)
	}

	// enter keeps, persists, sets notice, reopens on saved index, and leaves diagnostic state untouched.
	m = pressed(t, m, keyPress("T"))
	for range len(themes) {
		step("down")
	}
	step("enter")
	lastTheme := themes[len(themes)-1].Name
	saved, err := os.ReadFile(path) // #nosec G304 -- test temp dir
	if err != nil || strings.TrimSpace(string(saved)) != lastTheme || !strings.Contains(m.notice, lastTheme) {
		t.Fatalf("enter save failed: saved=%q err=%v notice=%q", saved, err, m.notice)
	}
	if !reflect.DeepEqual(m.results, wantResults) || !reflect.DeepEqual(m.diagnosis(), wantDiag) ||
		!slices.Equal(m.probeOrder(), wantOrder) || !slices.Equal(m.checkRows(), wantRows) ||
		m.selected != wantSel || m.report() != wantReport {
		t.Error("theme selection mutated diagnostic state or report")
	}
	if reopened := pressed(t, m, keyPress("T")); reopened.themeSel != len(themes)-1 {
		t.Errorf("reopened picker sel = %d, want %d", reopened.themeSel, len(themes)-1)
	}

	// Every theme paints distinct styles yet identical stripped text across representative views.
	for _, th := range themes[1:] {
		if reflect.DeepEqual(newStyles(th), defaultStyles) {
			t.Fatalf("theme %q indistinguishable from default", th.Name)
		}
	}
	build := func(th Theme) model {
		bm := newModel(mustTarget(t, "example.com:443"), false)
		bm.width, bm.height = 100, 40
		bm.setTheme(th)
		return bm
	}
	views := map[string]func(model) string{
		"running":      func(bm model) string { return bm.View() },
		"finished":     func(bm model) string { doneResults(&bm, diagnostic.ProbeDNS); return bm.View() },
		"actions menu": func(bm model) string { bm.actionsOpen = true; return bm.View() },
		"picker":       func(bm model) string { bm.theming, bm.themeSel = true, 2; return bm.View() },
		"confirmation": func(bm model) string { return asModel(t, must(bm.Update(keyMsg("n")))).View() },
		"incident": func(bm model) string {
			start := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
			bm.watch = true
			recordWatchPass(&bm, start, false, "wlan0")
			recordWatchPass(&bm, start.Add(5*time.Second), true, "wg0")
			recordWatchPass(&bm, start.Add(10*time.Second), false, "wlan0")
			bm.openIncidentViewer()
			return bm.View() + sendKey(t, bm, "e").View()
		},
	}
	for name, render := range views {
		want := ansi.Strip(render(build(defaultTheme)))
		for _, th := range themes[1:] {
			if got := ansi.Strip(render(build(th))); got != want {
				t.Errorf("%s: theme %q changed visible content", name, th.Name)
			}
		}
	}
}

func TestThemePickerReportsWhetherChoiceWasSaved(t *testing.T) {
	for _, tc := range []struct {
		name, wantNotice  string
		wantOK, wantSaved bool
	}{
		{"saved", "theme: harbor", true, true},
		{"no configuration path", "Theme kept for this run only.", true, false},
		{"regular file as parent", "Theme kept for this run; couldn't save it.", false, false},
		{"directory as destination", "Theme kept for this run; couldn't save it.", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "theme")
			switch tc.name {
			case "no configuration path":
				path = ""
			case "regular file as parent":
				blocked := filepath.Join(dir, "blocked")
				if err := os.WriteFile(blocked, []byte("untouched\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(blocked, "theme")
			case "directory as destination":
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			fresh := func() model {
				m := NewWithSelection(nil, nil, false, false, "", "test", "", false,
					diagnostic.ProbeSelection{}, WithThemeFile(path)).(model)
				m.width, m.height = 80, 24
				return m
			}
			m := fresh()
			doneResults(&m, diagnostic.ProbeDNS)
			diagnostic.Finalize(m.results)
			m.analysisReady = false
			results := maps.Clone(m.results)
			step := func(key string) {
				t.Helper()
				u, _ := m.Update(keyPress(key)) // Do not execute timers, probe jobs, or Init.
				m = asModel(t, u)
			}
			step("T")
			if !m.theming || m.theme.Name != defaultTheme.Name {
				t.Fatal("stock picker did not open on the original theme")
			}
			step("down")
			if m.theme.Name != "harbor" || !m.theming {
				t.Fatal("Down did not preview Harbor")
			}
			step("enter")
			if m.theming || m.theme.Name != "harbor" || m.notice != tc.wantNotice || m.noticeOK != tc.wantOK {
				t.Fatalf("wrong live theme or persistence result: %q, notice=%q ok=%t", m.theme.Name, m.notice, m.noticeOK)
			}
			if view := ansi.Strip(m.View()); !strings.Contains(view, tc.wantNotice) {
				t.Fatalf("ordinary screen lost persistence feedback:\n%s", view)
			}
			if !reflect.DeepEqual(m.results, results) {
				t.Fatal("theme selection changed probe results")
			}
			wantFresh := defaultTheme.Name
			if tc.wantSaved {
				wantFresh = "harbor"
			}
			if got := fresh().theme.Name; got != wantFresh {
				t.Fatalf("fresh theme=%q; want %q", got, wantFresh)
			}
			switch tc.name {
			case "saved":
				b, err := os.ReadFile(path) // #nosec G304 -- test temp dir
				if err != nil || string(b) != "harbor\n" {
					t.Fatalf("normal atomic save changed: %q, %v", b, err)
				}
			case "no configuration path":
				entries, err := os.ReadDir(dir)
				if err != nil || len(entries) != 0 {
					t.Fatal("session-only selection wrote a file")
				}
			case "regular file as parent":
				b, err := os.ReadFile(filepath.Dir(path))
				if err != nil || string(b) != "untouched\n" {
					t.Fatal("failed save changed the existing parent file")
				}
			case "directory as destination":
				entries, err := os.ReadDir(dir)
				if err != nil || len(entries) != 1 || entries[0].Name() != "theme" || !entries[0].IsDir() {
					t.Fatalf("failed rename changed the destination or left an orphan temp: %v, %v", entries, err)
				}
			}
		})
	}
}

// TestEveryLineCarriesItsOwnColors holds that no line of any screen depends on
// the line above it for its color. Only lines that changed are repainted, so
// such a line kept the colors of the last theme while the list of themes was
// open.
func TestEveryLineCarriesItsOwnColors(t *testing.T) {
	withTestRenderer(t, termenv.TrueColor, true)
	for _, sc := range answerScenarios(t) {
		for _, theme := range []string{"harbor", "monochrome"} {
			m := sc.build(t)
			m.setTheme(resolveTheme(theme))
			for _, size := range [][2]int{{24, 40}, {40, 16}, {40, 40}, {80, 24}, {120, 40}} {
				m.width, m.height = size[0], size[1]
				for _, key := range []string{"", "T", "D", "?", " "} {
					got := m
					if key != "" {
						got = sendKey(t, m, key)
					}
					for i, line := range strings.Split(got.View(), "\n") {
						last := strings.LastIndex(line, "\x1b[")
						if last >= 0 && !strings.HasPrefix(line[last:], "\x1b[0m") && !strings.HasPrefix(line[last:], "\x1b[m") {
							t.Errorf("%s, %s, %v, key %q: line %d leaves a style open: %q", sc.name, theme, size, key, i, line)
						}
					}
				}
			}
		}
	}
}

func TestOwnColorsCarriesAStyleAcrossLines(t *testing.T) {
	const faint, red, off = "\x1b[2m", "\x1b[38;2;1;2;3m", "\x1b[0m"
	for in, want := range map[string]string{
		"plain\ntext":                              "plain\ntext",
		faint + "one" + off + "\ntwo":              faint + "one" + off + "\ntwo",
		faint + "one\ntwo" + off + "\nthree":       faint + "one" + off + "\n" + faint + "two" + off + "\nthree",
		faint + red + "one\n\ntwo" + off:           faint + red + "one" + off + "\n" + faint + red + off + "\n" + faint + red + "two" + off,
		faint + "one" + off + red + "two\nx\x1b[m": faint + "one" + off + red + "two" + off + "\n" + red + "x\x1b[m",
		faint + "left open":                        faint + "left open" + off,
		"cut off \x1b[2":                           "cut off \x1b[2",
	} {
		if got := ownColors(in); got != want {
			t.Errorf("%q became\n%q, want\n%q", in, got, want)
		}
	}
}

// TestEachThemeShowsItsStatusColors: a healthy result has no failure to look
// at, so the picker shows what each theme makes of one, without a step to it.
func TestEachThemeShowsItsStatusColors(t *testing.T) {
	withTestRenderer(t, termenv.TrueColor, true)
	for _, size := range [][2]int{{120, 40}, {80, 24}, {80, 8}, {40, 24}} {
		m, _ := sized(t, answerScenarios(t)[0].build(t), size[0], size[1])
		view := typed(t, m, "T").View()
		for _, theme := range themes {
			st := newStyles(theme)
			want := st.pass.Render("✓") + " " + st.warn.Render("!") + " " + st.fail.Render("✗")
			at := strings.Index(view, theme.Name)
			if at < 0 {
				t.Fatalf("%v: %s is not on the screen", size, theme.Name)
			}
			row, _, _ := strings.Cut(view[at:], "\n")
			if !strings.Contains(row, want) {
				t.Errorf("%v: %s shows %q, want %q in it", size, theme.Name, row, want)
			}
		}
	}
}

// Enter and the arrows act on a theme only where the window names it.
func TestThePickerActsOnlyOnWhatItShows(t *testing.T) {
	kept, refused := 0, 0
	path := filepath.Join(t.TempDir(), "theme")
	for width := 4; width <= 60; width += 4 {
		for height := 1; height <= 30; height++ {
			m := resolverExplanationModel(t)
			m.width, m.height, m.themePath = 100, 40, path
			m = sendKey(t, sendKey(t, m, "T"), "down")
			next, _ := m.Update(tea.WindowSizeMsg{Width: width, Height: height})
			m = asModel(t, next)
			view := ansi.Strip(m.View())
			shown := strings.Contains(view, "enter keep") && strings.Contains(view, themes[m.themeSel].Name)
			if keeps := !sendKey(t, m, "enter").theming; keeps != shown {
				t.Errorf("%dx%d: enter keeps %v, shown %v:\n%s", width, height, keeps, shown, view)
			}
			if saved := os.Remove(path) == nil; saved != shown {
				t.Errorf("%dx%d: the theme is saved %v, shown %v", width, height, saved, shown)
			}
			if moves := sendKey(t, m, "down").themeSel != m.themeSel; moves != shown {
				t.Errorf("%dx%d: down moves %v, shown %v:\n%s", width, height, moves, shown, view)
			}
			if sendKey(t, m, "esc").theming {
				t.Errorf("%dx%d: esc does not leave", width, height)
			}
			if shown {
				kept++
			} else {
				refused++
			}
		}
	}
	if kept == 0 || refused == 0 {
		t.Fatalf("kept %d, refused %d: one side was not tried", kept, refused)
	}
}
