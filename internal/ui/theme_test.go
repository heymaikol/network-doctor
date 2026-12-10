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

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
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
	saveTheme(path, "harbor")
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
	saveTheme("", "harbor") // no-op when persistence disabled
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
			return bm.View()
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
