package ui

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *lockedBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func TestAltScreenRendererLineDiffAndTruncation(t *testing.T) {
	var out lockedBuffer
	r := newAltScreenRenderer(&out, 10, 3)
	r.minInterval = 0

	r.Enter()
	if got, want := out.String(), ansi.SetModeAltScreenSaveCursor+ansi.EraseEntireScreen+ansi.CursorHomePosition+ansi.HideCursor+ansi.SetModeBracketedPaste; got != want {
		t.Fatalf("Enter() = %q, want %q", got, want)
	}
	out.Reset()

	// Empty view renders as a single space (matching Bubble Tea).
	r.Write("", true)
	if !strings.Contains(out.String(), " "+ansi.EraseLineRight) {
		t.Fatalf("empty Write() did not render blank cell: %q", out.String())
	}
	out.Reset()

	// Exact-width line must not emit EraseLineRight (avoids clearing pending-wrap cell);
	// shorter lines must emit EraseLineRight; overflowing lines are truncated to width.
	r.Write("0123456789\nshort\noverflowing-line", true)
	frame1 := out.String()
	if strings.Contains(frame1, "0123456789"+ansi.EraseLineRight) {
		t.Fatalf("exact-width line unexpectedly emitted EraseLineRight: %q", frame1)
	}
	if !strings.Contains(frame1, "short"+ansi.EraseLineRight) {
		t.Fatalf("short line missing EraseLineRight: %q", frame1)
	}
	if strings.Contains(frame1, "overflowing-line") || !strings.Contains(frame1, "overflowin") {
		t.Fatalf("overflowing line was not truncated to 10 cols: %q", frame1)
	}
	out.Reset()

	// Identical frame writes zero bytes.
	r.Write("0123456789\nshort\noverflowing-line", true)
	if out.String() != "" {
		t.Fatalf("unchanged frame wrote unexpected bytes: %q", out.String())
	}

	// Single changed line skips unchanged lines.
	r.Write("0123456789\nchanged\noverflowing-line", true)
	diff := out.String()
	if strings.Contains(diff, "0123456789") || strings.Contains(diff, "overflowin") {
		t.Fatalf("line diff rewrote unchanged lines: %q", diff)
	}
	if !strings.Contains(diff, "changed"+ansi.EraseLineRight) {
		t.Fatalf("line diff missing updated line: %q", diff)
	}
	out.Reset()

	// Wide Unicode and unclosed SGR take the safe truncation fallback.
	r.Write("日本語テスト\n\x1b[32munclosed\nline3", true)
	uni := out.String()
	if strings.Contains(uni, "テスト") {
		t.Fatalf("wide CJK line exceeded width 10: %q", uni)
	}
	if !strings.Contains(uni, "\x1b[32munclosed"+ansi.EraseLineRight) {
		t.Fatalf("unclosed SGR line missing expected output: %q", uni)
	}
	out.Reset()

	// Tall frame clips from top to keep bottom r.height lines.
	r.Write("drop1\ndrop2\nkeep1\nkeep2\nkeep3", true)
	tall := out.String()
	if strings.Contains(tall, "drop1") || strings.Contains(tall, "drop2") || !strings.Contains(tall, "keep1") || !strings.Contains(tall, "keep3") {
		t.Fatalf("tall frame did not clip to bottom 3 lines: %q", tall)
	}
	out.Reset()

	// Shrinking line count where the remaining last line is unchanged must
	// position cursor to row len(newLines)+1 before EraseScreenBelow so it
	// never erases the unchanged last line.
	r.Write("keep1", true)
	shrunk := out.String()
	if !strings.Contains(shrunk, ansi.CursorPosition(0, 2)+ansi.EraseScreenBelow) {
		t.Fatalf("shrunk frame did not position below unchanged last line before EraseScreenBelow: %q", shrunk)
	}
	out.Reset()

	// Resize forces full repaint even for identical text, and emits
	// EraseScreenBelow when len(newLines) < r.height (clears reflow artifacts).
	r.Resize(20, 5)
	r.Write("keep1", true)
	postResize := out.String()
	if !strings.Contains(postResize, "keep1"+ansi.EraseLineRight) {
		t.Fatalf("post-Resize frame did not repaint: %q", postResize)
	}
	if !strings.Contains(postResize, ansi.CursorPosition(0, 2)+ansi.EraseScreenBelow) {
		t.Fatalf("post-Resize shorter frame missing EraseScreenBelow for reflow cleanup: %q", postResize)
	}
	out.Reset()

	// Vertical shrink where new frame fills the full shrunk height must NOT emit
	// CursorPosition(0, height+1) + EraseScreenBelow (VT100 CUP clamps height+1
	// back to the bottom row and would wipe out the bottom bar).
	r.Write("row1\nrow2\nrow3\nrow4\nrow5", true)
	out.Reset()
	r.Resize(20, 3)
	r.Write("top\nmid\nbottom-bar", true)
	shrunkFull := out.String()
	if strings.Contains(shrunkFull, ansi.EraseScreenBelow) {
		t.Fatalf("full-height post-shrink frame emitted EraseScreenBelow (wipes bottom row on VT100 CUP clamp): %q", shrunkFull)
	}
	if !strings.Contains(shrunkFull, "bottom-bar") {
		t.Fatalf("full-height post-shrink frame missing bottom row: %q", shrunkFull)
	}
	out.Reset()

	r.Close(false)
	r.Exit()
	if got, want := out.String(), ansi.ResetModeBracketedPaste+ansi.ResetModeAltScreenSaveCursor+ansi.ShowCursor; got != want {
		t.Fatalf("Exit() = %q, want %q", got, want)
	}
}

func TestAltScreenRendererLeadingEdgeCoalescingAndImmediateFlush(t *testing.T) {
	var out lockedBuffer
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	r := newAltScreenRenderer(&out, 40, 10)
	r.minInterval = 50 * time.Millisecond
	r.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	// 1. Leading edge: frame 1 flushes immediately.
	r.Write("frame-1", false)
	if !strings.Contains(out.String(), "frame-1") {
		t.Fatalf("first frame did not flush immediately: %q", out.String())
	}
	out.Reset()

	// 2. Burst writes inside minInterval are coalesced rather than written immediately.
	r.Write("frame-2-dropped", false)
	r.Write("frame-3-latest", false)
	if out.String() != "" {
		t.Fatalf("burst writes flushed synchronously inside minInterval: %q", out.String())
	}

	// 3. Close(true) flushes the latest coalesced pending frame cleanly.
	r.Close(true)
	if got := out.String(); strings.Contains(got, "frame-2-dropped") || !strings.Contains(got, "frame-3-latest") {
		t.Fatalf("Close(true) did not flush latest coalesced frame: %q", got)
	}
	out.Reset()

	// 4. Writes after Close are ignored.
	r.Write("after-close", true)
	if out.String() != "" {
		t.Fatalf("Write after Close emitted bytes: %q", out.String())
	}

	// 5. Immediate interactive write during burst window cancels pending burst and flushes at once.
	r2 := newAltScreenRenderer(&out, 40, 10)
	r2.minInterval = 200 * time.Millisecond
	r2.now = r.now
	r2.Write("base", false)
	out.Reset()
	r2.Write("async-burst", false)
	if out.String() != "" {
		t.Fatalf("expected async burst to buffer, got %q", out.String())
	}
	r2.Write("key-response", true)
	if got := out.String(); !strings.Contains(got, "key-response") || strings.Contains(got, "async-burst") {
		t.Fatalf("interactive Write did not flush immediately and replace burst: %q", got)
	}
	out.Reset()

	// 5b. Consecutive immediate writes inside minInterval (key repeat burst /
	// non-bracketed paste) coalesce rather than flooding the PTY synchronously,
	// and a timer flush of a buffered immediate write keeps lastFlushImmediate
	// true so sustained key bursts stay capped at 1/minInterval.
	r2.Write("key-burst-2", true)
	r2.Write("key-burst-3", true)
	if out.String() != "" {
		t.Fatalf("consecutive key burst inside minInterval bypassed coalescing: %q", out.String())
	}
	r2.mu.Lock()
	gen := r2.timerGen
	r2.mu.Unlock()
	r2.flushPending(gen)
	if !strings.Contains(out.String(), "key-burst-3") {
		t.Fatalf("flushPending did not flush buffered key burst: %q", out.String())
	}
	out.Reset()
	r2.Write("key-burst-4", true)
	if out.String() != "" {
		t.Fatalf("sustained key burst immediately after immediate timer flush bypassed minInterval: %q", out.String())
	}

	// 6. Resize cancels any pending pre-resize burst frame so stale width cannot flush,
	// and immediately allows the next post-resize frame to flush without waiting.
	r2.Write("stale-width", false)
	r2.Resize(60, 20)
	r2.Write("post-resize-immediate", true)
	if got := out.String(); !strings.Contains(got, "post-resize-immediate") || strings.Contains(got, "stale-width") {
		t.Fatalf("post-Resize frame did not flush immediately or kept stale frame: %q", got)
	}
	out.Reset()
	r2.Resize(60, 20)
	r2.Close(true)
	if out.String() != "" {
		t.Fatalf("Resize did not drop pending pre-resize frame: %q", out.String())
	}
}

func TestAltScreenRendererTimerFlushAndRaceSafety(t *testing.T) {
	var out lockedBuffer
	r := newAltScreenRenderer(&out, 80, 24)
	r.minInterval = 2 * time.Millisecond

	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 60 {
				if i%15 == 0 {
					r.Resize(80+id, 24)
				}
				r.Write(fmt.Sprintf("goroutine-%d\nframe-%d", id, i), i%7 == 0)
				if i%10 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
		}(g)
	}
	wg.Wait()
	r.Write("final-settled-frame", false)
	// Wait for coalesced timer to flush final-settled-frame.
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		if strings.Contains(out.String(), "final-settled-frame") {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	r.Close(true)
	if !strings.Contains(out.String(), "final-settled-frame") {
		t.Fatalf("coalesced timer never flushed final frame")
	}
}

type stubScreenInner struct {
	width, height int
	view          string
}

func (s stubScreenInner) Init() tea.Cmd { return nil }
func (s stubScreenInner) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if ws, ok := msg.(tea.WindowSizeMsg); ok {
		s.width, s.height = ws.Width, ws.Height
		s.view = fmt.Sprintf("resized %dx%d", ws.Width, ws.Height)
	} else if k, ok := msg.(tea.KeyMsg); ok {
		s.view = "key:" + k.String()
	} else {
		s.view = "async"
	}
	return s, nil
}
func (s stubScreenInner) View() string { return s.view }

func TestFastScreenModelForwardsResizeAndImmediateKeys(t *testing.T) {
	var out lockedBuffer
	r := newAltScreenRenderer(&out, 80, 24)
	r.minInterval = time.Hour // huge burst window: only immediate flushes fire synchronously

	var fm tea.Model = fastScreenModel{
		inner:  stubScreenInner{view: "initial"},
		screen: r,
	}
	_ = fm.View()
	if !strings.Contains(out.String(), "initial") {
		t.Fatalf("initial View did not flush immediately: %q", out.String())
	}
	out.Reset()

	// Async message buffers inside burst window.
	fm, _ = fm.Update(struct{}{})
	_ = fm.View()
	if out.String() != "" {
		t.Fatalf("async message unexpectedly bypassed burst window: %q", out.String())
	}

	// KeyMsg flushes immediately despite burst window.
	fm, _ = fm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	_ = fm.View()
	if !strings.Contains(out.String(), "key:?") {
		t.Fatalf("KeyMsg did not flush immediately: %q", out.String())
	}
	out.Reset()

	// WindowSizeMsg updates renderer dimensions and flushes immediately.
	fm, _ = fm.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	_ = fm.View()
	if !strings.Contains(out.String(), "resized 100x30") {
		t.Fatalf("WindowSizeMsg did not resize and flush immediately: %q", out.String())
	}
	r.Close(false)
}

type panicScreenInner struct{ phase string }

func (p panicScreenInner) Init() tea.Cmd {
	if p.phase == "init" {
		panic("boom-init")
	}
	return nil
}
func (p panicScreenInner) Update(tea.Msg) (tea.Model, tea.Cmd) {
	if p.phase == "update" {
		panic("boom-update")
	}
	return p, nil
}
func (p panicScreenInner) View() string {
	if p.phase == "view" {
		panic("boom-view")
	}
	return "ok"
}

func TestFastScreenModelTearsDownTerminalBeforeRePanicking(t *testing.T) {
	for _, phase := range []string{"init", "update", "view"} {
		t.Run(phase, func(t *testing.T) {
			var out lockedBuffer
			r := newAltScreenRenderer(&out, 80, 24)
			var exitOnce sync.Once
			exits, modeRestores, ttyCloses := 0, 0, 0
			exitScreen := func() {
				exitOnce.Do(func() {
					r.Close(false)
					r.Exit()
					exits++
				})
			}
			panicTeardown := func() {
				exitScreen()
				modeRestores++
			}
			finalTeardown := func() {
				exitScreen()
				modeRestores++
				ttyCloses++
			}
			fm := fastScreenModel{
				inner:    panicScreenInner{phase: phase},
				screen:   r,
				teardown: panicTeardown,
			}
			var recovered any
			func() {
				defer finalTeardown()
				defer func() { recovered = recover() }()
				switch phase {
				case "init":
					_ = fm.Init()
				case "update":
					_, _ = fm.Update(struct{}{})
				case "view":
					_ = fm.View()
				}
			}()
			if recovered == nil {
				t.Fatalf("phase %s did not re-panic for Bubble Tea recovery", phase)
			}
			if exits != 1 {
				t.Fatalf("phase %s exitScreen calls = %d, want 1", phase, exits)
			}
			if modeRestores != 2 {
				t.Fatalf("phase %s restoreMode calls = %d, want 2 (panic + post-Run)", phase, modeRestores)
			}
			if ttyCloses != 1 {
				t.Fatalf("phase %s closeTTY calls = %d, want 1 (post-Run only)", phase, ttyCloses)
			}
		})
	}
}

func TestFastScreenModelInitDeliversInitialWindowSize(t *testing.T) {
	var out lockedBuffer
	r := newAltScreenRenderer(&out, 90, 28)
	ws := tea.WindowSizeMsg{Width: 90, Height: 28}
	fm := fastScreenModel{
		inner:    stubScreenInner{},
		screen:   r,
		initSize: &ws,
	}
	cmd := fm.Init()
	if cmd == nil {
		t.Fatal("Init() did not return initial WindowSizeMsg command")
	}
	if got, ok := cmd().(tea.WindowSizeMsg); !ok || got != ws {
		t.Fatalf("Init() cmd returned %#v, want %#v", got, ws)
	}
}
