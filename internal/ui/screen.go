package ui

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/term"
)

// altScreenMinFrameInterval bounds burst repaint rate while keeping the first
// frame and every interactive keystroke immediate (leading-edge flush).
const altScreenMinFrameInterval = 8 * time.Millisecond

// altScreenRenderer is an event-driven alt-screen line-diff renderer.
// Unlike Bubble Tea's fixed-ticker standardRenderer (which sleeps up to one
// full 60 Hz frame before flushing frame 1 or any keystroke and wakes 60 times
// per second while idle), this renderer flushes the first frame and every
// idle-to-active update immediately and only arms a one-shot timer to coalesce
// rapid bursts within minInterval.
type altScreenRenderer struct {
	out         io.Writer
	minInterval time.Duration
	now         func() time.Time

	mu                 sync.Mutex
	width              int
	height             int
	lastFrame          string
	lastLines          []string
	lastRenderedCount  int
	clearBelow         bool
	buf                bytes.Buffer
	pending            string
	hasPending         bool
	pendingImmediate   bool
	lastFlush          time.Time
	lastFlushImmediate bool
	timer              *time.Timer
	timerGen           uint64
	stopped            bool
}

func newAltScreenRenderer(out io.Writer, width, height int) *altScreenRenderer {
	return &altScreenRenderer{
		out:         out,
		minInterval: altScreenMinFrameInterval,
		now:         time.Now,
		width:       width,
		height:      height,
	}
}

func (r *altScreenRenderer) Enter() {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, _ = io.WriteString(r.out,
		ansi.SetModeAltScreenSaveCursor+ansi.EraseEntireScreen+ansi.CursorHomePosition+ansi.HideCursor+ansi.SetModeBracketedPaste)
}

func (r *altScreenRenderer) Exit() {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, _ = io.WriteString(r.out, ansi.ResetModeBracketedPaste+ansi.ResetModeAltScreenSaveCursor+ansi.ShowCursor)
}

func (r *altScreenRenderer) Resize(width, height int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.width = width
	r.height = height
	r.lastFrame = ""
	r.lastLines = nil
	r.clearBelow = true
	r.lastFlush = time.Time{}
	r.lastFlushImmediate = false
	r.timerGen++
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	r.hasPending = false
	r.pending = ""
	r.pendingImmediate = false
}

func (r *altScreenRenderer) Write(view string, immediate bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return
	}
	if view == "" {
		view = " "
	}
	if !r.hasPending && view == r.lastFrame {
		return
	}
	now := r.now()
	// Flush immediately on the leading edge (first frame, post-resize, or after
	// minInterval has elapsed), or when an interactive keystroke preempts a
	// recent async flush. Consecutive keystrokes inside minInterval (such as
	// batched key-repeat bursts or non-bracketed paste) coalesce at 1/minInterval.
	canPreempt := immediate && !r.lastFlushImmediate
	if canPreempt || r.lastFlush.IsZero() || r.minInterval <= 0 || now.Sub(r.lastFlush) >= r.minInterval {
		r.timerGen++
		if r.timer != nil {
			r.timer.Stop()
			r.timer = nil
		}
		r.hasPending = false
		r.pending = ""
		r.pendingImmediate = false
		r.flushLocked(view)
		r.lastFlush = now
		r.lastFlushImmediate = immediate
		return
	}
	r.pending = view
	r.hasPending = true
	r.pendingImmediate = immediate
	if r.timer == nil {
		wait := r.minInterval - now.Sub(r.lastFlush)
		r.timerGen++
		gen := r.timerGen
		r.timer = time.AfterFunc(wait, func() {
			r.flushPending(gen)
		})
	}
}

func (r *altScreenRenderer) flushPending(gen uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if gen != r.timerGen {
		return
	}
	r.timer = nil
	if r.stopped || !r.hasPending {
		return
	}
	view := r.pending
	imm := r.pendingImmediate
	r.pending = ""
	r.hasPending = false
	r.pendingImmediate = false
	r.flushLocked(view)
	r.lastFlush = r.now()
	r.lastFlushImmediate = imm
}

func (r *altScreenRenderer) Close(flushFinal bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.timerGen++
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	if flushFinal && !r.stopped && r.hasPending {
		view := r.pending
		r.pending = ""
		r.hasPending = false
		r.flushLocked(view)
	}
	r.stopped = true
}

func (r *altScreenRenderer) flushLocked(view string) {
	if view == r.lastFrame {
		return
	}
	r.buf.Reset()
	r.buf.WriteString(ansi.CursorHomePosition)

	newLines := strings.Split(view, "\n")
	if r.height > 0 && len(newLines) > r.height {
		newLines = newLines[len(newLines)-r.height:]
	}

	for i, line := range newLines {
		if i < len(r.lastLines) && r.lastLines[i] == line {
			if i < len(newLines)-1 {
				r.buf.WriteByte('\n')
			}
			continue
		}
		maxW, nLines, _, unclosed, ok := fastTextMetrics(line)
		if ok && nLines == 1 && !unclosed && (r.width <= 0 || maxW <= r.width) {
			r.buf.WriteString(line)
			if r.width > 0 && maxW < r.width {
				r.buf.WriteString(ansi.EraseLineRight)
			}
		} else {
			if r.width > 0 {
				line = ansi.Truncate(line, r.width, "")
			}
			r.buf.WriteString(line)
			if r.width > 0 && ansi.StringWidth(line) < r.width {
				r.buf.WriteString(ansi.EraseLineRight)
			}
		}
		if i < len(newLines)-1 {
			r.buf.WriteString("\r\n")
		}
	}

	// Only erase below len(newLines) when rows exist below it; CUP clamps
	// row r.height+1 back to row r.height, which would wipe the bottom row.
	if (r.lastRenderedCount > len(newLines) || r.clearBelow) && (r.height <= 0 || len(newLines) < r.height) {
		r.buf.WriteString(ansi.CursorPosition(0, len(newLines)+1))
		r.buf.WriteString(ansi.EraseScreenBelow)
	}
	r.buf.WriteString(ansi.CursorPosition(0, len(newLines)))
	_, _ = r.out.Write(r.buf.Bytes())

	r.lastFrame = view
	r.lastLines = newLines
	r.lastRenderedCount = len(newLines)
	r.clearBelow = false
}

type fastScreenModel struct {
	inner    tea.Model
	screen   *altScreenRenderer
	teardown func()
	initSize *tea.WindowSizeMsg
	flushNow bool
}

func (m fastScreenModel) recoverPanic(p any) {
	if p != nil {
		if m.teardown != nil {
			m.teardown()
		}
		panic(p)
	}
}

func (m fastScreenModel) Init() tea.Cmd {
	defer func() { m.recoverPanic(recover()) }()
	cmd := m.inner.Init()
	if m.initSize != nil {
		ws := *m.initSize
		sizeCmd := func() tea.Msg { return ws }
		if cmd != nil {
			return tea.Batch(cmd, sizeCmd)
		}
		return sizeCmd
	}
	return cmd
}

func (m fastScreenModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	defer func() { m.recoverPanic(recover()) }()
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.screen.Resize(msg.Width, msg.Height)
		m.flushNow = true
	case tea.KeyMsg:
		m.flushNow = true
	default:
		m.flushNow = false
	}
	inner, cmd := m.inner.Update(msg)
	m.inner = inner
	return m, cmd
}

func (m fastScreenModel) View() string {
	defer func() { m.recoverPanic(recover()) }()
	m.screen.Write(m.inner.View(), m.flushNow)
	return ""
}

func terminalSize(f term.File) (int, int) {
	if w, h, err := term.GetSize(f.Fd()); err == nil && w > 0 && h > 0 {
		return w, h
	}
	return 0, 0
}

func openTerminalInput(in io.Reader, openFallback func() (*os.File, error)) (ttyIn io.Reader, rawFile term.File, openedTTY *os.File, err error) {
	ttyIn = in
	f, isFile := in.(term.File)
	if !isFile {
		return ttyIn, nil, nil, nil
	}
	if term.IsTerminal(f.Fd()) {
		return ttyIn, f, nil, nil
	}
	if in != os.Stdin {
		return ttyIn, nil, nil, nil
	}
	tty, err := openFallback()
	if err != nil {
		return nil, nil, nil, err
	}
	if term.IsTerminal(tty.Fd()) {
		return tty, tty, tty, nil
	}
	return tty, nil, tty, nil
}

type terminalSession struct {
	in          io.Reader
	width       int
	height      int
	watchResize func(ctx context.Context, onResize func(width, height int))
	restoreMode func()
	closeTTY    func()
}

// Run executes the interactive Bubble Tea TUI using the immediate-flush
// alt-screen renderer when out is a supported terminal, falling back to
// Bubble Tea's standard alt-screen program otherwise.
//
// Because Bubble Tea runs with tea.WithoutRenderer(), Bubble Tea renderer
// commands (tea.Suspend, tea.ExecProcess, tea.ClearScreen, tea.SetWindowTitle,
// tea.EnableMouse*, tea.Println) are no-ops; internal/ui does not use them.
func Run(initial tea.Model, in io.Reader, out io.Writer) (tea.Model, error) {
	sess, ok, err := prepareTerminal(in, out)
	if err != nil {
		return initial, err
	}
	if !ok {
		opts := []tea.ProgramOption{tea.WithAltScreen()}
		if out != nil {
			opts = append(opts, tea.WithOutput(out))
		}
		if in != os.Stdin {
			opts = append(opts, tea.WithInput(in))
		}
		return tea.NewProgram(initial, opts...).Run()
	}

	var initSize *tea.WindowSizeMsg
	if sess.width > 0 && sess.height > 0 {
		switch m := initial.(type) {
		case model:
			m.width, m.height = sess.width, sess.height
			initial = m
		case casePreview:
			m.inner.width, m.inner.height = sess.width, sess.height
			initial = m
		default:
			ws := tea.WindowSizeMsg{Width: sess.width, Height: sess.height}
			initSize = &ws
		}
	}

	screen := newAltScreenRenderer(out, sess.width, sess.height)
	screen.Enter()
	var exitOnce sync.Once
	exitScreen := func() {
		exitOnce.Do(func() {
			screen.Close(false)
			screen.Exit()
		})
	}
	// On panic inside Init/Update/View, exit alt-screen and restore cooked
	// console/termios modes before Bubble Tea prints the panic, without closing
	// openedTTY while Bubble Tea's cancelReader is still reading.
	panicTeardown := func() {
		exitScreen()
		if sess.restoreMode != nil {
			sess.restoreMode()
		}
	}
	// After p.Run() and Bubble Tea's cancelReader.Close() finish, re-restore
	// modes (overwriting any raw mode conInputReader.Close() may have put back
	// on Windows) and then safely close openedTTY.
	defer func() {
		exitScreen()
		if sess.restoreMode != nil {
			sess.restoreMode()
		}
		if sess.closeTTY != nil {
			sess.closeTTY()
		}
	}()

	opts := []tea.ProgramOption{tea.WithoutRenderer()}
	if sess.in != nil {
		opts = append(opts, tea.WithInput(sess.in))
	} else {
		opts = append(opts, tea.WithInput(nil))
	}
	p := tea.NewProgram(fastScreenModel{
		inner:    initial,
		screen:   screen,
		teardown: panicTeardown,
		initSize: initSize,
	}, opts...)

	if sess.watchResize != nil {
		resizeCtx, cancelResize := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			sess.watchResize(resizeCtx, func(w, h int) {
				p.Send(tea.WindowSizeMsg{Width: w, Height: h})
			})
		}()
		defer func() {
			cancelResize()
			<-done
		}()
	}

	final, err := p.Run()
	if fm, isWrapped := final.(fastScreenModel); isWrapped {
		final = fm.inner
	}
	return final, err
}
