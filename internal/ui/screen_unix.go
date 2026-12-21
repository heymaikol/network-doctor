//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || aix || zos

package ui

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/charmbracelet/x/term"
)

func prepareTerminal(in io.Reader, out io.Writer) (terminalSession, bool, error) {
	outFile, ok := out.(term.File)
	if !ok || !term.IsTerminal(outFile.Fd()) {
		return terminalSession{}, false, nil
	}

	var w, h int
	if gw, gh, err := term.GetSize(outFile.Fd()); err == nil && gw > 0 && gh > 0 {
		w, h = gw, gh
	}

	var (
		ttyIn     = in
		rawFile   term.File
		prevState *term.State
		openedTTY *os.File
	)

	if f, isFile := in.(term.File); isFile {
		if term.IsTerminal(f.Fd()) {
			rawFile = f
		} else if in == os.Stdin {
			tty, err := os.Open("/dev/tty")
			if err != nil {
				return terminalSession{}, false, fmt.Errorf("could not open a new TTY: %w", err)
			}
			openedTTY = tty
			ttyIn = tty
			if term.IsTerminal(tty.Fd()) {
				rawFile = tty
			}
		}
	}

	if rawFile != nil {
		state, err := term.MakeRaw(rawFile.Fd())
		if err != nil {
			if openedTTY != nil {
				_ = openedTTY.Close()
			}
			return terminalSession{}, false, fmt.Errorf("error entering raw mode: %w", err)
		}
		prevState = state
	}

	restoreMode := func() {
		if rawFile != nil && prevState != nil {
			_ = term.Restore(rawFile.Fd(), prevState)
		}
	}
	closeTTY := func() {
		if openedTTY != nil {
			_ = openedTTY.Close()
		}
	}

	watchResize := func(ctx context.Context, onResize func(width, height int)) {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGWINCH)
		defer signal.Stop(sig)
		// Re-check size after registering SIGWINCH to close the window between
		// the initial GetSize in prepareTerminal and signal subscription.
		if nw, nh, err := term.GetSize(outFile.Fd()); err == nil && nw > 0 && nh > 0 && (nw != w || nh != h) {
			w, h = nw, nh
			onResize(nw, nh)
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-sig:
				if nw, nh, err := term.GetSize(outFile.Fd()); err == nil && nw > 0 && nh > 0 {
					w, h = nw, nh
					onResize(nw, nh)
				}
			}
		}
	}

	return terminalSession{
		in:          ttyIn,
		width:       w,
		height:      h,
		watchResize: watchResize,
		restoreMode: restoreMode,
		closeTTY:    closeTTY,
	}, true, nil
}
