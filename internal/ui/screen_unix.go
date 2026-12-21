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

	w, h := terminalSize(outFile)
	ttyIn, rawFile, openedTTY, err := openTerminalInput(in, func() (*os.File, error) {
		tty, err := os.Open("/dev/tty")
		if err != nil {
			return nil, fmt.Errorf("could not open a new TTY: %w", err)
		}
		return tty, nil
	})
	if err != nil {
		return terminalSession{}, false, err
	}

	var prevState *term.State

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
