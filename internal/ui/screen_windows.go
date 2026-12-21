//go:build windows

package ui

import (
	"fmt"
	"io"
	"os"

	"github.com/charmbracelet/x/term"
	"golang.org/x/sys/windows"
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
		ttyIn        = in
		inFile       term.File
		prevInState  *term.State
		prevOutState *term.State
		openedTTY    *os.File
	)

	restoreMode := func() {
		if inFile != nil && prevInState != nil {
			_ = term.Restore(inFile.Fd(), prevInState)
		}
		if prevOutState != nil {
			_ = term.Restore(outFile.Fd(), prevOutState)
		}
	}
	closeTTY := func() {
		if openedTTY != nil {
			_ = openedTTY.Close()
		}
	}
	cleanupOnErr := func() {
		restoreMode()
		closeTTY()
	}

	if f, isFile := in.(term.File); isFile {
		if term.IsTerminal(f.Fd()) {
			inFile = f
		} else if in == os.Stdin {
			tty, err := os.OpenFile("CONIN$", os.O_RDWR, 0o600)
			if err != nil {
				return terminalSession{}, false, fmt.Errorf("error opening file: %w", err)
			}
			openedTTY = tty
			ttyIn = tty
			if term.IsTerminal(tty.Fd()) {
				inFile = tty
			}
		}
	}

	if inFile != nil {
		// term.MakeRaw already enables ENABLE_VIRTUAL_TERMINAL_INPUT on Windows.
		state, err := term.MakeRaw(inFile.Fd())
		if err != nil {
			cleanupOnErr()
			return terminalSession{}, false, fmt.Errorf("error making raw: %w", err)
		}
		prevInState = state
	}

	outState, err := term.GetState(outFile.Fd())
	if err != nil {
		cleanupOnErr()
		return terminalSession{}, false, fmt.Errorf("error getting state: %w", err)
	}
	prevOutState = outState

	var outMode uint32
	if err := windows.GetConsoleMode(windows.Handle(outFile.Fd()), &outMode); err != nil {
		cleanupOnErr()
		return terminalSession{}, false, fmt.Errorf("error getting console mode: %w", err)
	}
	if err := windows.SetConsoleMode(windows.Handle(outFile.Fd()), outMode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING); err != nil {
		cleanupOnErr()
		return terminalSession{}, false, fmt.Errorf("error setting console mode: %w", err)
	}

	return terminalSession{
		in:          ttyIn,
		width:       w,
		height:      h,
		restoreMode: restoreMode,
		closeTTY:    closeTTY,
	}, true, nil
}
