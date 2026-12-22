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

	w, h := terminalSize(outFile)
	ttyIn, inFile, openedTTY, err := openTerminalInput(in, func() (*os.File, error) {
		tty, err := os.OpenFile("CONIN$", os.O_RDWR, 0o600)
		if err != nil {
			return nil, fmt.Errorf("error opening file: %w", err)
		}
		return tty, nil
	})
	if err != nil {
		return terminalSession{}, false, err
	}

	var (
		prevInState  *term.State
		prevOutState *term.State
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
