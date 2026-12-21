package app

import (
	"fmt"
	"io"
)

// interactiveArgumentHint adds plain next steps after an early rejection.
// The original stderr line and exit code stay the same; machine and
// redirected output do not receive the terminal-only hint.
func interactiveArgumentHint(stdout, stderr io.Writer, jsonOut bool, next string) {
	if jsonOut ||
		!stdoutIsTerminal(stdout) || !stdoutIsTerminal(stderr) {
		return
	}
	fmt.Fprintln(stderr, "No network checks ran.")
	if next != "" {
		fmt.Fprintln(stderr, next)
	}
}
