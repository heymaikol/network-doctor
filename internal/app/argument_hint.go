package app

import (
	"fmt"
	"io"
)

// interactiveArgumentHint adds plain next steps after an early rejection.
// The original stderr line and exit code stay the same; machine and
// redirected output do not receive the terminal-only hint.
func interactiveArgumentHint(stdout, stderr io.Writer, jsonOut bool, next string) {
	if !useInteractiveArgumentHint(stdout, stderr, jsonOut) {
		return
	}
	fmt.Fprintln(stderr, "No network checks ran.")
	if next != "" {
		fmt.Fprintln(stderr, next)
	}
}

func useInteractiveArgumentHint(stdout, stderr io.Writer, jsonOut bool) bool {
	return !jsonOut && stdoutIsTerminal(stdout) && stdoutIsTerminal(stderr)
}
