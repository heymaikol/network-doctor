//go:build !windows && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris && !aix && !zos

package ui

import "io"

func prepareTerminal(_ io.Reader, _ io.Writer) (terminalSession, bool, error) {
	return terminalSession{}, false, nil
}
