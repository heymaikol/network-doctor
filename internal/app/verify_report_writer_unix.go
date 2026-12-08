//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package app

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// Go may terminate on EPIPE from os.Stdout. Duplicate only this report's
// real stdout to a descriptor where the write error is returned normally.
func withVerifyReportWriter(w io.Writer, render func(io.Writer) error) error {
	f, ok := w.(*os.File)
	if !ok || f != os.Stdout {
		return render(w)
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var fd int
	var dupErr error
	if err := raw.Control(func(old uintptr) {
		fd, dupErr = unix.FcntlInt(old, unix.F_DUPFD_CLOEXEC, 3)
	}); err != nil {
		return err
	}
	if dupErr != nil {
		return dupErr
	}
	out := os.NewFile(uintptr(fd), f.Name())
	defer out.Close()
	return render(out)
}
