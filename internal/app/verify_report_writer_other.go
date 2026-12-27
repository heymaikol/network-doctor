//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package app

import "io"

func withVerifyReportWriter(w io.Writer, render func(io.Writer) error) error {
	return render(w)
}
