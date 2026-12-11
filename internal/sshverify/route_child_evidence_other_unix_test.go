//go:build unix && !darwin

package sshverify

import (
	"fmt"
	"os"
	"strings"
)

func routeChildEvidence(_, _ int) string { return "" }

// exitedUnreaped reports whether /proc shows pid as a zombie. Without /proc it reports false.
func exitedUnreaped(pid int) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)) // #nosec G304 -- a process this test started
	if err != nil {
		return false
	}
	closing := strings.LastIndex(string(data), ")")
	return closing >= 0 && len(data) > closing+2 && data[closing+2] == 'Z'
}
