//go:build unix && !darwin

package sshverify

func routeChildEvidence(_, _ int) string { return "" }
