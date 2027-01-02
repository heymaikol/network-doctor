package app

import (
	"bytes"
	"strings"
	"testing"
)

func TestCaseWorkbenchPreviewRejectsModesBeforeEffects(t *testing.T) {
	for _, args := range [][]string{
		{"--json"}, {"--toolbox"}, {"--watch"}, {"--via", "other.example"},
		{"--save", "no-file.ndoc"}, {"--support", "no-file.ndoc"},
		{"--compare", "a.ndoc", "b.ndoc"}, {"--two-sided", "a.ndoc", "b.ndoc"},
		{"--profile", "list"}, {"--explain", "no-file.json", "example.com"},
		{"--verify-ssh", "example.com"}, {"--peer-connect"}, {"--update-check"},
		{"--import-frr-ospf", "no-file.json"}, {"--bluetooth"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var out, err bytes.Buffer
			code := run(append([]string{"--case-preview"}, args...), &out, &err)
			if code != 2 || out.Len() != 0 || !strings.Contains(err.String(), "regular interactive diagnosis") {
				t.Fatalf("code %d out %q err %q", code, out.String(), err.String())
			}
		})
	}
}

func TestCaseWorkbenchPreviewNeedsTerminal(t *testing.T) {
	var out, err bytes.Buffer
	if got := run([]string{"--case-preview", "--no-update-check", "--no-history", "example.com.:443"}, &out, &err); got != 2 || out.Len() != 0 || !strings.Contains(err.String(), "needs an interactive terminal on stdout") {
		t.Fatalf("must stop before network initialization: %d %q %q", got, out.String(), err.String())
	}
}
