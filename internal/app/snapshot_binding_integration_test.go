//go:build integration

package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// The save path resolves the requested address against real host interfaces.
func TestRunSaveRecordsSourceBinding(t *testing.T) {
	stubPassingRun(t)
	fixedNow(t, "2026-03-04T05:06:07Z")
	path := filepath.Join(t.TempDir(), "bound.ndoc")

	var stdout, stderr bytes.Buffer
	if got := run([]string{"--save", path, "--iface", "127.0.0.1"}, &stdout, &stderr); got != 0 {
		t.Fatalf("exit = %d, want 0; stderr: %s", got, stderr.String())
	}
	// #nosec G304 -- path is this test's temporary snapshot file.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := snapshot.Decode(data)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if s.Options.Source == nil || s.Options.Source.IPv4 != "127.0.0.1" {
		t.Fatalf("source = %+v, want the exact IPv4 binding", s.Options.Source)
	}
	// An exact-IP selection names no interface, and must not invent one.
	if s.Options.Source.Interface != "" {
		t.Errorf("interface = %q, want empty for an address selection", s.Options.Source.Interface)
	}

	// And an unbound run records no source at all, rather than an empty object.
	plain := filepath.Join(t.TempDir(), "unbound.ndoc")
	stdout.Reset()
	stderr.Reset()
	if got := run([]string{"--save", plain}, &stdout, &stderr); got != 0 {
		t.Fatalf("exit = %d, want 0; stderr: %s", got, stderr.String())
	}
	// #nosec G304 -- plain is this test's temporary snapshot file.
	data, err = os.ReadFile(plain)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"source"`) {
		t.Errorf("an unbound run recorded a source binding:\n%s", data)
	}
}
