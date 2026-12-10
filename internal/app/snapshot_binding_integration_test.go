//go:build integration

package app

import (
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// The save path resolves the requested address against real host interfaces.
func TestRunSaveRecordsSourceBinding(t *testing.T) {
	data := runSaveSnapshot(t, "--iface", "127.0.0.1")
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
}
