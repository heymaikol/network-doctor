//go:build acceptance && (darwin || windows)

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/snapshot"
)

// TestNativeSupportReportHidesThisMachine saves a real report on this machine
// as it is and for support. The second must name neither the machine, the
// account, its interfaces and Wi-Fi network, nor its addresses. No check that
// runs here sends anything.
func TestNativeSupportReportHidesThisMachine(t *testing.T) {
	bin := buildNetdoc(t)
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{host, filepath.Base(home)} {
		save := func(flag string) string {
			file := filepath.Join(t.TempDir(), "report.ndoc")
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, bin, "-no-history", "-no-update-check", "-check", "iface,ssid", "-public-dns=", flag, file, name+".example").CombinedOutput()
			data, readErr := os.ReadFile(file)
			if readErr != nil {
				t.Fatalf("netdoc %s wrote no report: %v, %v\n%s", flag, err, readErr, out)
			}
			return string(data)
		}
		raw, support := save("-save"), save("-support")
		s, err := snapshot.Decode([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		private := map[string]bool{name: true}
		for _, c := range s.Checks {
			if c.Observed == nil {
				continue
			}
			values := []string{c.Observed.Interface, c.Observed.SSID}
			for _, r := range c.Observed.Routes {
				values = append(values, r.Interface, r.Gateway, r.Source)
			}
			// Whole values only: a Windows adapter can be "Wi-Fi", which is in
			// the name of a check, and one address can begin another.
			for _, value := range values {
				private[strconv.Quote(value)] = true
			}
		}
		delete(private, `""`)
		if len(private) < 3 {
			t.Fatalf("the report names only %d things of this machine, so it proves little:\n%s", len(private), raw)
		}
		for value := range private {
			if !strings.Contains(raw, value) {
				t.Errorf("%s is not in the report as it is", value)
			}
			if strings.Contains(support, value) {
				t.Errorf("the support report names %s:\n%s", value, support)
			}
		}
	}
}
