package app

import (
	"strings"
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/report"
)

func TestReportTextKeepsThePortApartFromTheAddress(t *testing.T) {
	for _, tc := range []struct {
		target report.Target
		want   string
	}{
		{report.Target{Host: "example.com", Port: 443, Protocol: "https"}, "target: example.com:443 (https)\n"},
		{report.Target{Host: "192.0.2.1", Port: 22, Protocol: "ssh"}, "target: 192.0.2.1:22 (ssh)\n"},
		{report.Target{Host: "2001:db8::1", Port: 443, Protocol: "tcp"}, "target: [2001:db8::1]:443 (tcp)\n"},
		{report.Target{Host: "fe80::1", Zone: "eth0", Port: 22, Protocol: "ssh"}, "target: [fe80::1%eth0]:22 (ssh)\n"},
	} {
		if text := reportText(report.Report{Target: &tc.target}); !strings.Contains(text, tc.want) {
			t.Errorf("text = %q, want the line %q", text, tc.want)
		}
	}
}
