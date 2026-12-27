package app

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/sshverify"
)

func TestVerifyReportWriteFailureIsNotAnAuthenticationOutcome(t *testing.T) {
	untrusted := sshverify.Result{Outcome: sshverify.HostKeyUnknown}
	for _, tc := range []struct {
		name      string
		auth      bool
		outcome   sshverify.Outcome
		preflight *sshverify.Result
		want      int
	}{
		{"discovered", false, sshverify.Discovered, nil, 0},
		{"verified", true, sshverify.Verified, nil, 0},
		{"refused", true, sshverify.Refused, nil, 1},
		{"untrusted preflight", true, sshverify.Verified, &untrusted, 2},
	} {
		for _, format := range []string{"text", "json"} {
			t.Run(tc.name+"/"+format, func(t *testing.T) {
				s := &stubVerify{result: sshverify.Result{Outcome: tc.outcome, Methods: []string{"password"}}, preflight: tc.preflight}
				installVerifyStubs(t, s)
				args := []string{"--verify-ssh"}
				if tc.auth {
					args = append(args, "--verify-auth", "password", "--password-stdin")
				}
				if format == "json" {
					args = append(args, "--json")
				}
				args = append(args, "host.example")
				const marker = "synthetic-stdin-witness"
				var report, stderr bytes.Buffer
				expectAttempt := tc.auth && tc.preflight == nil
				input := strings.NewReader(marker + "\n")
				verifyStdin = input
				if got := run(args, &report, &stderr); got != tc.want || report.Len() < 16 || s.attempted != expectAttempt {
					t.Fatalf("writable report: exit=%d, bytes=%d, attempted=%v", got, report.Len(), s.attempted)
				}
				if !expectAttempt && input.Len() != len(marker)+1 {
					t.Fatal("ordinary preflight read credential input")
				}
				if strings.Contains(report.String(), marker) || strings.Contains(stderr.String(), marker) {
					t.Fatal("input marker escaped into ordinary output")
				}
				var partial partialWriter
				for _, sink := range []io.Writer{failWriter{}, &partial} {
					stderr.Reset()
					s.attempted = false
					input.Reset(marker + "\n")
					verifyStdin = input
					if got := run(args, sink, &stderr); got != 2 || !strings.Contains(stderr.String(), "-verify-ssh: cannot write result: disk full") || s.attempted != expectAttempt {
						t.Fatalf("unwritable report: exit=%d, attempted=%v, stderr length=%d", got, s.attempted, stderr.Len())
					}
					if !expectAttempt && input.Len() != len(marker)+1 {
						t.Fatal("unwritable preflight read credential input")
					}
					if strings.Contains(stderr.String(), marker) {
						t.Fatal("input marker escaped into error output")
					}
				}
				if !bytes.Equal(partial.buf.Bytes(), report.Bytes()[:16]) {
					t.Fatal("partial write did not retain the original report prefix")
				}
			})
		}
	}
}
