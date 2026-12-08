//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package app

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/sshverify"
)

func TestVerifyReportOnBrokenStdout(t *testing.T) {
	const childMode = "NETDOC_TEST_VERIFY_REPORT_STDOUT"
	switch mode := os.Getenv(childMode); mode {
	case "text", "json", "closed-text", "closed-json":
		stub := &stubVerify{result: sshverify.Result{Outcome: sshverify.Discovered}}
		installVerifyStubs(t, stub)
		args := []string{"--verify-ssh", "host.example"}
		if mode == "json" || mode == "closed-json" {
			args = append([]string{"--json"}, args...)
		}
		if mode == "closed-text" || mode == "closed-json" {
			_ = os.Stdout.Close()
		}
		os.Exit(run(args, os.Stdout, os.Stderr))
	}
	for _, mode := range []string{"text", "json", "closed-text", "closed-json"} {
		t.Run(mode, func(t *testing.T) {
			// #nosec G204 G702 -- This reexecutes the test binary with a fixed test selector.
			cmd := exec.Command(os.Args[0], "-test.run=^TestVerifyReportOnBrokenStdout$")
			cmd.Env = append(os.Environ(), childMode+"="+mode)
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close()
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = w, &stderr
			err = cmd.Run()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 2 ||
				!bytes.Contains(stderr.Bytes(), []byte("cannot write result:")) {
				t.Fatalf("wanted delivery failure, got err=%v stderr=%q", err, stderr.String())
			}
		})
	}
}
