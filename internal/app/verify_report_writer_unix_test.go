//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package app

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/sshverify"
)

func TestVerifyReportOnBrokenStdout(t *testing.T) {
	const childMode = "NETDOC_TEST_VERIFY_REPORT_STDOUT"
	switch mode := os.Getenv(childMode); mode {
	case "text", "json", "closed-text", "closed-json", "shared-text", "shared-json":
		stub := &stubVerify{result: sshverify.Result{Outcome: sshverify.Discovered}}
		installVerifyStubs(t, stub)
		args := []string{"--verify-ssh", "host.example"}
		if mode == "json" || mode == "closed-json" || mode == "shared-json" {
			args = append([]string{"--json"}, args...)
		}
		if mode == "closed-text" || mode == "closed-json" {
			_ = os.Stdout.Close()
		}
		os.Exit(run(args, os.Stdout, os.Stderr))
	}
	for _, mode := range []string{"text", "json", "closed-text", "closed-json", "shared-text", "shared-json"} {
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
			shared := mode == "shared-text" || mode == "shared-json"
			if shared {
				cmd.Stderr = w
			}
			err = cmd.Run()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 2 {
				t.Fatalf("wanted exit 2, got err=%v stderr=%q", err, stderr.String())
			}
			if !shared && !bytes.Contains(stderr.Bytes(), []byte("cannot write result:")) {
				t.Fatalf("wanted delivery diagnostic, got stderr=%q", stderr.String())
			}
		})
	}
}

// The snapshot is on disk before the program says so. A stderr that nobody reads
// any more must not turn the finished run into one that a signal ended.
func TestSavingSurvivesABrokenStderr(t *testing.T) {
	const childPath = "NETDOC_TEST_SAVE_PATH"
	if path := os.Getenv(childPath); path != "" {
		stubPassingRun(t)
		os.Exit(run([]string{os.Getenv(childPath + "_FLAG"), path, "example.com"}, os.Stdout, os.Stderr))
	}
	for _, tt := range []struct{ flag, want string }{
		{"--save", "Snapshot written to "},
		{"--support", "Sanitized support snapshot written to "},
	} {
		for _, broken := range []bool{false, true} {
			path := filepath.Join(t.TempDir(), "run.ndoc")
			// #nosec G204 G702 -- This reexecutes the test binary with a fixed test selector.
			cmd := exec.Command(os.Args[0], "-test.run=^TestSavingSurvivesABrokenStderr$")
			cmd.Env = append(os.Environ(), childPath+"="+path, childPath+"_FLAG="+tt.flag)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if broken {
				r, w, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				defer w.Close()
				if err := r.Close(); err != nil {
					t.Fatal(err)
				}
				cmd.Stderr = w
			}
			if err := cmd.Run(); err != nil {
				t.Errorf("%s, broken stderr %v: %v, want exit 0; stderr: %s", tt.flag, broken, err, stderr.String())
			}
			if _, err := os.Stat(path); err != nil {
				t.Errorf("%s, broken stderr %v: %v", tt.flag, broken, err)
			}
			if !broken && !bytes.HasSuffix(stderr.Bytes(), []byte(tt.want+path+"\n")) {
				t.Errorf("%s: stderr %q, want %q at its end", tt.flag, stderr.String(), tt.want+path)
			}
		}
	}
}
