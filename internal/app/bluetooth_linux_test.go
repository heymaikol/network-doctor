package app

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestBluetoothBrokenPromptRestoresEcho(t *testing.T) {
	if os.Getenv("NETDOC_BT_PROMPT_HELPER") == "1" {
		verifyReadPass = func() ([]byte, error) {
			os.Exit(3) // A failed prompt must not read anything.
			return nil, nil
		}
		os.Exit(runBluetooth(true, os.Stdout, os.Stderr))
	}
	master, slave := openTerminal(t)
	defer master.Close()
	defer slave.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestBluetoothBrokenPromptRestoresEcho$")
	cmd.Env = append(os.Environ(), "NETDOC_BT_PROMPT_HELPER=1", "TERM=dumb")
	cmd.Stdin, cmd.Stderr = slave, w
	err = cmd.Run()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 2 || !echoOn(t, slave) {
		t.Fatalf("broken prompt: %v, echo on: %v", err, echoOn(t, slave))
	}
}
