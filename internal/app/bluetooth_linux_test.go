package app

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestBluetoothPromptRestoresEcho(t *testing.T) {
	if os.Getenv("NETDOC_BT_PROMPT_HELPER") == "1" {
		verifyReadPass = func() ([]byte, error) {
			os.Exit(3) // A failed prompt must not read anything.
			return nil, nil
		}
		os.Exit(runBluetooth(true, os.Stdout, os.Stderr))
	}
	t.Run("closed", func(t *testing.T) { testBluetoothPromptPipe(t, false, 2) })
	t.Run("blocked", func(t *testing.T) { testBluetoothPromptPipe(t, true, 130) })
}

func testBluetoothPromptPipe(t *testing.T, blocked bool, want int) {
	t.Helper()
	master, slave := openTerminal(t)
	defer master.Close()
	defer slave.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if blocked {
		defer r.Close()
		size, err := unix.FcntlInt(w.Fd(), unix.F_GETPIPE_SZ, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
	} else {
		_ = r.Close()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestBluetoothPromptRestoresEcho$")
	cmd.Env = append(os.Environ(), "NETDOC_BT_PROMPT_HELPER=1", "TERM=dumb")
	cmd.Stdin, cmd.Stderr = slave, w
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if blocked {
		waitUntil(t, "prompt to disable echo", func() bool { return !echoOn(t, slave) })
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
	}
	err = cmd.Wait()
	if cmd.ProcessState.ExitCode() != want || !echoOn(t, slave) {
		t.Fatalf("prompt: %v, want exit %d, echo on: %v", err, want, echoOn(t, slave))
	}
}
