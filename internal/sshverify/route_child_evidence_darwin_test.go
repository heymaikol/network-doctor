package sshverify

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func routeChildEvidence(pid, pgid int) string {
	_, raw := darwinChildState(pid, pgid, "sleep")
	return "; Darwin child evidence: " + raw
}

func darwinChildState(pid, pgid int, comm string) (state, raw string) {
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		// A short or empty reply is EIO in x/sys. It does not establish absence.
		return "UNKNOWN", fmt.Sprintf("UNKNOWN kern.proc.pid(%d): %v", pid, err)
	}
	name, _, _ := bytes.Cut(p.Proc.P_comm[:], []byte{0})
	state = "UNKNOWN"
	if pgid > 0 && int(p.Proc.P_pid) == pid && int(p.Eproc.Pgid) == pgid && string(name) == comm {
		switch p.Proc.P_stat {
		case 1, 2, 3, 4: // XNU: SIDL, SRUN, SSLEEP, SSTOP.
			state = "LIVE"
		case 5: // XNU: SZOMB.
			state = "ZOMBIE"
		}
	}
	return state, fmt.Sprintf("%s raw pid=%d ppid=%d pgid=%d expected-pgid=%d comm=%q p_stat=%d start=%v",
		state, p.Proc.P_pid, p.Eproc.Ppid, p.Eproc.Pgid, pgid, name, p.Proc.P_stat, p.Proc.P_starttime)
}

// No wait is used in the route evidence. The calibrator alone waits for a
// known child to become a zombie, without reaping it until the assertion ends.
func TestDarwinRouteChildStateCalibration(t *testing.T) {
	cmd := exec.Command("/bin/cat")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	pid, pgid := cmd.Process.Pid, unix.Getpgrp()
	if p, err := unix.SysctlKinfoProc("kern.proc.pid", pid); err != nil || int(p.Eproc.Ppid) != os.Getpid() {
		t.Fatalf("calibration child identity: record=%v err=%v", p, err)
	}
	if state, raw := darwinChildState(pid, pgid, "cat"); state != "LIVE" {
		t.Fatalf("live child: %s", raw)
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		state, raw := darwinChildState(pid, pgid, "cat")
		if state == "ZOMBIE" {
			t.Logf("unreaped owned child: %s", raw)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unreaped child never reported zombie: %s", raw)
		}
	}
}
