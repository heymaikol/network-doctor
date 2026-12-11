package sshverify

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// pWEXIT is XNU's P_WEXIT ("working on exiting", bsd/sys/proc.h), which kern.proc reports
// from the moment a process commits to exit. XNU never clears it. The process drops out of
// group signalling soon after, while kill(pid, 0) keeps finding it until it is reaped.
const pWEXIT = 0x2000

// exitedUnreaped reports whether the kernel's record shows pid has exited and awaits its
// reap: a zombie, or a process whose exit has begun. An exiting process runs no more user
// code but may still hold its files until its exit closes them; the read's completeness
// checks catch output it holds open. A record that cannot be read or is not recognized is
// not proof of exit.
func exitedUnreaped(pid int) bool {
	state, _ := darwinChildState(pid)
	return stateExited(state)
}

func stateExited(state string) bool { return state == "ZOMBIE" || state == "EXITING" }

func routeChildEvidence(pid, pgid int) string {
	_, raw := darwinChildState(pid)
	return fmt.Sprintf("; Darwin child evidence: %s expected-pgid=%d", raw, pgid)
}

// darwinChildState reads pid's kernel record and classifies it. It does not report absence: a
// missing record is an EIO short reply in x/sys, and kill(2) is what shows a reaped pid.
func darwinChildState(pid int) (state, raw string) {
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return "UNKNOWN", fmt.Sprintf("UNKNOWN kern.proc.pid(%d): %v", pid, err)
	}
	name, _, _ := bytes.Cut(p.Proc.P_comm[:], []byte{0})
	state = darwinState(p, pid)
	return state, fmt.Sprintf("%s raw pid=%d ppid=%d pgid=%d comm=%q p_stat=%d p_flag=%#x start=%v",
		state, p.Proc.P_pid, p.Eproc.Ppid, p.Eproc.Pgid, name, p.Proc.P_stat, p.Proc.P_flag, p.Proc.P_starttime)
}

// darwinState classifies a kernel record as LIVE, EXITING, ZOMBIE or UNKNOWN. A live child keeps
// its pid, so a record for that pid showing exit means the child is not live, whoever owns it.
func darwinState(p *unix.KinfoProc, pid int) string {
	switch {
	case int(p.Proc.P_pid) != pid:
		return "UNKNOWN"
	case p.Proc.P_stat == 5: // XNU: SZOMB.
		return "ZOMBIE"
	case p.Proc.P_stat < 1 || p.Proc.P_stat > 4: // Not SIDL, SRUN, SSLEEP or SSTOP.
		return "UNKNOWN"
	case p.Proc.P_flag&pWEXIT != 0:
		return "EXITING"
	}
	return "LIVE"
}

// TestDarwinChildStateTable pins the records hosted macOS runners reported for a live and an
// exiting child, and the cases that must never count as exited.
func TestDarwinChildStateTable(t *testing.T) {
	const pid = 4242
	for _, c := range []struct {
		pid, flag int32
		stat      int8
		want      string
	}{
		{pid, 0x4004, 2, "LIVE"},
		{pid, 0x4004, 4, "LIVE"},
		{pid, 0x6004, 2, "EXITING"},
		{pid, 0x6004, 4, "EXITING"},
		{pid, 0x6004, 5, "ZOMBIE"},
		{pid, 0x4004, 0, "UNKNOWN"},
		{pid, 0x4004, 6, "UNKNOWN"},
		{pid, 0x6004, 0, "UNKNOWN"},
		{pid, 0x6004, 6, "UNKNOWN"},
		{pid + 1, 0x6004, 5, "UNKNOWN"},
	} {
		var p unix.KinfoProc
		p.Proc.P_pid, p.Proc.P_flag, p.Proc.P_stat = c.pid, c.flag, c.stat
		got := darwinState(&p, pid)
		if got != c.want || stateExited(got) != (c.want == "EXITING" || c.want == "ZOMBIE") {
			t.Errorf("pid=%d p_flag=%#x p_stat=%d: %s, exited=%v; want %s", c.pid, c.flag, c.stat, got, stateExited(got), c.want)
		}
	}
}

// calibrateChildStates runs a child through live, the read's own group kill and group wait,
// zombie and reaped, and checks processEnded at each. The group wait returns once group
// signalling no longer finds the child, which on XNU is as soon as its exit begins, while
// kill(pid, 0) still finds it. That is the state the macOS failures in #537 met. With hold, a
// socket whose close waits until release runs, the child is held exiting until then. Only the
// calibrator waits, for the zombie, without reaping it until that check is done.
func calibrateChildStates(t *testing.T, hold *os.File, release func()) {
	t.Helper()
	cmd := exec.Command("/bin/cat")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if hold != nil {
		cmd.ExtraFiles = []*os.File{hold}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if hold != nil {
		_ = hold.Close()
	}
	pid := cmd.Process.Pid
	reaped := false
	defer func() {
		if !reaped {
			if release != nil {
				release()
			}
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	if state, raw := darwinChildState(pid); state != "LIVE" || processEnded(pid) {
		t.Fatalf("live child: processEnded=%v, %s", processEnded(pid), raw)
	}

	killProcessGroup(pid)
	waitGroupGone(pid, groupGoneBound)
	state, raw := darwinChildState(pid)
	if (state != "EXITING" && (hold != nil || state != "ZOMBIE")) || unix.Kill(-pid, 0) == nil || unix.Kill(pid, 0) != nil || !processEnded(pid) {
		t.Fatalf("killed child: want it outside group signalling but found by kill(pid, 0), and ended: kill(-pid)=%v kill(pid)=%v processEnded=%v, %s",
			unix.Kill(-pid, 0), unix.Kill(pid, 0), processEnded(pid), raw)
	}
	t.Logf("killed child after the read's group kill and wait: %s", raw)

	if release != nil {
		release()
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if state, raw = darwinChildState(pid); state == "ZOMBIE" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the child never became a zombie: %s", raw)
		}
	}
	if !processEnded(pid) {
		t.Fatalf("unreaped child: processEnded=false, %s", raw)
	}

	reaped = true
	_ = cmd.Wait()
	if state, raw = darwinChildState(pid); exitedUnreaped(pid) || !processEnded(pid) {
		t.Fatalf("reaped child: exitedUnreaped=%v processEnded=%v, %s", exitedUnreaped(pid), processEnded(pid), raw)
	}
	t.Logf("reaped child: the record alone reads %s, and only kill(2) shows it is gone", state)
}

// TestDarwinRouteChildStateCalibration runs the lifecycle with nothing holding the exit, so the
// killed child is read either exiting or already a zombie. The integration suite holds it exiting.
func TestDarwinRouteChildStateCalibration(t *testing.T) {
	calibrateChildStates(t, nil, nil)
}
