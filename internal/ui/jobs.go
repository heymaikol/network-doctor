package ui

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/textsafe"
)

// JobStatus is a drill-down job's lifecycle terminal state (plus the two
// pre-terminal states for display).
type JobStatus int

const (
	JobQueued JobStatus = iota
	JobRunning
	JobDone
	JobFailed
	JobCanceled
	JobTimedOut
)

var jobStatusNames = [...]string{"queued", "running", "done", "failed", "canceled", "timed out"}

func (s JobStatus) String() string {
	if s < 0 || s >= JobStatus(len(jobStatusNames)) {
		return "?"
	}
	return jobStatusNames[s]
}

// ToolOutputMsg is one sanitized output line. JobID+Generation identity lets
// Update drop stale-job messages.
type ToolOutputMsg struct {
	JobID      string
	Generation int
	Line       string
	LAN        diagnostic.LANObservation
}

// ToolDoneMsg is the single guaranteed terminal event for a job. It travels on
// the same channel as output (single FIFO) so buffered final lines can't arrive
// after it.
type ToolDoneMsg struct {
	JobID      string
	Generation int
	Status     JobStatus
	Dropped    int64 // output lines dropped under overflow
	LANLimited bool
}

const (
	// toolTimeout is the default job budget; genuinely slow tools (pathping,
	// nmap) bring their own via Tool.Timeout. With dead name servers the system
	// takes up to 16 s before a tool can say that it did not find the host.
	toolTimeout = 30 * time.Second
	// chanBuf absorbs output bursts between Update reads. A tool that
	// out-talks the UI anyway gets its excess dropped and counted (Dropped);
	// the UI never blocks to spare a chatty subprocess's feelings.
	chanBuf      = 256
	maxLineBytes = 4096
	// exitGrace bounds the wait for killed jobs on the way out. It has to
	// outlast cmd.WaitDelay, which is what caps a child holding the pipe.
	exitGrace = 3 * time.Second
)

// job is a running tool. The channel carries ToolOutputMsg lines and
// then exactly one ToolDoneMsg, last.
type job struct {
	id     string
	ch     chan tea.Msg
	cancel context.CancelFunc
}

var discoverLAN = diagnostic.DiscoverLAN

type lanBindingMsg struct {
	job     string
	gen     int
	binding diagnostic.LANBinding
}

func startLANScan(parent context.Context, gen int, id string, tool Tool) (*job, tea.Cmd) {
	ctx, cancel := context.WithTimeout(parent, tool.Timeout)
	// Each of at most 255 peers can gain three evidence flags, once each.
	j := &job{id: id, ch: make(chan tea.Msg, 4*chanBuf), cancel: cancel}
	scan := discoverLAN
	go func() {
		defer cancel()
		warnings, err := scan(ctx, tool.lanSource, tool.lanIface, func(b diagnostic.LANBinding) {
			j.ch <- lanBindingMsg{job: id, gen: gen, binding: b}
		}, func(o diagnostic.LANObservation) {
			j.ch <- ToolOutputMsg{JobID: id, Generation: gen, LAN: o, Line: o.IP.String() + " · " + o.Evidence.String()}
		})
		for _, warning := range warnings {
			j.ch <- ToolOutputMsg{JobID: id, Generation: gen, Line: textsafe.Clean(warning)}
		}
		if err != nil && ctx.Err() == nil {
			j.ch <- ToolOutputMsg{JobID: id, Generation: gen, Line: textsafe.Clean(err.Error())}
		}
		j.ch <- ToolDoneMsg{JobID: id, Generation: gen, Status: classifyJob(ctx, err), LANLimited: len(warnings) > 0}
	}()
	return j, waitForMsg(j.ch)
}

// startTool launches name+args as a managed process tree, streaming sanitized
// output lines and a guaranteed terminal event on job.ch. env nil = inherit.
// timeout <= 0 means the default toolTimeout.
// Returns the job and the first wait command to feed into Bubble Tea.
func startTool(parent context.Context, gen int, id, name string, args, env []string, timeout time.Duration) (*job, tea.Cmd, error) {
	if timeout <= 0 {
		timeout = toolTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	// #nosec G204 G702 -- name comes from the fixed tool table; args are never shell text.
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	cmd.WaitDelay = 2 * time.Second // don't hang on Wait if a child holds the pipe

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		return nil, nil, err
	}
	cleanup, err := startProcess(cmd)
	if err != nil {
		cancel()
		return nil, nil, err
	}

	j := &job{id: id, ch: make(chan tea.Msg, chanBuf), cancel: cancel}
	var dropped int64

	go func() {
		defer cancel()
		var wg sync.WaitGroup
		wg.Go(func() { streamReader(stdout, name, id, gen, j.ch, &dropped) })
		wg.Go(func() { streamReader(stderr, name, id, gen, j.ch, &dropped) })
		wg.Wait() // drain both pipes to EOF before Wait (no drain/wait race)
		werr := cmd.Wait()
		cleanup()
		// Guaranteed (blocking) terminal send, last, and never dropped.
		j.ch <- ToolDoneMsg{
			JobID:      id,
			Generation: gen,
			Status:     classifyJob(ctx, werr),
			Dropped:    atomic.LoadInt64(&dropped),
		}
	}()

	return j, waitForMsg(j.ch), nil
}

// waitForMsg reads the next job message. Update re-issues it after each
// ToolOutputMsg and stops after the ToolDoneMsg.
func waitForMsg(ch <-chan tea.Msg) tea.Cmd {
	return func() tea.Msg { return <-ch }
}

// drain keeps reading an abandoned job's channel in the background. Once a run
// is dropped nothing re-issues waitForMsg for it, and the producer still owes
// one blocking terminal send, and on a full buffer that parks the goroutine for
// good. Exactly one ToolDoneMsg arrives, last, so this loop always ends.
func (j *job) drain() {
	if j == nil || j.ch == nil {
		return
	}
	ch := j.ch
	go func() {
		for {
			if _, done := (<-ch).(ToolDoneMsg); done {
				return
			}
		}
	}()
}

// waitDone blocks until the job's terminal event lands or deadline fires. Only
// shutdown uses it; while the app is up, Update owns this channel. Cancelling
// a job is not the same as having killed it: exec runs cmd.Cancel on its own
// goroutine, so without this wait the process could exit before termination
// goes out.
func (j *job) waitDone(deadline <-chan struct{}) {
	if j == nil || j.ch == nil {
		return
	}
	for {
		select {
		case msg := <-j.ch:
			if _, done := msg.(ToolDoneMsg); done {
				return
			}
		case <-deadline:
			return
		}
	}
}

// streamReader reads capped, sanitized lines and pushes them non-blocking: it
// always consumes the bytes (so the child never stalls) and only drops the
// *message* when the channel is full, so the terminal event can still be
// delivered (no deadlock).
func streamReader(r io.Reader, tool, id string, gen int, ch chan<- tea.Msg, dropped *int64) {
	br := bufio.NewReader(r)
	for {
		line, err := readCappedLine(br)
		if line != "" {
			select {
			case ch <- ToolOutputMsg{JobID: id, Generation: gen, Line: textsafe.Clean(decodeToolOutput(tool, line))}:
			default:
				atomic.AddInt64(dropped, 1)
			}
		}
		if err != nil {
			return
		}
	}
}

// readCappedLine reads one line up to maxLineBytes; a longer line is truncated
// (marked) and the rest consumed, so a newline-less flood can't exhaust memory.
func readCappedLine(br *bufio.Reader) (string, error) {
	var b []byte
	for {
		c, err := br.ReadByte()
		if err != nil {
			return string(b), err
		}
		if c == '\n' {
			return string(b), nil
		}
		switch {
		case len(b) < maxLineBytes:
			b = append(b, c)
		case len(b) == maxLineBytes:
			b = append(b, "…[truncated]"...)
		} // else discard until newline
	}
}

// classifyJob is centralized, success-wins: a process that exited 0 just as its
// deadline expired is Done, not TimedOut. Only on a Wait error do we consult the
// context cause.
func classifyJob(ctx context.Context, werr error) JobStatus {
	if werr == nil {
		return JobDone
	}
	cause := context.Cause(ctx)
	switch {
	case errors.Is(cause, context.Canceled):
		return JobCanceled
	case errors.Is(cause, context.DeadlineExceeded):
		return JobTimedOut
	default:
		return JobFailed
	}
}
