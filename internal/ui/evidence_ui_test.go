package ui

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func show(name, bin string, args []string, env []string, limit time.Duration) {
	if limit == 0 {
		limit = toolTimeout
	}
	begin := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	state := "ok"
	if err != nil {
		state = err.Error()
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		state = "STOPPED by the time limit"
	}
	fmt.Printf("\n### %s %s\n=> %s after %.1f s, limit %v\n", bin, strings.Join(args, " "), state, time.Since(begin).Seconds(), limit)
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(string(out), "\r", ""), "\n"), "\n")
	for _, l := range lines {
		fmt.Println("   " + l)
	}
	job := &jobState{name: name, lines: lines, status: JobDone}
	if err != nil {
		job.status = JobFailed
	}
	fmt.Printf("ANSWER: %q\n", toolAnswer(job))
}

func TestEvidenceTools(t *testing.T) {
	if os.Getenv("EVIDENCE") == "" {
		t.Skip()
	}
	iface := os.Getenv("EVIDENCE_IFACE")
	bind := toolBind{iface: iface}
	if i, err := net.InterfaceByName(iface); err == nil {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			ip := a.(*net.IPNet).IP
			if ip.To4() != nil {
				bind.v4 = ip
			} else if bind.v6 == nil {
				bind.v6 = ip
			}
		}
	}
	for _, spec := range []string{"localhost", "127.0.0.1", "::1", os.Getenv("EVIDENCE_GATEWAY"), "203.0.113.1", "example.com", "no-such-name.example"} {
		target, err := diagnostic.ParseTarget(spec)
		if err != nil {
			fmt.Println(spec, err)
			continue
		}
		for n, b := range []toolBind{{}, bind} {
			if n == 1 && spec != "127.0.0.1" && spec != "::1" {
				continue
			}
			fmt.Printf("\n================ %s, bound to %+v\n", spec, b)
			for _, tool := range toolsFor(target, runtime.GOOS, b) {
				if tool.Key != "p" && tool.Key != "t" && tool.Key != "d" && tool.Key != "I" {
					continue
				}
				if !tool.Available {
					fmt.Println("not installed:", tool.Bin)
					continue
				}
				args, env, _ := tool.Build(target, nil)
				show(tool.Name, tool.Bin, args, env, tool.Timeout)
				if spec == "203.0.113.1" && tool.Key == "t" {
					show(tool.Name, tool.Bin, args, env, toolTimeout) // as before
				}
			}
		}
	}
}
