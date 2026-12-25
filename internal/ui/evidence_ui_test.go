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

func show(bin string, args []string, env []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	state := "ok"
	if err != nil {
		state = err.Error()
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		state = "stopped after 25 s"
	}
	fmt.Printf("\n### %s %s\n=> %s\n", bin, strings.Join(args, " "), state)
	n := 0
	for _, l := range strings.Split(strings.ReplaceAll(string(out), "\r", ""), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if n++; n > 9 {
			fmt.Println("   ...")
			break
		}
		fmt.Println("   " + l)
	}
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
	for _, spec := range []string{"localhost", "127.0.0.1", "::1", "example.com", "ssh://github.com", "smtp://smtp.gmail.com:587"} {
		target, err := diagnostic.ParseTarget(spec)
		if err != nil {
			fmt.Println(spec, err)
			continue
		}
		for n, b := range []toolBind{{}, bind} {
			if n == 1 && spec != "example.com" && spec != "::1" {
				continue
			}
			fmt.Printf("\n================ %s, bound to %+v\n", spec, b)
			for _, tool := range toolsFor(target, runtime.GOOS, b) {
				if tool.Key == "n" || tool.Key == "s" || tool.Key == "I" && spec != "localhost" {
					continue
				}
				if !tool.Available {
					fmt.Println("not installed:", tool.Bin)
					continue
				}
				args, env, _ := tool.Build(target, nil)
				show(tool.Bin, args, env)
			}
		}
	}
}
