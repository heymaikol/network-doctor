package app

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func TestBluetoothOptIn(t *testing.T) {
	passes := capturePasses(t)
	original := observeBluetooth
	t.Cleanup(func() { observeBluetooth = original })
	const private = "02:ce:ab:00:11:22"
	var seen []string
	var observation context.Context
	observeBluetooth = func(ctx context.Context, addr net.HardwareAddr) (string, bool) {
		observation = ctx
		seen = append(seen, addr.String())
		return "local reading", addr == nil
	}
	for _, args := range [][]string{{"--json"}, {"--json", "--no-reference-egress"}, {"--list-checks"}, {"--profile", "list"}} {
		var out bytes.Buffer
		if code := run(args, &out, io.Discard); code != 0 || strings.Contains(out.String(), "bluetooth") || len(seen) != 0 {
			t.Fatalf("ordinary run %v returned %d or included Bluetooth", args, code)
		}
	}
	before := len(*passes)
	for _, args := range [][]string{
		{"--bluetooth", "--json"}, {"--bluetooth", "--watch"}, {"--save", "unused", "--bluetooth"},
		{"--support", "unused", "--bluetooth"}, {"--bluetooth", "--profile", "github"},
		{"--bluetooth", "--via", "host"}, {"--bluetooth", "--toolbox"}, {"--check", "bluetooth"},
		{"--bluetooth=false"}, {"--bluetooth", private}, {"--bluetooth=" + private},
		{"--bluetooth", "device", private}, {"--bluetooth", "--" + private},
	} {
		var out, stderr bytes.Buffer
		if code := run(args, &out, &stderr); code != 2 || out.Len() != 0 || strings.Contains(stderr.String(), private) {
			t.Errorf("%v returned %d, stdout %q stderr %q", args, code, out.String(), stderr.String())
		}
	}
	if len(seen) != 0 || len(*passes) != before {
		t.Fatal("refused invocation ran a check")
	}
	if !diagnostic.BluetoothSupported {
		if code := run([]string{"--bluetooth"}, io.Discard, io.Discard); code != 2 || len(seen) != 0 {
			t.Fatal("unsupported platform attempted Bluetooth")
		}
		return
	}
	for _, input := range []string{"", "name", private + "\x1b[31m", private + ":11:22"} {
		stubVerifyStdin(t, input)
		var stderr bytes.Buffer
		if code := run([]string{"--bluetooth", "device"}, io.Discard, &stderr); code != 2 || len(seen) != 0 || strings.Contains(stderr.String(), private) {
			t.Fatalf("invalid selector returned %d with %q", code, stderr.String())
		}
	}
	stubVerifyStdin(t, private+"\r\n")
	var out bytes.Buffer
	if code := run([]string{"--bluetooth"}, &out, &out); code != 0 {
		t.Fatalf("adapter exit %d", code)
	}
	if code := run([]string{"--bluetooth", "device"}, &out, &out); code != 1 {
		t.Fatalf("incomplete observation exit %d", code)
	}
	if len(seen) != 2 || seen[0] != "" || seen[1] != private || out.String() != "local reading\nlocal reading\n" || len(*passes) != before {
		t.Fatalf("dispatch %q output %q passes %d", seen, out.String(), len(*passes)-before)
	}
	blocked := importReportSink(func(data []byte) (int, error) {
		if observation.Err() == nil {
			t.Error("signal handler still active during result delivery")
		}
		return 0, io.ErrClosedPipe
	})
	if code := run([]string{"--bluetooth"}, blocked, io.Discard); code != 2 {
		t.Fatalf("write failure exit %d", code)
	}
}
