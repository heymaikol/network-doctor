package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

var observeBluetooth = diagnostic.Bluetooth

const bluetoothUsage = "netdoc: use --bluetooth [device] without other flags or an address"

func runBluetooth(selected bool, stdout, stderr io.Writer) int {
	if !diagnostic.BluetoothSupported {
		fmt.Fprintln(stderr, "netdoc: Bluetooth diagnostics require Linux with BlueZ")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var device net.HardwareAddr
	if selected {
		line, err := readVerifySecret(ctx, stderr, "Known device address (hidden, XX:XX:XX:XX:XX:XX): ", true)
		if err == nil {
			device, err = net.ParseMAC(string(line))
			clear(line)
		}
		if err != nil || len(device) != 6 {
			fmt.Fprintln(stderr, "netdoc: enter one six-byte Bluetooth address on standard input")
			return 2
		}
	}
	text, complete := observeBluetooth(ctx, device)
	err := withVerifyReportWriter(stdout, func(out io.Writer) error {
		_, err := fmt.Fprintln(out, text)
		return err
	})
	if err != nil {
		_ = withVerifyReportWriter(stderr, func(out io.Writer) error {
			_, err := fmt.Fprintln(out, "netdoc: could not write Bluetooth results")
			return err
		})
		return 2
	}
	if !complete {
		return 1
	}
	return 0
}
