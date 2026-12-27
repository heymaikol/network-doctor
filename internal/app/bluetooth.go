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
	fail := func(message string) int {
		_ = withVerifyReportWriter(stderr, func(out io.Writer) error {
			_, err := fmt.Fprintln(out, "netdoc:", message)
			return err
		})
		return 2
	}
	if !diagnostic.BluetoothSupported {
		return fail("Bluetooth diagnostics require Linux with BlueZ")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	var device net.HardwareAddr
	if selected {
		line, err := readVerifySecret(ctx, stderr, "Known device address (hidden, XX:XX:XX:XX:XX:XX): ", true)
		if err == nil {
			device, err = net.ParseMAC(string(line))
			clear(line)
		}
		if err != nil || len(device) != 6 {
			stop()
			return fail("enter one six-byte Bluetooth address on standard input")
		}
	}
	text, complete := observeBluetooth(ctx, device)
	stop() // Restore normal signal handling before a pipe can block.
	err := withVerifyReportWriter(stdout, func(out io.Writer) error {
		_, err := fmt.Fprintln(out, text)
		return err
	})
	if err != nil {
		return fail("could not write Bluetooth results")
	}
	if !complete {
		return 1
	}
	return 0
}
