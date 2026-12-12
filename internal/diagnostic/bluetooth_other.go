//go:build !linux

package diagnostic

import (
	"context"
	"net"
)

const BluetoothSupported = false

func Bluetooth(context.Context, net.HardwareAddr) (string, bool) {
	return "Bluetooth diagnostics require Linux with BlueZ.", false
}
