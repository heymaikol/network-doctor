package ui

import (
	"strings"
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func TestBluetoothLocalViewer(t *testing.T) {
	m := newModel(nil, true)
	m.width, m.height = 44, 10
	key, offered := menuKey(m, "Bluetooth adapters")
	next, cmd := m.Update(keyPress("B"))
	m = asModel(t, next)
	if !diagnostic.BluetoothSupported {
		if offered || cmd != nil || m.detailsViewing {
			t.Fatal("Bluetooth action exposed on unsupported platform")
		}
		return
	}
	if !offered || key != "B" || cmd == nil || !strings.Contains(m.View(), "Reading local") {
		t.Fatal("adapter check did not open from the toolbox")
	}
	first := m.bluetooth
	m = sendKey(t, m, "esc")
	if m.bluetooth != nil || m.detailsViewing {
		t.Fatal("escape left the reader open")
	}
	m = selectMenu(t, m, "Bluetooth adapters")
	m = sendKey(t, m, "enter")
	defer Cleanup(m)
	m = asModel(t, must(m.Update(bluetoothMsg{first, "stale"})))
	if strings.Contains(m.View(), "stale") {
		t.Fatal("an earlier check replaced this one")
	}
	m = asModel(t, must(m.Update(bluetoothMsg{m.bluetooth, "radio evidence"})))
	if !strings.Contains(m.View(), "radio evidence") || strings.Contains(m.report(), "radio evidence") || m.chainRan() {
		t.Fatal("local snapshot missing, exported, or started ordinary probes")
	}
	m = sendKey(t, m, "q")
	if m.detailsViewing || ExitCode(m) != 0 {
		t.Fatal("closing Bluetooth changed toolbox exit behavior")
	}
}
