package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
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
	m = asModel(t, must(m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})))
	m = asModel(t, must(m.Update(tea.WindowSizeMsg{Width: 24, Height: 10})))
	view := m.View()
	if lipgloss.Width(view) > m.width || lipgloss.Height(view) > m.height ||
		!strings.Contains(strings.ReplaceAll(view, "\n", " "), ctrlCNotice) {
		t.Fatalf("quit warning does not fit at %dx%d:\n%s", m.width, m.height, view)
	}
	m = asModel(t, must(m.Update(tea.WindowSizeMsg{Width: 44, Height: 10})))
	m = asModel(t, must(m.Update(bluetoothMsg{m.bluetooth, "radio evidence"})))
	m = asModel(t, must(m.Update(noticeDoneMsg{deadline: m.noticeDeadline})))
	if rows := lipgloss.Height(m.View()); rows > m.height {
		t.Fatalf("restored footer needs %d rows at %dx%d", rows, m.width, m.height)
	}
	if !strings.Contains(m.View(), "radio evidence") || strings.Contains(m.report(), "radio evidence") || m.chainRan() {
		t.Fatal("local snapshot missing, exported, or started ordinary probes")
	}
	m = sendKey(t, m, "q")
	if m.detailsViewing || ExitCode(m) != 0 {
		t.Fatal("closing Bluetooth changed toolbox exit behavior")
	}
}
