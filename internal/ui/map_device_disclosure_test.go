package ui

import (
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestMapDisclosesTheExistingServiceCheckWithoutRunningIt(t *testing.T) {
	for _, dim := range [][2]int{{40, 8}, {80, 24}} {
		m := lanLifecycleModel(t)
		m.width, m.height = dim[0], dim[1]
		m.cur = lanSnapshot(time.Unix(1700000100, 0), JobDone, "192.0.2.71")
		m.cur.lanID = "private-map-clarity"
		m.networkMap = true
		bar := ansi.Strip(m.compactHelpView(false))
		if !strings.Contains(bar, "check ports") || !strings.Contains(bar, "checks") || strings.Contains(bar, "open device") {
			t.Fatal(bar)
		}
		for _, line := range strings.Split(bar, "\n") {
			if textWidth(line) > dim[0] {
				t.Fatalf("footer overflow at %v: %s", dim, line)
			}
		}
		if dim[1] > 8 && !strings.Contains(ansi.Strip(m.View()), "check ports") {
			t.Fatal("wide result hid expected action")
		}
		found := false
		for _, item := range m.actionItems() {
			if item.act == actOpen {
				found = item.name == "Check device ports"
			}
		}
		if !found {
			t.Fatal("menu hides active check")
		}

		for _, bad := range []struct {
			addr   netip.Addr
			cursor int
		}{{netip.MustParseAddr("2001:db8::1"), 0}, {netip.Addr{}, 0}, {netip.MustParseAddr("192.0.2.71"), 1}} {
			probe := m
			probe.cur.lanHosts = []diagnostic.LANObservation{{IP: bad.addr, Evidence: diagnostic.LANTCP}}
			probe.mapSelected = bad.cursor
			bar := ansi.Strip(probe.compactHelpView(false))
			if strings.Contains(bar, "check ports") {
				t.Fatalf("offered an invalid or invisible destination: %s", bar)
			}
		}
		update, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		if cmd == nil {
			t.Fatal("original deferred service Cmd was lost")
		}
		next := asModel(t, update)
		if next.svc.host != "192.0.2.71" || !next.networkMap {
			t.Fatal("service destination changed")
		}
		// We never invoke cmd. The witness observes only the original route.
	}
}
