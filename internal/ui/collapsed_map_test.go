package ui

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/muesli/termenv"
)

func TestNarrowMapKeepsFreshnessBeforeSelection(t *testing.T) {
	m := lanLifecycleModel(t)
	m.networkMap = true
	at := time.Date(2026, 12, 21, 16, 30, 0, 0, time.UTC)
	m.now = func() time.Time { return at.Add(5 * time.Minute) }
	m.cur = lanSnapshot(at, JobDone, "")
	m.cur.lanHosts = []diagnostic.LANObservation{
		{IP: netip.MustParseAddr("192.0.2.12"), Evidence: diagnostic.LANTCP},
		{IP: netip.MustParseAddr("192.0.2.13"), Evidence: diagnostic.LANNeighbor},
	}
	m.width = 40
	cue := m.wrap(m.snapshotLine(true))
	for _, h := range []int{6, 7, 8, 9} {
		m.width, m.height = 40, h
		for sel, fact := range []string{"Replied", "Unverified"} {
			m.mapSelected = sel
			ip := m.cur.lanHosts[sel].IP.String()
			frame := ansi.Strip(m.View())
			row := "Map · v checks · " + ip + " · " + fact
			cueAt := strings.Index(frame, cue)
			if full := strings.Index(frame, ip); full >= 0 && (cueAt < 0 || cueAt >= full) {
				t.Fatalf("address %s visible without earlier complete freshness at height %d: %q", ip, h, frame)
			}
			if h == 8 && !strings.Contains(frame, row) {
				t.Fatalf("40-by-8 frame hid selected identity or Back: %q", frame)
			}
			assertViewFits(t, m)
		}
	}

	m.width, m.height, m.mapSelected = 40, 8, 1
	before := ansi.Strip(m.View())
	m.notice = ctrlCNotice
	if got := m.narrowMapSelection(8); got != "" || strings.Contains(ansi.Strip(m.View()), " · Unverified") {
		t.Fatalf("orientation displaced quit warning: %q", got)
	}
	m.notice = ""
	if got := ansi.Strip(m.View()); got != before || m.mapSelected != 1 {
		t.Fatalf("clearing notice lost original selection and frame: %q", got)
	}
	m.pendingKeys = []string{"g"}
	if got := m.narrowMapSelection(8); got != "" {
		t.Fatalf("orientation displaced pending chord: %q", got)
	}
	m.pendingKeys = nil
	m.svc = serviceChoice{host: "192.0.2.13"}
	if got := m.narrowMapSelection(8); got != "" {
		t.Fatalf("device orientation displaced service chooser: %q", got)
	}
}

func TestNarrowMapRequiresAnIntactBindingAndAddress(t *testing.T) {
	m := lanLifecycleModel(t)
	m.networkMap, m.width = true, 40
	m.cur = jobState{status: JobDone, lanHosts: []diagnostic.LANObservation{
		{IP: netip.MustParseAddr("192.0.2.13"), Evidence: diagnostic.LANNeighbor},
	}}
	keys := clonePreset(defaultPreset)
	keys[ctxList][actNetworkMap] = []string{"ctrl+x ctrl+b ctrl+p ctrl+z", "z"}
	m.keys = newKeymap(keys)
	if got := m.narrowMapSelection(8); !strings.Contains(got, "z checks · 192.0.2.13 · Unverified") {
		t.Fatalf("a shorter configured Back did not fit: %q", got)
	}
	m.cur.lanHosts[0].IP = netip.MustParseAddr("2001:db8:ffff:ffff:ffff:ffff:ffff:fffe")
	if got := m.narrowMapSelection(8); got != "" {
		t.Fatalf("would show a partial address: %q", got)
	}
	m.cur.lanHosts[0].IP = netip.MustParseAddr("192.0.2.13")
	keys[ctxList][actNetworkMap] = nil
	m.keys = newKeymap(keys)
	if got := m.narrowMapSelection(8); got != "" {
		t.Fatalf("would advertise an unbound action: %q", got)
	}
}

// A message over a folded map stands above the keys and never in their place.
func TestAMessageLeavesAFoldedMapItsKeys(t *testing.T) {
	withTestRenderer(t, termenv.Ascii, true)
	m := lanLifecycleModel(t)
	m.networkMap = true
	m.cur = lanSnapshot(time.Now(), JobDone, "")
	m.cur.lanHosts = []diagnostic.LANObservation{{IP: netip.MustParseAddr("192.0.2.12"), Evidence: diagnostic.LANTCP}}
	for _, width := range []int{30, 40, 50, 60, 80} {
		m.width, m.notice = width, ""
		keys := m.hiddenRegionHelp(false)
		m.notice = "window too small for actions" // 30 columns with its mark
		if got, want := m.hiddenRegionHelp(false), "✗ window too small for actions\n"+keys; got != want {
			t.Errorf("%d columns:\n%s\nwant:\n%s", width, got, want)
		}
	}
}

func TestNarrowMapFallsBackWhenOnlyFreshnessWouldFit(t *testing.T) {
	m := lanLifecycleModel(t)
	m.networkMap, m.width, m.height = true, 40, 4
	clock := time.Date(2026, 12, 21, 17, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return clock }
	m.cur = lanSnapshot(clock.Add(-5*time.Minute), JobDone, "")
	m.cur.lanHosts = []diagnostic.LANObservation{
		{IP: netip.MustParseAddr("192.0.2.12"), Evidence: diagnostic.LANTCP},
		{IP: netip.MustParseAddr("192.0.2.13"), Evidence: diagnostic.LANNeighbor},
	}
	one := ansi.Strip(m.View())
	m.mapSelected = 1
	two := ansi.Strip(m.View())
	if !strings.Contains(one, "Device 1/2") || !strings.Contains(two, "Device 2/2") || one == two {
		t.Fatalf("the fallback must retain the visible selection, not freshness alone:\nfirst:\n%s\nsecond:\n%s", one, two)
	}
}

// A folded map is one line. Whatever that line has to cut, it is not the way out.
func TestAFoldedMapNeverCutsItsWayOut(t *testing.T) {
	m := slotMapModel(t)
	device := m
	device.svc.host, device.svc.name = "192.168.12.50", "192.168.12.50  a printer with a long name.lan"
	service := device
	service.svc.scan.Open = []diagnostic.LocalService{{Port: 443, Name: "https"}, {Port: 8443, Name: "https-alt"}}
	alone, only := m, service
	setLANHosts(&alone, "192.168.12.50 printer.lan")
	only.svc.scan.Open = service.svc.scan.Open[:1]
	addresses := regexp.MustCompile(`\d+(\.\d*)+…?`)
	for name, tc := range map[string]struct {
		m     model
		back  string
		moves bool
	}{
		"map": {m, "v back", true}, "one device": {alone, "v back", false}, "device": {device, "esc back", false},
		"service": {service, "esc back", true}, "one service": {only, "esc back", false},
	} {
		for _, paused := range []bool{false, true} {
			for width := 24; width <= 120; width++ {
				tc.m.width, tc.m.watch, tc.m.paused = width, true, paused
				line := ansi.Strip(tc.m.hiddenRegionHelp(false))
				if textWidth(line) > width || !strings.Contains(line, tc.back) || strings.Contains(line, "p resume") != paused {
					t.Errorf("%s, paused %v, %d columns: %q", name, paused, width, line)
				}
				// What fits is shown, and moving only where there is something to move to.
				spare := width - textWidth(line)
				if !strings.Contains(line, " · Cached") && spare >= textWidth(" · Cached") ||
					tc.moves && !strings.Contains(line, "↑/↓ move") && spare >= textWidth("↑/↓ move · ") ||
					!tc.moves && strings.Contains(line, "move") {
					t.Errorf("%s, paused %v, %d columns: wrong hints: %q", name, paused, width, line)
				}
				if at := addresses.FindString(line); at != "" && !slices.Contains([]string{"192.168.12.1", "192.168.12.50"}, at) {
					t.Errorf("%s, paused %v, %d columns: part of an address: %q", name, paused, width, line)
				}
			}
		}
	}
}
