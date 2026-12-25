package ui

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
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
		for width := 24; width <= 120; width++ {
			tc.m.width = width
			line := ansi.Strip(tc.m.hiddenRegionHelp(false))
			if textWidth(line) > width || !strings.Contains(line, tc.back) {
				t.Errorf("%s, %d columns: %q", name, width, line)
			}
			// What fits is shown, and moving only where there is something to move to.
			spare := width - textWidth(line)
			if !strings.Contains(line, " · Cached") && spare >= textWidth(" · Cached") ||
				tc.moves && !strings.Contains(line, "↑/↓ move") && spare >= textWidth("↑/↓ move · ") ||
				!tc.moves && strings.Contains(line, "move") {
				t.Errorf("%s, %d columns: wrong hints: %q", name, width, line)
			}
			if at := addresses.FindString(line); at != "" && !slices.Contains([]string{"192.168.12.1", "192.168.12.50"}, at) {
				t.Errorf("%s, %d columns: part of an address: %q", name, width, line)
			}
		}
	}
}

// A key sequence begun and not finished says so, and leaves the way out on the
// line, also when the window shrinks meanwhile.
func TestABegunKeySequenceKeepsTheWayBack(t *testing.T) {
	own := clonePreset(defaultPreset)
	own[ctxList][actNetworkMap] = []string{"ctrl+x ctrl+b ctrl+p ctrl+z", "z"}
	own[ctxList][actCancelJob] = []string{"ctrl+x ctrl+b ctrl+p ctrl+y", "x"}
	for _, width := range []int{24, 28, 32, 40, 60, 100} {
		for _, paused := range []bool{false, true} {
			for _, host := range []string{"", "192.0.2.50"} {
				clock := newFakeWatchClock()
				m := watchModelOn(t, clock)
				m.keys, m.width, m.height = newKeymap(own), width, 6
				m = watchRun(t, m, nil)
				clock.advance(2 * time.Minute)
				if paused {
					m = togglePause(t, m)
				}
				m.networkMap, m.cur.networkCIDR = true, "192.0.2.0/24"
				m.cur.name, m.cur.status = lanDiscoveryName, JobDone
				setLANHosts(&m, "192.0.2.1 router.lan", "192.0.2.50 printer.lan")
				key := "z"
				if m.svc.host = host; host != "" {
					m.svc.name, key = "printer.lan", "x"
				}
				m, _ = sized(t, m, width, 6)
				for _, k := range []tea.KeyType{tea.KeyCtrlX, tea.KeyCtrlB, tea.KeyCtrlP} {
					next, _ := m.Update(tea.KeyMsg{Type: k})
					m = next.(model)
				}
				if len(m.pendingKeys) != 3 {
					t.Fatalf("%d keys are waiting, want 3", len(m.pendingKeys))
				}
				begun := m
				wide, _ := sized(t, m, 40, 8)
				shrunk, _ := sized(t, wide, width, 6)
				for name, m := range map[string]model{"begun": begun, "wider": wide, "shrunk": shrunk} {
					view := ansi.Strip(m.View())
					if !regexp.MustCompile(`(^|[ /])`+key+` (back|checks|devices)\b`).MatchString(strings.Join(strings.Fields(view), " ")) || !strings.Contains(view, "ctrl+x") {
						t.Errorf("%d columns, paused %v, device %q, %s: %s or the begun sequence is missing:\n%s", width, paused, host, name, key, view)
					}
					assertViewFits(t, m)
					if after := sendKey(t, m, key); after.networkMap && after.svc.host != "" || host == "" && after.networkMap {
						t.Errorf("%d columns, paused %v, device %q, %s: %s does not lead back", width, paused, host, name, key)
					}
				}
			}
		}
	}
}

// An answer to a key is seen beside the way back, not in its place.
func TestANoticeKeepsTheWayBackOnAFoldedMap(t *testing.T) {
	for _, width := range []int{24, 28, 32, 40, 60} {
		for _, key := range []string{"e", "D", "i"} {
			m, _ := sized(t, slotMapModel(t), width, 6)
			m = sendKey(t, m, key)
			view := ansi.Strip(m.View())
			if m.notice == "" || !strings.Contains(view, firstWords(m.notice)) || !strings.Contains(view, "v back") {
				t.Errorf("%d columns, %s: the answer %q or the way back is missing:\n%s", width, key, m.notice, view)
			}
			assertViewFits(t, m)
		}
	}
}

func firstWords(s string) string { return strings.Join(strings.Fields(s)[:3], " ") }

// Whatever a small window cuts, the way out of the map is there in full, and it
// works: also while Watch is paused, and with a short key behind a long one.
func TestASmallMapShowsItsWayBack(t *testing.T) {
	own := clonePreset(defaultPreset)
	own[ctxList][actNetworkMap] = []string{"ctrl+x ctrl+b ctrl+p ctrl+z", "z"}
	own[ctxList][actCancelJob] = []string{"ctrl+x ctrl+b ctrl+p ctrl+y", "x"}
	for _, keys := range []keyPreset{defaultPreset, own} {
		for _, width := range []int{24, 28, 32, 40, 48, 60} {
			for height := 6; height <= 14; height++ {
				for _, paused := range []bool{false, true} {
					clock := newFakeWatchClock()
					m := watchModelOn(t, clock)
					m.keys, m.width, m.height = newKeymap(keys), width, height
					m = watchRun(t, m, nil)
					clock.advance(2 * time.Minute)
					if paused {
						m = togglePause(t, m)
					}
					onMap := m
					onMap.networkMap, onMap.cur.networkCIDR = true, "192.0.2.0/24"
					onMap.cur.name, onMap.cur.status = lanDiscoveryName, JobDone
					setLANHosts(&onMap, "192.0.2.1 router.lan", "192.0.2.50 printer.lan")
					onDevice := onMap
					onDevice.svc.host, onDevice.svc.name = "192.0.2.50", "printer.lan"
					for act, m := range map[keyAction]model{actNetworkMap: onMap, actCancelJob: onDevice} {
						m, _ = sized(t, m, width, height)
						view := ansi.Strip(m.View())
						flat := strings.Join(strings.Fields(view), " ")
						bound := keys[ctxList][act]
						key := bound[len(bound)-1]
						if !regexp.MustCompile(`(^|[ /])` + regexp.QuoteMeta(displaySeq(key)) + ` (back|checks|devices)\b`).MatchString(flat) {
							t.Errorf("%dx%d, paused %v: %s is not named:\n%s", width, height, paused, displaySeq(key), view)
						}
						if rows := strings.Count(view, "\n") + 1; rows > height {
							t.Errorf("%dx%d, paused %v: %d rows", width, height, paused, rows)
						}
						if paused && !strings.Contains(flat, "until you press p.") {
							t.Errorf("%dx%d: the way out of the pause is gone:\n%s", width, height, view)
						}
						if after := sendKey(t, m, key); after.networkMap && after.svc.host != "" || act == actNetworkMap && after.networkMap {
							t.Errorf("%dx%d, paused %v: %s does not lead back", width, height, paused, displaySeq(key))
						}
					}
				}
			}
		}
	}
}
