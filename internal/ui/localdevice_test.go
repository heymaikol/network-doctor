// The local-device workflow: pick a device off the network map, see what it
// actually answers on, and diagnose one of those endpoints. Nothing here
// touches a real network; the service check runs through its seam.

package ui

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// stubServices replaces the service check for one test, recording the hosts it
// was asked about so a test can prove which device was opened.
func stubServices(t *testing.T, scan diagnostic.ServiceScan) *[]string {
	t.Helper()
	var asked []string
	old := discoverServices
	discoverServices = func(_ context.Context, _ diagnostic.LANBinding, host netip.Addr, _ time.Duration) (diagnostic.ServiceScan, error) {
		asked = append(asked, host.String())
		return scan, nil
	}
	t.Cleanup(func() { discoverServices = old })
	return &asked
}

// mapModel is a finished run sitting on a network map with two devices found.
func mapModel(t *testing.T) model {
	t.Helper()
	m := newModel(mustTarget(t, "example.com:22"), false)
	doneResults(&m, "")
	m.width, m.height = 100, 40
	m.networkMap = true
	m.cur.networkCIDR = "192.168.12.0/24"
	m.cur.name, m.cur.status = lanDiscoveryName, JobDone
	setLANHosts(&m, "192.168.12.1 router.lan", "192.168.12.50 printer.lan")
	return m
}

func TestOpenedDeviceUsesOriginatingSnapshotBinding(t *testing.T) {
	m := mapModel(t)
	m.cur.lanID = "scan-a"
	m.cur.lanBinding = diagnostic.LANBinding{Source: netip.MustParseAddr("192.168.12.34"), Interface: "lan", Index: 7}
	olderBinding := m.cur.lanBinding
	m.stashJob()
	m.cur = jobState{name: lanDiscoveryName, status: JobDone, lanID: "scan-b",
		lanBinding: diagnostic.LANBinding{Source: netip.MustParseAddr("192.168.12.2"), Interface: "vpn", Index: 18}}
	setLANHosts(&m, "192.168.12.1 unrelated-device.lan")
	m.selectJob(0)
	m.networkMap = true
	if m.sources != nil {
		t.Fatal("fixture must use automatic source selection")
	}
	old := discoverServices
	t.Cleanup(func() { discoverServices = old })
	discoverServices = func(_ context.Context, binding diagnostic.LANBinding, peer netip.Addr, _ time.Duration) (diagnostic.ServiceScan, error) {
		if binding != olderBinding || peer.String() != "192.168.12.1" {
			t.Fatalf("old snapshot asked for %v on %+v, want its original LAN", peer, binding)
		}
		return diagnostic.ServiceScan{}, errors.New("LAN snapshot interface unavailable; rescan the network")
	}
	m = openDevice(t, m)
	if view := flat(m.networkMapView()); !strings.Contains(view, "LAN snapshot interface unavailable; rescan the network") || strings.Contains(view, "ports checked") || strings.Contains(view, "attempts were refused") || strings.Contains(view, "No service connection attempts") {
		t.Fatalf("interface failure rendered as device silence: %s", view)
	}
}

func TestLANServiceSelectionRetestAndManualTarget(t *testing.T) {
	peer := netip.MustParseAddr("192.168.12.1")
	first := diagnostic.LANBinding{Source: netip.MustParseAddr("192.168.12.34"), Interface: "snapshot-a\x00", Index: 7}
	second := diagnostic.LANBinding{Source: netip.MustParseAddr("192.168.12.2"), Interface: "snapshot-b\x00", Index: 18}
	oldLAN, oldServices := discoverLAN, discoverServices
	t.Cleanup(func() { discoverLAN, discoverServices = oldLAN, oldServices })
	discoverLAN = func(_ context.Context, source netip.Addr, iface string, bound func(diagnostic.LANBinding), emit func(diagnostic.LANObservation)) ([]string, error) {
		if iface != "" {
			return nil, errors.New("fixture expects automatic source selection")
		}
		binding := first
		if source == second.Source {
			binding = second
		}
		bound(binding)
		emit(diagnostic.LANObservation{IP: peer, Evidence: diagnostic.LANICMP})
		return nil, nil
	}
	discoverServices = func(_ context.Context, binding diagnostic.LANBinding, host netip.Addr, _ time.Duration) (diagnostic.ServiceScan, error) {
		if host != peer || (binding != first && binding != second) {
			t.Fatalf("unexpected service check for %s on %+v", host, binding)
		}
		if binding == second {
			return scanOf(diagnostic.LocalService{Port: 80, Scheme: "http"}), nil
		}
		return scanOf(diagnostic.LocalService{Port: 22, Scheme: "ssh"}), nil
	}
	scan := func(m model, source netip.Addr) model {
		m.results[diagnostic.ProbeInternet] = diagnostic.ProbeResult{Source: net.IP(source.AsSlice())}
		u, _ := m.confirmLANDiscovery()
		m = sendKey(t, asModel(t, u), "y")
		for m.cur.active != nil {
			select {
			case msg := <-m.cur.active.ch:
				u, _ := m.Update(msg)
				m = asModel(t, u)
			case <-time.After(time.Second):
				t.Fatal("LAN scan did not finish")
			}
		}
		return m
	}
	m := scan(lanLifecycleModel(t), first.Source)
	m = scan(m, second.Source)
	u, stale := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = asModel(t, u)
	m = sendKey(t, m, "tab")
	m = openDevice(t, m)
	for _, msg := range msgsFrom(t, stale) {
		u, _ := m.Update(msg)
		m = asModel(t, u)
	}
	beforeSelection := m.generation
	m = sendKey(t, m, "enter")
	if m.target.Port != 22 || m.target.Host != peer.String() {
		t.Fatalf("selected the other snapshot's service: %+v", m.target)
	}
	// Invalid fixture interface names make the real TCP row fail before any dial.
	checkTCP := func(m model, want string) {
		i := slices.IndexFunc(m.probes, func(p diagnostic.Probe) bool { return p.ID == diagnostic.ProbeTargetTCP })
		got := m.probes[i].Run(t.Context(), nil)
		if got.Status != diagnostic.StatusFail || !strings.Contains(got.Detail, want) {
			t.Fatalf("target %s reported %+v, want failure mentioning %q", m.target.Host, got, want)
		}
	}
	checkTCP(m, "snapshot-a")
	u, _ = m.Update(probeDoneMsg{gen: beforeSelection, id: diagnostic.ProbeTargetTCP, res: diagnostic.ProbeResult{Status: diagnostic.StatusPass}})
	m = asModel(t, u)
	if _, ok := m.results[diagnostic.ProbeTargetTCP]; ok {
		t.Fatal("a result from before service selection landed in the new run")
	}
	u, _ = m.retest()
	m = asModel(t, u)
	checkTCP(m, "snapshot-a")
	m = sendKey(t, m, "r")
	m.input.SetValue("198.51.100.19:22")
	m = sendKey(t, m, "enter")
	if m.target.Host != "198.51.100.19" {
		t.Fatalf("manual target did not replace service target: %+v", m.target)
	}
	checkTCP(m, "no resolved addresses")
}

// msgsFrom resolves a command to the messages it produces, following batches,
// so a test does not have to know whether the spinner was already ticking.
func msgsFrom(t *testing.T, cmd tea.Cmd) []tea.Msg {
	t.Helper()
	if cmd == nil {
		return nil
	}
	switch msg := cmd().(type) {
	case tea.BatchMsg:
		var out []tea.Msg
		for _, c := range msg {
			out = append(out, msgsFrom(t, c)...)
		}
		return out
	default:
		return []tea.Msg{msg}
	}
}

// openDevice presses enter on the map and delivers the service check's reply.
func openDevice(t *testing.T, m model) model {
	t.Helper()
	u, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = asModel(t, u)
	found := false
	for _, msg := range msgsFrom(t, cmd) {
		if _, ok := msg.(lanServicesMsg); !ok {
			continue
		}
		found = true
		u, _ = m.Update(msg)
		m = asModel(t, u)
	}
	if !found {
		t.Fatal("opening a device must ask it which services it has")
	}
	return m
}

// flat reflows a rendered view so a sentence can be matched across the panel
// borders and line wrapping the renderer put through it.
func flat(view string) string {
	box := func(r rune) rune {
		if r >= '\u2500' && r <= '\u257f' {
			return ' '
		}
		return r
	}
	return strings.Join(strings.Fields(strings.Map(box, view)), " ")
}

func scanOf(services ...diagnostic.LocalService) diagnostic.ServiceScan {
	return diagnostic.ServiceScan{Open: services, Refused: 15 - len(services)}
}

// The whole point of the two-step flow: the endpoint that gets diagnosed comes
// from what the device answered, not from a default port.
func TestOpenedDeviceDiagnosesTheChosenService(t *testing.T) {
	cases := []struct {
		name      string
		scan      diagnostic.ServiceScan
		down      int // times to press down in the service list
		wantHost  string
		wantPort  int
		wantProto diagnostic.Proto
	}{
		{
			name:     "one service is the only choice",
			scan:     scanOf(diagnostic.LocalService{Port: 9100, Name: "JetDirect"}),
			wantHost: "192.168.12.50", wantPort: 9100, wantProto: diagnostic.ProtoNone,
		},
		{
			name: "the first of several is preselected",
			scan: scanOf(
				diagnostic.LocalService{Port: 80, Name: "HTTP", Scheme: "http"},
				diagnostic.LocalService{Port: 631, Name: "IPP"},
				diagnostic.LocalService{Port: 9100, Name: "JetDirect"}),
			wantHost: "192.168.12.50", wantPort: 80, wantProto: diagnostic.ProtoHTTP,
		},
		{
			name: "a printing port is diagnosed at the TCP rung, not as a web server",
			scan: scanOf(
				diagnostic.LocalService{Port: 80, Name: "HTTP", Scheme: "http"},
				diagnostic.LocalService{Port: 631, Name: "IPP"},
				diagnostic.LocalService{Port: 9100, Name: "JetDirect"}),
			down:     2,
			wantHost: "192.168.12.50", wantPort: 9100, wantProto: diagnostic.ProtoNone,
		},
		{
			name: "an admin page on an unusual port still gets the HTTP rows",
			scan: scanOf(
				diagnostic.LocalService{Port: 22, Name: "SSH", Scheme: "ssh"},
				diagnostic.LocalService{Port: 8080, Name: "HTTP (alt)", Scheme: "http"}),
			down:     1,
			wantHost: "192.168.12.50", wantPort: 8080, wantProto: diagnostic.ProtoHTTP,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stubServices(t, c.scan)
			m := mapModel(t)
			u, _ := m.Update(keyMsg("j")) // the printer, not the router
			m = openDevice(t, asModel(t, u))

			if !strings.Contains(m.helpView(false), "diagnose it") {
				t.Errorf("help = %q, want the service list to offer a diagnosis", m.helpView(false))
			}
			for range c.down {
				u, _ = m.Update(keyMsg("j"))
				m = asModel(t, u)
			}
			u, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
			m = asModel(t, u)
			if m.target == nil || m.target.Host != c.wantHost || m.target.Port != c.wantPort || m.target.Proto != c.wantProto {
				t.Fatalf("target = %+v, want %s:%d over %s", m.target, c.wantHost, c.wantPort, c.wantProto)
			}
			if m.networkMap || m.svc.host != "" || m.generation != 1 || cmd == nil {
				t.Fatalf("picking a service must close the map and restart: map=%v device=%q gen=%d", m.networkMap, m.svc.host, m.generation)
			}
			// The rebuilt DAG has to be the one the chosen endpoint deserves.
			var names []string
			for _, p := range m.probes {
				names = append(names, p.Name)
			}
			joined := strings.Join(names, "\n")
			wantRow := "TCP " + net.JoinHostPort(c.wantHost, "0")
			wantRow = strings.TrimSuffix(wantRow, "0")
			if !strings.Contains(joined, wantRow) {
				t.Errorf("probe rows = %v, want a TCP row for the chosen endpoint", names)
			}
			if hasHTTP := strings.Contains(joined, "HTTP "); hasHTTP != (c.wantProto == diagnostic.ProtoHTTP) {
				t.Errorf("probe rows = %v, want HTTP rows only for an HTTP service", names)
			}
		})
	}
}

// Nothing answering is a result, not a reason to invent an endpoint.
func TestOpenedDeviceWithNoServices(t *testing.T) {
	cases := []struct {
		name string
		scan diagnostic.ServiceScan
		want string
	}{
		{
			name: "all explicitly refused",
			scan: diagnostic.ServiceScan{Refused: 15},
			want: "No connection succeeded. 15 of 15 attempts were refused.",
		},
		{
			name: "all silent",
			scan: diagnostic.ServiceScan{Silent: 15},
			want: "None of the 15 ports checked accepted or explicitly refused a connection.",
		},
		{
			name: "refused and silent",
			scan: diagnostic.ServiceScan{Refused: 4, Silent: 11},
			want: "No connection succeeded. 4 of 15 attempts were refused.",
		},
		{
			name: "no recorded attempts",
			want: "No service connection attempts were recorded.",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stubServices(t, c.scan)
			m := openDevice(t, mapModel(t))
			view := flat(m.View())
			if !strings.Contains(view, c.want) {
				t.Fatalf("view must say what was learned:\n%s", view)
			}
			for _, forbidden := range []string{"device is on the network", "powered off", "left the network", "dropping connections", "nothing is listening"} {
				if strings.Contains(view, forbidden) {
					t.Errorf("unobserved conclusion %q:\n%s", forbidden, view)
				}
			}
			for _, width := range []int{60, 80} {
				compact := m
				compact.width, compact.height = width, 24
				got := compact.View()
				assertFitsWidth(t, got, width)
				if !strings.Contains(flat(got), c.want) {
					t.Errorf("at %d columns, evidence missing:\n%s", width, got)
				}
			}
			if !strings.Contains(view, "Press r to name a port yourself") {
				t.Errorf("a device with no services must still leave a way forward:\n%s", view)
			}
			if strings.Contains(m.helpView(false), "diagnose it") {
				t.Errorf("help = %q, want no diagnosis offered when there is no endpoint", m.helpView(false))
			}

			before := m.target
			u, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
			m = asModel(t, u)
			if m.target != before || m.generation != 0 {
				t.Fatalf("target = %+v, want no endpoint invented out of an empty list", m.target)
			}
			if !strings.Contains(m.notice, "no service answered") {
				t.Errorf("notice = %q, want it to say why nothing happened", m.notice)
			}
		})
	}
}

func TestOpenedDeviceListsOnlyEstablishedConnections(t *testing.T) {
	for _, tc := range []struct {
		name            string
		refused, silent int
	}{
		{name: "accepted only"},
		{name: "accepted refused and silent", refused: 4, silent: 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			asked := stubServices(t, diagnostic.ServiceScan{
				Open:    []diagnostic.LocalService{{Port: 443, Name: "HTTPS", Scheme: "https"}},
				Refused: tc.refused, Silent: tc.silent,
			})
			m := openDevice(t, mapModel(t))
			if len(*asked) != 1 {
				t.Fatalf("service discovery calls = %v, want exactly one", *asked)
			}
			view := flat(m.View())
			if !strings.Contains(view, "443 HTTPS") || !strings.Contains(view, "restarts the checks against the selected service") {
				t.Fatalf("accepted connection must remain selectable:\n%s", view)
			}
			for _, forbidden := range []string{"No connection succeeded", "ports checked", "device is on the network", "nothing is listening", "application is healthy"} {
				if strings.Contains(view, forbidden) {
					t.Errorf("unexpected %q:\n%s", forbidden, view)
				}
			}
			if m.svc.scan.Refused != tc.refused || m.svc.scan.Silent != tc.silent {
				t.Fatalf("connection counts changed: %+v", m.svc.scan)
			}
			next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
			selected := asModel(t, next)
			if cmd == nil || selected.target.Port != 443 || selected.target.Host != (*asked)[0] || len(*asked) != 1 {
				t.Fatalf("selection changed: target %v, discovery calls %v", selected.target, *asked)
			}
		})
	}
}

// A reply for a device the user has already left must never repaint the one
// they moved to.
func TestOpenedDeviceIgnoresStaleScans(t *testing.T) {
	fresh := scanOf(diagnostic.LocalService{Port: 22, Name: "SSH", Scheme: "ssh"})
	stale := scanOf(diagnostic.LocalService{Port: 5900, Name: "VNC"})
	stubServices(t, fresh)
	m := mapModel(t)
	m.cur.lanID = "current-snapshot"
	m = openDevice(t, m)

	for _, msg := range []lanServicesMsg{
		{gen: m.generation + 1, job: m.cur.lanID, request: m.svcRequest, scan: stale},
		{gen: m.generation, job: m.cur.lanID, request: m.svcRequest - 1, scan: stale},
		{gen: m.generation, job: "previous-snapshot", request: m.svcRequest, scan: stale},
	} {
		u, _ := m.Update(msg)
		m = asModel(t, u)
		if len(m.svc.scan.Open) != 1 || m.svc.scan.Open[0].Port != 22 {
			t.Fatalf("services = %+v, want the stale reply dropped", m.svc.scan.Open)
		}
	}
}

// esc steps back out of the device rather than cancelling the finished scan
// that produced the list behind it.
func TestOpenedDeviceEscapeReturnsToTheDeviceList(t *testing.T) {
	stubServices(t, scanOf(diagnostic.LocalService{Port: 80, Name: "HTTP", Scheme: "http"}))
	m := openDevice(t, mapModel(t))

	u, _ := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = asModel(t, u)
	if m.svc.host != "" || !m.networkMap {
		t.Fatalf("esc must return to the devices: device=%q map=%v", m.svc.host, m.networkMap)
	}
	if view := m.View(); !strings.Contains(view, "192.168.12.50 (printer)") {
		t.Fatalf("the device list must come back:\n%s", view)
	}
	// And v from there is still the way back to the checks.
	u, _ = m.Update(keyMsg("v"))
	if asModel(t, u).networkMap {
		t.Error("v must still close the map")
	}
}

// The cursor keys walk whichever list is on screen, and leave the Checks panel
// alone while the map owns them.
func TestNetworkMapCursorWalksTheListOnScreen(t *testing.T) {
	stubServices(t, scanOf(
		diagnostic.LocalService{Port: 22, Name: "SSH", Scheme: "ssh"},
		diagnostic.LocalService{Port: 80, Name: "HTTP", Scheme: "http"},
		diagnostic.LocalService{Port: 443, Name: "HTTPS", Scheme: "https"}))
	m := mapModel(t)
	m.keys, _ = PresetKeymap("vim")
	selected := m.selected

	// Devices: down past the end clamps, and top/bottom are the ends.
	for range 5 {
		u, _ := m.Update(keyMsg("j"))
		m = asModel(t, u)
	}
	if m.mapSelected != 1 {
		t.Fatalf("device cursor = %d, want it clamped at the last device", m.mapSelected)
	}
	for range 2 { // g g
		u, _ := m.Update(keyMsg("g"))
		m = asModel(t, u)
	}
	if m.mapSelected != 0 {
		t.Fatalf("device cursor = %d, want the first device", m.mapSelected)
	}
	u, _ := m.Update(keyMsg("G"))
	m = asModel(t, u)
	if m.mapSelected != 1 {
		t.Fatalf("device cursor = %d, want the last device", m.mapSelected)
	}

	// Services: the same keys now walk the opened device's list.
	m = openDevice(t, m)
	u, _ = m.Update(keyMsg("G"))
	m = asModel(t, u)
	if m.svc.sel != 2 || m.mapSelected != 1 {
		t.Fatalf("service cursor = %d (device %d), want the last service and the device left alone", m.svc.sel, m.mapSelected)
	}
	for range 5 {
		u, _ = m.Update(keyMsg("k"))
		m = asModel(t, u)
	}
	if m.svc.sel != 0 {
		t.Fatalf("service cursor = %d, want it clamped at the first service", m.svc.sel)
	}
	if m.selected != selected {
		t.Errorf("checks cursor = %d, want %d: the map owns the keys while it is up", m.selected, selected)
	}
}

// Every state of the opened device has to survive a terminal nobody widened.
func TestOpenedDeviceRendersOnANarrowTerminal(t *testing.T) {
	for _, scan := range []diagnostic.ServiceScan{
		scanOf(diagnostic.LocalService{Port: 8443, Name: "HTTPS (alt)", Scheme: "https"}, diagnostic.LocalService{Port: 9100, Name: "JetDirect"}),
		{Refused: 15},
		{Silent: 15},
	} {
		stubServices(t, scan)
		m := mapModel(t)
		m.width, m.height = 30, 10
		m = openDevice(t, m)
		for _, line := range strings.Split(m.View(), "\n") {
			if got := lipgloss.Width(line); got > m.width {
				t.Fatalf("line %q is %d columns wide on a %d-column terminal", line, got, m.width)
			}
		}
		if strings.Count(m.View(), "\n")+1 > m.height {
			t.Errorf("the view is taller than the terminal:\n%s", m.View())
		}
	}
}

// The scan is per device list: a fresh sweep and a restart both retire it.
func TestOpenedDeviceClearedByANewSweepAndByARestart(t *testing.T) {
	stubServices(t, scanOf(diagnostic.LocalService{Port: 80, Name: "HTTP", Scheme: "http"}))
	m := openDevice(t, mapModel(t))

	restarted := m
	restarted.doRestart()
	if restarted.svc.host != "" {
		t.Errorf("restart left device %q open on a list that no longer exists", restarted.svc.host)
	}

	relaunched := m
	stubLANScan(t)
	relaunched.launchTool(lanDiscoveryTool(netip.MustParseAddr("192.168.12.34"), "", "192.168.12.0/24"))
	relaunched.cur.active.cancel()
	_, _ = drain(t, relaunched.cur.active.ch)
	if relaunched.svc.host != "" {
		t.Errorf("a fresh sweep left device %q open from the previous one", relaunched.svc.host)
	}
}

// A finished run with nothing to fix is the one moment there is room to point
// at what else netdoc does, and the only moment it is offered.
func TestLocalDeviceHint(t *testing.T) {
	privateSource := func(m *model) {
		r := m.results[diagnostic.ProbeInternet]
		r.Source = net.ParseIP("192.168.12.34")
		m.results[diagnostic.ProbeInternet] = r
	}
	cases := []struct {
		name   string
		target *diagnostic.Target
		setup  func(*model)
		want   bool
	}{
		{"finished generic run on a private network", nil, privateSource, true},
		{"a run with a target has its own subject", mustTarget(t, "example.com:443"), privateSource, false},
		{"no private network to sweep", nil, func(*model) {}, false},
		{"already on the map", nil, func(m *model) { privateSource(m); m.networkMap = true }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := newModel(c.target, false)
			doneResults(&m, "")
			c.setup(&m)
			if got := strings.Contains(ansi.Strip(m.banner()), "[v] find a device"); got != c.want {
				t.Errorf("hint shown = %v, want %v; banner:\n%s", got, c.want, m.banner())
			}
			if !c.want {
				return
			}
			// The keys are the widest line of a healthy run, so they would be
			// the first to run off a narrow terminal.
			u, _ := m.Update(tea.WindowSizeMsg{Width: 40, Height: 24})
			nm := asModel(t, u)
			for _, line := range strings.Split(nm.View(), "\n") {
				if got := lipgloss.Width(line); got > nm.width {
					t.Errorf("line %q is %d columns wide on a %d-column terminal", line, got, nm.width)
				}
			}
			if !strings.Contains(flat(ansi.Strip(nm.View())), "[v] find a device") {
				t.Errorf("the hint did not survive a narrow terminal:\n%s", nm.View())
			}
		})
	}
}

// Discovery that produced no device list has to say which of the ways it
// produced none, and must not leave enter pointing at nothing.
func TestNetworkMapWithoutDevices(t *testing.T) {
	cases := []struct {
		name   string
		status JobStatus
		want   string
	}{
		{"nothing replied", JobDone, "No device evidence recorded"},
		{"the sweep failed", JobFailed, "Discovery failed"},
		{"the sweep was cancelled", JobCanceled, "Discovery canceled"},
		{"the sweep timed out", JobTimedOut, "Discovery timed out"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := mapModel(t)
			m.cur.lanHosts, m.cur.status = nil, c.status
			if view := m.View(); !strings.Contains(view, c.want) {
				t.Fatalf("view must explain the empty map:\n%s", view)
			}
			// Enter falls through to the job output, which is the only thing
			// left to look at.
			u, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
			nm := asModel(t, u)
			if nm.svc.host != "" || nm.target != m.target {
				t.Errorf("enter on an empty map opened device %q / target %+v", nm.svc.host, nm.target)
			}
		})
	}
}

func TestNetworkMapWithoutNmap(t *testing.T) {
	old := toolLookPath
	toolLookPath = func(string) (string, error) { return "", net.UnknownNetworkError("not found") }
	t.Cleanup(func() { toolLookPath = old })

	m := newModel(nil, false)
	doneResults(&m, "")
	r := m.results[diagnostic.ProbeInternet]
	r.Source = net.ParseIP("192.168.12.34")
	m.results[diagnostic.ProbeInternet] = r

	u, _ := m.Update(keyMsg("v"))
	nm := asModel(t, u)
	if nm.confirmTool == nil || nm.confirmTool.Bin != "" || nm.networkMap {
		t.Fatal("built-in discovery must confirm even when external tools are absent")
	}
}
