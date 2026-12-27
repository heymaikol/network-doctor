package diagnostic

import (
	"bufio"
	"context"
	"errors"
	"io/fs"
	"net"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/godbus/dbus/v5"
)

func btSysfs(soft, hard string) fstest.MapFS {
	return fstest.MapFS{
		"hci0/rfkill4/soft": {Data: []byte(soft)},
		"hci0/rfkill4/hard": {Data: []byte(hard)},
		"hci0:42":           {},
	}
}

func TestBluetoothAdapters(t *testing.T) {
	for _, tc := range []struct {
		soft, hard string
		power      any
		err        error
		want       string
		ok         bool
	}{
		{"0\n", "0", true, nil, "Powered: yes", true},
		{"0", "0", false, nil, "powered off", true},
		{"1", "0", false, nil, "airplane mode", true},
		{"0", "1", false, nil, "hardware wireless switch", true},
		{"1", "0", true, nil, "conflict", false},
		{"0", "bad", true, nil, "Hardware block: unknown", false},
		{"0", "0", "false", nil, "Powered: unknown", false},
		{"0", "0", nil, dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown"}, "service unavailable", false},
		{"0", "0", nil, dbus.Error{Name: "org.freedesktop.DBus.Error.AccessDenied"}, "permission denied", false},
		{"0", "0", nil, errors.New("private"), "query failed", false},
	} {
		t.Run(tc.want, func(t *testing.T) {
			text, ok := (&netops{}).bluetooth(t.Context(), nil, btSysfs(tc.soft, tc.hard), func(context.Context) (bluezGet, error) {
				return func(path, iface, prop string) (any, error) {
					if path != "/org/bluez/hci0" || iface != "Adapter1" || prop != "Powered" {
						t.Fatal("adapter check requested other data")
					}
					return tc.power, tc.err
				}, nil
			})
			if ok != tc.ok || !strings.Contains(text, tc.want) || strings.Contains(text, "private") {
				t.Errorf("result %t, %s", ok, text)
			}
		})
	}
}

type btUnreadable struct{ err error }

func (f btUnreadable) Open(string) (fs.File, error) { return nil, f.err }

func TestBluetoothInventory(t *testing.T) {
	for _, tc := range []struct {
		root fs.FS
		want string
	}{
		{fstest.MapFS{}, "No Bluetooth adapter visible"},
		{btUnreadable{fs.ErrNotExist}, "inventory unknown"},
		{btUnreadable{fs.ErrPermission}, "inventory permission denied"},
	} {
		text, _ := (&netops{}).bluetooth(t.Context(), nil, tc.root, nil)
		if !strings.Contains(text, tc.want) {
			t.Errorf("inventory %s", text)
		}
	}
	root := btSysfs("1", "0")
	root["hci1/rfkill3/hard"] = &fstest.MapFile{Data: []byte("1")}
	text, ok := (&netops{}).bluetooth(t.Context(), nil, root, func(context.Context) (bluezGet, error) { return nil, fs.ErrPermission })
	if ok || !strings.Contains(text, "hci0  Powered: permission denied   Software block: yes   Hardware block: no") || !strings.Contains(text, "hci1  Powered: permission denied   Software block: unknown   Hardware block: yes") {
		t.Fatal(text)
	}
}

func TestBluetoothSelectedDevice(t *testing.T) {
	const path = "/org/bluez/hci0/dev_02_01_02_AB_CD_EF"
	missing := dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownObject", Body: []any{path}}
	noPAN := dbus.Error{Name: "org.freedesktop.DBus.Error.InvalidArgs"}
	for _, tc := range []struct {
		paired, connected, pan any
		blocked                any
		want                   string
		ok                     bool
	}{
		{true, false, false, false, "Paired: yes   Connected: no", true},
		{false, true, noPAN, false, "Paired: no   Connected: yes", true},
		{true, true, false, false, "check network sharing", true},
		{true, false, noPAN, true, "blocks incoming", true},
		{true, true, noPAN, fs.ErrPermission, "blocked: permission denied", false},
		{true, false, true, false, "conflict", false},
		{missing, missing, nil, false, "Connection unknown", false},
		{true, true, missing, false, "PAN connected: object unavailable", false},
		{true, true, dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownInterface"}, false, "PAN connected: not reported", true},
		{true, errors.New("private"), nil, false, "Connected: query failed", false},
		{true, "yes", false, false, "Connected: unknown", false},
		{true, true, true, false, "PAN interface: unknown", false},
	} {
		t.Run(tc.want, func(t *testing.T) {
			device := net.HardwareAddr{2, 1, 2, 0xab, 0xcd, 0xef}
			get := func(p, iface, prop string) (any, error) {
				if p == "/org/bluez/hci0" && iface == "Adapter1" && prop == "Powered" {
					return true, nil
				}
				if p != path {
					t.Fatal("queried another device")
				}
				values := map[string]any{"Device1.Paired": tc.paired, "Device1.Connected": tc.connected, "Device1.Blocked": tc.blocked, "Network1.Connected": tc.pan, "Network1.Interface": 42}
				v, ok := values[iface+"."+prop]
				if !ok {
					t.Fatal("unexpected property")
				}
				if err, ok := v.(error); ok {
					return nil, err
				}
				return v, nil
			}
			text, ok := (&netops{}).bluetooth(t.Context(), device, btSysfs("0", "0"), func(context.Context) (bluezGet, error) { return get, nil })
			if tc.want == "Connection unknown" && !strings.Contains(text, "Paired: not reported   Connected: not reported") {
				t.Error("missing device should be unreported on this controller")
			}
			if ok != tc.ok || !strings.Contains(text, tc.want) || strings.Contains(text, "private") || strings.Contains(text, device.String()) || strings.Contains(text, "dev_") {
				t.Errorf("%t %s", ok, text)
			}
		})
	}
}

func TestBluetoothPAN(t *testing.T) {
	const secret = "private\x1b]52;"
	up := net.FlagUp | net.FlagRunning
	for _, tc := range []struct {
		name     string
		flags    net.Flags
		addr     string
		decision RouteDecision
		want     string
	}{
		{"bnep0", up, "192.0.2.5", RouteDecision{}, "interface is missing"},
		{secret, net.FlagUp, "192.0.2.5", RouteDecision{}, "not up and running"},
		{secret, up | net.FlagLoopback, "192.0.2.5", RouteDecision{}, "loopback"},
		{secret, up, "fe80::1", RouteDecision{}, "Check IP configuration"},
		{secret, up, "192.0.2.5", RouteDecision{Iface: secret}, "via PAN"},
		{secret, up, "2001:db8::5", RouteDecision{Iface: "eth0"}, "via another interface"},
		{secret, up, "192.0.2.5", RouteDecision{Unreachable: true}, "unreachable"},
		{secret, up, "192.0.2.5", RouteDecision{}, "unknown"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			o := netops{
				interfaces:     func() ([]net.Interface, error) { return []net.Interface{{Name: tc.name, Flags: tc.flags}}, nil },
				interfaceAddrs: func(*net.Interface) ([]net.Addr, error) { return []net.Addr{&net.IPNet{IP: net.ParseIP(tc.addr)}}, nil },
				routeFor: func(dst, src net.IP) (RouteDecision, bool) {
					if src != nil || (dst.To4() == nil) != (net.ParseIP(tc.addr).To4() == nil) {
						t.Error("wrong system route query")
					}
					return tc.decision, true
				},
			}
			var out strings.Builder
			o.bluetoothDevice(t.Context(), &out, func(_, _, key string) (any, error) {
				if key == "Interface" {
					return secret, nil
				}
				return key != "Blocked", nil
			}, "", false)
			text := out.String()
			if !strings.Contains(text, tc.want) || !strings.Contains(text, "IP reachability: untested") || strings.Contains(text, tc.addr) || strings.Contains(text, "private") {
				t.Error(text)
			}
		})
	}
}

func TestBluetoothCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, ok := (&netops{}).bluetooth(ctx, nil, btSysfs("0", "0"), nil); ok {
		t.Fatal("canceled read succeeded")
	}
	// A bus that accepts the connection but never responds to authentication.
	client, server := net.Pipe()
	defer server.Close()
	ctx, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	done := make(chan error, 1)
	go func() { _, err := bluezConnection(ctx, client); done <- err }()
	select {
	case err := <-done:
		if err == nil || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("stalled bus returned %v, context %v", err, ctx.Err())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled authentication outlived the deadline")
	}
}

func TestBluetoothCancelWhileWritingHello(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := bluezConnection(ctx, client); done <- err }()
	if err := server.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(server)
	for _, reply := range []string{"REJECTED EXTERNAL\r\n", "OK 0123456789abcdef0123456789abcdef\r\n", ""} {
		if _, err := r.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		if reply != "" {
			if _, err := server.Write([]byte(reply)); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Leave the rest of the synchronous Hello write blocked.
	if _, err := server.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("unexpected Hello reply")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation waited for the bus to read Hello")
	}
}

func TestBluetoothCancelDuringPANInventory(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	release := make(chan struct{})
	defer close(release)
	o := netops{interfaces: func() ([]net.Interface, error) {
		cancel()
		<-release
		return []net.Interface{{Name: "bnep0", Flags: net.FlagUp | net.FlagRunning}}, nil
	}}
	done := make(chan bool, 1)
	go func() {
		done <- o.bluetoothDevice(ctx, new(strings.Builder), func(_, _, prop string) (any, error) {
			if prop == "Interface" {
				return "bnep0", nil
			}
			return prop != "Blocked", nil
		}, "", false)
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("canceled inventory accepted")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("inventory stalled the observation")
	}
}
