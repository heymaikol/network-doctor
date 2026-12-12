package diagnostic

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/godbus/dbus/v5"
)

const BluetoothSupported = true

type btState string

func (s btState) known() bool { return s == btYes || s == btNo }

const (
	btYes         btState = "yes"
	btNo          btState = "no"
	btUnknown     btState = "unknown"
	btDenied      btState = "permission denied"
	btUnavailable btState = "service unavailable"
	btAbsent      btState = "object unavailable"
	btMissing     btState = "not reported"
	btFailed      btState = "query failed"
)

func btFailure(iface string, err error) btState {
	var busErr dbus.Error
	if errors.As(err, &busErr) {
		switch busErr.Name {
		case "org.freedesktop.DBus.Error.AccessDenied", "org.bluez.Error.NotAuthorized":
			return btDenied
		case "org.freedesktop.DBus.Error.ServiceUnknown", "org.freedesktop.DBus.Error.NameHasNoOwner":
			return btUnavailable
		case "org.freedesktop.DBus.Error.UnknownObject":
			// No record on this controller is normal. Losing it mid-check is not.
			if iface == "Network1" {
				return btAbsent
			}
			return btMissing
		// BlueZ also returns InvalidArgs for a missing Network1 interface.
		case "org.freedesktop.DBus.Error.UnknownInterface",
			"org.freedesktop.DBus.Error.UnknownProperty", "org.freedesktop.DBus.Error.InvalidArgs":
			return btMissing
		}
	}
	switch {
	case errors.Is(err, fs.ErrPermission):
		return btDenied
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
		return btUnavailable
	case err != nil:
		return btFailed
	}
	return btUnknown
}

type bluezGet func(path, iface, property string) (any, error)

// Pin the local socket. Never follow a bus address from the environment,
// start a daemon, or ask ObjectManager for unrelated devices.
func bluez(ctx context.Context) (bluezGet, error) {
	raw, err := new(net.Dialer).DialContext(ctx, "unix", "/run/dbus/system_bus_socket")
	if err != nil {
		return nil, err
	}
	return bluezConnection(ctx, raw)
}

func bluezConnection(ctx context.Context, raw net.Conn) (bluezGet, error) {
	// Bus.Close waits for in-flight writes. Interrupt the transport first.
	context.AfterFunc(ctx, func() { _ = raw.Close() })
	bus, err := dbus.NewConn(raw, dbus.WithContext(ctx))
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := bus.Auth([]dbus.Auth{dbus.AuthExternal(strconv.Itoa(os.Geteuid()))}); err != nil {
		return nil, err
	}
	if err := bus.Hello(); err != nil {
		return nil, err
	}
	return func(path, iface, property string) (any, error) {
		obj := bus.Object("org.bluez", dbus.ObjectPath(path))
		reply := obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, "org.bluez."+iface, property)
		if reply.Err != nil {
			return nil, reply.Err
		}
		if len(reply.Body) == 1 {
			if v, ok := reply.Body[0].(dbus.Variant); ok {
				return v.Value(), nil
			}
		}
		return nil, nil
	}, nil
}

func (get bluezGet) flag(path, iface, property string) btState {
	v, err := get(path, iface, property)
	b, ok := v.(bool)
	switch {
	case err != nil || !ok:
		return btFailure(iface, err)
	case b:
		return btYes
	default:
		return btNo
	}
}

func indexedName(name, prefix string) bool {
	s, ok := strings.CutPrefix(name, prefix)
	if !ok || s == "" {
		return false
	}
	_, err := strconv.ParseUint(s, 10, 16)
	return err == nil
}

// Only the controller's own switch can explain its state on a multi-radio host.
func rfkill(root fs.FS, hci string) (soft, hard btState) {
	entries, err := fs.ReadDir(root, hci)
	if errors.Is(err, fs.ErrPermission) {
		return btDenied, btDenied
	}
	var dir string
	for _, entry := range entries {
		if indexedName(entry.Name(), "rfkill") {
			if dir != "" {
				return btUnknown, btUnknown
			}
			dir = hci + "/" + entry.Name() + "/"
		}
	}
	if err != nil || dir == "" {
		return btUnknown, btUnknown
	}
	read := func(name string) btState {
		value, err := fs.ReadFile(root, dir+name)
		if errors.Is(err, fs.ErrPermission) {
			return btDenied
		}
		if err == nil {
			switch strings.TrimSpace(string(value)) {
			case "1":
				return btYes
			case "0":
				return btNo
			}
		}
		return btUnknown
	}
	return read("soft"), read("hard")
}

// Bluetooth reports only fixed vocabulary and controller indexes. The boolean
// describes whether the requested observations completed, not connection health.
func Bluetooth(parent context.Context, device net.HardwareAddr) (string, bool) {
	ctx, cancel := context.WithTimeout(parent, DefaultProbeTimeout)
	defer cancel()
	return defaultOps.bluetooth(ctx, device, os.DirFS("/sys/class/bluetooth"), bluez)
}

func (o *netops) bluetooth(ctx context.Context, device net.HardwareAddr, root fs.FS, open func(context.Context) (bluezGet, error)) (string, bool) {
	entries, err := fs.ReadDir(root, ".")
	if errors.Is(err, fs.ErrPermission) {
		return "Adapter inventory permission denied. Check access to Bluetooth sysfs.", false
	}
	if err != nil {
		return "Adapter inventory unknown. Check the Bluetooth driver and sysfs access.", false
	}
	var out strings.Builder
	var get bluezGet
	complete := true
	for _, entry := range entries {
		hci := entry.Name()
		if ctx.Err() != nil {
			break
		}
		if !indexedName(hci, "hci") {
			continue
		}
		if get == nil {
			get, err = open(ctx)
			if err != nil {
				get = func(_, _, _ string) (any, error) { return nil, err }
			}
		}
		soft, hard := rfkill(root, hci)
		path := "/org/bluez/" + hci
		power := get.flag(path, "Adapter1", "Powered")
		fmt.Fprintf(&out, "%s  Powered: %s   Software block: %s   Hardware block: %s\n", hci, power, soft, hard)
		blocked := hard == btYes || soft == btYes
		switch {
		case blocked && power == btYes:
			out.WriteString("Power and block readings conflict. Recheck after the radio settles.\n")
			complete = false
		case hard == btYes:
			out.WriteString("Check the hardware wireless switch or firmware setting.\n")
		case soft == btYes:
			out.WriteString("Check airplane mode and the system Bluetooth setting.\n")
		case power == btNo:
			out.WriteString("Bluetooth is powered off. Check Bluetooth settings.\n")
		}
		if !soft.known() || !hard.known() {
			complete = false
			out.WriteString("Some block flags are unknown. Check rfkill for this controller.\n")
		}
		if !power.known() {
			complete = false
			switch power {
			case btDenied:
				out.WriteString("Check access to the system bus and BlueZ.\n")
			case btUnavailable:
				out.WriteString("Check the system bus and bluetooth.service status.\n")
			default:
				out.WriteString("BlueZ power is unknown. Check the adapter in Bluetooth settings.\n")
			}
		}
		if device != nil && ctx.Err() == nil {
			selected := path + "/dev_" + strings.ToUpper(strings.ReplaceAll(device.String(), ":", "_"))
			if !o.bluetoothDevice(ctx, &out, get, selected, blocked || power == btNo) {
				complete = false
			}
		}
	}
	if ctx.Err() != nil {
		return "Bluetooth observation interrupted or timed out. Retry when the system bus responds.", false
	}
	if out.Len() == 0 {
		return "No Bluetooth adapter visible in sysfs. Check the adapter and its driver.", device == nil
	}
	if device == nil && complete {
		out.WriteString("Check one known device with netdoc --bluetooth device.\n")
	}
	return strings.TrimSpace(out.String()), complete
}

func (o *netops) bluetoothDevice(ctx context.Context, out *strings.Builder, get bluezGet, path string, radioOff bool) bool {
	paired := get.flag(path, "Device1", "Paired")
	connected := get.flag(path, "Device1", "Connected")
	fmt.Fprintf(out, "  Selected device   Paired: %s   Connected: %s\n", paired, connected)
	if paired == btMissing && connected == btMissing {
		out.WriteString("  Check the saved address for this adapter. Connection unknown.\n")
		return false
	}
	blocked := get.flag(path, "Device1", "Blocked")
	fmt.Fprintf(out, "  Incoming connections blocked: %s\n", blocked)
	pan := get.flag(path, "Network1", "Connected")
	fmt.Fprintf(out, "  PAN connected: %s   IP reachability: untested\n", pan)
	switch {
	case radioOff && (connected == btYes || pan == btYes), connected == btNo && pan == btYes:
		out.WriteString("  Readings conflict. Retry after the link settles.\n")
		return false
	case pan == btAbsent:
		out.WriteString("  BlueZ could not find the device during the PAN check. Retry after the link settles.\n")
		return false
	case blocked == btYes && connected == btNo:
		out.WriteString("  BlueZ blocks incoming connections. Check the device block setting.\n")
	case connected == btNo:
		out.WriteString("  Check device power, range and connections to other hosts.\n")
	case connected != btYes:
		out.WriteString("  Check BlueZ access and the saved device address.\n")
	case pan == btNo:
		out.WriteString("  For tethering, check network sharing on the other device.\n")
	case pan == btMissing:
		out.WriteString("  BlueZ has no client PAN reading. Check the intended service separately.\n")
	case pan == btYes:
		name, err := get(path, "Network1", "Interface")
		iface, _ := name.(string)
		if err != nil || iface == "" {
			fmt.Fprintf(out, "  PAN interface: %s. Check the tethering link.\n", btFailure("Network1", err))
			return false
		}
		// The standard library's interface inventory has no context parameter.
		var details strings.Builder
		done := make(chan bool, 1)
		go func() { done <- o.bluetoothPAN(ctx, &details, iface) }()
		select {
		case ok := <-done:
			out.WriteString(details.String())
			if !ok {
				return false
			}
		case <-ctx.Done():
			return false
		}
	default:
		out.WriteString("  Tethering state unknown. Check BlueZ network profile access.\n")
		return false
	}
	return paired.known() && connected.known() && blocked.known() && (pan.known() || pan == btMissing)
}

func (o *netops) bluetoothPAN(ctx context.Context, out *strings.Builder, name string) bool {
	if ctx.Err() != nil {
		return false
	}
	ifaces, err := o.interfaces()
	if err != nil {
		out.WriteString("  Interface inventory unavailable. Check network settings.\n")
		return false
	}
	for _, iface := range ifaces {
		if iface.Name != name {
			continue
		}
		if iface.Flags&net.FlagLoopback != 0 {
			out.WriteString("  BlueZ named a loopback interface. PAN link unknown.\n")
			return false
		}
		if !ifaceUp(iface) {
			out.WriteString("  PAN interface is not up and running. Check tethering settings.\n")
			return false
		}
		if ctx.Err() != nil {
			return false
		}
		addrs, err := o.interfaceAddrs(&iface)
		if err != nil {
			out.WriteString("  PAN interface up. Address inventory unavailable.\n")
			return false
		}
		src := sourceAddresses(addrs)
		if src == nil || !src.IPv4.IsGlobalUnicast() && !src.IPv6.IsGlobalUnicast() {
			out.WriteString("  PAN interface up without a non-link-local unicast address. Check IP configuration.\n")
			return true
		}
		out.WriteString("  PAN interface up and running.\n")
		complete := true
		for _, dst := range []net.IP{internetEndpoints4[0], internetEndpoints6[0]} {
			ip, family := src.IPv4, "IPv4"
			if dst.To4() == nil {
				ip, family = src.IPv6, "IPv6"
			}
			if !ip.IsGlobalUnicast() {
				continue
			}
			if ctx.Err() != nil {
				return false
			}
			d, ok := o.routeFor(dst, nil)
			route := "via another interface"
			switch {
			case !ok || !d.Unreachable && d.Iface == "":
				route, complete = "unknown", false
			case d.Unreachable:
				route = "unreachable"
			case d.Iface == name:
				route = "via PAN"
			}
			fmt.Fprintf(out, "  %s address present. System route to %s: %s.\n", family, dst, route)
		}
		out.WriteString("  For a separate target check, use --no-reference-egress and --iface with the PAN interface.\n")
		return complete
	}
	out.WriteString("  BlueZ reports PAN, but the interface is missing. Recheck tethering.\n")
	return false
}
