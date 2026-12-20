package diagnostic

import (
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

func liveLinkMedium(iface string) LinkMedium {
	return linuxLinkMedium(os.DirFS("/sys/class/net"), iface)
}

// Linux exposes a positive WLAN marker even if SSID retrieval is unsupported.
// Ethernet framing alone (ARPHRD_ETHER) is shared by WLAN, PAN and virtual
// devices. Never use it or infer Ethernet from a missing SSID.
func linuxLinkMedium(sys fs.FS, iface string) LinkMedium {
	if !fs.ValidPath(iface) || iface == "." || strings.Contains(iface, "/") {
		return LinkMediumUnknown
	}
	events, eventsErr := fs.ReadFile(sys, iface+"/uevent")
	for _, line := range strings.Split(string(events), "\n") {
		if line == "DEVTYPE=wlan" {
			return LinkMediumWiFi
		}
	}
	complete := eventsErr == nil || errors.Is(eventsErr, fs.ErrNotExist)
	for _, marker := range []string{"/phy80211", "/wireless"} {
		if _, err := fs.Stat(sys, iface+marker); err == nil {
			return LinkMediumWiFi
		} else if !errors.Is(err, fs.ErrNotExist) {
			complete = false
		}
	}
	if raw, err := fs.ReadFile(sys, iface+"/tun_flags"); err == nil {
		flags, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 0, 32)
		const tunTapMask, iffTUN = 3, 1
		if err == nil && flags&tunTapMask == iffTUN {
			return LinkMediumTunnel
		}
		return LinkMediumUnknown // TAP is not a physical Ethernet adapter.
	} else if !errors.Is(err, fs.ErrNotExist) {
		complete = false
	}
	if complete {
		// The PCI Ethernet controller class is positive evidence. Devices
		// without equally specific metadata are intentionally left unknown.
		raw, err := fs.ReadFile(sys, iface+"/device/class")
		if err == nil {
			class, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 0, 24)
			if err == nil && class>>8 == 0x0200 {
				return LinkMediumEthernet
			}
		}
	}
	return LinkMediumUnknown
}
