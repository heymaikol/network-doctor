package diagnostic

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"

	"github.com/heymaikol/network-doctor/v2/internal/textsafe"
)

// Proto selects which protocol-specific probe rows append to the target path.
type Proto int

const (
	ProtoNone Proto = iota // stop at Target TCP, no protocol-specific check
	ProtoTLSHTTP
	ProtoHTTP
	ProtoSSH
	ProtoSMTP
)

var protoNames = [...]string{"none", "tls+http", "http", "ssh", "smtp"}

func (p Proto) String() string {
	if p < 0 || p >= Proto(len(protoNames)) {
		return "none"
	}
	return protoNames[p]
}

// Target is the parsed, validated destination. Two independent axes: the
// endpoint Port (explicit > scheme default > 443) and the Proto of the
// protocol rows (explicit scheme wins; else inferred from the effective port).
type Target struct {
	Raw  string // validated endpoint spelling, echoed back in the restart prompt
	Host string
	IP   net.IP // non-nil iff the target is an IP literal
	// Zone is the interface an IPv6 link-local IP is reached through, as in
	// fe80::1%eth0; ParseTarget sets it exactly when IP is link-local. It is
	// kept out of Host and IP because a zone is no part of the address, and
	// DNS, SNI, the HTTP Host header and the snapshot identity must never see
	// it. Raw carries it, which is what a restart or a --via worker reparses.
	Zone         string
	Port         int
	Proto        Proto
	PortExplicit bool
	lanBinding   *LANBinding // local selection, never parsed from a target string
}

// TargetForms documents the grammar ParseTarget accepts. --help renders it
// verbatim; no trailing newline, since the seams around the block belong to the
// caller.
const TargetForms = `  example.com            hostname (default port 443)
  example.com:8022       hostname with port (protocol inferred from the port)
  ssh://example.com:8022 URL (scheme sets protocol and default port; path ignored)
  192.0.2.1, 2001:db8::1 IP literal
  [2001:db8::1]:443      IP literal with port (IPv6 needs the brackets)
  [fe80::1%eth0]:22      IPv6 link-local literal with its interface (zone)
  (nothing)              no target, runs the generic checks`

// hostnameRe is a strict RFC-1123-ish hostname allowlist (labels of
// alphanumerics + internal hyphens, dot-separated). Everything else is rejected
// so nothing user-supplied is ever fed to a probe or (later) a command. An
// internationalized name reaches it as the A-label canonicalHostname produced,
// never as the Unicode a person typed.
var hostnameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

// mistypedScheme matches an address whose "://" is incomplete, as in
// https//example.com or http:/example.com. The scheme word would otherwise be
// looked up as a host. A host that has such a name keeps working, with or
// without a port: ssh, ssh:22.
var mistypedScheme = regexp.MustCompile(`(?i)^(https?|ssh|smtp)(/|:/([^/]|$)|:[^/0-9])`)

// wordAsPort matches a name, an IPv4 address or a bracketed one followed by a
// port that is no number, as in https://example.com:abc. url.Parse refuses it
// without saying that the port is the mistake.
var wordAsPort = regexp.MustCompile(`(?i)^((https?|ssh|smtp)://)?([^][:/?#@\\\s]+|\[[0-9a-f:.]+\]):[0-9]*[a-z][0-9a-z]*([/?#]|$)`)

var errInvalidPort = errors.New("invalid port: enter a port number from 1 to 65535")

// almostIPv4 matches numbers with dots between them. What does not parse as an
// address then is a mistyped one, as in 300.1.1.1 or 192.168.1, and looking it
// up would only blame DNS. A name with a letter in it, db.123, can be a local one.
var almostIPv4 = regexp.MustCompile(`^[0-9]+(\.[0-9]+)+$`)

// canonicalHostname converts an internationalized hostname to the A-label
// spelling DNS actually carries. An all-ASCII host is returned byte for byte,
// so every target that parsed before this existed still parses to the same
// Target, mixed case and trailing root dot included; only a name carrying a
// non-ASCII rune is converted.
//
// idna.Lookup is the profile because looking the name up is what netdoc does
// with it: resolve it, offer it as SNI, verify a certificate against it, name
// it as an HTTP or proxy destination. Its mapping is what makes a person's
// spelling and the A-label one destination, case-folding and the Unicode label
// separators (U+3002 and friends) included. Registration would reject the
// mixed case a person types, and Punycode encodes without validating at all,
// which is how a bidi override would reach a probe.
//
// The profile is not the whole check, and is not trusted as one. idna.Lookup
// enforces neither label nor name length and accepts an empty label, so the
// converted name goes back through the same allowlist and 253-byte limit every
// ASCII target passes. A label that only overflows once punycoded, a name that
// only overflows once converted, and a label that maps away to nothing are all
// rejected there, before a probe or a command sees the target.
func canonicalHostname(host string) (string, bool) {
	if !strings.ContainsFunc(host, func(r rune) bool { return r >= utf8.RuneSelf }) {
		return host, true
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", false
	}
	return ascii, true
}

// ParseTarget parses a CLI target: <host> | <host>:<port> | <ipv6> |
// [<ipv6>][:<port>] | <scheme>://<host>[:port][/path], where scheme is HTTP,
// HTTPS, SSH, or SMTP. Returns a typed Target
// or an error (caller exits 2 on error).
//
// Callers display the error directly (stderr or the restart prompt).
// Do not echo a rejected target: it may include credentials or URL text
// the caller did not intend to share. Clean the resulting terminal message
// here rather than trusting each caller.
func ParseTarget(raw string) (*Target, error) {
	t, err := parseTarget(raw)
	if err != nil {
		return nil, errors.New(textsafe.Clean(err.Error()))
	}
	return t, nil
}

const targetFormatHelp = "invalid target: enter a hostname or IP address, such as example.com or [2001:db8::1]:443"

func parseTarget(raw string) (*Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty target")
	}
	if m := mistypedScheme.FindStringSubmatch(s); m != nil {
		// Only one of the four known words can be here, so naming it repeats
		// nothing private and keeps the check that was meant.
		return nil, errors.New("invalid target: \"://\" is missing, write it like " + strings.ToLower(m[1]) + "://example.com")
	}
	if wordAsPort.MatchString(s) {
		return nil, errInvalidPort
	}
	t := &Target{}
	parseable := s
	// A bare IPv6 literal has no brackets to set a port apart, and url.Parse
	// reads whatever follows the last colon as one, so it would reject
	// "2001:db8::beef" and "::ffff:192.0.2.1" as bad ports and accept
	// "2001:db8::1" only because its final group happens to be decimal.
	// Bracketed for the parser alone; Raw keeps the spelling that was typed.
	//
	// A zone reaches url.Parse percent-encoded, as RFC 6874 has a URL spell
	// it, since a bare "%" starts an escape there. Outside a URL the zone is
	// what follows the "%", verbatim. Inside one an already encoded "%25" is
	// taken as the encoding, so ssh://[fe80::1%25eth0] and the
	// ssh://[fe80::1%eth0] people actually type are the same target.
	bareIPv6 := false
	isURL := strings.Contains(s, "://")
	if !isURL {
		parseable = "//" + s
		if addr, _, _ := strings.Cut(s, "%"); strings.Contains(addr, ":") && net.ParseIP(addr) != nil {
			parseable, bareIPv6 = "//["+s+"]", true
		}
	}
	parseable = escapeZone(parseable, isURL)
	u, err := url.Parse(parseable)
	if err != nil {
		return nil, errors.New(targetFormatHelp)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "", "http", "https", "ssh", "smtp":
	default:
		return nil, errors.New("unsupported target URL scheme: use http, https, ssh, or smtp")
	}
	if u.User != nil {
		return nil, errors.New("remove any username or password from the target URL, for example ssh://example.com")
	}
	if u.Host == "" {
		return nil, errors.New("missing host: enter a hostname or IP address, such as example.com")
	}

	host, rawHost := u.Host, u.Host
	if bareIPv6 {
		rawHost = s
	}
	// Brackets belong to IPv6 literals and nothing else. Go 1.26's url.Parse
	// enforces that itself, but go.mod still supports 1.25, where
	// SplitHostPort happily peels the brackets off "[1.2.3.4]:80" and
	// "[hostname]:80". Check it here so the rule doesn't depend on toolchain.
	if strings.HasPrefix(host, "[") {
		if h, _, _ := strings.Cut(u.Hostname(), "%"); !strings.Contains(h, ":") || net.ParseIP(h) == nil {
			return nil, errors.New("invalid target: brackets are only for IPv6 addresses, for example [2001:db8::1]:443")
		}
	}
	if net.ParseIP(host) == nil {
		if host == "["+u.Hostname()+"]" {
			host = u.Hostname()
		} else if strings.Contains(host, ":") {
			var port string
			host, port, err = net.SplitHostPort(host)
			if err != nil {
				return nil, errors.New(targetFormatHelp)
			}
			t.Port, err = parsePort(port)
			if err != nil {
				return nil, err
			}
			t.PortExplicit = true
		}
	}
	// The zone comes off before anything reads the host as a name or an
	// address, so it cannot be canonicalized as DNS text or reach SNI.
	host, zone, scoped := strings.Cut(host, "%")
	if host == "" {
		return nil, errors.New("missing host: enter a hostname or IP address, such as example.com")
	}
	// The one canonicalization. DNS, SNI, certificate verification, the HTTP
	// and proxy destination, the durable snapshot identity, a comparison's
	// notion of which endpoint was asked about, and the spelling a remote
	// worker reparses all read Host or Raw, so the A-label is derived once
	// here and never recomputed downstream, where the five implementations
	// would be free to drift apart. Before ParseIP, not after: a name whose
	// labels map to digits is an IP literal once converted, and classifying it
	// as a hostname would leave Host and IP disagreeing.
	canonical, ok := canonicalHostname(host)
	if !ok {
		return nil, errors.New("invalid hostname: enter a hostname such as example.com")
	}
	if canonical != host {
		// Raw is not the verbatim input and never was: it is already the
		// validated endpoint, lowercased scheme and no path. Canonical here
		// too, so the restart prompt, the history, an ssh drill-down's
		// arguments and a support artifact carry ASCII only, one .ndoc target
		// identity answers for both spellings, and a worker that predates this
		// still parses what -via sends it.
		host = canonical
		rawHost = host
		if t.PortExplicit {
			rawHost = net.JoinHostPort(host, strconv.Itoa(t.Port))
		}
	}

	if ip := net.ParseIP(host); ip != nil {
		// The unspecified address names no host: the OS picks what a connect
		// to it reaches, which on Linux is this machine, while every row and
		// report would still call 0.0.0.0 or :: the target.
		if ip.IsUnspecified() {
			return nil, errors.New("invalid target: an unspecified address is not a destination; enter the address of the device to check")
		}
		// A link-local address is configured on every IPv6 link at once, so
		// only its zone says which link the target is on.
		linkLocal := ip.To4() == nil && ip.IsLinkLocalUnicast()
		switch {
		case scoped && !linkLocal:
			return nil, errors.New("invalid target: use an interface zone only with an IPv6 link-local address")
		case linkLocal && !scoped:
			return nil, errors.New("invalid target: IPv6 link-local addresses need an interface zone, for example fe80::1%eth0")
		case scoped && !ValidZone(zone):
			return nil, errors.New("invalid target: use an interface name or index in the IPv6 zone, for example fe80::1%eth0")
		}
		t.IP, t.Zone = ip, zone
		if v4 := ip.To4(); v4 != nil {
			t.IP = v4
		}
		t.Host = host
	} else if scoped {
		return nil, errors.New("invalid target: use an interface zone only with an IPv6 link-local address")
	} else {
		name := strings.TrimSuffix(host, ".")
		if len(name) > 253 || !hostnameRe.MatchString(name) {
			return nil, errors.New("invalid hostname: enter a hostname such as example.com")
		}
		if almostIPv4.MatchString(name) {
			return nil, errors.New("invalid IP address: use four numbers from 0 to 255 without leading zeros, such as 192.0.2.1")
		}
		t.Host = host
	}

	// Endpoint port: explicit > scheme default > 443.
	if !t.PortExplicit {
		switch scheme {
		case "http":
			t.Port = 80
		case "ssh":
			t.Port = 22
		case "smtp":
			t.Port = 25
		default: // https or bare host
			t.Port = 443
		}
	}

	// Protocol rows: explicit scheme wins; else infer from the effective port.
	switch scheme {
	case "https":
		t.Proto = ProtoTLSHTTP
	case "http":
		t.Proto = ProtoHTTP
	case "ssh":
		t.Proto = ProtoSSH
	case "smtp":
		t.Proto = ProtoSMTP
	default:
		switch t.Port {
		case 443, 8443: // 8443: where HTTPS admin panels go to feel special
			t.Proto = ProtoTLSHTTP
		case 80:
			t.Proto = ProtoHTTP
		case 22:
			t.Proto = ProtoSSH
		case 25, 587:
			t.Proto = ProtoSMTP
		default:
			t.Proto = ProtoNone
		}
	}
	t.Raw = rawHost
	if scheme != "" {
		t.Raw = scheme + "://" + escapeZone(rawHost, false)
	}
	return t, nil
}

// escapeZone percent-encodes the zone of the bracketed IPv6 host that opens
// s's authority. keepEncoded leaves a zone already spelled "%25" alone.
func escapeZone(s string, keepEncoded bool) string {
	host := s
	if i := strings.Index(s, "//"); i >= 0 {
		host = s[i+2:]
	}
	pct := strings.IndexByte(host[:max(strings.IndexByte(host, ']'), 0)], '%')
	if !strings.HasPrefix(host, "[") || pct < 0 || keepEncoded && strings.HasPrefix(host[pct:], "%25") {
		return s
	}
	at := len(s) - len(host) + pct
	return s[:at] + "%25" + s[at+1:]
}

// ValidZone bounds an IPv6 zone to what real zones look like: a Unix
// interface name or a Windows numeric scope identifier. Zones are displayed,
// stored, and handed to the OS, so they may not carry arbitrary text.
func ValidZone(zone string) bool {
	if zone == "" || len(zone) > 32 {
		return false
	}
	for _, r := range zone {
		alphanumeric := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !alphanumeric && r != '.' && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

// ScopedHost is Host with the zone, fe80::1%eth0, the spelling anything that
// connects to the target, or parses it again, needs. Names and identity stay
// Host.
func (t *Target) ScopedHost() string {
	if t.Zone == "" {
		return t.Host
	}
	return t.Host + "%" + t.Zone
}

// Endpoint is the same destination reached by another scheme and port. It is
// derived through ParseTarget like any target, and it keeps the zone, which a
// rebuild from Host alone would drop.
func (t *Target) Endpoint(scheme string, port int) (*Target, error) {
	return ParseTarget(scheme + "://" + escapeZone(net.JoinHostPort(t.ScopedHost(), strconv.Itoa(port)), false))
}

func parsePort(s string) (int, error) {
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return 0, errInvalidPort
	}
	return port, nil
}
