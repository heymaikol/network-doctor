package snapshot

import (
	"cmp"
	"encoding/binary"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// keyEnd reads from the end of a credential's key to its value: a quote that
// closes the key, and a separator, each as text spells or escapes one.
const (
	keyEnd     = "\\\\*(?:[\"'`\\x{201C}\\x{201D}\\x{2018}\\x{2019}]|%(?:25)*22|&quot;)?[\\s\\p{Z}]*(?:->|>|\\x{2192}|\\t|" + separator + ")[:=>\\s\\p{Z}]*"
	shortKey   = `(?:pass|pat|pin|pw|key|auth|credentials?|sid|sig|signature|ticket|otp)\d*`
	longKey    = `(?:password|passwd|passphrase|passcode|token|secret|(?:api|private|access|auth|account|client|encryption|license|master|session|shared|signing|subscription|network|wpa[23]?|wep|wi-?fi)[-_ ]?key|(?:access|auth|authorization|backup|device|mfa|otp|pairing|recovery|security|sms|user|verification|2fa)[-_ ]?code|bearer|sess(?:ion)?[-_]?id)`
	separator  = `\\*(?:[:=\x{FF1A}\x{FF1D}]|%(?:25)*3[AD]|&(?:amp;)*#(?:58|61|x3[ad]);)`
	camelWords = `(?:[A-Z][a-z]+|[A-Z]{2,})*`
)

var (
	sharedIPv4Prefix    = netip.MustParsePrefix("100.64.0.0/10")
	siteLocalIPv6Prefix = netip.MustParsePrefix("fec0::/10")

	credentialHeaderRE = regexp.MustCompile(`(?i)([A-Z0-9_-]*(?:authorization|authenticate|cookie2?))` + keyEnd)
	// malformedStatusRE reads what net/http quotes of a response line without a
	// status code.
	malformedStatusRE = regexp.MustCompile(`malformed HTTP status code "(?:[^"\\]|\\.)*"`)
	// A header's value runs to the end of its line and of the indented ones after it.
	headerValueRE   = regexp.MustCompile(`^[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*`)
	credentialKeyRE = regexp.MustCompile(`(?i)([A-Z0-9_-]*(?:` + longKey + `|pwd|psk|jwt)[A-Z0-9_-]*)` + keyEnd)
	// goErrorRE reads how the errors of Go's HTTP client and URL parser begin,
	// each to where nothing but fixed words can have stood. One that is not here
	// is hidden after a URL that ends as a key does.
	goErrorRE = regexp.MustCompile(`^(?:(?:proxyconnect tcp: |socks connect tcp )?(?:dial|read|write) (?:tcp|udp)[46]?[ :]|` +
		`(?:unexpected )?EOF(?:$|[\n",;)])|context (?:deadline exceeded|canceled)|stopped after \d+ redirects|` +
		`net/http: (?:HTTP/1\.x transport connection broken|TLS handshake timeout|request canceled|timeout awaiting response headers)|` +
		`http: (?:server gave HTTP response to HTTPS client|server closed idle connection|no Host in request URL)|` +
		`tls: (?:failed to verify certificate: x509: (?:certificate|cannot validate certificate) |first record does not look like a TLS handshake|handshake failure)|` +
		`remote error: tls: (?:handshake failure|internal error|bad certificate|unknown certificate|certificate required|protocol version not supported|unrecognized name)|` +
		`x509: (?:certificate|cannot validate certificate) |malformed HTTP (?:response|status code|version) |unsupported protocol scheme |` +
		`failed to parse Location header \\*"|parse \\*"|invalid URL escape \\*"|invalid (?:character|port) \\*"|(?:net/url: )?invalid (?:userinfo|control character in URL)|` +
		`missing protocol scheme|missing '\]' in host|first path segment in URL cannot contain colon)`)
	// A generated name can have the letters of a short key in it, as "QL7PskbP7Z"
	// has. Only a word makes it a key, as in "db_pwd", "wifipsk2", "dbPwd", "myJWT"
	// and "pwdValue".
	keyNameRE = regexp.MustCompile(`(?i:` + longKey + `)|(?:^|[^A-Za-z])(?:[A-Za-z]?[a-z]*(?:pwd|psk|jwt)[a-z]*|[a-z]*` + camelWords + `(?:(?:Pwd|Psk|Jwt)[a-z]*|[A-Z]*(?:PWD|PSK|JWT)[A-Z]*s?))` + camelWords + `(?:$|[^A-Za-z])`)
	portRE    = regexp.MustCompile(`^:\d{1,5}(?:$|[^\w.:-]|[.:](?:$|\s))`)
	// nothingLeftRE reads what can stand behind a value and is none itself: what
	// closes it, and the port of an address.
	nothingLeftRE = regexp.MustCompile(`^[\])}>'"]?(?::[0-9]{1,5})?[\s\])}>'",;.\\]*$`)
	quoteRE       = regexp.MustCompile(`^[\[("'<]`)
	afterNameRE   = regexp.MustCompile(`^` + keyEnd)
	// knownTextRE reads how an error begins that Go, a system or Network Doctor
	// writes, each to where nothing but fixed words can have stood. What one says
	// in another language is not known, and its first word goes. The outer "^"
	// keeps a search from walking on through the text.
	knownTextRE = regexp.MustCompile(`^(?:` + goErrorRE.String() + `|(?i:(?:connect|connectex): |lookup |selected before |certificate is |(?:exit status \d+|` + strings.Join([]string{
		`i/o timeout`, `connection (?:refused|reset|timed out)`, `software caused connection abort`, `network is (?:unreachable|down)`, `network dropped connection on reset`,
		`no route to host`, `host is (?:down|unreachable)`, `no such (?:host|file|process|network interface|device)`, `name or service not known`, `server misbehaving`,
		`(?:permission |access |access is )?denied`, `operation (?:not (?:permitted|supported)|timed out|canceled|already in progress|now in progress)`, `address already in use`,
		`address family not supported by protocol`, `protocol not (?:available|supported)`, `protocol (?:error|wrong type for socket)`, `socket type not supported`, `destination address required`,
		`message too long`, `(?:cannot|can't) assign requested address`, `transport endpoint is (?:not|already) connected`, `socket is (?:not|already) connected`, `broken pipe`, `bad file descriptor`,
		`invalid argument`, `(?:device or )?resource busy`, `resource temporarily unavailable`, `no buffer space available`, `cannot allocate memory`, `too many open files`, `no space left on device`,
		`read-only file system`, `input/output error`, `interrupted system call`, `function not implemented`, `text file busy`, `exec format error`, `argument list too long`, `is a directory`, `not a directory`,
		`file (?:exists|does not exist|already exists|already closed)`, `use of closed network connection`, `executable file not found in (?:\$PATH|%PATH%)`, `signal: (?:killed|terminated|interrupt)`,
		`a socket operation was attempted to an unreachable (?:network|host)`, `no connection could be made because the target machine actively refused it`, `no such host is known`,
		`a connection attempt failed because the connected party did not properly respond`, `an existing connection was forcibly closed by the remote host`, `the requested address is not valid in its context`,
		`an attempt was made to access a socket in a way forbidden by its access permissions`, `the requested name is valid, but no data of the requested type was found`,
		`the system cannot find the (?:file|path) specified`, `the network path was not found`, `the handle is invalid`, `the parameter is incorrect`,
		`no carrier`, `timed? ?out`, `refused`, `unreachable`, `retrying`, `interface address inventory incomplete`, `unknown (?:probe ID|port)`, `unsupported operation`, `not supported`, `unavailable`, `ip -j addr show and ip -d -j link disagree`,
	}, `|`) + `)(?:$|[\s,;:.)]))|<redacted>)`)
	// These are words of a sentence as well, so only "=" makes one a key, or
	// another word joined to it.
	shortKeyRE = regexp.MustCompile(`(?i)\b((?:[A-Z0-9]+[-_])*(?:session|sess|` + shortKey + `))\\*=[=>]*\s*`)
	// These three are, before a separator, no words of a sentence.
	codeKeyRE   = regexp.MustCompile(`(?i)\b((?:pw|pin|otp)\d*)` + keyEnd)
	joinedKeyRE = regexp.MustCompile(`(?i)\b((?:[A-Z0-9]+[-_])+` + shortKey + `)` + keyEnd)
	// keyBlockRE is v2.6.0's, looseKeyBlockRE reads lines spelled otherwise as well.
	keyBlockRE = regexp.MustCompile(`(?is)-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?(?:-----END [^-\r\n]*PRIVATE KEY-----|$)`)
	// gluedWordRE reads a word written onto the end of a key block.
	gluedWordRE = regexp.MustCompile(`^[^\s"\\,;)}\]<]*[\p{L}\p{M}\p{N}]`)
	// gluedPathRE reads the rest of a word that began before the key block in
	// it, as a path does in "C:\-----BEGIN". What a quote after it holds has
	// rules of its own.
	gluedPathRE = regexp.MustCompile(`^[^\s",;)]*[\p{L}\p{M}\p{N}]`)
	// gluedNameRE reads the rest of a name that has the key block in it, as a
	// user can.
	gluedNameRE = regexp.MustCompile(`^[^\s,;]*[\p{L}\p{M}\p{N}]`)
	// gluedZoneRE reads the rest of an address's zone, which can have any of
	// that in it.
	gluedZoneRE = regexp.MustCompile(`^\S*[\p{L}\p{M}\p{N}]`)
	// openPathRE reads a path a key block can begin in, after a quote as well.
	openPathRE = regexp.MustCompile(`(?i)(?:^|[\s("'=])(?:/|[A-Z]:\\)[^\s,;)]*`)
	// A flag takes its value from the next word.
	flagRE          = regexp.MustCompile(`(?i)(?:^|\s)(--?[A-Z0-9-]*(?:password|passwd|passphrase|pwd|token|secret|api-?key)|-u|--(?:proxy-)?user)\s+`)
	authValueRE     = regexp.MustCompile(`(?i)\b(bearer|basic)(?:[\s\p{Z}]|%20)+(\S)`)
	looseKeyBlockRE = regexp.MustCompile(`(?is)-{4,5}\s*BEGIN\s[^-]*PRIVATE\s+KEY(?:\s+BLOCK)?\s*-{4,5}.*?(?:-{4,5}\s*END\s[^-]*PRIVATE\s+KEY(?:\s+BLOCK)?\s*-{4,5}|$)`)
	bareUserinfoRE  = regexp.MustCompile("(?:^|[\\s(\"'`=,;<{|])([^\\s@:/\"'<>]+:[^\\s@/]+@)[^\\s@]")
	macRE           = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5,}\b`)
	accountRE       = regexp.MustCompile(`[\p{L}\p{N}._%+~$'-]+@[\p{L}\p{N}\[]`)
	hostTextRE      = regexp.MustCompile(`(?i)[\p{L}\p{N}_](?:[\p{L}\p{M}\p{N}_-]*\.)+(?:(?:xn--[a-z0-9-]+|[a-z]{2,63})\b|(?:\p{L}[\p{L}\p{M}\p{N}_-]*)?[^\x00-\x7f\P{L}])[\p{L}\p{M}\p{N}_-]*`)
	// A host with no dot in it is told by what Network Doctor and Go write
	// before one, by the account before it, or by the port and path after it.
	hostPlaceRE = regexp.MustCompile(`\b(?:proxy ([^\s:,/"\[]+):\d|lookup ([^\s:,/"\[]+)(?::| on ))|` +
		`[\p{L}\p{N}._%+~$'-]@(\p{L}[\p{L}\p{M}\p{N}_-]*)|\b(\p{L}[\p{L}\p{M}\p{N}_-]*):\d{1,5}/[^\s/]|\b((?i:localhost))/[^\s/]`)
)

// SanitizeForSupport returns a privacy-conscious copy of s. It builds every
// output type field by field so a new snapshot field is omitted from support
// artifacts until it is deliberately classified here.
func SanitizeForSupport(s Snapshot) Snapshot {
	r := newRedactor()
	r.collectSnapshot(s)
	// The output walk, run while collecting, reserves the identities only
	// the text patterns find. See redactor.collecting.
	r.snapshot(s)
	r.finishCollection()
	return r.snapshot(s)
}

func newRedactor() *redactor {
	r := &redactor{
		collecting:        true,
		aliases:           map[string]map[string]string{},
		aliasKeys:         map[string]string{},
		originalAliases:   map[string]map[string]bool{},
		hidden:            map[string]string{},
		ips:               map[string]string{},
		issuedIPAliases:   map[string]bool{},
		exhaustedIPs:      map[string]bool{},
		issuedPrefixes:    map[string]bool{},
		exhaustedPrefixes: map[string]bool{},
		prefixCounters:    map[string]uint32{},
		prefixes:          map[string]string{},
		retainIP:          map[string]bool{},
		originalIPs:       map[string]bool{},
		recordedIPs:       map[string]bool{},
		recorded:          map[string]bool{},
		originalPrefix:    map[string]bool{},
		networks:          map[netip.Prefix]bool{},
		prefixIPCounts:    map[string]uint32{},
		aliasCounters:     map[string]int{},
		ipCounters:        map[string]uint32{},
		shapes:            map[string][]span{},
	}
	r.seedLocalIdentity()
	return r
}

func (r *redactor) finishCollection() {
	slices.SortFunc(r.prefixOrder, func(a, b netip.Prefix) int {
		return cmp.Or(cmp.Compare(b.Bits(), a.Bits()), a.Addr().Compare(b.Addr()))
	})
	r.prefixOrder = slices.Compact(r.prefixOrder)
	for _, prefix := range r.prefixOrder {
		r.networks[prefix] = true
		if n := len(r.prefixWidths); n == 0 || r.prefixWidths[n-1] != prefix.Bits() {
			r.prefixWidths = append(r.prefixWidths, prefix.Bits())
		}
	}
	r.collecting = false
	// Allocation waits until here, in the order the values were collected, so
	// every alias is chosen knowing every original in every alias namespace.
	for _, collected := range r.aliasOrder {
		alias := r.alias(collected.kind, collected.value)
		if collected.shortName != "" {
			r.mapAlias(collected.kind, collected.shortName, alias)
		}
	}
	// What only the text names is known before any of it is written as well, so
	// a mention that nothing marks as a name is replaced in every field.
	for _, reserved := range r.reservedOrder {
		r.alias(reserved.kind, reserved.value)
	}
	for key := range r.hidden {
		if kind, name, _ := strings.Cut(key, "\x00"); r.originalAliases[kind][name] {
			delete(r.hidden, key)
		}
	}
	r.replacements = nil // built again with the hidden names
	r.knownWork = 0      // each walk may search as much
}

// SanitizeProfileForSupport applies one redaction mapping across every
// component, so the same endpoint keeps the same pseudonym throughout the
// artifact.
func SanitizeProfileForSupport(profile ProfileSnapshot) ProfileSnapshot {
	r := newRedactor()
	for _, component := range profile.Components {
		r.collectSnapshot(component.Snapshot)
	}
	r.profile(profile) // reserves text identities, as in SanitizeForSupport
	r.finishCollection()
	return r.profile(profile)
}

func (r *redactor) profile(profile ProfileSnapshot) ProfileSnapshot {
	out := ProfileSnapshot{
		Schema: profile.Schema, CreatedAt: profile.CreatedAt,
		Tool:       Tool{Version: r.text(profile.Tool.Version), OS: profile.Tool.OS, Arch: profile.Tool.Arch},
		Profile:    ProfileIdentity{Name: profile.Profile.Name, Version: profile.Profile.Version, Title: r.text(profile.Profile.Title)},
		Components: make([]ProfileComponent, len(profile.Components)),
		Aggregate:  ProfileAggregate{Status: profile.Aggregate.Status, Summary: r.text(profile.Aggregate.Summary)},
		OK:         profile.OK, Redaction: &Redaction{Sanitized: true, Policy: SupportRedactionPolicy},
	}
	for i, component := range profile.Components {
		out.Components[i] = ProfileComponent{
			ID: component.ID, Label: r.text(component.Label), Focus: component.Focus,
			Status: component.Status, Fallback: component.Fallback, Snapshot: r.snapshot(component.Snapshot),
		}
	}
	if profile.Aggregate.Finding != nil {
		out.Aggregate.Finding = &ProfileFinding{
			ID:                 profile.Aggregate.Finding.ID,
			AffectedComponents: append([]string(nil), profile.Aggregate.Finding.AffectedComponents...),
			WorkingComponents:  append([]string(nil), profile.Aggregate.Finding.WorkingComponents...),
		}
	}
	return out
}

// localIdentity is this machine's own name and account name. It is a variable
// so a test can pin it: what it returns is a property of the host, and a test
// that read the real one would assert against whatever machine ran it.
//
// The account name comes from the home directory rather than from os/user,
// which keeps this free of the cgo resolver path that release builds exclude.
var localIdentity = func() (hostname, username string) {
	hostname, _ = os.Hostname()
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		username = filepath.Base(home)
	}
	return hostname, username
}

// genericIdentity are names that describe a role rather than a person or a
// machine. Every system has them, so aliasing one buys no privacy and would
// rewrite ordinary diagnostic words that merely contain it.
var genericIdentity = map[string]bool{
	"root": true, "user": true, "admin": true, "administrator": true,
	"localhost": true, "home": true, "users": true, "guest": true,
}

// seedLocalIdentity collects this machine's hostname and account name before
// the snapshot is walked, so every later text pass replaces them the way it
// replaces any other known value.
//
// Neither is a structured snapshot field, so without this seeding they could
// only ever be caught by a pattern, and neither has one worth matching: a
// single-label hostname like "buildbox" and an account name like "jrivera" are
// indistinguishable from ordinary words. They are also exactly the two values
// most likely to be in a path, a certificate name, or a resolver error.
func (r *redactor) seedLocalIdentity() {
	hostname, username := localIdentity()
	if seedable(hostname) {
		r.collectAlias("host", hostname)
		// A machine answers to both "buildbox.corp" and "buildbox". They are
		// one host, so they share one alias rather than looking like two.
		if base, _, ok := strings.Cut(hostname, "."); ok && seedable(base) {
			r.reserve("host", base)
			r.aliasOrder[len(r.aliasOrder)-1].shortName = base
		}
	}
	if seedable(username) {
		r.collectAlias("user", username)
	}
}

// seedable rejects the values that would cost more than they protect. Short
// names collide with ordinary words under substring replacement, and a role
// name identifies nobody.
func seedable(value string) bool {
	return len(value) >= 3 && !genericIdentity[strings.ToLower(value)]
}

type redactor struct {
	// collecting is true until finishCollection. While it is, the output walk
	// can run as a collection pass: alias() and address() only reserve what
	// they are handed and prefix() allocates nothing, so every original the text
	// patterns will find is reserved by the same code that later rewrites it.
	collecting      bool
	aliases         map[string]map[string]string
	aliasKeys       map[string]string // the alias of each mapped original and of each alias, by mapKey
	originalAliases map[string]map[string]bool
	// hiding is set while names nothing will be written for are collected, as
	// the ones inside a secret are. hidden holds their first spellings by
	// mapKey. Such a name takes an alias only where a text shows it outside, so
	// no alias that is written can tell what a secret holds.
	hiding            bool
	hidden            map[string]string
	aliasOrder        []aliasedValue
	reservedOrder     []aliasedValue
	aliasCounters     map[string]int
	ips               map[string]string
	issuedIPAliases   map[string]bool
	exhaustedIPs      map[string]bool
	issuedPrefixes    map[string]bool
	exhaustedPrefixes map[string]bool
	prefixCounters    map[string]uint32
	ipCounters        map[string]uint32
	prefixes          map[string]string
	retainIP          map[string]bool
	originalIPs       map[string]bool
	recordedIPs       map[string]bool
	// recorded holds the names a field declares, in one case.
	recorded       map[string]bool
	originalPrefix map[string]bool
	prefixOrder    []netip.Prefix
	// networks holds prefixOrder and prefixWidths its widths, narrowest first,
	// so an address is looked up once for each width, not for each network.
	networks       map[netip.Prefix]bool
	prefixWidths   []int
	prefixIPCounts map[string]uint32
	// replacements is aliases and ips as the table knownSpans reads. It is nil
	// until built, and every later write to either mapping goes through mapAlias
	// or mapIP, which add to it.
	replacements *knownTable
	// knownWork is what knownSpans has done so far. See maxKnownWork.
	knownWork int
	// shapes is what read finds in a text without the known values. It depends
	// on the text alone, and every text is read to collect and to write.
	shapes map[string][]span
	// lastText is the last text read, and keys what readKeys finds in it. The
	// buffers are kept as well, as a long text with many keys needs much memory.
	lastText    *valueText
	otherText   *valueText // the text read before lastText, and its keys
	otherKeys   keys
	keys        keys
	spansBuffer []span
	partsBuffer []part
	// unsettled is set where what is hidden in a text needs too many passes. See maxPasses.
	unsettled bool
}

// readValues makes value the text whose keys and values are read.
func (r *redactor) readValues(value string) *valueText {
	if r.lastText == nil || r.lastText.s != value {
		// A text with a backslash is read as written and decoded, in turns.
		r.lastText, r.otherText, r.keys, r.otherKeys = r.otherText, r.lastText, r.otherKeys, r.keys
		if r.lastText == nil || r.lastText.s != value {
			r.lastText, r.keys = newValueText(value), readKeys(value)
		}
	}
	return r.lastText
}

type replacement struct {
	from, to string
	// fold is set for a name that is the same in any case, a host's or an
	// account's.
	fold bool
	// hidden is the namespace of a name with no alias yet. See redactor.hidden.
	hidden string
}

func (r *redactor) mapAlias(kind, value, alias string) {
	if r.aliases[kind] == nil {
		r.aliases[kind] = map[string]string{}
	}
	names := []string{value}
	if kind == "host" {
		// "nas." is "nas" as well, which a text can go on with.
		names = append(names, strings.TrimSuffix(value, "."))
	}
	for _, name := range names {
		old := r.aliases[kind][name]
		r.aliases[kind][name] = alias
		r.replacements.add(replacement{from: name, to: alias, fold: anyCase(kind)}, old)
	}
	r.aliasKeys[mapKey(kind, value)] = alias
	r.aliasKeys[mapKey(kind, alias)] = alias
}

// anyCase reports whether kind's names are the same in any case.
func anyCase(kind string) bool { return kind == "host" || kind == "user" }

// mapKey is aliasKey for a map that holds every namespace.
func mapKey(kind, value string) string {
	return kind + "\x00" + aliasKey(kind, value)
}

func (r *redactor) mapIP(key, alias string) {
	r.ips[key] = alias
	r.issuedIPAliases[alias] = true
	r.replacements.add(replacement{from: key, to: alias}, "")
}

func (r *redactor) collectSnapshot(s Snapshot) {
	if s.Target != nil {
		r.collectHost(s.Target.Host)
		r.collectIP(s.Target.IP, false)
	}
	r.collectIP(s.Options.PublicDNS, true)
	if s.Options.Source != nil {
		r.collectAlias("interface", s.Options.Source.Interface)
		r.collectIP(s.Options.Source.IPv4, false)
		r.collectIP(s.Options.Source.IPv6, false)
	}
	for _, check := range s.Checks {
		if check.Observed == nil {
			continue
		}
		o := check.Observed
		for _, address := range o.Addresses {
			r.collectIP(address, false)
		}
		r.collectIP(o.SelectedIP, false)
		r.collectIP(o.Resolver, true)
		for _, target := range o.ResolverTargets {
			r.collectResolverTarget(target, check.ID == "dns_public")
		}
		r.collectIP(o.SourceIP, false)
		r.collectAlias("interface", o.Interface)
		r.collectAlias("ssid", o.SSID)
		if o.Portal != nil {
			r.collectURL(o.Portal.RedirectURL)
		}
		for _, attempt := range o.Attempts {
			r.collectIP(attempt.IP, false)
		}
		for _, route := range o.Routes {
			r.collectIP(route.Destination, false)
			r.collectIP(route.Gateway, false)
			r.collectIP(route.Source, false)
			if route.Prefix != "" {
				r.originalPrefix[supportPrefixKey(route.Prefix)] = true
				// A mapped prefix never contains the unmapped addresses
				// address() looks up, so it is left out rather than turned
				// into the IPv4 network it names, which would widen what
				// prefix-aware address pseudonyms follow.
				if parsed, err := netip.ParsePrefix(route.Prefix); err == nil && !parsed.Addr().Is4In6() {
					if prefix := supportPrefix(parsed); prefix.Bits() != 0 {
						r.prefixOrder = append(r.prefixOrder, prefix)
					}
				}
			}
			r.collectAlias("interface", route.Interface)
			for _, competing := range route.Competing {
				r.collectAlias("interface", competing.Interface)
			}
		}
	}
	for _, finding := range s.Diagnosis.Findings {
		r.collectFinding(finding)
	}
	if s.Incident != nil {
		for _, nested := range []*Snapshot{s.Incident.Before, s.Incident.During, s.Incident.Recovered} {
			if nested != nil {
				r.collectSnapshot(*nested)
			}
		}
	}
}

// collectFinding registers the addresses a diagnosis names. A finding can cite
// an address that no observed row recorded, and an original that never reaches
// originalIPs is an original the pseudonym search will happily hand to another
// address: address() then reads the citation as a value it sanitized itself
// and returns it exactly as written. That leaks the original and collapses the
// two addresses the finding was distinguishing.
//
// Which field holds an address is read from the declared kind, the same table
// the output side reads, so a value shaped like an address under a field that
// means something else is not collected as one.
func (r *redactor) collectFinding(f Finding) {
	for _, evidence := range f.CausalEvidence {
		r.collectTypedValue(causalValueKinds[evidence.Observation], evidence.Value)
	}
	if f.Counterfactual == nil {
		return
	}
	for _, alternative := range f.Counterfactual.Alternatives {
		r.collectTypedValue(counterfactualValueKinds[f.Counterfactual.Variable], alternative.Value)
		// Validation already requires every nested item to appear in the
		// finding's own evidence, but the collection of a field belongs with
		// the field: the pass that sanitizes this one has to be the pass that
		// collected it, not a rule somewhere else that happens to cover it.
		for _, evidence := range alternative.Evidence {
			r.collectTypedValue(causalValueKinds[evidence.Observation], evidence.Value)
		}
	}
}

// collectTypedValue registers one declared-kind value that the output side
// will send through address(). Retention is deliberately not offered: a
// diagnosis naming a public resolver is an interpretation, not the recording
// that decides whether that address stays readable.
func (r *redactor) collectTypedValue(semantics valueSemantics, value string) {
	// The cases are typedValue's own, because a value has to be collected into
	// the namespace it will later be rewritten out of: an interface name that
	// only the diagnosis carries is still an original of the interface aliases,
	// and so is a value whose kind this build cannot name.
	switch {
	case value == "":
	case semantics.kind == valueKindAddress:
		r.collectIP(value, false)
	case semantics.kind == valueKindInterface:
		r.collectAlias("interface", value)
	case semantics.retains(value):
	default:
		r.collectAlias("value", value)
	}
}

// aliasedValue is one original waiting for a pseudonym out of kind's namespace.
// shortName, when set, is another spelling of the same identity that takes the
// same pseudonym.
type aliasedValue struct{ kind, value, shortName string }

// collectAlias records an original that the output side will send through
// alias(), and defers the allocation itself to finishCollection. The counter
// alone cannot choose a safe name: "interface-1" and "value-1" are strings a
// real device and a real field can hold, and an alias equal to one of them
// either hands that original back verbatim or collapses it with whichever
// original received the alias.
func (r *redactor) collectAlias(kind, value string) {
	if value == "" {
		return
	}
	r.reserve(kind, value)
	r.recorded[foldName(value)] = true
	r.aliasOrder = append(r.aliasOrder, aliasedValue{kind: kind, value: value})
}

// reserve records value as an original of kind's namespace.
//
// An original spelled like an address is also kept out of the address
// pseudonyms, the only generated values that can spell one. An interface
// named "198.18.0.1" is no address, but an address pseudonym equal to it
// would still publish that name. Only originalIPs changes: the spelling is
// not recorded as an address, so it keeps its own namespace everywhere else.
func (r *redactor) reserve(kind, value string) {
	if r.hiding {
		if key := mapKey(kind, value); r.hidden[key] == "" {
			r.hidden[key] = value
		}
		return
	}
	originals := r.originalAliases[kind]
	if originals == nil {
		originals = map[string]bool{}
		r.originalAliases[kind] = originals
	}
	key := aliasKey(kind, value)
	if !originals[key] {
		originals[key] = true
		r.reservedOrder = append(r.reservedOrder, aliasedValue{kind: kind, value: value})
	}
	r.reserveIP(key)
}

// hide runs collect for names the output does not show where they are found.
func (r *redactor) hide(collect func()) {
	was := r.hiding
	r.hiding = true
	collect()
	r.hiding = was
}

// aliasKey is the identity an original holds in kind's namespace. A hostname
// is read the way DNS reads it and compare.sameEndpointName compares recorded
// targets: without regard to ASCII case or the one trailing dot that spells
// the root. Every other namespace is compared exactly.
func aliasKey(kind, value string) string {
	if kind != "host" {
		return value
	}
	return strings.ToLower(strings.TrimSuffix(value, "."))
}

// reservedAlias checks each original using the identity rule of the namespace
// that holds it. The alias still belongs to its own namespace.
func (r *redactor) reservedAlias(alias string) bool {
	for kind, originals := range r.originalAliases {
		if originals[aliasKey(kind, alias)] {
			return true
		}
	}
	return false
}

func (r *redactor) collectHost(value string) {
	if value == "" {
		return
	}
	if _, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		r.collectIP(strings.Trim(value, "[]"), false)
		return
	}
	r.collectAlias("host", value)
}

func (r *redactor) collectURL(value string) {
	u, err := url.Parse(value)
	if err == nil && u.Hostname() != "" {
		r.collectHost(u.Hostname())
	}
}

// collectIP records an address a field declares as one. recordedIPs holds
// only these, while originalIPs also holds what text patterns find by
// spelling alone.
func (r *redactor) collectIP(value string, retain bool) {
	address, ok := r.reserveIP(value)
	if !ok {
		return
	}
	key := address.String()
	r.recordedIPs[key] = true
	if retain && publicResolverAddress(address) {
		r.retainIP[key] = true
	}
}

// reserveIP records value as an original address without declaring it one.
func (r *redactor) reserveIP(value string) (netip.Addr, bool) {
	address, err := netip.ParseAddr(value)
	if err != nil {
		return address, false
	}
	address = address.Unmap().WithZone("")
	r.originalIPs[address.String()] = true
	return address, true
}

func (r *redactor) snapshot(s Snapshot) Snapshot {
	out := Snapshot{
		Schema: s.Schema, CreatedAt: s.CreatedAt,
		Tool: Tool{Version: r.text(s.Tool.Version), OS: s.Tool.OS, Arch: s.Tool.Arch},
		Options: Options{
			ProbeTimeoutMs: s.Options.ProbeTimeoutMs,
			PublicDNS:      r.address(s.Options.PublicDNS),
			PublicDNSAuto:  s.Options.PublicDNSAuto,
			Check:          append([]string(nil), s.Options.Check...),
			Skip:           append([]string(nil), s.Options.Skip...),
		},
		Checks: make([]Check, len(s.Checks)),
		Diagnosis: Diagnosis{
			Verdict: s.Diagnosis.Verdict, Summary: r.text(s.Diagnosis.Summary),
			Blamed: s.Diagnosis.Blamed, FailedStage: s.Diagnosis.FailedStage,
		},
		OK:        s.OK,
		Redaction: &Redaction{Sanitized: true, Policy: SupportRedactionPolicy},
	}
	if s.Target != nil {
		host := r.host(s.Target.Host)
		out.Target = &Target{
			Raw: r.text(s.Target.Raw), Host: host, IP: r.address(s.Target.IP),
			Port: s.Target.Port, Protocol: s.Target.Protocol, PortExplicit: s.Target.PortExplicit,
		}
	}
	if s.Options.Source != nil {
		out.Options.Source = &Source{
			Interface: r.alias("interface", s.Options.Source.Interface),
			IPv4:      r.address(s.Options.Source.IPv4), IPv6: r.address(s.Options.Source.IPv6),
		}
	}
	for i, check := range s.Checks {
		out.Checks[i] = r.check(check)
	}
	for _, finding := range s.Diagnosis.Findings {
		out.Diagnosis.Findings = append(out.Diagnosis.Findings, r.finding(finding))
	}
	if s.Incident != nil {
		out.Incident = &Incident{
			StartedAt: s.Incident.StartedAt, EndedAt: s.Incident.EndedAt, Passes: s.Incident.Passes,
		}
		for _, state := range []struct {
			from *Snapshot
			into **Snapshot
		}{
			{s.Incident.Before, &out.Incident.Before},
			{s.Incident.During, &out.Incident.During},
			{s.Incident.Recovered, &out.Incident.Recovered},
		} {
			if state.from != nil {
				nested := r.snapshot(*state.from)
				*state.into = &nested
			}
		}
	}
	return out
}

func (r *redactor) check(c Check) Check {
	out := Check{
		ID: c.ID, Name: r.text(c.Name), Deps: append([]string(nil), c.Deps...),
		Status: c.Status, Cause: c.Cause, CauseFamily: c.CauseFamily, Ran: c.Ran, DurationMs: c.DurationMs,
		Detail: r.text(c.Detail), Fix: r.text(c.Fix),
	}
	if c.Derived != nil {
		// Both fields are conclusions the run reached, not measurements: they
		// name no address, prefix, operator, or routability, and say strictly
		// less than the row's own status and detail already do. Copied as
		// stored, because recomputing either one here would need the original
		// addresses this pass exists to remove.
		out.Derived = &Derived{
			StatusDowngraded: c.Derived.StatusDowngraded,
			AnswerComparison: c.Derived.AnswerComparison,
		}
	}
	if c.Observed == nil {
		return out
	}
	o := c.Observed
	// ConnectCleartext is copied deliberately. It is a boolean observation about
	// the proxy transport the configuration selected, so it carries no hostname,
	// address, credential, identifier, or user-supplied string of its own, and
	// nothing here could recompute it once the proxy row's text is rewritten.
	observed := &Observed{
		DNSNotFound: o.DNSNotFound, DNSNameScope: o.DNSNameScope, Resolver: r.address(o.Resolver),
		SourceIP: r.address(o.SourceIP), Interface: r.alias("interface", o.Interface),
		SSID: r.alias("ssid", o.SSID), Timeout: o.Timeout,
		InterfaceAmbiguous: o.InterfaceAmbiguous, ClockOffsetMs: o.ClockOffsetMs,
		ConnectCleartext: o.ConnectCleartext,
	}
	for _, target := range o.ResolverTargets {
		observed.ResolverTargets = append(observed.ResolverTargets, r.resolverTarget(target))
	}
	for _, address := range o.Addresses {
		observed.Addresses = append(observed.Addresses, r.address(address))
	}
	observed.SelectedIP = r.address(o.SelectedIP)
	if o.Families != nil {
		observed.Families = &Families{IPv4: o.Families.IPv4, IPv6: o.Families.IPv6}
	}
	if o.Portal != nil {
		observed.Portal = &Portal{RedirectURL: r.sanitizeURL(o.Portal.RedirectURL)}
	}
	for _, attempt := range o.Attempts {
		observed.Attempts = append(observed.Attempts, Attempt{
			IP: r.address(attempt.IP), DurationMs: attempt.DurationMs,
			Error: r.text(attempt.Error), Cause: attempt.Cause, Aborted: attempt.Aborted,
		})
	}
	for _, route := range o.Routes {
		item := Route{
			Destination: r.address(route.Destination), Family: route.Family,
			Interface: r.alias("interface", route.Interface), Gateway: r.address(route.Gateway),
			Source: r.address(route.Source), Prefix: r.prefix(route.Prefix), Metric: route.Metric,
			Table: r.routeTable(route.Table), TableKnown: route.TableKnown,
			InterfaceMTU: route.InterfaceMTU,
			Tunnel:       route.Tunnel, TunnelKind: route.TunnelKind,
			Unreachable: route.Unreachable, Reason: route.Reason,
		}
		for _, competing := range route.Competing {
			item.Competing = append(item.Competing, CompetingRoute{
				Interface: r.alias("interface", competing.Interface), Metric: competing.Metric,
			})
		}
		observed.Routes = append(observed.Routes, item)
	}
	out.Observed = observed
	return out
}

func (r *redactor) finding(f Finding) Finding {
	out := Finding{
		ID: f.ID, Verdict: f.Verdict, Summary: r.text(f.Summary), Focus: f.Focus,
		Confidence: f.Confidence, Evidence: append([]string(nil), f.Evidence...),
	}
	for _, evidence := range f.CausalEvidence {
		out.CausalEvidence = append(out.CausalEvidence, r.causalEvidence(evidence))
	}
	if f.Counterfactual != nil {
		out.Counterfactual = &Counterfactual{Variable: f.Counterfactual.Variable}
		for _, alternative := range f.Counterfactual.Alternatives {
			item := CounterfactualAlternative{
				Value:   r.typedValue(counterfactualValueKinds[f.Counterfactual.Variable], alternative.Value),
				Outcome: alternative.Outcome,
			}
			for _, evidence := range alternative.Evidence {
				item.Evidence = append(item.Evidence, r.causalEvidence(evidence))
			}
			out.Counterfactual.Alternatives = append(out.Counterfactual.Alternatives, item)
		}
	}
	return out
}

func (r *redactor) causalEvidence(e CausalEvidence) CausalEvidence {
	return CausalEvidence{
		Kind: e.Kind, Check: e.Check, Observation: e.Observation,
		Value: r.typedValue(causalValueKinds[e.Observation], e.Value), Candidate: e.Candidate, Reason: e.Reason,
	}
}

// typedValue rewrites one value whose meaning the artifact declares beside it,
// and never reads that meaning off the value's own spelling. An interface can
// be named "192.0.2.1", and sending that name through the address namespace
// hands the evidence a value the route it cites no longer carries, which is an
// artifact netdoc then refuses to encode.
//
// The pseudonym has to come out of the same namespace as the field the value
// references, because the whole worth of an evidence item is that a reader can
// check it against the row beside it. An address therefore goes through the
// address pseudonyms, an interface through the interface aliases, and both
// land on whatever the recorded field landed on.
//
// A value whose kind this build cannot name is aliased rather than kept. That
// is the fail-safe direction: a later netdoc may name a value this one has
// never heard of, and the one thing known about such a string is that nothing
// here can prove it carries no identity.
func (r *redactor) typedValue(semantics valueSemantics, value string) string {
	switch {
	case value == "":
		return ""
	case semantics.kind == valueKindAddress:
		return r.address(value)
	case semantics.kind == valueKindInterface:
		return r.alias("interface", value)
	case semantics.retains(value):
		return value
	}
	return r.alias("value", value)
}

func (r *redactor) host(value string) string {
	if value == "" {
		return ""
	}
	if _, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		return r.address(strings.Trim(value, "[]"))
	}
	// alias() already tells a collected original from an alias it generated,
	// and a spelling like "host-2.invalid" cannot: users type those too.
	return r.alias("host", value)
}

func (r *redactor) alias(kind, value string) string {
	if value == "" {
		return ""
	}
	if r.collecting {
		r.reserve(kind, value)
		return value
	}
	if alias := r.aliases[kind][value]; alias != "" {
		return alias
	}
	key := aliasKey(kind, value)
	if r.hidden[mapKey(kind, value)] != "" {
		// Not reserved, it can be spelled like an alias already given out.
		delete(r.hidden, mapKey(kind, value))
		return r.newAlias(kind, value)
	}
	if alias, ok := r.aliasKeys[mapKey(kind, value)]; ok {
		if aliasKey(kind, alias) == key {
			return value
		}
		// Another spelling of a mapped identity takes its alias, and is kept
		// under its own spelling too so knownSpans finds it in text.
		r.mapAlias(kind, value, alias)
		return alias
	}
	return r.newAlias(kind, value)
}

// newAlias gives value the next alias of kind's namespace.
func (r *redactor) newAlias(kind, value string) string {
	key := aliasKey(kind, value)
	// Skipping the names originals hold is what keeps aliases disjoint from
	// them, and that disjointness is what makes the already-an-alias check
	// above safe. Every original is reserved before the first allocation, so
	// skipping value itself only guards a value the collection pass missed.
	// The search is bounded: each skip consumes one of the finitely many
	// originals collected across namespaces, or value.
	alias := ""
	for {
		r.aliasCounters[kind]++
		suffix := strconv.Itoa(r.aliasCounters[kind])
		if kind == "host" {
			suffix += ".invalid"
		}
		alias = kind + "-" + suffix
		if candidate := aliasKey(kind, alias); candidate != key && !r.reservedAlias(alias) {
			break
		}
	}
	r.mapAlias(kind, value, alias)
	return alias
}

func (r *redactor) routeTable(value string) string {
	if value == "" || value == "main" || value == "default" || value == "local" {
		return value
	}
	if _, err := strconv.ParseUint(value, 10, 32); err == nil {
		return value
	}
	return r.alias("route-table", value)
}

func (r *redactor) address(value string) string {
	if value == "" {
		return ""
	}
	if r.collecting {
		// Structured fields were collected with their retain flag already;
		// this reaches the addresses only the text patterns find, and one
		// found in a sentence is no configured resolver, so it is not retained.
		// Nor is it recorded: an interface named "192.0.2.1" is found here by
		// its spelling, and that makes it no address. See knownAlias.
		if !r.hiding {
			r.reserveIP(value)
		}
		return value
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		// Every caller here holds a field the schema declares as an address.
		// A value that will not parse as one is not diagnostic information, so
		// it is dropped rather than handed to the text pass: the text pass
		// keeps what it does not recognize, which is right for a sentence and
		// wrong for a field that should have held an address.
		return redactedAddress
	}
	address = address.Unmap().WithZone("")
	key := address.String()
	if r.issuedIPAliases[key] {
		return key
	}
	if r.retainIP[key] && publicResolverAddress(address) {
		return key
	}
	if alias := r.ips[key]; alias != "" {
		return alias
	}
	// Both searches below are bounded. A candidate is rejected when it collides
	// with an address the snapshot already holds or with an alias handed out
	// earlier, and a narrow prefix cannot always resolve that by counting: a
	// /32 host route is ordinary on a VPN and offers exactly one host address,
	// so an unbounded search there spins forever. Falling through to the
	// family-wide pseudonym loses a prefix relationship. If that search also
	// exhausts, support-v1 erases the address rather than publishing a collision.
	if alias := r.addressWithin(address); alias != "" {
		r.mapIP(key, alias)
		return alias
	}
	kind := addressKind(address)
	namespace := pseudonymAddress(address, 0).String()
	if !r.exhaustedIPs[namespace] {
		for range maxAliasAttempts {
			r.ipCounters[kind]++
			alias := pseudonymAddress(address, r.ipCounters[kind]).String()
			if !r.originalIPs[alias] && !r.issuedIPAliases[alias] {
				r.mapIP(key, alias)
				return alias
			}
		}
		r.exhaustedIPs[namespace] = true
	}
	// The schema permits erasure in observations. Literal targets and bound
	// sources reject it at publication instead of inventing endpoint evidence.
	r.mapIP(key, redactedAddress)
	return redactedAddress
}

// addressWithin returns a free pseudonym for address inside the pseudonym of
// the narrowest recorded network that holds it, or "" when there is none.
func (r *redactor) addressWithin(address netip.Addr) string {
	network := ""
	for _, bits := range r.prefixWidths {
		if prefix := netip.PrefixFrom(address, bits).Masked(); r.networks[prefix] {
			network = prefix.String()
			break
		}
	}
	if network == "" || r.exhaustedIPs[network] {
		return ""
	}
	mappedPrefix, err := netip.ParsePrefix(r.prefix(network))
	// Pseudonym prefixes stay within one address class, but a broad original
	// prefix can span several. Individual class takes priority over containment
	// when the prefix's namespace is incompatible.
	if err != nil || addressKind(mappedPrefix.Addr()) != addressKind(address) {
		return ""
	}
	hosts := mappedPrefix.Addr().BitLen() - mappedPrefix.Bits()
	for range aliasAttempts(hosts) {
		r.prefixIPCounts[network]++
		alias := pseudonymWithin(mappedPrefix, r.prefixIPCounts[network]).String()
		if !r.originalIPs[alias] && !r.issuedIPAliases[alias] {
			return alias
		}
	}
	// A network with none left is not searched again for each address in it.
	if hosts < 32 && r.prefixIPCounts[network] >= 1<<hosts {
		r.exhaustedIPs[network] = true
	}
	return ""
}

func (r *redactor) collectResolverTarget(target string, retain bool) {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = target
	}
	r.collectIP(host, retain)
}

func (r *redactor) resolverTarget(target string) string {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return r.address(target)
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return redactedAddress
	}
	return net.JoinHostPort(r.address(host), port)
}

// redactedAddress and redactedURL replace a value that should have been an
// address or a URL and was not. They are deliberately not valid values of
// either kind, so nothing downstream reads one as a real endpoint.
const (
	redactedAddress = "<address-redacted>"
	redactedURL     = "<url-redacted>"
)

// maxAliasAttempts caps each pseudonym search, including generators whose
// namespace is larger. Exhaustion erases evidence; it never commits a collision.
const maxAliasAttempts = 1 << 16

// aliasAttempts is how many distinct hosts a mapped prefix can name, capped at
// the point where the generator repeats anyway.
func aliasAttempts(hostBits int) int {
	if hostBits < 0 {
		return 0
	}
	if hostBits >= 16 {
		return maxAliasAttempts
	}
	return 1 << hostBits
}

func pseudonymWithin(prefix netip.Prefix, n uint32) netip.Addr {
	if prefix.Addr().Is4() {
		raw := prefix.Addr().As4()
		value := binary.BigEndian.Uint32(raw[:])
		hostBits := 32 - prefix.Bits()
		if hostBits > 0 {
			mask := uint32(1)<<hostBits - 1
			value |= n & mask
		}
		binary.BigEndian.PutUint32(raw[:], value)
		return netip.AddrFrom4(raw)
	}
	raw := prefix.Addr().As16()
	hostBits := 128 - prefix.Bits()
	for bit, value := 0, n; bit < hostBits && value > 0; bit, value = bit+1, value>>1 {
		if value&1 != 0 {
			position := 127 - bit
			raw[position/8] |= 1 << (7 - position%8)
		}
	}
	return netip.AddrFrom16(raw)
}

func sensitiveAddress(address netip.Addr) bool {
	return address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() ||
		sharedIPv4Prefix.Contains(address) || siteLocalIPv6Prefix.Contains(address)
}

func publicResolverAddress(address netip.Addr) bool {
	return address.IsGlobalUnicast() && !sensitiveAddress(address)
}

func addressKind(address netip.Addr) string {
	switch {
	case address.IsLoopback():
		return "loopback"
	case address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast():
		return "link-local"
	case address.IsPrivate() || sharedIPv4Prefix.Contains(address) || siteLocalIPv6Prefix.Contains(address):
		return "private"
	case address.IsMulticast():
		return "multicast"
	default:
		return "public-local"
	}
}

func pseudonymAddress(address netip.Addr, n uint32) netip.Addr {
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], n)
	if address.Is4() {
		switch addressKind(address) {
		case "loopback":
			return netip.AddrFrom4([4]byte{127, counter[1], counter[2], counter[3]})
		case "link-local":
			return netip.AddrFrom4([4]byte{169, 254, counter[2], counter[3]})
		case "multicast":
			return netip.AddrFrom4([4]byte{233, 252, counter[2], counter[3]})
		case "public-local":
			return netip.AddrFrom4([4]byte{198, 18, counter[2], counter[3]})
		default:
			return netip.AddrFrom4([4]byte{10, counter[1], counter[2], counter[3]})
		}
	}
	var bytes [16]byte
	switch addressKind(address) {
	case "loopback":
		bytes[15] = counter[3]
	case "link-local":
		bytes[0], bytes[1] = 0xfe, 0x80
	case "multicast":
		bytes[0], bytes[1] = 0xff, 0x3e
	case "public-local":
		bytes[0], bytes[1], bytes[2], bytes[3] = 0x20, 0x01, 0x0d, 0xb8
	default:
		bytes[0] = 0xfd
	}
	copy(bytes[12:], counter[:])
	return netip.AddrFrom16(bytes)
}

func (r *redactor) prefix(value string) string {
	if value == "" {
		return value
	}
	parsed, err := netip.ParsePrefix(value)
	if err != nil {
		return r.alias("prefix", value)
	}
	prefix := supportPrefix(parsed)
	// Every spelling of a default route is written as the default route.
	// A mapped prefix broader than /96 is not one: it names no IPv4 width.
	if prefix.Bits() == 0 && !prefix.Addr().Is4In6() {
		return prefix.String()
	}
	key := prefix.String()
	if alias, ok := r.prefixes[key]; ok {
		return alias
	}
	if r.collecting {
		return value
	}
	namespace := pseudonymPrefix(prefix, 0).String()
	if !r.exhaustedPrefixes[namespace] {
		// What an earlier network was refused stays refused, so counting goes on
		// where it stopped. From 1 again, each network would cost all before it.
		for n := r.prefixCounters[namespace] + 1; n <= maxAliasAttempts; n++ {
			r.prefixCounters[namespace] = n
			candidate := pseudonymPrefix(prefix, n)
			alias := candidate.String()
			// Only the spelled address must differ, not every contained host.
			if !r.originalPrefix[alias] && !r.originalIPs[candidate.Addr().Unmap().String()] && !r.issuedPrefixes[alias] {
				r.prefixes[key] = alias
				r.issuedPrefixes[alias] = true
				return alias
			}
		}
		r.exhaustedPrefixes[namespace] = true
	}
	// Route prefixes are optional. An exhausted namespace loses this evidence,
	// and addresses fall back to their family-wide class-preserving namespace.
	r.prefixes[key] = ""
	return ""
}

// supportPrefix is the network a recorded route prefix names, which is the
// identity its support pseudonym is kept under. Host bits name no second
// network, and a mapped prefix at /96 or narrower is the IPv4 network inside
// the wrapper, as validation and pseudonymPrefix both read it. A mapped prefix
// broader than /96 has no IPv4 width to name, so it is kept as recorded.
//
// This is not compare.prefixKey: a comparison reports what two artifacts
// recorded, so it keeps the distinctions this identity erases.
func supportPrefix(prefix netip.Prefix) netip.Prefix {
	if !prefix.Addr().Is4In6() {
		return prefix.Masked()
	}
	if prefix.Bits() < 96 {
		return prefix
	}
	return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked()
}

// supportPrefixKey is supportPrefix for a recorded value, which is kept as it
// is when it is not a prefix at all.
func supportPrefixKey(value string) string {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return value
	}
	return supportPrefix(prefix).String()
}

func pseudonymPrefix(prefix netip.Prefix, n uint32) netip.Prefix {
	address := prefix.Addr()
	bits := prefix.Bits()
	// Unmapping removes the 96-bit IPv6 wrapper from the prefix too.
	// Validation reads any mapped prefix as IPv4, so one broader than /96
	// becomes IPv4 as well; it has no IPv4 width, and the IPv4 minimum below
	// takes over.
	if address.Is4In6() {
		address, bits = address.Unmap(), max(bits-96, 0)
	}
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], n)
	if address.Is4() {
		if bits < 16 {
			bits = 16
		}
		var raw [4]byte
		switch addressKind(address) {
		case "loopback":
			raw[0] = 127
		case "link-local":
			raw[0] = 169
		case "multicast":
			raw[0] = 233
		case "public-local":
			raw[0], raw[1] = 198, 18+counter[2]
			if bits < 24 {
				bits = 24
			}
			raw[2] = counter[3]
			return netip.PrefixFrom(netip.AddrFrom4(raw), bits).Masked()
		default:
			raw[0] = 10
		}
		if bits < 24 {
			raw[1] = counter[3]
		} else {
			raw[1], raw[2] = counter[2], counter[3]
		}
		return netip.PrefixFrom(netip.AddrFrom4(raw), bits).Masked()
	}
	if bits < 48 {
		bits = 48
	}
	raw := pseudonymAddress(address, n).As16()
	if bits < 64 {
		raw[4], raw[5] = counter[2], counter[3]
	} else {
		raw[6], raw[7] = counter[2], counter[3]
	}
	return netip.PrefixFrom(netip.AddrFrom16(raw), bits).Masked()
}

var hostStartRE = regexp.MustCompile(`^[\p{L}\p{N}_.-]+`)

func (r *redactor) sanitizeURL(value string) string {
	if value == "" {
		return ""
	}
	// "https://nas's certificate" is about the host "nas", which can stand alone
	// as well.
	if end := strings.IndexAny(value, `"'<>`); r.collecting && end > 0 {
		r.hide(func() { r.sanitizeURL(value[:end]) })
	}
	// So can the host of a URL that cannot be read, as in "https://{user}@nas/"
	// and "https://nas:port/".
	refused := func() string {
		if scheme, rest, _ := strings.Cut(value, "://"); r.collecting && urlSchemes[strings.ToLower(scheme)] {
			r.hide(func() { r.host(hostStartRE.FindString(rest[strings.LastIndexByte(rest, '@')+1:])) })
		}
		return redactedURL
	}
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" || !urlSchemes[u.Scheme] {
		return refused()
	}
	// In "https://alice:12/34@h", a "/" in the password ends the authority
	// early, and what reads as a port is the start of the password.
	// One cut off before its "@" can read as a port no host has.
	if _, rest, _ := strings.Cut(value, "://"); u.User == nil && u.Port() != "" && strings.Contains(rest, "@") {
		return refused()
	}
	if port, err := strconv.Atoi(u.Port()); u.Port() != "" && (err != nil || port > 65535) {
		return refused()
	}
	host := r.host(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	u.Host, u.User, u.RawQuery, u.Fragment, u.ForceQuery = host, nil, "", "", false
	if u.Path != "" && u.Path != "/" {
		u.Path, u.RawPath = "/path", ""
	}
	return u.String()
}

// text returns value with everything support output does not keep replaced.
// All of it is found in value as it was written, and only then is any of it
// replaced, once, so nothing is read from a replacement and no replacement
// hides what is written around it.
func (r *redactor) text(value string) string {
	if value == "" {
		return ""
	}
	r.unsettled = false
	spans := r.recognized(value)
	if (r.unsettled || r.knownWork > maxKnownWork) && !r.collecting {
		return "<redacted>"
	}
	var names []span
	if r.collecting {
		names = withoutSecrets(names, spans)
	}
	// A secret that is hidden with what is around it stays, as write can leave that out.
	shown := slices.DeleteFunc(spans, func(s span) bool { return s.nameOnly && s.kind != spanSecret })
	shown = append(shown, remoteSpans(value, shown)...)
	if !r.collecting {
		return r.write(value, shown)
	}
	// What is written here is what the output shows. Nothing is kept of it.
	r.write(value, shown)
	// A name inside a secret is one wherever else it stands, and hidden here.
	r.hide(func() {
		r.write(value, slices.Clone(names))
		// So is a name read inside a longer one, as "nas" is in "4@nas..x" and "alice"
		// in "host=alice@nas". The account in a URL is dropped with its "@", and
		// can be a word like "proxy". write has put the spans in order. No real name
		// is as long as maxName, and in "host=host=host=..." each one holds all the
		// rest, which is too much to keep.
		urlEnd := 0
		for _, s := range names {
			switch {
			case s.kind != spanURL && s.end-s.start > maxName:
			case s.kind == spanURL:
				urlEnd = max(urlEnd, s.end)
				// The host is at its start, also in "host=https://nas:22: refused".
				s.text = s.text[:min(len(s.text), maxName)]
				r.replacement(s)
			case s.kind == spanHost, s.kind == spanIdentity && s.start >= urlEnd:
				r.replacement(s)
			}
		}
	})
	return value
}

// beginsKnownText reports whether a text knownTextRE knows can begin with c. To
// look for one takes long where there are many keys.
func beginsKnownText(c byte) bool {
	return c == '<' || c >= utf8.RuneSelf || identifierByte(c)
}

// withoutSecrets adds the spans that are no secret to names.
func withoutSecrets(names, spans []span) []span {
	for _, s := range spans {
		if s.kind != spanSecret {
			names = append(names, s)
		}
	}
	return names
}

// recognized returns what in value is a secret or a name, by its own shape or
// by the words around it. Text quoted the way Go quotes it, as an error's %q
// of a line it read is, spells a newline \n and a quote \", where a key,
// scheme word or name next to them is not found. So it is also read as the text
// it shows, and what that reading finds is replaced where it is written.
func (r *redactor) recognized(value string) []span {
	spans := r.read(value)
	// Quoted text can hold quoted text. What is written at a place in the
	// last reading is at written[place] in value.
	var written []int
	for depth := range maxQuoting + 1 {
		plain, at, ok := plainText(value, depth > 0)
		if !ok && depth > 0 {
			break
		} else if !ok {
			continue
		}
		for i, n := range at {
			if written != nil {
				at[i] = written[n]
			}
		}
		spans = slices.Clone(spans)
		for _, s := range r.read(plain) {
			s.from, s.start, s.end = at[s.from], at[s.start], at[s.end]
			if s.word > 0 {
				s.word = at[s.word]
			}
			spans = append(spans, s)
		}
		value, written = plain, at
	}
	return spans
}

// read returns what recognized does, for one reading of a text. It stays until the
// next one.
func (r *redactor) read(value string) []span {
	t := r.readValues(value)
	shapes, ok := r.shapes[value]
	if !ok {
		names := slices.Concat(identitySpans(value),
			wordSpans(spanURL, value, urlReads(value)), wordSpans(spanCertificate, value, certificateReads(value)),
			wordSpans(spanPath, value, pathReads(value)), addressSpans(value, r.keys), hostSpans(value, r.keys))
		shapes = append(secretSpans(t, names, r.keys), names...)
		r.shapes[value] = shapes
	}
	known := r.knownSpans(value)
	spans := r.spansBuffer[:0]
	if size := len(known) + len(shapes); cap(spans) < size {
		spans = make([]span, 0, size+len(r.keys.ends)+1) // Something can be hidden behind each key.
	}
	spans = append(append(spans, known...), shapes...)
	readHeadersOn(value, spans)
	// What Go or a system quoted goes as one, and a name in it tells nothing.
	var whole coverage
	for _, s := range remoteSpans(value, spans) {
		whole = append(whole, [2]int{s.start, s.end})
	}
	whole.index()
	return r.afterHidden(value, spans, whole)
}

// maxPasses is how often afterHidden goes over a text. An ordinary one needs one
// or two, and only a chain of hidden parts made to depend on each other needs
// one for each. Its time would grow with the square of its length, so none of a
// text that needs more is shown.
const maxPasses = 100

// part is a stretch of a text that is hidden as one. See afterHidden.
type part struct {
	start, end int
	url        bool   // whether a URL is in it
	settled    int    // where what is decided behind it ends
	shown      bool   // whether that stays
	named      bool   // whether it can be spelled as a key, which an address cannot
	own        bool   // whether it is more than a name known from elsewhere
	joined     int    // from where what is written onto the part is read as a key's value is, or 0 if it is not
	words      [2]int // where the first and last word begin that are written onto a key block after its start, or 0
	letter     bool   // whether a letter comes before looked, up to where the part has been read
	looked     int
}

// onward finds where a value ends that runs on into the texts after it. Many can
// run on through the same text, so where one ends is kept for each place it got to.
type onward struct {
	t     *valueText
	ends  map[[2]int]int
	clean map[int]int // from where no quote opens a part that goes on after an end
	path  [][2]int
}

// end returns where a value ends that ends at from and runs into a text that
// ends at to, as write reads it on.
func (r *onward) end(from, to int, words [2]int) int {
	t := r.t
	t.index()
	end := to
	for _, word := range words {
		if word > 0 {
			from, end = min(from, word), max(end, word+t.valueEnd(word))
		}
	}
	r.path = r.path[:0]
	for {
		quotes := min(end, max(t.last[0], t.last[1]))
		lo, ok := r.clean[end]
		if !ok {
			lo = quotes
		}
		quote := from
		for quote < lo && (t.runs[quote] <= end || !t.opensQuote(quote)) {
			quote++
		}
		if quote < lo {
			from, end = quote+1, t.runs[quote]
		} else {
			r.clean[end], from = min(from, lo), max(from, quotes)
			n := t.valueEnd(end)
			if n == 0 {
				break
			}
			end += n
		}
		at := [2]int{from, end}
		if known, ok := r.ends[at]; ok {
			end = known
			break
		}
		r.path = append(r.path, at)
	}
	for _, at := range r.path {
		r.ends[at] = end
	}
	return end
}

// afterHidden treats what follows a hidden part by what is visible alone. A
// name, a URL or a secret can be spelled as a key, and what follows it would go
// or stay by that spelling, which would tell of it. So behind any of them and a
// ":" or "=" all goes that a key's value takes in, but for a port, what is
// replaced itself, and the known beginning of an error. A key inside a hidden
// part counts only where its value goes on after all that.
func (r *redactor) afterHidden(value string, hidden []span, whole coverage) []span {
	if len(hidden) == 0 {
		return nil
	}
	for _, w := range malformedStatusRE.FindAllStringIndex(value, -1) {
		hidden = append(hidden, span{kind: statusWord, from: w[0], start: w[0], end: w[1]})
	}
	replaced := map[int]int{} // where the longest text ends that starts at a place and is replaced itself
	words := map[int]int{}    // where the word begins that is written onto a key block, by where the block does
	for _, s := range hidden {
		// A name known only from inside a hidden text could tell of that text.
		if s.from == s.start && s.known.hidden == "" {
			replaced[s.start] = max(replaced[s.start], s.end)
			words[s.start] = cmp.Or(words[s.start], s.word)
		}
	}
	named := func(s span) bool {
		if s.kind == spanSecret || s.kind == spanIdentity || s.kind == statusWord {
			return true
		}
		text := value[s.start:s.end]
		if s.kind == spanKnown {
			text = s.known.to
		}
		address, err := netip.ParseAddr(text)
		return err != nil || address.Zone() != ""
	}
	own := func(s span) bool { return s.kind != spanKnown }
	parts := r.partsBuffer
	inside := func(s span) int {
		i, _ := slices.BinarySearchFunc(parts, s.from+1, func(p part, at int) int { return cmp.Compare(p.start, at) })
		if i--; i < 0 || s.from == s.start || s.start > parts[i].end {
			return -1
		}
		return i
	}
	t := r.readValues(value)
	readOn := (&onward{t: t, ends: map[[2]int]int{}, clean: map[int]int{}}).end
	// What a name covers that a field recorded or the text declares, as in "ssid=x",
	// and what a key's own value does. It can be spelled as a key, and tells nothing.
	// A name the text only looks to have, as in "db.password:7391", can be a key.
	names := make(coverage, 0, len(hidden))
	for _, s := range hidden {
		if s.kind == spanIdentity || s.kind == spanSecret && s.from < s.start || s.kind == spanKnown && r.recorded[foldName(s.known.from)] {
			names = append(names, [2]int{s.start, s.end})
		}
	}
	names.index()
	behind := map[int]int{} // where what is hidden behind a part ends, by where the part does
	stays := map[int]bool{} // where a key inside a hidden part begins that counts
	for _, s := range hidden {
		// The lines around a key block are the same in each, and tell nothing.
		if strings.Contains(value[s.from:s.start], "PRIVATE KEY----") {
			stays[s.from] = true
		}
	}
	// What is hidden behind a part, or for a key that counts, is one itself.
	for passes, more := 0, true; more; passes++ {
		if passes == maxPasses {
			r.unsettled = true
			break
		}
		more = false
		slices.SortStableFunc(hidden, func(a, b span) int { return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(b.end, a.end)) })
		parts = slices.Grow(parts[:0], len(hidden))
		for _, s := range hidden {
			last := len(parts) - 1
			switch {
			case last >= 0 && s.from < s.start && s.from >= parts[last].start && s.start <= parts[last].end && !stays[s.from]:
			case last >= 0 && (s.start < parts[last].end || s.end <= parts[last].end):
				p := &parts[last]
				// Where no letter comes before s, no key does.
				p.letter, p.looked = p.letter || strings.ContainsFunc(value[p.looked:s.start], unicode.IsLetter), s.start
				if p.letter {
					if s.end > p.end {
						p.joined = cmp.Or(p.joined, p.end)
					}
					p.words = [2]int{cmp.Or(p.words[0], s.word), cmp.Or(s.word, p.words[1])}
				}
				p.end, p.named, p.own, p.url = max(p.end, s.end), p.named || named(s), p.own || own(s), p.url || s.kind == spanURL
			default:
				p := part{start: s.start, end: s.end, looked: s.start, named: named(s), own: own(s), url: s.kind == spanURL}
				if last >= 0 && s.start == parts[last].end && s.kind == spanSecret {
					p.joined = s.end
				}
				parts = append(parts, p)
			}
		}
		read, settled := 0, 0 // where the last value begins and what is decided there ends
		var counts coverage   // the values found to count or to go in this pass
		for i := range parts {
			p := &parts[i]
			p.settled = max(p.end, behind[p.end])
			if p.end < read {
				p.settled = max(p.settled, settled) // With the part before it.
				continue
			}
			if !p.named || p.settled > p.end || p.start > 0 && value[p.start-1] == '<' && strings.HasPrefix(value[p.end:], ">") {
				continue // An address, decided before, or "<name>".
			}
			if !p.own && whole.holds(p.start) {
				continue // The output would tell that the name is known.
			}
			// What is hidden behind can end in a separator itself, as in "a: b: c".
			for end := p.end; ; end = p.settled {
				// The separator can be the last of what is hidden, as in "token= a: x".
				from := end
				if last := value[from-1]; last == ':' || last == '=' {
					from--
				}
				loc := afterNameRE.FindStringIndex(value[from:])
				if loc == nil || from < end && from+loc[1] <= end {
					// A key in either of two joined texts would take in what is written onto them.
					if p.joined > 0 && end == p.end {
						if goes := readOn(p.joined, end, p.words); !nothingLeftRE.MatchString(value[end:goes]) {
							p.settled = goes
							behind[end], more = goes, true
							counts = append(counts, [2]int{end + 1, goes})
							hidden = append(hidden, span{kind: spanSecret, from: end, start: end, end: goes, marker: "<redacted>", behind: true})
						}
					}
					break
				}
				read = from + loc[1]
				n := t.valueEnd(read)
				if n == 0 {
					break
				}
				inner := read + len(quoteRE.FindString(value[read:]))
				next, goes := max(replaced[read], replaced[inner]), read+n
				if next > goes {
					goes = readOn(goes, next, [2]int{words[read], words[inner]})
				}
				address := next > 0 && nothingLeftRE.MatchString(value[min(next, goes):goes]) || portRE.MatchString(value[from:]) && nothingLeftRE.MatchString(strings.TrimSuffix(value[from:read+n], ":"))
				if word, key := r.keys.ends[end]; key && (word || !p.url) && !names.holds(end-1) {
					address = false
				}
				// An error's words can also be how a value begins, as in "refused:x".
				var known []int
				if beginsKnownText(value[read]) {
					known = knownTextRE.FindStringIndex(value[read:])
				}
				if address || known != nil && (known[1] >= n || strings.Trim(value[read+known[1]:read+n], closers) == "") {
					p.settled, p.shown = max(read+n, next), end == p.end
					settled = p.settled
					break
				}
				p.settled = read + n
				settled = p.settled
				behind[end], more = p.settled, true
				counts = append(counts, [2]int{end + 1, p.settled})
				hidden = append(hidden, span{kind: spanSecret, from: end, start: end, end: p.settled, lead: "=", marker: "<redacted>", behind: true})
			}
		}
		for i := len(parts) - 2; i >= 0; i-- {
			if parts[i+1].start <= parts[i].settled {
				parts[i].settled = max(parts[i].settled, parts[i+1].settled)
			}
		}
		for _, s := range hidden {
			i := inside(s)
			if i < 0 || stays[s.from] {
				continue
			}
			// A value that begins inside the part and goes on after it, as in
			// "password:p@h:7391", is no port or path of what the part names.
			if end := parts[i].end; s.kind == spanSecret && s.start < end && s.end > end && strings.Trim(value[end:s.end], closers) != "" && !names.holds(s.from) && (s.lead != "=" || keyNameRE.MatchString(value[s.from:s.start]) || !credentialKeyRE.MatchString(value[s.from:s.start]+":")) {
				stays[s.from], more = true, true
				counts = append(counts, [2]int{s.start, s.end})
				continue
			}
			if s.end <= parts[i].settled {
				continue
			}
			rest := value[max(s.start, parts[i].settled):s.end]
			// A quote that closes one the part holds goes with it.
			if !nothingLeftRE.MatchString(rest) || strings.ContainsAny(rest[:1], `'"`) && strings.Contains(value[parts[i].start:parts[i].end], rest[:1]) {
				stays[s.from], more = true, true
				counts = append(counts, [2]int{s.start, s.end})
			}
		}
		// What was hidden behind a part inside such a value ends as the value does.
		// Had it been decided for itself, the text would tell that the part is known.
		counts.index()
		gone := map[int]bool{} // where such a one ended, and what was hidden behind it begins
		hidden = slices.DeleteFunc(hidden, func(s span) bool {
			inside := s.behind && (counts.holds(s.start) || gone[s.start])
			if inside {
				delete(behind, s.start)
				gone[s.end] = true
			}
			return inside
		})
	}
	kept := hidden[:0]
	for _, s := range hidden {
		i := inside(s)
		s.nameOnly = i >= 0 && !stays[s.from]
		// What ends in the part hides nothing behind it, but can be a name.
		if s.kind != statusWord && (!s.nameOnly || !parts[i].shown || s.end <= parts[i].end) {
			kept = append(kept, s)
		}
	}
	r.spansBuffer, r.partsBuffer = hidden, parts
	return kept
}

// coverage holds the places some spans cover, once index has put them in order.
type coverage [][2]int

func (c coverage) index() {
	slices.SortFunc(c, func(a, b [2]int) int { return cmp.Compare(a[0], b[0]) })
	for i := 1; i < len(c); i++ {
		c[i][1] = max(c[i][1], c[i-1][1])
	}
}

func (c coverage) holds(at int) bool {
	i, _ := slices.BinarySearchFunc(c, at+1, func(n [2]int, at int) int { return cmp.Compare(n[0], at) })
	return i > 0 && c[i-1][1] > at
}

// keys are the credential keys in a text, by the pattern that reads them. Its ends
// are where their names do, each with whether it is a word and no chance letters.
type keys struct {
	headers [][]int
	words   [5][][]int
	tokens  [][]int
	ends    map[int]bool
}

var keyWordREs = [...]*regexp.Regexp{credentialKeyRE, shortKeyRE, codeKeyRE, joinedKeyRE, flagRE}

func readKeys(value string) keys {
	k := keys{headers: credentialHeaderRE.FindAllStringSubmatchIndex(value, -1), tokens: opaqueTokens(value), ends: map[int]bool{}}
	// A generated text can have a key's letters in it by chance, so each counts as one.
	for _, loc := range k.tokens {
		k.ends[loc[1]] = false
	}
	for _, loc := range k.headers {
		k.ends[loc[3]] = true
	}
	for i, key := range keyWordREs {
		k.words[i] = key.FindAllStringSubmatchIndex(value, -1)
		for _, loc := range k.words[i] {
			k.ends[loc[3]] = k.ends[loc[3]] || i > 0 || keyNameRE.MatchString(value[loc[2]:loc[3]])
		}
	}
	return k
}

// foldName is a recorded name as redactor.recorded holds it.
func foldName(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

// closers are what can stand behind a value and holds none of it.
const closers = ":])}>'\",;.\\ "

// statusWord is the kind of a quoted status code in afterHidden, and of no span
// it returns.
const statusWord = -1

// readHeadersOn moves the end of a header's value in spans that is inside a key
// block, a quoted status code or a name with a line break in it. Each of them is
// one word of the header's line, so the value goes on after it.
func readHeadersOn(value string, spans []span) {
	words := malformedStatusRE.FindAllStringIndex(value, -1)
	for _, s := range spans {
		if s.marker == "<private-key-redacted>" || s.kind == spanKnown && strings.ContainsAny(value[s.start:s.end], "\r\n") {
			words = append(words, []int{s.start, s.end})
		}
	}
	slices.SortFunc(words, func(a, b []int) int { return cmp.Compare(a[0], b[0]) })
	// Headers come in order, and what one takes in is taken from the next as well.
	next := 0
	for i := range spans {
		h := &spans[i]
		if h.lead != ": " {
			continue
		}
		for ; next < len(words) && words[next][0] < h.end; next++ {
			if w := words[next]; w[0] >= h.start && w[1] > h.end {
				h.end = w[1] + len(headerValueRE.FindString(value[w[1]:]))
			}
		}
	}
}

func wordSpans(kind int, value string, reads [][]int) []span {
	spans := make([]span, 0, len(reads))
	for _, w := range reads {
		spans = append(spans, span{kind: kind, from: w[0], start: w[0], end: w[1], text: value[w[0]:w[1]]})
	}
	return spans
}

// continuedValueRE reads a separator on the line after a redacted secret.
var continuedValueRE = regexp.MustCompile(`^[ \t]*[:=][:=>]*[ \t]*`)

// authNextRE reads the word after a word naming a scheme, as in "Basic proxy x".
var authNextRE = regexp.MustCompile(`^\s+\S`)

// schemeNames are words that, after "basic" or "bearer", name the scheme
// rather than carry its credential, as Network Doctor's own proxy findings
// write them: "proxy rejected Basic authentication", "only supports Basic
// proxy authentication". The word after one is read as the scheme word's.
var schemeNames = map[string]bool{"authentication": true, "challenge": true, "challenges": true, "proxy": true}

// namesScheme reports whether word is one of schemeNames. After an open quote
// a word can be all of the text that is left, so a long one is not lowercased.
func namesScheme(word string) bool {
	return len(word) <= len("authentication") && schemeNames[strings.ToLower(word)]
}

// A span is text support output does not keep as written.
type span struct {
	kind int
	// from is where what found the span begins, which for a credential or an
	// identity is its key, scheme word or header name. That stays; [start,
	// end) is what is replaced.
	from, start, end int
	// word is where the word written onto the end of a key block begins.
	word int
	// text is what is replaced, as the reading that found it reads it.
	text string
	// lead and marker are written for a secret, lead first, and lead before
	// an identity's alias. tail follows a host's or an address's.
	lead, marker, tail string
	// known is a known value's replacement, identity an identity's namespace.
	known    replacement
	identity string
	// nameOnly is set where a key inside a hidden part found the span. What it
	// names is hidden elsewhere, but nothing is replaced here for it.
	nameOnly bool
	// behind is set for what is hidden only because it follows a hidden part.
	behind bool
}

// The kinds of span, in the order that decides which one a text that is two
// of them is written as.
const (
	spanKnown = iota
	spanSecret
	spanURL
	spanCertificate
	spanIdentity
	spanAddress
	spanHost
	spanPath
)

// replacement returns what support output has in place of s.
func (r *redactor) replacement(s span) string {
	switch s.kind {
	case spanKnown:
		return r.knownAlias(s.known)
	case spanURL:
		return r.sanitizeURL(s.text)
	case spanCertificate:
		return r.redactCertificateNames(s.text)
	case spanIdentity:
		if s.text == "<redacted>" {
			return s.lead + s.text
		}
		if r.collecting {
			// "host=//nas: refused" is about "nas", which can stand alone as well.
			// So can "nas" in "host=nas:22" and "alice" in "user=CORP\alice".
			r.alias(s.identity, s.text)
			name := strings.TrimRight(strings.TrimLeft(s.text, `/\`), ":=")
			r.alias(s.identity, name)
			if host, _, err := net.SplitHostPort(name); err == nil && s.identity == "host" {
				r.host(host)
			}
			if s.identity == "user" {
				r.alias("user", name[strings.LastIndexByte(name, '\\')+1:])
			}
		}
		return s.lead + r.alias(s.identity, s.text)
	case spanAddress:
		return r.address(s.text) + s.tail
	case spanHost:
		return r.host(s.text) + s.tail
	case spanPath:
		return r.alias("path", s.text)
	}
	return s.lead + s.marker
}

// write replaces spans in value. Spans that overlap are decided together. When
// one of them holds all the others, it is what the text is: a URL whose
// userinfo is a secret and whose host is a known name is that URL, and an SSID
// spelled "Cookie: x" is that SSID. When none does, as where the SSID "Home
// WiFi" overlaps the passphrase "Home" that "passphrase: Home WiFi" is read to
// have, none can be written without writing part of another, and all of them
// are redacted.
func (r *redactor) write(value string, spans []span) string {
	// Every step below goes past a span, and none can go past an empty one.
	spans = slices.DeleteFunc(spans, func(s span) bool { return s.start >= s.end })
	if len(spans) == 0 {
		return value
	}
	slices.SortStableFunc(spans, func(a, b span) int {
		return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(b.end, a.end), cmp.Compare(a.kind, b.kind))
	})
	values := sync.OnceValue(func() *valueText {
		t := r.readValues(value)
		t.index()
		return t
	})
	var b strings.Builder
	written := 0
	left := 0 // where the last text ends that was left out, and hid the secrets in it
	covered := func(s span) bool { return s.nameOnly && s.kind == spanSecret && s.start >= left }
	for i := 0; i < len(spans); {
		if covered(spans[i]) {
			i++
			continue
		}
		first, start, end := i, spans[i].start, spans[i].end
		secretEnd, nameEnd, from, keyed := -1, -1, start, false
		// What is written onto a key block in a key's value can open a quote,
		// as in "password: <key block>'a b'", and is read as that value is: read
		// is where the first such word begins, and wordEnd where the last ends.
		read, wordEnd := len(value), 0
		readOn := 0 // where the value ends that is read on past its spans
		// join takes in the spans that overlap [start, end). Secrets that only
		// touch are one as well, so a value read on past its key's, as in
		// "wg-secret: api_key = x", is one marker.
		join := func() {
			for ; i < len(spans) && (spans[i].start < end || spans[i].kind == spanSecret && spans[i].start == secretEnd); i++ {
				if spans[i].behind && spans[i].start < readOn {
					// The value ends as if no name in it were known. What a
					// key takes in goes, even where the key is the end of a name.
					if _, key := r.keys.ends[spans[i].start]; !key {
						left = max(left, spans[i].end)
						continue
					}
				}
				if covered(spans[i]) {
					continue
				}
				end = max(end, spans[i].end)
				if spans[i].kind == spanKnown && r.recorded[foldName(spans[i].known.from)] {
					nameEnd = max(nameEnd, spans[i].end)
				}
				if spans[i].kind == spanSecret {
					if spans[i].behind && keyed {
						read = min(read, secretEnd)
					}
					secretEnd = max(secretEnd, spans[i].end)
					from = min(from, spans[i].from)
					// Only a key's value can be given one of its own. A
					// scheme's credential is one word, and what follows it
					// is the text's.
					keyed = keyed || spans[i].lead == "="
					if word := spans[i].word; keyed && word > 0 {
						read = min(read, word)
						wordEnd = max(wordEnd, word+values().valueEnd(word))
					}
				}
			}
		}
		join()
		whole := -1
		// The ":" after a URL is the text's, though a key's value inside the URL
		// takes it in.
		colon := end
		if value[end-1] == ':' {
			colon--
		}
		for k := first; k < i && spans[k].start == start && spans[k].end >= colon; k++ {
			// A name that is only a key's value is that key's.
			if spans[k].kind == spanSecret && spans[k].end == end || spans[k].kind != spanSecret && start <= from {
				whole = k
				break
			}
		}
		b.WriteString(value[written:start])
		if whole >= 0 && spans[whole].kind != spanSecret {
			// A URL with a key in it is a key's value itself before the
			// separator the key has, as in "https://h/password:x: y". After
			// "https://h/?token=x", a ":" comes before an error.
			written = spans[whole].end
			var sep string
			if keyed {
				sep = continuedValueRE.FindString(value[written:])
			}
			goesOn := sep != "" && (strings.Contains(sep, "=") || !strings.Contains(value[from:secretEnd], "="))
			if !goesOn || values().valueEnd(written+len(sep)) == 0 {
				b.WriteString(r.replacement(spans[whole]))
				continue
			}
			whole, nameEnd = -1, written
		}
		// A name the value ran on into, as in "passphrase: Home Lab", is part
		// of the value to the end of its word and of a quote it opens. A
		// separator after either, as in "passphrase: Home Lab = x" or
		// "passphrase: Bearer x: y", gives it a value of its own, which is
		// read as the key's value is and redacted with it.
		for read = min(read, secretEnd); keyed; {
			at := max(end, wordEnd)
			for ; read < end; read++ {
				if values().opensQuote(read) {
					at = max(at, values().runs[read])
				}
			}
			sep := continuedValueRE.FindString(value[at:])
			if sep == "" && nameEnd >= end-1 && at == end {
				// The separator is written against the name, as in
				// "passphrase: Home: x", or was learned with it.
				if sep = continuedValueRE.FindString(value[end-1:]); sep != "" {
					sep = sep[1:]
				}
			}
			if values().valueEnd(at+len(sep)) > 0 {
				at += len(sep)
			}
			at += values().valueEnd(at)
			if at == end {
				break
			}
			end, readOn = at, at
			join()
		}
		if whole < 0 && r.collecting {
			// The marker hides names here that are ones wherever else they stand.
			r.hide(func() {
				for _, s := range spans[first:i] {
					// In `CN://assid="CN://assid="...`, a name, a URL and a path begin at
					// each "CN", and all go on to the end of the text. No name is
					// that long, and text learns the host of each URL.
					if s.kind == spanURL || len(s.text) > maxName && (s.kind == spanIdentity || s.kind == spanPath) {
						continue
					}
					r.replacement(s)
				}
			})
		}
		s := spans[first]
		if whole >= 0 {
			s = spans[whole]
		} else if s.marker == "" {
			s.marker = "<redacted>"
		}
		b.WriteString(s.lead + s.marker)
		written = end
	}
	b.WriteString(value[written:])
	return b.String()
}

// schemeEndRE reads the "://" of a URL, spelled as it is or as JSON, a query
// string or HTML escapes it.
var schemeEndRE = regexp.MustCompile(`(?i)(?::|%3a|\\u003a|&#58;|&#x3a;)(?:/|\\/|%2f|\\u002f|&#47;|&#x2f;){2}`)

// urlReads returns where value holds a URL, in order, one inside another
// included. A URL has any scheme, and runs to the end of its word. One spelled
// with escapes is no URL net/url reads, so sanitizeURL drops it whole.
func urlReads(value string) [][]int {
	if !strings.Contains(value, "://") && !strings.ContainsAny(value, `%\&`) {
		return nil
	}
	var reads [][]int
	word := wordReader{value: value}
	for _, sep := range schemeEndRE.FindAllStringIndex(value, -1) {
		start := sep[0]
		for start > 0 && schemeByte(value[start-1]) {
			start--
		}
		for start < sep[0] && !letter(value[start]) {
			start++
		}
		if end := word.end(sep[1]); start < sep[0] && end > sep[1] {
			reads = append(reads, []int{start, end})
		}
	}
	return reads
}

// wordReader finds the ends of words that hold a URL or a path. Servers send
// more than RFC 3986 lets a URL hold, and a file can have any name, so neither
// ends before its word does: what follows a quote or a "," inside one is still
// its own. Only the punctuation at the end of the word is the text's around it.
type wordReader struct {
	value     string
	last, cut int // the word last read ends at last, and what it holds at cut
}

// end returns where what the word at from holds ends.
func (w *wordReader) end(from int) int {
	if from < w.last {
		return w.cut
	}
	s, n := w.value, from
	for n < len(s) && s[n] > ' ' {
		n++
	}
	w.last, w.cut = n, n
	word := s[from:n]
	opened := [3]bool{strings.Contains(word, "("), strings.Contains(word, "["), strings.Contains(word, "{")}
	for ; w.cut > from; w.cut-- {
		c := s[w.cut-1]
		if k := strings.IndexByte(")]}", c); k >= 0 && opened[k] || k < 0 && strings.IndexByte("\"'`<>,;:.\\", c) < 0 {
			break
		}
	}
	return w.cut
}

// letter reports whether c is an ASCII letter.
func letter(c byte) bool {
	return c|0x20 >= 'a' && c|0x20 <= 'z'
}

// schemeByte reports whether a URL's scheme can hold c.
func schemeByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '+' || c == '.' || c == '-'
}

// urlSchemes are the schemes support output keeps. Anything can be written
// before a "://", a name or part of a secret as well.
var urlSchemes = map[string]bool{
	"amqp": true, "amqps": true, "dns": true, "file": true, "ftp": true, "ftps": true, "git": true, "grpc": true, "h3": true,
	"http": true, "https": true, "imap": true, "imaps": true, "ldap": true, "ldaps": true, "mongodb": true, "mongodb+srv": true,
	"mqtt": true, "mqtts": true, "mysql": true, "nats": true, "nfs": true, "postgres": true, "postgresql": true, "quic": true,
	"redis": true, "rediss": true, "rtsp": true, "sftp": true, "smb": true, "smtp": true, "smtps": true, "socks4": true,
	"socks4a": true, "socks5": true, "socks5h": true, "ssh": true, "tcp": true, "tls": true, "udp": true, "ws": true, "wss": true,
}

// maxQuoting is how many times quoted text is read for quoted text in it.
const maxQuoting = 3

// maxName is the longest name read inside another one, in bytes as written.
const maxName = 1 << 10

// maxDirectory is how far a directory's name is read for the separator that
// ends it. A regexp takes time in all the text it is given, matched or not.
const maxDirectory = 100

// userFilesRE reads the start of a path under which people name directories,
// and pathGoesOnRE the rest of a name with spaces in it. A separator after a
// space begins another path. pathRootRE reads what a path starts from other
// than a separator: "./", "$HOME/", "%APPDATA%\\".
var (
	userFilesRE  = regexp.MustCompile(`(?i)^/(?:home|Users|Volumes|media|run/media|mnt)/`)
	ioRE         = regexp.MustCompile(`^i/o\b`)
	pathRootRE   = regexp.MustCompile(`(?:^|[^\w./\\~$%])(\.{1,2}|\$(?:env:)?\{?\w+\}?|%\w+%)[/\\]+[^\s/\\]`)
	pathGoesOnRE = regexp.MustCompile(`^ [^\\/:*?"<>|\r\n]*[^\\/:*?"<>|\s][\\/]`)
)

// pathReads returns where value holds a filesystem path, in order: a "/", a
// "C:\" or "C:/", or the "\\" of a network share, after what can stand before
// one, and the rest of its word.
func pathReads(value string) [][]int {
	if strings.IndexByte(value, '/') < 0 && strings.IndexByte(value, '\\') < 0 {
		return nil
	}
	var reads [][]int
	word := wordReader{value: value}
	roots := pathRootRE.FindAllStringSubmatchIndex(value, -1)
	for p := 0; p < len(value); p++ {
		if len(roots) > 0 && roots[0][2] <= p {
			// What follows the root can all be the text's, as in `.\"`.
			if end := word.end(roots[0][2]); end > roots[0][3]+1 {
				reads = append(reads, []int{roots[0][2], end})
			}
			roots = roots[1:]
		}
		c := value[p]
		if c != '/' && c != '\\' && c != '~' && !letter(c) || !pathStart(value[:p]) {
			continue
		}
		at := func(i int) byte {
			if p+i < len(value) {
				return value[p+i]
			}
			return 0
		}
		drive := letter(c) && at(1) == ':' && (at(2) == '\\' || at(2) == '/' && at(3) != '/')
		share := c == '\\' && at(1) == '\\' && schemeByte(at(2))
		home := false
		if c == '~' {
			n := p + 1
			for n < len(value) && (identifierByte(value[n]) || value[n] == '.') {
				n++
			}
			home = n < len(value) && value[n] == '/'
		}
		if c != '/' && !drive && !share && !home {
			continue
		}
		// A bare separator names nothing, and registering one as a known value
		// would rewrite every path separator in every string sanitized after it.
		// The check named "QUIC / UDP 443" is a label, not a filesystem path.
		end := word.end(p)
		// A directory's name can have spaces in it. Only a later separator
		// tells one from the end of the path, and "/" is one in text as well.
		if drive || share || userFilesRE.MatchString(value[p:min(len(value), p+maxDirectory)]) {
			for {
				n := pathGoesOnRE.FindStringIndex(value[end:min(len(value), end+maxDirectory)])
				// A path goes on with the separator it has, and "i/o timeout"
				// is what Go writes after one.
				if n == nil || strings.IndexByte(value[p:end], value[end+n[1]-1]) < 0 || ioRE.MatchString(value[end+n[1]-2:min(len(value), end+n[1]+2)]) {
					break
				}
				end = max(word.end(end+n[1]-1), end+n[1])
			}
		}
		if strings.Trim(value[p:max(end, p)], `/\`) == "" {
			continue
		}
		// The "</html>" of a web page is a tag.
		if c == '/' && p > 0 && value[p-1] == '<' && !strings.Contains(value[p+1:end], "/") {
			continue
		}
		// The "/0" of "::/0" is a prefix length.
		if p > 0 && value[p-1] == ':' && prefixLength(value[p+1:end]) {
			continue
		}
		reads = append(reads, []int{p, end})
	}
	return reads
}

// prefixLength reports whether s is what follows the "/" of a prefix. strconv
// copies what it cannot read into its error, so it is only given a short s.
func prefixLength(s string) bool {
	if len(s) > len("128") {
		return false
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 0 && n <= 128
}

// pathStart reports whether a path can follow before. Only what a word, a
// host, a relative path or a prefix ends in goes on with a "/" of its own.
func pathStart(before string) bool {
	c, _ := utf8.DecodeLastRuneInString(before)
	return before == "" || !unicode.IsLetter(c) && !unicode.IsDigit(c) && !strings.ContainsRune(`_./\%~+@`, c)
}

// addressByte reports whether an address can hold c.
func addressByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.'
}

// plainText returns value as it reads once shown: without the characters and
// terminal sequences that show nothing, with every space a plain one, and, when
// quoted is set, as the inside of a string Go or JSON quoted. For each byte of
// that reading, and for its end, at says where in value it is written. ok is
// false when value reads the same.
func plainText(value string, quoted bool) (plain string, at []int, ok bool) {
	if strings.IndexFunc(value, func(c rune) bool { return quoted && c == '\\' || c == '\x1b' || c >= utf8.RuneSelf }) < 0 {
		return "", nil, false
	}
	b := make([]byte, 0, len(value))
	at = make([]int, 0, len(value)+1)
	for i := 0; i < len(value); {
		c, n := utf8.DecodeRuneInString(value[i:])
		text := value[i : i+n]
		if quoted && c == '\\' {
			if strings.HasPrefix(value[i:], `\/`) {
				c, n, text = '/', 2, "/"
			} else if u, multibyte, tail, err := strconv.UnquoteChar(value[i:], '"'); err == nil {
				c, n, text = u, len(value)-i-len(tail), string(u)
				if !multibyte && u >= utf8.RuneSelf {
					// \x and octal escapes spell one byte of a character.
					c, text = utf8.RuneError, string([]byte{byte(u & 0xff)})
				}
			}
		}
		switch {
		case c == '\x1b':
			// Only the first byte of a sequence is written as an escape.
			n, text = n+len(terminalRE.FindString(value[i+n:])), ""
		case unicode.Is(unicode.Cf, c):
			text = ""
		case c >= utf8.RuneSelf && unicode.IsSpace(c), unicode.Is(unicode.Zs, c):
			text = " "
		}
		ok = ok || text != value[i:i+n]
		b = append(b, text...)
		for len(at) < len(b) {
			at = append(at, i)
		}
		i += n
	}
	return string(b), append(at, len(value)), ok
}

// terminalRE reads what follows the escape in a sequence that moves a
// terminal's cursor, colors its text or picks its characters.
var terminalRE = regexp.MustCompile(`^(?:\[[0-?]*[ -/]*[@-~]|[()][0B])`)

// secretSpans returns the credentials in value, each as the span output
// replaces with its lead and marker. names are the spans of what else is in
// value, which a key block can begin in.
func secretSpans(t *valueText, names []span, keys keys) []span {
	value := t.s
	size := len(names) + len(keys.headers) + len(keys.tokens)
	for _, locs := range keys.words {
		size += len(locs)
	}
	spans := make([]span, 0, size)
	secret := func(from, start, end int, lead, marker string) {
		spans = append(spans, span{kind: spanSecret, from: from, start: start, end: end, lead: lead, marker: marker})
	}
	// A key block cut off before its END line is redacted to the end.
	if strings.Contains(value, "----") {
		// Each form on its own, as the line that closes a block in one can be
		// broken, or open the next block, in the other.
		paths := openPathRE.FindAllStringIndex(value, -1)
		names = slices.SortedFunc(slices.Values(names), func(a, b span) int { return cmp.Compare(a.start, b.start) })
		for _, block := range [...]*regexp.Regexp{keyBlockRE, looseKeyBlockRE} {
			nextPath, nextName, nameEnd, inZone := 0, 0, 0, false
			for _, loc := range block.FindAllStringIndex(value, -1) {
				for nextPath < len(paths) && paths[nextPath][1] <= loc[0] {
					nextPath++
				}
				for ; nextName < len(names) && names[nextName].start < loc[0]; nextName++ {
					if s := names[nextName]; s.end > nameEnd {
						nameEnd, inZone = s.end, s.kind == spanAddress
					}
				}
				// A block is one word of the name it begins in, which can go on
				// to the next block.
				inName := loc[0] < nameEnd
				glued := gluedWordRE
				if inName && inZone {
					glued = gluedZoneRE
				} else if inName {
					glued = gluedNameRE
				} else if loc[0] > 0 && strings.IndexByte(" \t\r\n\"'", value[loc[0]-1]) < 0 ||
					nextPath < len(paths) && paths[nextPath][0] < loc[0] {
					glued = gluedPathRE
				}
				end := loc[1] + len(glued.FindString(value[loc[1]:]))
				if inName {
					nameEnd = max(nameEnd, end)
				}
				// A key at the end of a block would take in the ",x" written onto it.
				// To show it would tell that there is none.
				if end < len(value) && strings.IndexByte(",;", value[end]) >= 0 {
					end += t.valueEnd(end)
				}
				secret(loc[0], loc[0], end, "", "<private-key-redacted>")
				spans[len(spans)-1].word = loc[1]
			}
		}
	}
	// A header name still counts in quotes: "Cookie": in JSON, or \"Cookie\":
	// once a Go error has quoted that JSON again.
	// A header in another's value is read too, as its own value can begin on the
	// next line. Keys come in order, so each end is found once.
	lineEnd := -1
	for _, loc := range keys.headers {
		if lineEnd < loc[1] {
			lineEnd = loc[1] + len(headerValueRE.FindString(value[loc[1]:]))
		}
		secret(loc[0], loc[3], lineEnd, ": ", "<redacted>")
	}
	for _, loc := range macRE.FindAllStringIndex(value, -1) {
		secret(loc[0], loc[0], loc[1], "", "<redacted>")
	}
	for _, loc := range keys.tokens {
		secret(loc[0], loc[0], loc[1], "", "<redacted>")
	}
	// The word after each bare "bearer" or "basic", read past words naming
	// the scheme, as in "Basic proxy x". The search goes on from each scheme
	// word, not from the end of its credential, so a scheme word inside a
	// credential, as "Bearer" is in "basic x/Bearer y" and "basic\nBearer y",
	// is read too, and the credentials overlap.
	for at := 0; ; {
		loc := authValueRE.FindStringSubmatchIndex(value[at:])
		if loc == nil {
			break
		}
		from, scheme, start := at+loc[0], at+loc[3], at+loc[4]
		word := t.authWord(start)
		for namesScheme(word) {
			next := authNextRE.FindString(value[start+len(word):])
			if next == "" {
				break
			}
			start += len(word) + len(strings.TrimRightFunc(next, func(c rune) bool { return !unicode.IsSpace(c) }))
			word = t.authWord(start)
		}
		// None of these words is the base64 of a "user:password", so "Basic"
		// before one names the scheme. A bearer token can be any word.
		if word != "" && (!namesScheme(word) || strings.EqualFold(value[from:scheme], "bearer")) {
			secret(from, scheme, start+len(word), " ", "<redacted>")
		}
		at = scheme
	}
	for i, key := range keyWordREs {
		var closing [3]int // the next closing quote of each kind, found once as keys come in order
		locs := keys.words[i]
		for _, loc := range locs {
			n := t.valueEnd(loc[1])
			// The quotes that are not a value's in any code or shell, but are
			// in prose.
			for i, quote := range [...][2]string{{"`", "`"}, {"\u201c", "\u201d"}, {"\u2018", "\u2019"}} {
				if rest, ok := strings.CutPrefix(value[loc[1]:], quote[0]); ok {
					if inside := len(value) - len(rest); closing[i] < inside {
						closing[i] = len(value)
						if at := strings.Index(rest, quote[1]); at >= 0 {
							closing[i] = inside + at
						}
					}
					if end := closing[i] + len(quote[1]); end <= len(value) {
						n = max(n, end-loc[1]+t.valueEnd(end))
					}
				}
			}
			switch {
			case n == 0:
				// A key with nothing after its separator names no value.
			case key != flagRE:
				secret(loc[2], loc[3], loc[1]+n, "=", "<redacted>")
			case !strings.HasSuffix(value[loc[2]:loc[3]], "-u") && !strings.HasSuffix(value[loc[2]:loc[3]], "user") || strings.Contains(value[loc[1]:loc[1]+n], ":"):
				secret(loc[2], loc[3], loc[1]+n, " ", "<redacted>")
			}
		}
	}
	// Userinfo with no URL around it, as a proxy is often configured. An address with
	// a zone, as in "fe80::1%veth@if2", has a ":" and an "@" too.
	for _, loc := range bareUserinfoRE.FindAllStringSubmatchIndex(value, -1) {
		address, _, _ := strings.Cut(value[loc[2]:loc[3]], "%")
		if _, err := netip.ParseAddr(strings.TrimLeft(address, "([{")); err != nil && value[loc[2]:loc[3]] != "user:pass@" {
			secret(loc[2], loc[2], loc[3], "", "")
		}
	}
	return spans
}

// opaqueRE reads a run long enough to be a generated secret, or a JWT.
var opaqueRE = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)+|(?:[A-Za-z0-9+/_-]|%(?:[0-24-9A-Fa-f][0-9A-Fa-f]|3[0-9BCEFbcef])){20,}=*`)

// opaqueTokens returns the runs in value that look generated, whatever names
// them or nothing does: a session id, a signature, a line of a key. Digits and
// letters, or capitals and small letters, take turns in one more often than in
// a word, an identifier or a date. A part of a version or a host name is not
// one.
func opaqueTokens(value string) [][]int {
	return slices.DeleteFunc(opaqueRE.FindAllStringIndex(value, -1), func(loc []int) bool {
		run := value[loc[0]:loc[1]]
		if strings.HasPrefix(run, "eyJ") {
			return false
		}
		digits, cases, length, last := 0, 0, 0, byte(0)
		for _, c := range []byte(run) {
			kind := byte(0)
			switch {
			case c >= '0' && c <= '9':
				kind = '0'
			case c >= 'a' && c <= 'z':
				kind = 'a'
			case c >= 'A' && c <= 'Z':
				kind = 'A'
			default:
				continue
			}
			if last != 0 && kind != last {
				cases++
				if kind == '0' || last == '0' {
					digits++
				}
			}
			length++
			last = kind
		}
		return digits < 3 && 5*cases < 2*length || loc[0] > 0 && value[loc[0]-1] == '.' ||
			loc[1]+1 < len(value) && value[loc[1]] == '.' && identifierByte(value[loc[1]+1])
	})
}

// remoteRE reads up to where text goes on with what the other end of a
// connection wrote, unquoted: an HTTP reason phrase, a proxy's authentication
// schemes, a service's greeting, a QUIC peer's reason for closing. A status
// code and the protocol a greeting speaks are read as part of what is kept.
var remoteRE = regexp.MustCompile(`(?:refused CONNECT:|answered HTTP) (\d{3})|(unsupported proxy authentication schemes:)|` +
	`\bbanner: (?:` + sshGreeting + `|HTTP/\d\.\d \d{3}|\d{3}\b[- ]?)?|` +
	`\(remote\)(?: \(frame type: 0x[0-9a-f]+\))?:`)

// authSchemesRE reads a list of the schemes HTTP servers offer.
var authSchemesRE = regexp.MustCompile(`(?i)^(?: (?:bearer|digest|dpop|gnap|hoba|kerberos|mutual|negotiate|ntlm|oauth|privatetoken|scram-sha-(?:1|256)|vapid)(?:,|$))+$`)

// sshGreeting reads the start of an SSH server's greeting that names common
// software and its version.
const sshGreeting = `SSH-\d\.\d{1,2}-(?:(?:OpenSSH|dropbear|libssh|Cisco)[-_]\d{1,4}(?:\.\d{1,3}){0,2}(?:p\d{1,2})?\b)?`

// plainQuoteRE reads a quoted value that is no one's text: a placeholder, the
// start of a web page, a common media type, a common greeting.
var plainQuoteRE = regexp.MustCompile(`^(?:<(?:iface|name|nil|redacted|(?i:html|!doctype html))>|` + sshGreeting + `|(?i:text|application)/(?i:html|plain|json|xml|dns-message|dns-json|octet-stream)(?i:; ?charset=(?:utf-8|us-ascii|iso-8859-1))?)$`)

// localQuoteRE reads up to a name in the quotes of a language. macOS says what
// is wrong with a certificate in the user's own, and the certificate, which is
// the other end's, says what its name is. The name can hold such quotes too, so
// it goes on to the last that closes it, or to the end when none does.
var localQuoteRE = regexp.MustCompile("[\u201c\u201d\u201e\u201f\u00ab\u00bb\u2039\u203a\u2018\u201a\u201b\u300c\u300e\u300a]|\\bx509: (?:[^']*[ :])?'")

// localQuotes are the quotes that close each one localQuoteRE reads. A single
// quote can be an apostrophe, so none closes one.
var localQuotes = map[string]string{
	"\u201c": "\u201d", "\u201d": "\u201d", "\u201e": "\u201c\u201d", "\u201f": "\u201d",
	"\u00ab": "\u00bb", "\u00bb": "\u00ab\u00bb", "\u2039": "\u203a", "\u203a": "\u2039\u203a",
	"\u300c": "\u300d", "\u300e": "\u300f", "\u300a": "\u300b",
}

// These are what diagnostic writes after text the other end wrote: at the end
// of a check's detail, and before more of it.
var (
	detailEndings = []string{
		"; proxy did not offer a supported Basic authentication challenge",
		"; plain DNS resolved during this run",
		", but another path works",
		", but the environment proxy works",
	}
	detailJoins = []string{"; unsupported proxy authentication schemes:", ", want a 2xx response with a DNS message"}
)

// remoteSpans returns what the other end of a connection wrote in value. It
// can spell a secret or a name in any way, so it is not searched for one:
// support output keeps none of it. Go quotes such text in its errors, and what
// diagnostic writes without quotes is found by the words before it. A quoted
// value that is one name, address or URL keeps the alias it gets, which says
// nothing of what it was. found is what is read in value already.
func remoteSpans(value string, found []span) []span {
	var spans []span
	remote := func(from, start, end int, marker string) {
		spans = append(spans, span{kind: spanSecret, from: from, start: start, end: end, marker: marker})
	}
	for at := 0; ; {
		loc := remoteRE.FindStringSubmatchIndex(value[at:])
		if loc == nil {
			break
		}
		from, start := at+loc[0], at+loc[1]
		rest := value[start:]
		for cut := true; cut; {
			cut = false
			for _, own := range detailEndings {
				if r, ok := strings.CutSuffix(rest, own); ok {
					rest, cut = r, true
				}
			}
		}
		for _, own := range detailJoins {
			if i := strings.LastIndex(rest, own); i >= 0 {
				rest = rest[:i]
			}
		}
		at = start + len(rest)
		phrase := strings.TrimLeft(rest, " ")
		if loc[2] >= 0 {
			code, _ := strconv.Atoi(value[from+loc[2]-loc[0] : from+loc[3]-loc[0]])
			if phrase == http.StatusText(code) {
				continue
			}
		}
		if phrase != "" && (loc[4] < 0 || !authSchemesRE.MatchString(rest)) {
			remote(from, at-len(phrase), at, "<redacted>")
		}
	}
	named, known := map[[2]int]bool{}, map[int]int{}
	for _, s := range found {
		if s.kind != spanSecret && s.kind != spanIdentity {
			named[[2]int{s.start, s.end}] = true
		}
		if s.kind == spanKnown {
			known[s.start] = max(known[s.start], s.end)
		}
	}
	if loc := localQuoteRE.FindStringIndex(value); loc != nil {
		from, to := loc[1], len(value)
		if n := strings.LastIndexAny(value[from:], localQuotes[value[loc[0]:from]]); n >= 0 {
			to = from + n
		}
		if from < to && !named[[2]int{from, to}] {
			remote(loc[0], from, to, "<redacted>")
		}
	}
	first := strings.IndexByte(value, '"')
	for at, reach := 0, 0; at < len(value); {
		reach = max(reach, known[at])
		if value[at] != '"' {
			at++
			continue
		}
		open := at
		at = closingQuote(value, open)
		// Go escapes a quote in what it quotes, and what it writes a quoted
		// value next to is known. A quote no other closes, one written against
		// a word, and one a known name has are not Go's, and with one of them
		// in a text nothing tells which quotes open and which close.
		if at < 0 || open < reach || open > 0 && !strings.ContainsRune(" \t\r\n([{=:,\\", rune(value[open-1])) ||
			at < len(value) && !strings.ContainsRune(" \t\r\n)]},:;.\\", rune(value[at])) {
			remote(first, first, len(value), "<redacted>")
			break
		}
		from, to := open+1, at-1
		if text := value[from:to]; strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
			from, to = from+1, to-1
		}
		if text := value[open+1 : at-1]; text != "" && !plainQuoteRE.MatchString(text) && !named[[2]int{from, to}] {
			remote(open, open, at, `"<redacted>"`)
		}
	}
	return spans
}

// closingQuote returns where the quoted run that opens at value[open] ends,
// past the quote that closes it, or -1 when none does. Inside a
// string Go quotes, a quote has a backslash before it, and one more level of
// quoting doubles those and adds one.
func closingQuote(value string, open int) int {
	slashes := func(i int) int {
		n := 0
		for n < i && value[i-1-n] == '\\' {
			n++
		}
		return n
	}
	depth := slashes(open)
	for i := open + 1; i < len(value); i++ {
		if value[i] == '"' && min(slashes(i), i-1-open)&(2*depth+1) == depth {
			return i + 1
		}
	}
	return -1
}

// authWord returns the credential at the start of s, which follows a scheme
// word: what a key's value would be, without the punctuation that ends the
// sentence around it.
func (t *valueText) authWord(from int) string {
	word := t.s[from : from+t.valueEnd(from)]
	run := t.runs[from] - from
	return word[:run+len(strings.TrimRight(word[run:], `,;:.)]}"'`))]
}

// identitySpans returns the value of each user, host, machine and SSID key in
// value, and each account. A key in another key's value is read too.
func identitySpans(value string) []span {
	var spans []span
	// Keys come in order, so what ends one value ends every value that starts
	// before it, and is found once for all of them.
	end := -1
	for _, loc := range identityKeyRE.FindAllStringSubmatchIndex(value, -1) {
		if end < loc[1] {
			end = len(value)
			if n := strings.IndexFunc(value[loc[1]:], func(c rune) bool { return c == ',' || c == ';' || unicode.IsSpace(c) }); n >= 0 {
				end = loc[1] + n
			}
		}
		// Network Doctor's own hint spells a proxy URL "user:pass@host".
		if end > loc[1] && value[loc[2]:end] != "user:pass@host" {
			spans = append(spans, span{kind: spanIdentity, from: loc[2], start: loc[3], end: end,
				text: strings.Trim(value[loc[1]:end], "'"), lead: "=", identity: identityKind(value[loc[2]:loc[3]])})
		}
	}
	// The account of an address like "alice@h.example".
	for _, loc := range accountRE.FindAllStringIndex(value, -1) {
		at := loc[0] + strings.IndexByte(value[loc[0]:], '@')
		if !strings.HasSuffix(value[:at], "user:pass") {
			spans = append(spans, span{kind: spanIdentity, from: loc[0], start: loc[0], end: at, text: value[loc[0]:at], identity: "user"})
		}
	}
	return spans
}

// valueEnd returns how much of the text from from, which follows a credential
// key and its separator, is the value. A quoted value runs past its closing
// quote, one quoted inside a Go-quoted string past its closing \", and a
// bracketed one past its closing bracket, or to the end of the text when it
// never closes. Every value then runs on to the next whitespace, so a quote
// used in a way no reading below accepts cannot end it early, and only a ","
// or ";" that ends the word is left to the sentence around it.
//
// Text rarely says which quoting convention it follows, and where two disagree
// the later end is kept: reading a value as too long costs a few words of the
// sentence after it, too short the rest of the secret.
func (t *valueText) valueEnd(from int) int {
	t.index()
	s, path := t.s, t.path[:0]
	end := 0
	for at := from; ; {
		if e := t.ends[at]; e > 0 {
			end = e - 1
			break
		}
		path = append(path, at)
		n := t.runs[at]
		if n > at+1 && t.opensQuote(n-1) {
			// A quote that closes a quoted run and is followed by more of the
			// word can as well open one, as the second quote of ""a b" does,
			// and the later end is kept.
			at = n - 1
			if s[at] == '"' && s[at-1] == '\\' {
				at--
			}
			continue
		}
		i := t.stops[n]
		if i == len(s) || !t.opensQuote(i) {
			end = max(n, t.trims[i])
			break
		}
		// A quote opened inside the word, as in foo"a b", quotes the rest of
		// the value the way a shell reads it, so the value runs on past its
		// close.
		at = i
		if s[i] == '"' && i > n && s[i-1] == '\\' {
			at--
		}
	}
	for _, at := range path {
		t.ends[at] = end + 1
	}
	t.path = path
	return end - from
}

// valueText is a text whose credential values are read. A value is read from
// each key on its own, and the keys of a text can sit inside each other's
// values, as in "token=token=x", so what the reads need is found once for the
// whole text and each read is a few lookups. A text with many keys is then
// read in time linear in its length.
type valueText struct {
	s string
	// last is where the last " and ' are: whether a quote inside a word can
	// close depends only on them.
	last [2]int
	// runs[i] is where the quoted or bracketed run opened at i ends, or i.
	runs []int
	// stops[i] is the first whitespace or opening quote at or after i.
	stops []int
	// trims[i] is where the "," and ";" just before i begin.
	trims []int
	// spaced holds the quotes that open a run which begins with a space.
	spaced map[int]bool
	// ends[i] is one past where a value read from i ends, or 0 before one is.
	ends []int
	path []int
}

func newValueText(s string) *valueText {
	return &valueText{s: s, last: [2]int{strings.LastIndexByte(s, '"'), strings.LastIndexByte(s, '\'')}}
}

// opensQuote reports whether s[i] is a quote that opens a quoted part of a
// word: one a later quote of its kind can close. One that ends the word, as
// the closing quote of the Go-quoted "token=abc" does, closes text around the
// value instead, and one nothing closes, as in x'user, is part of the word.
// Before a space it closes one as well, unless none is open: see spacedQuotes.
func (t *valueText) opensQuote(i int) bool {
	s := t.s
	switch {
	case s[i] == '"' && i < t.last[0], s[i] == '\'' && i < t.last[1]:
		return i+1 < len(s) && (strings.IndexByte(" \t\n\f\r,;:.)]}", s[i+1]) < 0 || t.spaced[i])
	}
	return false
}

// quotingConventions are the ways a quoted run is read, for the quote that
// opens it. Inside a Go-quoted string a quote is spelled \" and the value's
// own backslash \\, and Go-quoting leaves ' as it is, so a single-quoted value
// can sit inside a Go-quoted string, where its backslash is spelled \\.
var quotingConventions = []struct{ quote, escape string }{
	{`\"`, ""}, {`\"`, `\\`}, {`"`, ""}, {`"`, `\`}, {`'`, ""}, {`'`, `\`}, {`'`, `\\`},
}

// index finds, once for the text, what valueEnd and authWord look up.
func (t *valueText) index() {
	if t.runs != nil {
		return
	}
	s, n := t.s, len(t.s)
	t.spaced = spacedQuotes(s)
	t.runs, t.stops, t.trims, t.ends = make([]int, n+1), make([]int, n+1), make([]int, n+1), make([]int, n+1)
	for i := range t.runs {
		t.runs[i] = i
	}
	// A bracket closes at the first closer of its kind that leaves none of its
	// kind open after it, or at the end of the text.
	var open [3][]int
	for i := range n {
		if k := strings.IndexByte("{[(", s[i]); k >= 0 {
			open[k] = append(open[k], i)
			t.runs[i] = n
		} else if k := strings.IndexByte("}])", s[i]); k >= 0 && len(open[k]) > 0 {
			t.runs[open[k][len(open[k])-1]] = i + 1
			open[k] = open[k][:len(open[k])-1]
		}
	}
	ends := make([]int, n+1)
	for _, c := range quotingConventions {
		if !strings.Contains(s, c.quote) {
			continue
		}
		quotedEnds(s, c.quote, c.escape, ends)
		for i := range n {
			// A " or ' after a backslash opens a run of its own as well.
			if strings.HasPrefix(s[i:], c.quote) {
				t.runs[i] = max(t.runs[i], ends[i+len(c.quote)])
			}
		}
	}
	t.stops[n] = n
	for i := n - 1; i >= 0; i-- {
		t.stops[i] = t.stops[i+1]
		if strings.IndexByte(" \t\n\f\r", s[i]) >= 0 || t.opensQuote(i) {
			t.stops[i] = i
		}
	}
	for i := 1; i <= n; i++ {
		t.trims[i] = i
		if s[i-1] == ',' || s[i-1] == ';' {
			t.trims[i] = t.trims[i-1]
		}
	}
}

// spacedQuotes finds the quotes a word ends with that open a run beginning with
// a space, as the first one in "password=x' y'" does. Such a quote mostly closes
// what is around the value, as in "'password=x' and 'y'". It opens a run when
// no quote of its kind is open before it and the next of its kind ends a word.
// One that begins a word opens one more, as "token="x" then retry" is what a
// quoted text reads as inside, and one that a backslash spells is of another
// kind. A quote inside a word is an apostrophe in "don't" and none in 'ab'cd',
// so it is read both ways. A doubled one there opens and closes nothing.
func spacedQuotes(s string) map[int]bool {
	spaced := map[int]bool{}
	for _, quote := range []string{`"`, "'", `\"`, `\'`} {
		for _, apostrophes := range []bool{true, false} {
			open, reopens, last := 0, false, -1
			for i := strings.Index(s, quote); i >= 0; {
				at, end := i, i+len(quote)
				double := strings.HasPrefix(s[end:], quote)
				if double {
					end += len(quote)
				}
				if i = strings.Index(s[end:], quote); i >= 0 {
					i += end
				}
				if len(quote) == 1 && at > 0 && s[at-1] == '\\' {
					continue
				}
				next := byte(' ')
				if end < len(s) {
					next = s[end]
				}
				spaceBefore := at == 0 || strings.IndexByte(" \t\n\f\r", s[at-1]) >= 0
				ends := strings.IndexByte(" \t\n\f\r,;:.)]}", next) >= 0
				inside := !ends && strings.IndexByte("\"'\\", next) < 0
				waiting := last
				last = -1
				switch {
				case !ends && (spaceBefore || strings.IndexByte("=:([{,;", s[at-1]) >= 0):
					open += (end - at) / len(quote)
				case double, inside && apostrophes:
					last = waiting
				case inside && reopens:
					open, reopens = open+1, false
				case inside:
					open, reopens = max(open-1, 0), open > 0
				case waiting >= 0 && !spaceBefore:
					spaced[waiting] = true
				case open > 0:
					open--
				case !spaceBefore && end < len(s) && strings.IndexByte(" \t\n\f\r", next) >= 0:
					last = end - 1
				}
			}
		}
	}
	return spaced
}

// quotedEnds sets ends[i], for each i of s, to where a quoted run whose content
// starts at i ends under one convention: past its closing quote, or at the end
// of s when nothing closes it. A doubled quote is one quote of the value, as
// SQL, CSV and YAML write it. A non-empty escape is a backslash as the text
// spells it, and takes the character after it into the value, as JSON and Go
// write a quote; Go-quoting spells the escaped character \" or \\ as well.
func quotedEnds(s, quote, escape string, ends []int) {
	n := len(s)
	ends[n] = n
	for i := n - 1; i >= 0; i-- {
		switch {
		case escape != "" && strings.HasPrefix(s[i:], escape):
			j := i + len(escape)
			if j < n && s[j] == '\\' {
				j += len(escape)
			} else {
				j++
			}
			ends[i] = ends[min(j, n)]
		case !strings.HasPrefix(s[i:], quote):
			ends[i] = ends[i+1]
		case strings.HasPrefix(s[i+len(quote):], quote):
			ends[i] = ends[i+2*len(quote)]
		default:
			ends[i] = i + len(quote)
		}
	}
}

// certificateRE reads what comes before the names a certificate carries, in
// crypto/x509's error and in the hints diagnostic writes from it.
var certificateRE = regexp.MustCompile(`(?i)\bcert(?:ificate)? is (valid )?for\s+`)

// certificateReads returns where value lists the names on a certificate, each
// from the words before them. The names are the certificate's own text, any
// text at all, so where the name that was wanted follows them, as it does in
// what diagnostic and crypto/x509 write, everything up to it is one of them.
func certificateReads(value string) [][]int {
	var reads [][]int
	locs := certificateRE.FindAllStringSubmatchIndex(value, -1)
	for i, loc := range locs {
		to := len(value)
		if i+1 < len(locs) {
			to = locs[i+1][0]
		}
		names := value[loc[1]:to]
		n := strings.LastIndex(names, ", not ")
		if n < 0 && loc[2] < 0 && !strings.HasPrefix(names, "a different name") {
			n = strings.IndexFunc(names, func(c rune) bool { return unicode.IsSpace(c) || strings.ContainsRune(",:;", c) })
			if n < 0 {
				n = len(names)
			}
		}
		if n > 0 {
			reads = append(reads, []int{loc[0], loc[1] + n})
		}
	}
	return reads
}

func (r *redactor) redactCertificateNames(match string) string {
	at := certificateRE.FindStringIndex(match)[1]
	names := strings.Split(match[at:], ", ")
	for i, name := range names {
		if name != "…" && name != "another name" {
			names[i] = r.host(name)
		}
	}
	return match[:at] + strings.Join(names, ", ")
}

// A knownTable finds a known value by its spelling, so reading a text takes the
// same time however many there are. One spelling can be a key in two mappings,
// or in one that any case spells. The first in byte order is taken, then the
// first target, so the choice never depends on map iteration. Every alias
// begins with its namespace, so between two alias namespaces that tie is the
// namespace name: free text gives no context to choose one. A spelling that is
// also a recorded address does not reach this tie at all; see knownAlias.
type knownTable struct {
	// lengths holds, for a first byte, the lengths of the values that begin
	// with it, longest first.
	lengths [256][]int
	exact   map[string]replacement
	folded  map[foldedName]replacement
	// cut is whether a value has a byte that is no character, as one has that
	// was cut inside a character. Only it can end inside one of a text.
	cut bool
}

// A foldedName is a name in any case. Two cases of a letter can differ in
// length, and a name is only looked for where a text has one of its length.
type foldedName struct {
	length int
	name   string
}

// add puts pair in the table, in the place of the one that gave its value the
// pseudonym old.
func (t *knownTable) add(pair replacement, old string) {
	if t == nil || pair.from == "" {
		return
	}
	c, n := pair.from[0], len(pair.from)
	t.addLength(c, n)
	if !pair.fold {
		if held, ok := t.exact[pair.from]; !ok || pair.replaces(held, old) {
			t.exact[pair.from] = pair
		}
		return
	}
	if letter(c) {
		t.addLength(c^0x20, n)
	}
	t.cut = t.cut || strings.ContainsRune(pair.from, utf8.RuneError)
	key := foldedName{n, foldCase(pair.from)}
	if held, ok := t.folded[key]; !ok || pair.replaces(held, old) {
		t.folded[key] = pair
	}
}

func (t *knownTable) addLength(c byte, n int) {
	at, ok := slices.BinarySearchFunc(t.lengths[c], n, func(a, b int) int { return cmp.Compare(b, a) })
	if !ok {
		t.lengths[c] = slices.Insert(t.lengths[c], at, n)
	}
}

// find returns the replacement of text, whose folded spelling is folded.
func (t *knownTable) find(text, folded string) (replacement, bool) {
	pair, ok := t.exact[text]
	if other, any := t.folded[foldedName{len(text), folded}]; any && (!ok || other.before(pair)) {
		return other, true
	}
	return pair, ok
}

// replaces reports whether a, whose value had the pseudonym old, takes the place
// of held. Pseudonyms of one kind begin the same, so a new one stands to those
// of other kinds as the old one did.
func (a replacement) replaces(held replacement, old string) bool {
	return a.before(held) || held == (replacement{from: a.from, to: old, fold: a.fold})
}

func (a replacement) before(b replacement) bool {
	if (a.hidden == "") != (b.hidden == "") {
		return a.hidden == ""
	}
	return cmp.Or(cmp.Compare(a.from, b.from), cmp.Compare(a.to, b.to), cmp.Compare(a.hidden, b.hidden)) < 0
}

// foldCase returns one spelling for all the texts strings.EqualFold calls equal.
func foldCase(s string) string {
	return strings.Map(foldRune, s)
}

func foldRune(c rune) rune {
	if c < utf8.RuneSelf && !unicode.IsLetter(c) {
		return c
	}
	least := c
	for f := unicode.SimpleFold(c); f != c; f = unicode.SimpleFold(f) {
		least = min(least, f)
	}
	return least
}

// foldPlaces returns foldCase(s) and where in it each byte of s that begins a
// character is written. A byte inside a character is at -1.
func foldPlaces(s string) (string, []int) {
	at, to := make([]int, len(s)+1), 0
	for i := range at {
		at[i] = -1
	}
	for i, c := range s {
		at[i] = to
		to += utf8.RuneLen(foldRune(c))
	}
	at[len(s)] = to
	return foldCase(s), at
}

func (r *redactor) replacementTable() *knownTable {
	if r.replacements == nil {
		r.replacements = &knownTable{exact: map[string]replacement{}, folded: map[foldedName]replacement{}}
		if r.collecting {
			// What a recorded name ends in is no key, as in the SSID "Guest user".
			// Past maxKnownWork the walk goes on without, and learns more names.
			for kind, values := range r.originalAliases {
				for from := range values {
					r.replacements.add(replacement{from: from, to: from, fold: anyCase(kind)}, "")
				}
			}
		}
		for kind, values := range r.aliases {
			for from, to := range values {
				r.replacements.add(replacement{from: from, to: to, fold: anyCase(kind)}, "")
			}
		}
		for from, to := range r.ips {
			r.replacements.add(replacement{from: from, to: to}, "")
		}
		for key, name := range r.hidden {
			kind, _, _ := strings.Cut(key, "\x00")
			r.replacements.add(replacement{from: name, fold: anyCase(kind), hidden: kind}, "")
			if short := strings.TrimSuffix(name, "."); kind == "host" && short != name {
				r.replacements.add(replacement{from: short, fold: true, hidden: kind}, "")
			}
		}
	}
	return r.replacements
}

// maxKnownWork bounds what all the texts of a snapshot are searched for known
// values, some seconds at most. A recorded run stays far below it. One made to
// take longer, with thousands of names that each have a length of their own,
// loses the texts after that: nothing says they hold no name.
const maxKnownWork = 1 << 26

// knownSpans returns where value holds a known value. Longest key first at
// every position, so a fully qualified name is found before the short name
// inside it, and each match has to stand on its own: these keys are
// substrings of ordinary words often enough to matter, and an interface named
// "lo" must not turn "hello" into "helX".
func (r *redactor) knownSpans(value string) []span {
	table := r.replacementTable()
	if len(table.exact)+len(table.folded) == 0 {
		return nil
	}
	folded, at := foldPlaces(value)
	var spans, hosts []span
	for i := 0; i < len(value); {
		// No known value stands alone from inside a word: standsAlone's test
		// of where one begins, made once here for every value.
		if i > 0 && identifierByte(value[i-1]) && identifierByte(value[i]) {
			i++
			continue
		}
		for _, n := range table.lengths[value[i]] {
			if r.knownWork++; r.knownWork > maxKnownWork {
				return nil
			}
			if n > len(value)-i || !standsAlone(value, i, n) {
				continue
			}
			// Looking a long text up takes longer.
			r.knownWork += n / 16
			text, fold := value[i:i+n], ""
			if at[i] >= 0 && at[i+n] >= 0 {
				fold = folded[at[i]:at[i+n]]
			} else if table.cut {
				fold = foldCase(text)
			}
			pair, ok := table.find(text, fold)
			if !ok {
				continue
			}
			// A value inside the last one found is that one's. One that
			// begins inside it and ends past it is found too: neither can
			// be written whole, and the two are resolved together.
			if end := i + n; len(spans) == 0 || end > spans[len(spans)-1].end {
				spans = append(spans, span{kind: spanKnown, from: i, start: i, end: end, known: pair})
				if _, host := r.aliases["host"][pair.from]; (host || pair.hidden == "host") && (len(hosts) == 0 || end > hosts[len(hosts)-1].end) {
					// "db.nas01" is a host of its own, and what follows a
					// host as a port and a path is a URL's.
					from, to := hostRun(value, i, end)
					last, tail := hostTail(value, from, to, r.keys)
					if r.recorded[foldName(value[from:to])] {
						last, tail = pathTail(value, to)
					}
					if from < i || last > end {
						hosts = append(hosts, span{kind: spanHost, from: from, start: from, end: last, text: value[from:to], tail: tail, known: pair})
					}
				}
			}
			break
		}
		i++
	}
	return append(spans, hosts...)
}

// hostRun returns the whole of a dotted name that has a known host at
// value[start:end].
func hostRun(value string, start, end int) (int, int) {
	for start > 1 && value[start-1] == '.' && hostByte(value[start-2]) {
		for start--; start > 0 && hostByte(value[start-1]); {
			start--
		}
	}
	return start, hostRunEnd(value, end)
}

// hostRunEnd returns where the dotted name that goes on at end ends.
func hostRunEnd(value string, end int) int {
	for end+1 < len(value) && value[end] == '.' && hostByte(value[end+1]) {
		for end++; end < len(value) && hostByte(value[end]); {
			end++
		}
	}
	return end
}

func hostByte(c byte) bool { return identifierByte(c) || c >= utf8.RuneSelf }

// knownAlias returns what a known value is written as.
//
// A spelling recorded both as an address and in an alias namespace, an
// interface named "192.0.2.1" beside the address 192.0.2.1, is written as the
// address. That is what the text patterns read the spelling as, and it keeps
// one pseudonym for the token however the fields are ordered: aliases are
// allocated before the output walk and addresses during it, so the table
// alone would choose the alias in fields sanitized before the address was
// first met. A retained address would publish the alias original, so it keeps
// its alias. Both maps are keyed by canonical address, so an alias spelled
// "2001:DB8::1" or "::ffff:192.0.2.1" is looked up the same way.
func (r *redactor) knownAlias(pair replacement) string {
	if pair.hidden != "" {
		return r.alias(pair.hidden, pair.from)
	}
	key := pair.from
	if address, err := netip.ParseAddr(key); err == nil {
		key = address.Unmap().WithZone("").String()
	}
	if r.recordedIPs[key] && !r.retainIP[key] {
		return r.address(pair.from)
	}
	return pair.to
}

// standsAlone reports whether value[i:i+n] is a whole run rather than the
// middle of a longer identifier. A key that already begins or ends with a
// non-identifier character, such as a hostname's dot or an SSID's space,
// supplies that side's boundary itself.
func standsAlone(value string, i, n int) bool {
	if i > 0 && identifierByte(value[i-1]) && identifierByte(value[i]) {
		return false
	}
	if end := i + n; end < len(value) && identifierByte(value[end-1]) && identifierByte(value[end]) {
		return false
	}
	return true
}

func identifierByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '-'
}

// maxAddress is longer than any address is written.
const maxAddress = 64

// addressSpans returns the addresses in value, each without its port and
// brackets, which stay, and with its zone, which goes: a zone is the name of
// an interface.
func addressSpans(value string, keys keys) []span {
	var spans []span
	for i, end := 0, 0; i < len(value); {
		if !addressByte(value[i]) {
			i++
			continue
		}
		// One run can hold many addresses, and its end is found once.
		for end = max(end, i); end < len(value) && addressByte(value[end]); {
			end++
		}
		run := value[i:end]
		if !strings.ContainsAny(run, ".:") {
			i = end
			continue
		}
		// The end of a word can read as the start of an address after it, as
		// the "0" of "eth0:2001:db8::1" does. A "-" can stand between two
		// addresses, so what follows one is read whole.
		if word, rest, ok := strings.Cut(run, ":"); ok && !strings.Contains(word, ".") && i > 0 && value[i-1] != '-' && identifierByte(value[i-1]) {
			if i += len(word); addressLen(rest) > 0 {
				i++
			}
		}
		n := addressLen(value[i:end])
		if n == 0 {
			if n = strings.IndexByte(value[i:end], ':'); n < 0 {
				i = end
			} else {
				i += n + 1
			}
			continue
		}
		s := span{kind: spanAddress, from: i, start: i, end: i + n, text: value[i : i+n]}
		bracketed := i > 0 && value[i-1] == '['
		s.end = zoneEnd(value, s.end, bracketed)
		if bracketed && s.end < len(value) && value[s.end] == ']' {
			// Brackets are only written around IPv6, or to keep two addresses
			// apart.
			if address, _ := netip.ParseAddr(s.text); address.Unmap().Is4() && (i < 2 || !identifierByte(value[i-2])) {
				s.from, s.start, s.end = i-1, i-1, s.end+1
			}
		}
		s.end += len(gluedLabelRE.FindString(value[s.end:]))
		s.end, s.tail = hostTail(value, s.start, s.end, keys)
		spans = append(spans, s)
		i = s.end
	}
	return spans
}

// gluedLabelRE reads a name whose first label is only a "-", as in "::-.nas". No
// host is spelled so, but the address before it can end in what belongs to one.
var gluedLabelRE = regexp.MustCompile(`^-[-.]*\.(?:[\p{L}\p{M}\p{N}_.-]*[\p{L}\p{M}\p{N}_])`)

// addressLen returns how much of run, characters an address is written in, is
// an address at its start: the longest that a ":", or the punctuation that
// ends run, follows. What is left can be a port or another address.
func addressLen(run string) int {
	for n := min(len(run), maxAddress); n > 0; n-- {
		if n == len(run) || run[n] == ':' || run[n] == '.' && strings.Trim(run[n:min(len(run), n+maxAddress)], ".:") == "" {
			if _, err := netip.ParseAddr(run[:n]); err == nil {
				return n
			}
		}
	}
	return 0
}

// zoneEnd returns where the zone of the address that ends at end ends, or end
// when it has none. netip takes any zone at all and Go writes the name it was
// given, so where a zone ends is decided here. Linux refuses only "/", ":" and
// whitespace in an interface name, so a quote, a bracket, "#", "," or ";" can
// be part of one, and a zone is read on to the next of those, or in brackets
// to the "]". Punctuation at its end is the text's and stays: the "," of
// "fe80::1%wlan0, retrying" and the ")" of "(fe80::1%wlan0)". An address that
// begins in it, after punctuation, is read as an address.
func zoneEnd(value string, end int, bracketed bool) int {
	at := end + len(value[end:]) - len(strings.TrimLeft(value[end:min(len(value), end+maxAddress)], ".:")) - len(value[min(len(value), end+maxAddress):])
	if at >= len(value) || value[at] != '%' {
		return end
	}
	at++
	n, last := len(value), byte('%')
	closing := -1
	if bracketed {
		closing = strings.IndexByte(value[at:min(len(value), at+maxAddress*4)], ']')
	}
	for i, c := range value[at:] {
		if unicode.IsSpace(c) || unicode.IsControl(c) || i == closing || closing < 0 && (c == '/' || c == ':') {
			n = at + i
			break
		}
		if i > 0 && !identifierByte(last) && last < utf8.RuneSelf && last != '.' && c < utf8.RuneSelf && addressByte(value[at+i]) {
			to := at + i
			for to < len(value) && addressByte(value[to]) {
				to++
			}
			if addressLen(value[at+i:to]) > 0 {
				n = at + i
				break
			}
		}
		last = value[at+i]
	}
	if n == at+closing {
		return n
	}
	for n > at && value[n-1] < utf8.RuneSelf && !identifierByte(value[n-1]) {
		n--
	}
	if n == at {
		return end
	}
	return n
}

// pathTail returns where a URL with no scheme that has its host or address
// before end ends, and what is written after that host: "h.example:8443/a?b"
// is one, and "10.1.2.0/24" is not.
func pathTail(value string, end int) (int, string) {
	at := end
	if at < len(value) && value[at] == ']' {
		at++
	}
	if at < len(value) && value[at] == ':' {
		n := at + 1
		for n < len(value) && value[n] >= '0' && value[n] <= '9' {
			n++
		}
		if n > at+1 {
			at = n
		}
	}
	if at >= len(value) || value[at] != '/' && value[at] != '?' && value[at] != '#' {
		return end, ""
	}
	word := wordReader{value: value}
	last := word.end(at)
	if last <= at+1 || prefixLength(value[at+1:last]) {
		return end, ""
	}
	return last, value[end:at] + "/path"
}

// hostTail is pathTail for a host or address only the text names. After one with
// a credential's key in it, the port and what follows can be that credential.
func hostTail(value string, start, end int, keys keys) (int, string) {
	last, tail := pathTail(value, end)
	if strings.Contains(tail, ":") {
		for at := start + 1; at <= end; at++ {
			if _, ok := keys.ends[at]; ok {
				return end, ""
			}
		}
	}
	return last, tail
}

// hostSpans returns the names in value that have a dot in them, or that stand
// where a host does.
func hostSpans(value string, keys keys) []span {
	var spans []span
	// A name in the path of the last one is that one's.
	reach := 0
	for _, loc := range hostTextRE.FindAllStringIndex(value, -1) {
		if loc[0] < reach {
			continue
		}
		// The last labels can be some hostTextRE reads no host in, as in "nas.fritz.room2".
		stop := hostRunEnd(value, loc[1])
		end, tail := hostTail(value, loc[0], stop, keys)
		reach = end
		spans = append(spans, span{kind: spanHost, from: loc[0], start: loc[0], end: end, text: value[loc[0]:stop], tail: tail})
	}
	reach = 0
	for _, loc := range hostPlaceRE.FindAllStringSubmatchIndex(value, -1) {
		// Labels hostTextRE reads no host in can follow, as in "nas-10.1".
		start, end := max(loc[2], loc[4], loc[6], loc[8], loc[10]), hostRunEnd(value, max(loc[3], loc[5], loc[7], loc[9], loc[11]))
		// Network Doctor's own hint spells a proxy URL "user:pass@host".
		// "token:73915/x" is a key and its value. A host by that name is known by its field.
		_, key := keys.ends[end]
		if name := value[start:end]; start >= reach && name != "failed" && !strings.HasSuffix(value[:start], "user:pass@") && (loc[8] < 0 || !key) {
			end, tail := hostTail(value, start, end, keys)
			reach = end
			spans = append(spans, span{kind: spanHost, from: start, start: start, end: end, text: name, tail: tail})
		}
	}
	return spans
}

// identityKeyRE reads an identity's key and separator on their own, so a key
// in another identity's value is read too.
var identityKeyRE = regexp.MustCompile(`(?i)\b(user(?:[ _-]?(?:name|id))?|login|account|hostname|host|machine|domain|realm|workgroup|cn|e?ssid)'?\s*(?:` + separator + `)\s*`)

// identityKind returns the alias namespace of a key identityKeyRE reads.
func identityKind(key string) string {
	switch strings.ToLower(key) {
	case "ssid", "essid":
		return "ssid"
	case "host", "hostname", "machine", "domain", "realm", "workgroup", "cn":
		return "host"
	}
	return "user"
}
