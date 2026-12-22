package snapshot

import (
	"cmp"
	"encoding/binary"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	sharedIPv4Prefix    = netip.MustParsePrefix("100.64.0.0/10")
	siteLocalIPv6Prefix = netip.MustParsePrefix("fec0::/10")

	credentialHeaderRE = regexp.MustCompile(`(?im)\b(authorization|proxy-authorization|cookie|set-cookie)\\?["']?\s*[:=]\s*[^\r\n]*`)
	malformedStatusRE  = regexp.MustCompile(`(malformed HTTP status code )"(?:[^"\\]|\\.)*"`)
	credentialKeyRE    = regexp.MustCompile(`(?i)\b([A-Za-z0-9_-]*(?:password|passwd|passphrase|token|secret|api[-_]?key)[A-Za-z0-9_-]*)\\?["']?\s*[:=][:=>]*\s*`)
	authValueRE        = regexp.MustCompile(`(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=-]+|["'])`)
	privateKeyRE       = regexp.MustCompile(`(?is)-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?(?:-----END [^-\r\n]*PRIVATE KEY-----|$)`)
	urlTextRE          = regexp.MustCompile(`(?i)\b(?:https?|socks5h?|ssh)://[^\s"'<>\x00-\x1f]+`)
	urlUserinfoRE      = regexp.MustCompile(`://[^\s/?#"'<>]*@`)
	ipTextRE           = regexp.MustCompile(`\[[0-9A-Fa-f:.]+(?:%[0-9A-Za-z._-]*[0-9A-Za-z_-])?\](?::[0-9]+)?|[0-9A-Fa-f:.]+(?:%[0-9A-Za-z._-]*[0-9A-Za-z_-])?`)
	hostTextRE         = regexp.MustCompile(`(?i)\b[a-z0-9](?:[a-z0-9-]{0,62}\.)+(?:[a-z]{2,63}|local|internal|lan|home|test)\b`)
	identityTextRE     = regexp.MustCompile(`(?i)\b(username|user|hostname|host|machine|ssid)\s*[:=]\s*([^\s,;]+)`)
	certificateHostRE  = regexp.MustCompile(`(?i)\b(cert(?:ificate)? is for)\s+([^,:;\s]+)`)
	unixPathRE         = regexp.MustCompile(`(?m)(^|[\s("'=])(/[^\s,;)]*)`)
	windowsPathRE      = regexp.MustCompile(`(?im)(^|[\s("'=])([A-Z]:\\[^\s,;)]*)`)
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
		hostAliases:       map[string]string{},
		originalAliases:   map[string]map[string]bool{},
		ips:               map[string]string{},
		issuedIPAliases:   map[string]bool{},
		exhaustedIPs:      map[string]bool{},
		issuedPrefixes:    map[string]bool{},
		exhaustedPrefixes: map[string]bool{},
		prefixes:          map[string]string{},
		retainIP:          map[string]bool{},
		originalIPs:       map[string]bool{},
		recordedIPs:       map[string]bool{},
		originalPrefix:    map[string]bool{},
		prefixIPCounts:    map[string]uint32{},
		aliasCounters:     map[string]int{},
		ipCounters:        map[string]uint32{},
	}
	r.seedLocalIdentity()
	return r
}

func (r *redactor) finishCollection() {
	sort.SliceStable(r.prefixOrder, func(i, j int) bool { return r.prefixOrder[i].Bits() > r.prefixOrder[j].Bits() })
	r.collecting = false
	// Allocation waits until here, in the order the values were collected, so
	// every alias is chosen knowing every original in every alias namespace.
	for _, collected := range r.aliasOrder {
		alias := r.alias(collected.kind, collected.value)
		if collected.shortName != "" {
			r.mapAlias(r.aliases[collected.kind], collected.shortName, alias)
		}
	}
	// A spelling reserved in multiple alias namespaces needs every candidate
	// before free text can choose one. Allocate each affected namespace only
	// through its last ambiguous original, preserving earlier alias numbers.
	var ambiguous []aliasedValue
	kinds := make([]string, 0, len(r.originalAliases))
	for kind := range r.originalAliases {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	reservedIndex := make(map[aliasedValue]int, len(r.reservedOrder))
	for i, reserved := range r.reservedOrder {
		reservedIndex[aliasedValue{kind: reserved.kind, value: aliasKey(reserved.kind, reserved.value)}] = i + 1
	}
	eagerThrough := map[string]int{}
	for _, reserved := range r.reservedOrder {
		var matching []string
		for _, kind := range kinds {
			if r.originalAliases[kind][aliasKey(kind, reserved.value)] {
				matching = append(matching, kind)
			}
		}
		if len(matching) > 1 {
			for _, kind := range matching {
				eagerThrough[kind] = max(eagerThrough[kind], reservedIndex[aliasedValue{kind: kind, value: aliasKey(kind, reserved.value)}])
				ambiguous = append(ambiguous, aliasedValue{kind: kind, value: reserved.value})
			}
		}
	}
	for i, reserved := range r.reservedOrder {
		if i < eagerThrough[reserved.kind] {
			r.alias(reserved.kind, reserved.value)
		}
	}
	// A host's case-folded identity can match another namespace's spelling,
	// even when that exact host spelling was never reserved as a host.
	for _, candidate := range ambiguous {
		r.alias(candidate.kind, candidate.value)
	}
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
	collecting        bool
	aliases           map[string]map[string]string
	hostAliases       map[string]string // issued host alias, by aliasKey, to its original
	originalAliases   map[string]map[string]bool
	aliasOrder        []aliasedValue
	reservedOrder     []aliasedValue
	aliasCounters     map[string]int
	ips               map[string]string
	issuedIPAliases   map[string]bool
	exhaustedIPs      map[string]bool
	issuedPrefixes    map[string]bool
	exhaustedPrefixes map[string]bool
	ipCounters        map[string]uint32
	prefixes          map[string]string
	retainIP          map[string]bool
	originalIPs       map[string]bool
	recordedIPs       map[string]bool
	originalPrefix    map[string]bool
	prefixOrder       []netip.Prefix
	prefixIPCounts    map[string]uint32
	// replacements is aliases and ips as the sorted table knownSpans scans.
	// It is nil until built and again after any write to either mapping, which
	// is why every such write goes through mapAlias or mapIP.
	replacements []replacement
}

type replacement struct{ from, to string }

func (r *redactor) mapAlias(values map[string]string, value, alias string) {
	values[value] = alias
	r.replacements = nil
}

func (r *redactor) mapIP(key, alias string) {
	r.ips[key] = alias
	r.issuedIPAliases[alias] = true
	r.replacements = nil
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
					if prefix := supportPrefix(parsed); prefix.Bits() != 0 && !slices.Contains(r.prefixOrder, prefix) {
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
	r.aliasOrder = append(r.aliasOrder, aliasedValue{kind: kind, value: value})
}

// reserve records value as an original of kind's namespace. An unambiguous
// value outside an affected namespace is allocated when output first meets it.
//
// An original spelled like an address is also kept out of the address
// pseudonyms, the only generated values that can spell one. An interface
// named "198.18.0.1" is no address, but an address pseudonym equal to it
// would still publish that name. Only originalIPs changes: the spelling is
// not recorded as an address, so it keeps its own namespace everywhere else.
func (r *redactor) reserve(kind, value string) {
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

// underHostAlias returns the name a known host's alias was written into when
// host is labels in front of a host alias, as "db.corp.example.com" for
// "db.corp.host-2.invalid" where example.com is host-2.invalid.
func (r *redactor) underHostAlias(host string) string {
	for i := strings.IndexByte(host, '.'); i >= 0; {
		if original, ok := r.hostAliases[aliasKey("host", host[i+1:])]; ok {
			return host[:i+1] + original
		}
		next := strings.IndexByte(host[i+1:], '.')
		if next < 0 {
			break
		}
		i += 1 + next
	}
	return ""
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
	values := r.aliases[kind]
	if values == nil {
		values = map[string]string{}
		r.aliases[kind] = values
	}
	if alias := values[value]; alias != "" {
		return alias
	}
	// Another spelling of a mapped identity takes its alias, and is kept under
	// its own spelling too so knownSpans finds it in text.
	key := aliasKey(kind, value)
	for original, alias := range values {
		if aliasKey(kind, alias) == key {
			return value
		}
		if aliasKey(kind, original) == key {
			r.mapAlias(values, value, alias)
			return alias
		}
	}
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
	r.mapAlias(values, value, alias)
	if kind == "host" {
		r.hostAliases[aliasKey(kind, alias)] = value
	}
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
		r.reserveIP(value)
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
	for _, originalPrefix := range r.prefixOrder {
		if !originalPrefix.Contains(address) {
			continue
		}
		mappedPrefix, err := netip.ParsePrefix(r.prefix(originalPrefix.String()))
		if err != nil {
			break
		}
		// Pseudonym prefixes stay within one address class, but a broad
		// original prefix can span several. Individual class takes priority
		// over containment when the prefix's namespace is incompatible.
		if addressKind(mappedPrefix.Addr()) != addressKind(address) {
			break
		}
		for range aliasAttempts(mappedPrefix.Addr().BitLen() - mappedPrefix.Bits()) {
			r.prefixIPCounts[originalPrefix.String()]++
			alias := pseudonymWithin(mappedPrefix, r.prefixIPCounts[originalPrefix.String()]).String()
			if !r.originalIPs[alias] && !r.issuedIPAliases[alias] {
				r.mapIP(key, alias)
				return alias
			}
		}
		break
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
		for n := uint32(1); n <= maxAliasAttempts; n++ {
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

func (r *redactor) sanitizeURL(value string) string {
	if value == "" {
		return ""
	}
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" {
		return redactedURL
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

func (r *redactor) text(value string) string {
	if value == "" {
		return ""
	}
	scopedInput := strings.Contains(value, "%")
	value = r.redactSpans(value)
	value = replaceReads(value, passURL, urlTextRE, r.sanitizeURL)
	value = r.textAddresses(value, scopedInput)
	value = replaceReads(value, passHost, hostTextRE, func(host string) string {
		// Only an alias this redactor issued is kept: aliases are disjoint
		// from originals, so that is never someone's name. Any other name is,
		// also one an alias was written into. Labels in front of an alias are
		// the host it was written as, and take that host's alias; an alias
		// written against more of a name than that leaves a name of its own.
		if _, issued := r.hostAliases[aliasKey("host", host)]; issued {
			return host
		}
		if original := r.underHostAlias(host); original != "" {
			return r.alias("host", original)
		}
		return r.alias("host", host)
	})
	value = replaceReads(value, passCertificate, certificateHostRE, r.redactCertificateHost)
	value = replaceReads(value, passPath, unixPathRE, func(match string) string { return r.redactPath(match, "/") })
	value = replaceReads(value, passWindowsPath, windowsPathRE, func(match string) string { return r.redactPath(match, `:\`) })
	return r.failedScopes(value)
}

// The passes text runs after redactSpans, in order.
const (
	passURL = iota
	passAddress
	passHost
	passCertificate
	passPath
	passWindowsPath
)

// replaceReads writes re's matches in value as replace gives them, for the
// pass after redactSpans that is pass. A match that holds the start of what
// this pass or a later one reads, or ends right before it, and that runs on
// past the match, would hide it, as an alias for the URL in
// "https://h/x\u00a0certificate is for y" hides the certificate's name: what
// runs past is redacted after the match's replacement.
func replaceReads(value string, pass int, re *regexp.Regexp, replace func(string) string) string {
	matches := re.FindAllStringIndex(value, -1)
	if matches == nil {
		return value
	}
	reads := laterReads(value, pass)
	var b strings.Builder
	written, next := 0, 0
	for _, m := range matches {
		if m[0] < written {
			continue
		}
		b.WriteString(value[written:m[0]])
		b.WriteString(replace(value[m[0]:m[1]]))
		written = m[1]
		for next < len(reads) && reads[next][0] <= m[0] {
			next++
		}
		past := m[1]
		for i := next; i < len(reads) && reads[i][0] <= past; i++ {
			past = max(past, reads[i][1])
		}
		if past > m[1] {
			b.WriteString("<redacted>")
			written = past
		}
	}
	b.WriteString(value[written:])
	return b.String()
}

// continuedValueRE reads a separator on the line after a redacted secret.
var continuedValueRE = regexp.MustCompile(`^[ \t]*[:=][:=>]*[ \t]*`)

// authNextRE reads the word after a word naming a scheme, as in "Basic proxy x".
var authNextRE = regexp.MustCompile(`^\s+(?:[A-Za-z0-9._~+/=-]+|["'])`)

// schemeNames are words that, after "basic" or "bearer", name the scheme
// rather than carry its credential, as Network Doctor's own proxy findings
// write them: "proxy rejected Basic authentication", "only supports Basic
// proxy authentication". The word after one is read as the scheme word's.
var schemeNames = map[string]bool{"authentication": true, "challenge": true, "challenges": true, "proxy": true}

// A span is text support output does not keep as written. Every span is
// found in the original text before any is replaced, so no pattern reads
// another's replacement: a marker one writes is never taken for a key, and
// a name one would split is still whole when the next looks for it.
type span struct {
	kind int
	// from is where what found the span begins: a secret's key, scheme word
	// or header name, an identity's key, a URL's scheme. Something that holds
	// all of [from, end) holds the whole thing found, not only its value.
	from int
	// [start, end) is what output replaces: a secret's separator and value,
	// an identity's, a known value, a URL's scheme and "://".
	start, end int
	// value is where an identity's value begins, reach where a URL ends.
	value, reach int
	// lead and marker are written for a secret, lead first.
	lead, marker string
	// known is a known value's replacement; identity an identity's namespace.
	known    replacement
	identity string
}

const (
	spanSecret = iota + 1
	spanIdentity
	spanURL
	spanKnown
)

// overlapStart is where a span begins for the spans it can touch. An
// identity's key counts: a known value or secret over it leaves the value
// with no key the identity pass reads.
func (s span) overlapStart() int {
	if s.kind == spanIdentity {
		return s.from
	}
	return s.start
}

// redactedEnd is where a span ends once it is redacted: a URL whose scheme a
// name or secret overlaps loses the rest of the URL with it, which the URL
// pass could no longer read.
func (s span) redactedEnd() int {
	if s.kind == spanURL {
		return s.reach
	}
	return s.end
}

// redactSpans replaces the secrets and known values of value, and the
// identities and URLs they touch, in one pass over spans read from the
// original text. Spans that overlap form one component, decided as a whole:
//
//   - A secret, identity or URL that lies wholly inside a known value is part
//     of that name, as "Cookie: x" is of the SSID "Lab Cookie: x", and goes
//     with it. This is decided first.
//   - A component that holds a secret is redacted from its first span to its
//     last: a known value or identity that only overlaps a secret, as the
//     SSID "Home WiFi" does the passphrase "Home" read in "passphrase: Home
//     WiFi", cannot be written whole without writing part of the secret.
//   - Otherwise each known value is replaced by its alias, and an identity or
//     URL left whole is left to its own pass, unless a known value took the
//     identity's key, as the SSID "Guest user" does in "Guest user: alice";
//     its value is then named here. A name over a URL's scheme, or over an
//     identity's key and part of its value, redacts the component instead.
func (r *redactor) redactSpans(value string) string {
	secrets, known, identities := secretSpans(value), r.knownSpans(value), identitySpans(value)
	// Text quoted the way Go quotes it, as an error's %q of a line it read
	// is, spells a newline \n and a quote \", where a key, scheme word or
	// name next to them is not found. It is also read as the text it
	// quotes, and what that reading finds is redacted where it is written.
	if decoded, at, ok := goDecoded(value); ok {
		secrets = append(secrets, atSpans(secretSpans(decoded), at)...)
		known = append(known, atSpans(r.knownSpans(decoded), at)...)
		slices.SortFunc(known, func(a, b span) int { return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(b.end, a.end)) })
		// A known value both readings find, or one inside a longer one, is
		// the longer one's.
		kept := known[:0]
		for _, k := range known {
			if len(kept) == 0 || k.end > kept[len(kept)-1].end {
				kept = append(kept, k)
			}
		}
		known = kept
	}
	if len(secrets) == 0 && len(known) == 0 && len(identities) == 0 {
		return value
	}
	var urls []span
	if strings.Contains(value, "://") {
		urls = urlSpans(value)
		// A known value spelled as a URL's scheme, the SSID "https" in
		// "https://", is that scheme there, and the URL pass reads it.
		u := 0
		known = slices.DeleteFunc(known, func(k span) bool {
			for u < len(urls) && urls[u].end <= k.start {
				u++
			}
			return u < len(urls) && urls[u].start <= k.start && k.end <= urls[u].end
		})
	}
	spans := make([]span, 0, len(secrets)+len(known))
	add := func(s span, end int) {
		if !insideKnown(known, s.from, end) {
			spans = append(spans, s)
		}
	}
	for _, s := range secrets {
		add(s, s.end)
	}
	for _, s := range identities {
		add(s, s.end)
	}
	for _, s := range urls {
		add(s, s.reach)
	}
	spans = append(spans, known...)
	slices.SortStableFunc(spans, func(a, b span) int {
		return cmp.Or(cmp.Compare(a.overlapStart(), b.overlapStart()), cmp.Compare(b.end, a.end))
	})

	var text *valueText
	var reads [][3]int
	// readPast returns where what the passes after this one read ends, when
	// it begins inside or right after [start, end), which is written over,
	// and runs on past it; -1 when nothing does. A URL, certificate name or
	// path is read only from its start, after a delimiter, and once that is
	// written over what is left of it is read as nothing: an alias for the
	// SSID ":" in ":https://x" leaves "ssid-1https://x", which holds no URL
	// the URL pass reads, and a marker for the credential in "basic
	// certificate is for x" leaves no certificate name.
	//
	// A region read again as it grows is read on from where it was left.
	lastStart, lastRead, lastPast := -1, 0, 0
	readPast := func(start, end int) int {
		if reads == nil {
			reads = laterReads(value, passURL)
		}
		i, past := lastRead, max(lastPast, end)
		if start != lastStart {
			i, _ = slices.BinarySearchFunc(reads, start, func(read [3]int, at int) int { return cmp.Compare(read[0], at) })
			past = end
		}
		for ; i < len(reads) && reads[i][0] <= past; i++ {
			if reads[i][0] >= start+reads[i][2] {
				past = max(past, reads[i][1])
			}
		}
		lastStart, lastRead, lastPast = start, i, past
		if past > end {
			return past
		}
		return -1
	}
	var b strings.Builder
	written := 0
	write := func(start, end int, text string) {
		b.WriteString(value[written:start])
		b.WriteString(text)
		written = end
	}
	// redacting is a redacted region not yet written, which a later
	// component can still extend: [rStart, rEnd), written as rText.
	redacting, rStart, rEnd, rText := false, 0, 0, ""
	for i := 0; i < len(spans); {
		// Secrets that only touch are one component too, so a value read on
		// past its key's, as in "wg-secret: api_key = x", is one marker.
		j, end, secretEnd := i+1, spans[i].end, -1
		if spans[i].kind == spanSecret {
			secretEnd = spans[i].end
		}
		for ; j < len(spans) && (spans[j].overlapStart() < end || spans[j].kind == spanSecret && spans[j].start == secretEnd); j++ {
			end = max(end, spans[j].end)
			if spans[j].kind == spanSecret {
				secretEnd = max(secretEnd, spans[j].end)
			}
		}
		component := spans[i:j]
		i = j
		if redacting && component[0].overlapStart() < rEnd {
			for _, s := range component {
				rEnd = max(rEnd, s.redactedEnd())
			}
			if e := readPast(rStart, rEnd); e >= 0 {
				rEnd = e
			}
			continue
		}
		if redacting {
			write(rStart, rEnd, rText)
			redacting = false
		}
		if ops, ok := r.nameSpans(value, component); ok && !readsPastInside(ops, readPast) {
			for _, op := range ops {
				write(op.start, op.end, op.lead)
			}
			// What the last name was written over the start of is redacted
			// after it, and a later span inside that joins the redaction.
			if n := len(ops); n > 0 {
				if e := readPast(ops[n-1].start, ops[n-1].end); e >= 0 {
					redacting, rStart, rEnd, rText = true, ops[n-1].end, e, "<redacted>"
				}
			}
			continue
		}
		redacting, rStart, rEnd = true, len(value), 0
		lead, marker, keyed := "", "", false
		for _, s := range component {
			rEnd = max(rEnd, s.redactedEnd())
			start := s.start
			if start < rStart {
				rStart, lead = start, ""
				switch s.kind {
				case spanSecret:
					lead = s.lead
				case spanIdentity:
					lead = "="
				}
			}
			if marker == "" && s.kind == spanSecret {
				marker = s.marker
			}
			// Only a key's value can be given one of its own; a scheme's
			// credential is one word, and what follows it is the text's.
			keyed = keyed || s.kind == spanSecret && s.lead == "="
		}
		// A separator after a key's value, or after a name the value ran on
		// into, as in "passphrase: Home Lab = x" or "passphrase: Bearer x: y",
		// gives it a value of its own, which is read as the key's value is
		// and redacted with it.
		for keyed {
			sep := continuedValueRE.FindStringIndex(value[rEnd:])
			if sep == nil {
				break
			}
			at := rEnd + sep[1]
			if text == nil {
				text = newValueText(value)
			}
			n := text.valueEnd(at)
			if n == 0 {
				break
			}
			rEnd = at + n
		}
		if e := readPast(rStart, rEnd); e >= 0 {
			rEnd = e
		}
		// Only userinfo is dropped without a marker, and only on its own.
		if marker == "" && (len(component) > 1 || component[0].kind != spanSecret) {
			marker = "<redacted>"
		}
		rText = lead + marker
	}
	if redacting {
		write(rStart, rEnd, rText)
	}
	b.WriteString(value[written:])
	return b.String()
}

// readsPastInside reports whether a name other than the last of ops is
// written over the start of what the passes after this one read.
func readsPastInside(ops []span, readPast func(start, end int) int) bool {
	for _, op := range ops[:max(len(ops)-1, 0)] {
		if readPast(op.start, op.end) >= 0 {
			return true
		}
	}
	return false
}

// laterReads returns where, in value, pass and the passes after it read a
// URL, a certificate name, a path or an address, ordered by where each
// begins, and how far after a write's start one must begin to be read past
// it. Each is read only from its start: a URL, certificate name or path after
// a delimiter, an address as a run of the characters one is written in, which
// a name written before it, as "ssid-1" is in "ssid-12001:db8::1", runs into.
// An address that begins where a write does is the address written there, a
// known address, which the address pass reads again with its port.
//
// A read is listed wherever a pass could begin one, also inside another: a
// write can end the read that held it, and it is then read from there. In
// "https://u:p~q@h/a\u00a0Lab,https://x/y", Go-quoted, the userinfo's marker
// ends the first URL, and the second is read from its scheme, which an alias
// for "Lab," written against it would hide.
func laterReads(value string, pass int) [][3]int {
	reads := [][3]int{}
	// runEnd returns where the run of bytes stop does not end, from from on,
	// ends. Reads are listed in order, so one run is scanned once.
	runFrom, runTo := -1, -1
	runEnd := func(from int, stop func(byte) bool) int {
		if from >= runFrom && from <= runTo {
			return runTo
		}
		runFrom, runTo = from, from
		for runTo < len(value) && !stop(value[runTo]) {
			runTo++
		}
		return runTo
	}
	if pass <= passURL && strings.Contains(value, "://") {
		for at := 0; ; {
			k := strings.Index(value[at:], "://")
			if k < 0 {
				break
			}
			k += at
			at = k + 3
			s := k
			for s > 0 && k-s < 8 && regexpWordByte(value[s-1]) {
				s--
			}
			if s > 0 && regexpWordByte(value[s-1]) || !urlTextScheme(value[s:k]) {
				continue
			}
			if end := runEnd(k+3, urlStop); end > k+3 {
				reads = append(reads, [3]int{s, end, 0})
			}
		}
	}
	runFrom, runTo = -1, -1
	if pass <= passCertificate && strings.Contains(value, " is for") {
		for _, loc := range certificatePrefixRE.FindAllStringIndex(value, -1) {
			if end := runEnd(loc[1], certificateHostStop); end > loc[1] {
				reads = append(reads, [3]int{loc[0], end, 0})
			}
		}
	}
	runFrom, runTo = -1, -1
	if pass <= passPath && strings.IndexByte(value, '/') >= 0 {
		for p := 0; p < len(value); p++ {
			if value[p] == '/' && (p == 0 || pathDelimiter(value[p-1])) {
				reads = append(reads, [3]int{p, runEnd(p+1, pathStop), 0})
			}
		}
	}
	runFrom, runTo = -1, -1
	if pass <= passWindowsPath && strings.Contains(value, `:\`) {
		for p := 0; p+2 < len(value); p++ {
			c := value[p] | 0x20
			if c >= 'a' && c <= 'z' && value[p+1] == ':' && value[p+2] == '\\' && (p == 0 || pathDelimiter(value[p-1])) {
				reads = append(reads, [3]int{p, runEnd(p+3, pathStop), 0})
			}
		}
	}
	// ipTextRE reads an unbracketed address as the whole run of the
	// characters one is written in, with any zone after it.
	for i := 0; pass <= passAddress && i < len(value); {
		if !addressByte(value[i]) {
			i++
			continue
		}
		j := i
		for j < len(value) && addressByte(value[j]) {
			j++
		}
		if j < len(value) && value[j] == '%' {
			for j++; j < len(value) && (identifierByte(value[j]) || value[j] == '.'); j++ {
			}
		}
		if run := value[i:j]; strings.ContainsAny(run, ".:") && (strings.Contains(run, "%") || textAddressParses(run)) {
			reads = append(reads, [3]int{i, j, 1})
		}
		i = j
	}
	slices.SortFunc(reads, func(a, b [3]int) int { return cmp.Compare(a[0], b[0]) })
	return reads
}

// certificatePrefixRE reads what certificateHostRE reads before the name.
var certificatePrefixRE = regexp.MustCompile(`(?i)\bcert(?:ificate)? is for\s+`)

// urlTextScheme reports whether urlTextRE reads scheme as a URL's.
func urlTextScheme(scheme string) bool {
	for _, s := range [...]string{"http", "https", "socks5", "socks5h", "ssh"} {
		if strings.EqualFold(scheme, s) {
			return true
		}
	}
	return false
}

// regexpWordByte reports whether c is a word character to a regexp \b.
func regexpWordByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

// regexpSpace reports whether c is \s to a regexp.
func regexpSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

// urlStop, certificateHostStop and pathStop report where urlTextRE, the name
// certificateHostRE reads, and unixPathRE and windowsPathRE end a read.
func urlStop(c byte) bool {
	return regexpSpace(c) || c < 0x20 || c == '"' || c == '\'' || c == '<' || c == '>'
}

func certificateHostStop(c byte) bool {
	return regexpSpace(c) || c == ',' || c == ':' || c == ';'
}

func pathStop(c byte) bool { return regexpSpace(c) || c == ',' || c == ';' || c == ')' }

// pathDelimiter reports whether unixPathRE and windowsPathRE read a path
// after c.
func pathDelimiter(c byte) bool {
	return regexpSpace(c) || c == '(' || c == '"' || c == '\'' || c == '='
}

// addressByte reports whether ipTextRE reads c as part of an address.
func addressByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.'
}

// nameSpans returns what a component with no secret writes: each known
// value's alias, and the value of an identity a known value took the key of.
// It reports false when the component holds a secret or cannot be written
// that way, and is redacted instead.
func (r *redactor) nameSpans(value string, component []span) ([]span, bool) {
	var known, identities, urls []span
	for _, s := range component {
		switch s.kind {
		case spanSecret:
			return nil, false
		case spanKnown:
			known = append(known, s)
		case spanIdentity:
			identities = append(identities, s)
		case spanURL:
			urls = append(urls, s)
		}
	}
	// overlapping returns the known values that overlap [from, to), from
	// the first one that can, and where the next search can begin.
	overlapping := func(first, from, to int) ([]span, int) {
		for first < len(known) && known[first].end <= from {
			first++
		}
		last := first
		for last < len(known) && known[last].start < to {
			last++
		}
		return known[first:last], first
	}
	first := 0
	for _, u := range urls {
		var over []span
		if over, first = overlapping(first, u.start, u.end); len(over) > 0 {
			return nil, false
		}
	}
	dropped := map[int]bool{}
	var ops []span
	first = 0
	for _, id := range identities {
		var over []span
		over, first = overlapping(first, id.from, id.end)
		keyEnd := -1
		for _, k := range over {
			if k.start >= id.value {
				continue
			}
			if k.end > id.value {
				return nil, false
			}
			keyEnd = max(keyEnd, k.end)
		}
		for _, k := range over {
			if k.start >= id.value {
				if k.end > id.end {
					return nil, false
				}
				dropped[k.start] = true
			}
		}
		named := r.nameIdentity("", id.identity, value[id.value:id.end])
		ops = append(ops, span{start: max(keyEnd, id.start), end: id.end, lead: named})
	}
	for _, k := range known {
		if !dropped[k.start] {
			ops = append(ops, span{start: k.start, end: k.end, lead: r.knownAlias(k.known)})
		}
	}
	slices.SortFunc(ops, func(a, b span) int { return cmp.Compare(a.start, b.start) })
	// Names that overlap cannot each be written whole.
	for i := 1; i < len(ops); i++ {
		if ops[i].start < ops[i-1].end {
			return nil, false
		}
	}
	return ops, true
}

// goDecoded returns value read as the inside of a Go-quoted string, and for
// each byte of that reading, and for its end, where in value it is written.
// ok is false when value has no escape to read.
func goDecoded(value string) (decoded string, at []int, ok bool) {
	if strings.IndexByte(value, '\\') < 0 {
		return "", nil, false
	}
	b := make([]byte, 0, len(value))
	at = make([]int, 0, len(value)+1)
	for i := 0; i < len(value); {
		if value[i] == '\\' {
			if c, multibyte, tail, err := strconv.UnquoteChar(value[i:], '"'); err == nil {
				switch {
				case multibyte:
					b = utf8.AppendRune(b, c)
				case c >= 0 && c <= 0xff:
					// \x and octal escapes spell a byte.
					b = append(b, byte(c))
				}
				for len(at) < len(b) {
					at = append(at, i)
				}
				i = len(value) - len(tail)
				ok = true
				continue
			}
		}
		b = append(b, value[i])
		at = append(at, i)
		i++
	}
	return string(b), append(at, len(value)), ok
}

// atSpans moves spans found in a reading of a text to where at says that
// reading's bytes are written in the text.
func atSpans(spans []span, at []int) []span {
	for i := range spans {
		s := &spans[i]
		s.from, s.start, s.end, s.value, s.reach = at[s.from], at[s.start], at[s.end], at[s.value], at[s.reach]
	}
	return spans
}

// insideKnown reports whether [from, end) lies inside one known value.
// known is sorted and its spans do not overlap.
func insideKnown(known []span, from, end int) bool {
	i := sort.Search(len(known), func(i int) bool { return known[i].start > from }) - 1
	return i >= 0 && known[i].end >= end
}

// secretSpans returns the credentials in value, each as the span output
// replaces with its lead and marker.
func secretSpans(value string) []span {
	t := newValueText(value)
	var spans []span
	secret := func(from, start, end int, lead, marker string) {
		spans = append(spans, span{kind: spanSecret, from: from, start: start, end: end, lead: lead, marker: marker})
	}
	// net/http names a response line with no three-digit status code by its
	// second word alone, quoted. Whatever came before that word, a credential
	// key among it, is gone, so nothing could tell a secret there from a
	// typo. The word is dropped and the error kept.
	for _, loc := range malformedStatusRE.FindAllStringSubmatchIndex(value, -1) {
		secret(loc[0], loc[3], loc[1], "", "<redacted>")
	}
	// A key block cut off before its END line is redacted to the end.
	if strings.Contains(value, "-----") {
		for _, loc := range privateKeyRE.FindAllStringIndex(value, -1) {
			secret(loc[0], loc[0], loc[1], "", "<private-key-redacted>")
		}
	}
	// A header name still counts in quotes: "Cookie": in JSON, or \"Cookie\":
	// once a Go error has quoted that JSON again.
	for _, loc := range credentialHeaderRE.FindAllStringSubmatchIndex(value, -1) {
		secret(loc[0], loc[3], loc[1], ": ", "<redacted>")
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
		for schemeNames[strings.ToLower(word)] {
			next := authNextRE.FindString(value[start+len(word):])
			if next == "" {
				break
			}
			start += len(word) + len(next) - len(strings.TrimLeft(next, "\t\n\f\r "))
			word = t.authWord(start)
		}
		if word != "" && !schemeNames[strings.ToLower(word)] {
			secret(from, scheme, start+len(word), " ", "<redacted>")
		}
		at = scheme
	}
	for _, loc := range credentialKeyRE.FindAllStringSubmatchIndex(value, -1) {
		// A key with nothing after its separator names no value.
		if n := t.valueEnd(loc[1]); n > 0 {
			secret(loc[0], loc[3], loc[1]+n, "=", "<redacted>")
		}
	}
	// Userinfo in any scheme, postgres:// and ftp:// among the ones urlTextRE
	// leaves to the host pattern, and after a scheme run into the word before
	// it, as in "x_postgres://", which no word boundary separates.
	for _, loc := range urlUserinfoRE.FindAllStringIndex(value, -1) {
		secret(loc[0], loc[0]+len("://"), loc[1], "", "")
	}
	return spans
}

// authWord returns the credential at the start of s, which follows a scheme
// word: a quoted one through its closing quote, any other to the next
// whitespace, without the punctuation that ends the sentence around it.
func (t *valueText) authWord(from int) string {
	t.index()
	s := t.s[from:]
	n := t.runs[from] - from
	word := s[n:]
	if end := strings.IndexAny(word, " \t\n\f\r"); end >= 0 {
		word = word[:end]
	}
	return s[:n] + strings.TrimRight(word, `,;:.)]}"'`)
}

// identitySpans returns the identities identityKeys reads in value.
func identitySpans(value string) []span {
	var spans []span
	for _, id := range identityKeys(value) {
		spans = append(spans, span{kind: spanIdentity, from: id.from, start: id.from + len(id.key), value: id.start, end: id.end, identity: identityKind(id.key)})
	}
	return spans
}

// urlSpans returns the URLs in value, each as its scheme and "://".
func urlSpans(value string) []span {
	var spans []span
	for _, loc := range urlTextRE.FindAllStringIndex(value, -1) {
		scheme := loc[0] + strings.Index(value[loc[0]:loc[1]], "://") + len("://")
		spans = append(spans, span{kind: spanURL, from: loc[0], start: loc[0], end: scheme, reach: loc[1]})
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
func (t *valueText) opensQuote(i int) bool {
	s := t.s
	switch {
	case s[i] == '"' && i < t.last[0], s[i] == '\'' && i < t.last[1]:
		return i+1 < len(s) && strings.IndexByte(" \t\n\f\r,;:.)]}", s[i+1]) < 0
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

func (r *redactor) redactCertificateHost(match string) string {
	parts := certificateHostRE.FindStringSubmatch(match)
	if len(parts) != 3 {
		return match
	}
	return parts[1] + " " + r.alias("host", parts[2])
}

// replacementTable returns the known values longest first, equal lengths in
// byte order. One spelling can be a key in two mappings, so the target breaks
// the last tie and the order never depends on map iteration. Every alias
// begins with its namespace, so between two alias namespaces that tie is the
// namespace name: free text gives no context to choose one. A spelling that is
// also a recorded address does not reach this tie at all; see knownAlias.
func (r *redactor) replacementTable() []replacement {
	if r.replacements != nil {
		return r.replacements
	}
	pairs := make([]replacement, 0)
	for _, values := range r.aliases {
		for from, to := range values {
			pairs = append(pairs, replacement{from, to})
		}
	}
	for from, to := range r.ips {
		pairs = append(pairs, replacement{from, to})
	}
	slices.SortFunc(pairs, func(a, b replacement) int {
		return cmp.Or(cmp.Compare(len(b.from), len(a.from)), cmp.Compare(a.from, b.from), cmp.Compare(a.to, b.to))
	})
	r.replacements = pairs
	return pairs
}

// knownSpans returns where value holds a known value. Longest key first at
// every position, so a fully qualified name is found before the short name
// inside it, and each match has to stand on its own: these keys are
// substrings of ordinary words often enough to matter, and an interface named
// "lo" must not turn "hello" into "helX".
func (r *redactor) knownSpans(value string) []span {
	pairs := r.replacementTable()
	if len(pairs) == 0 {
		return nil
	}
	var scoped [][]int
	if strings.Contains(value, "%") {
		for _, loc := range ipTextRE.FindAllStringIndex(value, -1) {
			run := value[loc[0]:loc[1]]
			if strings.Contains(run, "%") && textAddressParses(run) {
				scoped = append(scoped, loc)
			} else if strings.HasPrefix(value[loc[1]:], "%") {
				if address, err := netip.ParseAddr(run); err == nil && address.Is6() {
					scoped = append(scoped, loc)
				}
			}
		}
	}
	var spans []span
	for i := 0; i < len(value); {
		for len(scoped) > 0 && scoped[0][1] <= i {
			scoped = scoped[1:]
		}
		// No known value stands alone from inside a word: standsAlone's test
		// of where one begins, made once here for every value.
		if i > 0 && identifierByte(value[i-1]) && identifierByte(value[i]) {
			i++
			continue
		}
		for _, pair := range pairs {
			if pair.from == "" || !strings.HasPrefix(value[i:], pair.from) ||
				!standsAlone(value, i, len(pair.from)) || splitsSchemeSeparator(value, i, len(pair.from)) {
				continue
			}
			// Let the address pass read a scoped address whole. A known host
			// prefix can otherwise consume its first bytes and leave a new,
			// differently named address in each later field.
			splitsScoped := false
			for _, span := range scoped {
				if span[0] >= i+len(pair.from) {
					break
				}
				if i < span[1] && (i > span[0] || i+len(pair.from) < span[1]) {
					splitsScoped = true
					break
				}
			}
			if splitsScoped {
				continue
			}
			// A value inside the last one found is that one's. One that
			// begins inside it and ends past it is found too: neither can
			// be written whole, and the two are resolved together.
			if end := i + len(pair.from); len(spans) == 0 || end > spans[len(spans)-1].end {
				spans = append(spans, span{kind: spanKnown, from: i, start: i, end: end, known: pair})
			}
			break
		}
		i++
	}
	return spans
}

// splitsSchemeSeparator reports whether value[i:i+n] begins inside a "://"
// or lies within one, as the path "/admin" does in "postgres://admin:x@db".
// What follows "://" is a URL's userinfo or host, not that path, and a
// name taken across the separator would leave no URL for the userinfo and
// host patterns to read.
func splitsSchemeSeparator(value string, i, n int) bool {
	for d := 0; d <= 2 && d <= i; d++ {
		if strings.HasPrefix(value[i-d:], "://") && (d > 0 || n <= len("://")) {
			return true
		}
	}
	return false
}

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

// textAddresses pseudonymizes the address-shaped runs of text. A scoped
// IPv6 address, which Go writes as "[fe80::1%wlan0]:53" in a dial error,
// reaches textAddress with its zone as far as the pattern reads one: an
// interface name or numeric scope of letters, digits, ".", "_" and "-". A
// name can hold more than that, "veth@peer" among them, so the zone of an
// address that parsed is read on to the end of its word by zoneRest and
// dropped with the rest, and nothing of the name but the punctuation that
// ends it is left beside the pseudonym. The collection and output passes
// resume after the same zone boundary, so each later address gets the same
// scanning opportunity. A candidate that does not parse is left for
// failedScopes, but a valid address after its colon is still read. Text with
// no "%" is read exactly as the pattern alone reads it.
func (r *redactor) textAddresses(value string, scopedInput bool) string {
	var b strings.Builder
	afterScoped := false
	// What a written address and a zone dropped after it would hide is
	// redacted after them, as replaceReads does. An address is read as a
	// whole run, so only what the passes after this one read can run past it.
	input := value
	var reads [][3]int
	next := 0
	for {
		loc := ipTextRE.FindStringIndex(value)
		if loc == nil {
			b.WriteString(value)
			return b.String()
		}
		if reads == nil {
			reads = laterReads(input, passHost)
		}
		at := len(input) - len(value)
		b.WriteString(value[:loc[0]])
		if loc[0] > 0 {
			afterScoped = false
		}
		run, rest := value[loc[0]:loc[1]], value[loc[1]:]
		if colon := strings.IndexByte(run, ':'); scopedInput && loc[0] > 0 && colon > 0 &&
			identifierByte(value[loc[0]-1]) && strings.ContainsRune("abcdefABCDEF", rune(run[0])) &&
			textAddressParses(run[colon+1:]) {
			// A known alias can end in a hex letter and touch the address
			// after a scoped value. Keep the alias's last letter and colon.
			address, _ := r.textAddress(run[colon+1:])
			b.WriteString(run[:colon+1] + address)
			afterScoped = false
		} else if address, ok := r.textAddress(run); ok {
			if afterScoped && loc[0] == 0 && strings.HasPrefix(run, "[") && !strings.HasPrefix(address, "[") {
				// Here the brackets separate two adjacent addresses. Keep
				// them so failedScopes can still read the first one.
				_, port, _ := strings.Cut(run, "]")
				address = "[" + strings.TrimSuffix(address, port) + "]" + port
			}
			b.WriteString(address)
			afterScoped = strings.Contains(run, "%")
			// The collection pass reads the zone as text, so an address in
			// it is reserved, and a path or a label around it is collected
			// with it, as knownSpans will meet it in text sanitized later.
			// A zone dropped here is read all the same, so what it holds is
			// named as it is wherever else it appears.
			if !strings.HasPrefix(run, "[") {
				drop, tail := zoneRest(run, rest, loc[0] > 0 && value[loc[0]-1] == '[')
				if drop > 0 {
					afterScoped = true
				}
				r.text(rest[:drop])
				if r.collecting {
					b.WriteString(rest[:drop+tail])
				} else {
					b.WriteString(rest[drop : drop+tail])
				}
				rest = rest[drop+tail:]
			}
		} else {
			recovered := false
			if afterScoped {
				// A delimiter can begin an invalid run and hide the valid
				// address immediately after it. Retry at each colon boundary.
				for i := 1; i < len(run); i++ {
					if run[i-1] != ':' {
						continue
					}
					if address, ok := r.textAddress(run[i:]); ok {
						b.WriteString(run[:i])
						b.WriteString(address)
						recovered = true
						break
					}
				}
			}
			if !recovered {
				b.WriteString(run)
			}
			afterScoped = strings.Contains(run, "%")
		}
		end := len(input) - len(rest)
		for next < len(reads) && reads[next][0] <= at+loc[0] {
			next++
		}
		past := end
		for i := next; i < len(reads) && reads[i][0] <= past; i++ {
			past = max(past, reads[i][1])
		}
		if past > end {
			b.WriteString("<redacted>")
			rest = input[past:]
		}
		value = rest
	}
}

// failedScopes reads again what a candidate with a zone hid when it did not
// parse: the address before the "%", which netip will not scope when it is
// IPv4, and the zone after it, where "100%x10.9.8.7" carries an address. It
// runs after every other text pattern, so what it redacts changes nothing
// they read: a path or a label holding such a candidate was named for the
// same text it is named for elsewhere, and knownSpans finds it there too.
func (r *redactor) failedScopes(value string) string {
	var b strings.Builder
	for {
		loc := ipTextRE.FindStringIndex(value)
		if loc == nil {
			b.WriteString(value)
			return b.String()
		}
		b.WriteString(value[:loc[0]])
		run, rest := value[loc[0]:loc[1]], value[loc[1]:]
		switch {
		case !strings.Contains(run, "%") || textAddressParses(run):
			b.WriteString(run)
		case strings.HasPrefix(run, "["):
			inner, port, _ := strings.Cut(run[1:], "]")
			unscoped, _ := r.unscoped(inner, "")
			b.WriteString("[" + unscoped + "]" + port)
		default:
			unscoped, n := r.unscoped(run, rest)
			b.WriteString(unscoped)
			rest = rest[n:]
		}
		value = rest
	}
}

// unscoped redacts the address and the zone of a candidate, run, that did not
// parse, each on its own, and reports how much of rest, which follows run, it
// read too. The address is read only when it is IPv4, alone or with a port,
// the one netip refuses a zone; an IPv6 address that failed with one is
// malformed, and is left as it stands. An address that starts in the zone and
// runs on past it is read whole: "2620:fe::fe" in "br-lan2620:fe::fe".
func (r *redactor) unscoped(run, rest string) (string, int) {
	address, zone, _ := strings.Cut(run, "%")
	if strings.Count(address, ":") <= 1 {
		address, _ = r.textAddress(address)
	}
	head, end := addressStart(zone, rest)
	address += "%" + r.textAddresses(zone[:head], true)
	if head == len(zone) {
		return address, 0
	}
	crossing, _ := r.textAddress(zone[head:] + rest[:end])
	return address + crossing, end
}

// addressStart returns where in zone, which rest follows, an address starts
// that runs on past it into rest and where in rest it ends, or len(zone) when
// none does. The run of address characters that ends zone and continues into
// rest is such an address when it parses, what continues it is no address of
// its own, which the address pass has already read, and no label holds it.
func addressStart(zone, rest string) (head, end int) {
	head = len(strings.TrimRightFunc(zone, func(c rune) bool {
		return c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
	}))
	end = strings.IndexFunc(rest, func(c rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF:.", c) })
	if end < 0 {
		end = len(rest)
	}
	if head == len(zone) || end == 0 || textAddressParses(rest[:end]) || !textAddressParses(zone[head:]+rest[:end]) ||
		labelStart(zone+rest[:min(len(rest), labelReach)], head, head+1) >= 0 {
		return len(zone), 0
	}
	// A hex-letter suffix of a word is still part of the zone when the
	// address after the colon parses on its own.
	if head > 0 && identifierByte(zone[head-1]) && strings.ContainsRune("abcdefABCDEF", rune(zone[head])) && strings.HasPrefix(rest, ":") &&
		textAddressParses(rest[1:end]) {
		return len(zone), 0
	}
	return head, end
}

// zoneRest returns how much of rest, which follows run, an unbracketed IPv6
// address that parsed, is the rest of its zone. netip takes any zone at all
// and Go writes the name it was given, so where a zone ends is decided here.
// Linux refuses only "/", ":" and whitespace in an interface name, so a
// quote, a bracket, "#", "," or ";" can be part of one, and a zone is read on
// to the next of those or a control character, which after an address begin
// a prefix length, a port or the next word. Punctuation at its end is the
// text's and stays: the "," of "fe80::1%wlan0, retrying" and the ")" of
// "(fe80::1%wlan0)". No letter, digit, "_" or "-" of a zone is left, which
// costs "fe80::1%wlan0#53" its "#53": "wlan0#53" is a name too. In brackets
// the "]" ends the zone instead.
//
// An address is no part of a zone. Where one begins in it, or a candidate
// that failedScopes reads on from past it, or a label, certificate name or
// path that runs on past it, the zone ends, and what begins there is left to
// be read as the text around it is: the "(" and the address after it in
// "fe80::1%wlan0(fe80::1%wlan0)", or the "," and the address after it in
// "fe80::1%wlan0,10.1.2.3". A run of address characters that begins in the
// zone and reaches past it, and is no address, is dropped as far as the zone
// goes, and the rest of that run is left as it stands, unread, as it was when
// the whole run was read and was no address.
func zoneRest(run, rest string, bracketed bool) (drop, tail int) {
	start := 0
	if !strings.Contains(run, "%") {
		if address, err := netip.ParseAddr(run); err != nil || !address.Is6() || !strings.HasPrefix(rest, "%") {
			return 0, 0
		}
		start = 1
	}
	s := rest[start:]
	n := strings.IndexFunc(s[:min(len(s), labelReach)], func(c rune) bool {
		return unicode.IsSpace(c) || unicode.IsControl(c) || c == ']'
	})
	if !bracketed || n < 0 || s[n] != ']' {
		n = strings.IndexFunc(s, func(c rune) bool {
			return unicode.IsSpace(c) || unicode.IsControl(c) || c == '/' || c == ':'
		})
		if n < 0 {
			n = len(s)
		}
		n = zoneEnd(s[:n])
	}
	s = s[:min(len(s), n+labelReach)]
	for _, loc := range ipTextRE.FindAllStringIndex(s, -1) {
		if loc[0] >= n {
			break
		}
		candidate := s[loc[0]:loc[1]]
		if colon := strings.IndexByte(candidate, ':'); loc[0] > 0 && colon > 0 &&
			identifierByte(s[loc[0]-1]) && strings.ContainsRune("abcdefABCDEF", rune(candidate[0])) &&
			textAddressParses(candidate[colon+1:]) {
			n, tail = zoneEnd(s[:loc[0]+colon]), 0
			break
		}
		_, zone, _ := strings.Cut(candidate, "%")
		if head, _ := addressStart(zone, s[loc[1]:]); textAddressParses(candidate) || head < len(zone) {
			n, tail = zoneEnd(s[:loc[0]]), 0
			break
		}
		tail = max(0, loc[1]-n)
	}
	if at := labelStart(s, n, n); at >= 0 {
		n, tail = zoneEnd(s[:at]), 0
	}
	if n == 0 {
		return 0, 0
	}
	return start + n, tail
}

// zoneEnd returns where the zone that zone begins with ends: before the ASCII
// punctuation that closes it, which belongs to the text around it.
func zoneEnd(zone string) int {
	n := len(zone)
	for n > 0 && zone[n-1] < utf8.RuneSelf && !identifierByte(zone[n-1]) {
		n--
	}
	return n
}

// labelReach bounds how far past a zone zoneRest looks for an address or a
// label that begins in it, and how far into a bracketed zone it looks for the
// "]" that ends it. A label, a certificate name or a path that begins in a
// zone ends a few words after it, an address sooner, and a Linux interface
// name is at most 15 bytes; the bound keeps a text with many zones from being
// searched to its end once for each of them.
const labelReach = 256

// labelStart returns where the first label, certificate name or path, as the
// text patterns after the address pass read one in s, that begins before to
// and ends after from begins, or -1 when none does.
func labelStart(s string, from, to int) int {
	start := -1
	for _, pattern := range [...]*regexp.Regexp{identityTextRE, certificateHostRE, unixPathRE, windowsPathRE} {
		for _, loc := range pattern.FindAllStringIndex(s, -1) {
			if loc[0] >= to {
				break
			}
			if loc[1] > from {
				if start < 0 || loc[0] < start {
					start = loc[0]
				}
				break
			}
		}
	}
	return start
}

// textAddressParses reports whether textAddress reads value as an address.
func textAddressParses(value string) bool {
	for _, trimmed := range [2]string{value, strings.TrimRight(value, ".:")} {
		if _, err := netip.ParseAddr(trimmed); err == nil {
			return true
		}
		if _, err := netip.ParseAddrPort(trimmed); err == nil {
			return true
		}
	}
	inner, _, closed := strings.Cut(strings.TrimPrefix(value, "["), "]")
	_, err := netip.ParseAddr(inner)
	return strings.HasPrefix(value, "[") && closed && err == nil
}

// textAddress pseudonymizes one address-shaped run of text, reporting whether
// it was an address. The candidate is tried whole first and then with
// trailing separators removed, because the pattern that finds it cannot tell a
// dot inside an address from the one that ends the sentence carrying it: "no
// route to 192.168.7.31." has to redact the same address that "no route to
// 192.168.7.31, retrying" does.
//
// The pattern's bracketed form also matches what neither parser accepts: an
// address in brackets with no port, which is how an IPv6 target is typed, and
// a bracketed IPv4 address or out-of-range port. Those are read by their shape
// instead, the address between the brackets and any port kept as written, and
// the brackets stay only around an IPv6 pseudonym, as AddrPort writes them.
// The pseudonym drops the zone, as it does for a recorded address.
func (r *redactor) textAddress(value string) (string, bool) {
	for _, trimmed := range [2]string{value, strings.TrimRight(value, ".:")} {
		suffix := value[len(trimmed):]
		if address, err := netip.ParseAddr(trimmed); err == nil {
			return r.address(address.String()) + suffix, true
		}
		if endpoint, err := netip.ParseAddrPort(trimmed); err == nil {
			alias := r.address(endpoint.Addr().String())
			if alias == redactedAddress {
				return net.JoinHostPort(alias, strconv.Itoa(int(endpoint.Port()))) + suffix, true
			}
			return netip.AddrPortFrom(mustAddr(alias), endpoint.Port()).String() + suffix, true
		}
	}
	if rest, ok := strings.CutPrefix(value, "["); ok {
		if inner, port, ok := strings.Cut(rest, "]"); ok {
			if address, err := netip.ParseAddr(inner); err == nil {
				alias := r.address(address.String())
				if mustAddr(alias).Is6() {
					alias = "[" + alias + "]"
				}
				return alias + port, true
			}
		}
	}
	return value, false
}

func mustAddr(value string) netip.Addr {
	address, _ := netip.ParseAddr(value)
	return address
}

// identityKeyRE reads an identity's key and separator on their own, so a key
// in another identity's value is read too.
var identityKeyRE = regexp.MustCompile(`(?i)\b(username|user|hostname|host|machine|ssid)\s*[:=]\s*`)

// textIdentity is a user, host, machine or SSID key's value in a text: the key
// begins at from, and the value is [start, end).
type textIdentity struct {
	from, start, end int
	key              string
}

// identityKeys reads each user, host, machine and SSID key and its value, as
// identityTextRE reads one, in value and in its Go-quoted reading, each key on
// its own, so a key inside another key's value is read too, and the
// identities are those keys' after the rule below.
func identityKeys(value string) []textIdentity {
	read := func(text string, at []int) []textIdentity {
		var ids []textIdentity
		// Keys come in order, so the separator that ends one value ends every
		// value that starts before it, and is found once for all of them.
		sep := -1
		for _, loc := range identityKeyRE.FindAllStringSubmatchIndex(text, -1) {
			if sep < loc[1] {
				sep = strings.IndexAny(text[loc[1]:], " \t\n\f\r,;")
				if sep < 0 {
					sep = len(text) - loc[1]
				}
				sep += loc[1]
			}
			n := sep - loc[1]
			if n == 0 {
				continue
			}
			id := textIdentity{from: loc[0], start: loc[1], end: loc[1] + n, key: text[loc[2]:loc[3]]}
			if at != nil {
				id.from, id.start, id.end = at[id.from], at[id.start], at[id.end]
			}
			ids = append(ids, id)
		}
		return ids
	}
	ids := read(value, nil)
	if decoded, at, ok := goDecoded(value); ok {
		ids = append(ids, read(decoded, at)...)
		slices.SortFunc(ids, func(a, b textIdentity) int { return cmp.Or(cmp.Compare(a.from, b.from), cmp.Compare(b.end, a.end)) })
	}
	// A key inside an earlier identity's value is part of that value, as
	// host is in "host=db-host:5432", unless its own value runs on past it,
	// as in "user=a\u00a0host = b", where the earlier value ends at the key.
	kept := ids[:0]
	for _, id := range ids {
		if n := len(kept); n > 0 && id.from < kept[n-1].end {
			prev := &kept[n-1]
			if id.end <= prev.end || id.from < prev.start {
				continue
			}
			prev.end = prev.start + len(strings.TrimRightFunc(value[prev.start:id.from], unicode.IsSpace))
			if prev.end == prev.start {
				kept = kept[:n-1]
			}
		}
		kept = append(kept, id)
	}
	return kept
}

// nameIdentity returns an identity as support output writes it after its key.
func (r *redactor) nameIdentity(key, kind, value string) string {
	// A marker is what an earlier step wrote for a secret, not a name, and
	// stays one.
	if value == "<redacted>" || value == "<private-key-redacted>" {
		return key + "=" + value
	}
	return key + "=" + r.alias(kind, value)
}

// identityKind returns the alias namespace of an identity identityTextRE reads.
func identityKind(key string) string {
	switch strings.ToLower(key) {
	case "ssid":
		return "ssid"
	case "host", "hostname", "machine":
		return "host"
	}
	return "user"
}

func (r *redactor) redactPath(match, marker string) string {
	index := strings.Index(match, marker)
	if index < 0 {
		return match
	}
	if marker == `:\` {
		index--
	}
	path := match[index:]
	// A bare separator names nothing, and registering one as a known value
	// would rewrite every path separator in every string sanitized after it.
	// The check named "QUIC / UDP 443" is a label, not a filesystem path.
	if strings.Trim(path, `/\`) == "" {
		return match
	}
	return match[:index] + r.alias("path", path)
}
