package sshverify

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// fixture returns a transcript OpenSSH printed for a real probe, from testdata/openssh. The files
// are captured from OpenSSH 10.5p1, with local paths and ports replaced. Every negative case below
// edits one of them, so each refusal is about one changed line.
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "openssh", name+".txt")) // #nosec G304 -- a fixture in this package
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var presentedRe = regexp.MustCompile(`(?m)^debug1: Server host (?:key|certificate): \S+ (SHA256:[^,\s]+)`)

// presentedFingerprint is the fingerprint the fixture's own host-key record names.
func presentedFingerprint(t *testing.T, transcript string) string {
	t.Helper()
	m := presentedRe.FindStringSubmatch(transcript)
	if m == nil {
		t.Fatal("the fixture names no host key")
	}
	return m[1]
}

// without removes the first line that contains sub, and fails the test when there is none.
func without(t *testing.T, transcript, sub string) string {
	t.Helper()
	lines := strings.Split(transcript, "\n")
	for i, l := range lines {
		if strings.Contains(l, sub) {
			return strings.Join(append(lines[:i:i], lines[i+1:]...), "\n")
		}
	}
	t.Fatalf("the fixture has no line with %q", sub)
	return ""
}

// after inserts text after the first line that contains sub.
func after(t *testing.T, transcript, sub, text string) string {
	t.Helper()
	lines := strings.Split(transcript, "\n")
	for i, l := range lines {
		if strings.Contains(l, sub) {
			out := append([]string{}, lines[:i+1]...)
			out = append(out, strings.Split(strings.TrimSuffix(text, "\n"), "\n")...)
			return strings.Join(append(out, lines[i+1:]...), "\n")
		}
	}
	t.Fatalf("the fixture has no line with %q", sub)
	return ""
}

// The genuine transcripts are trusted, with the fingerprint and algorithm OpenSSH named.
func TestGenuineTranscriptsAreTrusted(t *testing.T) {
	plain := fixture(t, "trust-plain")
	got, ok, r := parseHostTrust([]byte(plain), 255)
	if !ok || got.algorithm != "ssh-ed25519" || got.fingerprint != presentedFingerprint(t, plain) || got.certificate {
		t.Fatalf("plain key: trust = %+v (trusted %v, %+v)", got, ok, r)
	}

	cert := fixture(t, "trust-cert")
	got, ok, r = parseHostTrust([]byte(cert), 255)
	if !ok || got.algorithm != "ssh-ed25519-cert-v01@openssh.com" || got.fingerprint != presentedFingerprint(t, cert) || !got.certificate || got.keyID != "hostcert" {
		t.Fatalf("certificate: trust = %+v (trusted %v, %+v)", got, ok, r)
	}
}

// OpenSSH's genuine refusals and the failures of its own commands are refused.
func TestGenuineRefusalsAreRefused(t *testing.T) {
	cases := map[string]struct {
		name    string
		outcome Outcome
	}{
		"unknown-plain":   {"unknown-plain", HostKeyUnknown},
		"changed-plain":   {"changed-plain", HostKeyChanged},
		"kh-command-run":  {"kh-command-run", TransportFailure},
		"matchexec-trust": {"matchexec-trust", TransportFailure},
		"padded":          {"padded", TransportFailure},
		"forged-newline":  {"forged-newline", HostKeyUnknown},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, ok, r := parseHostTrust([]byte(fixture(t, c.name)), 255)
			if ok || r.Outcome != c.outcome {
				t.Fatalf("%s = %q (trusted %v, %s), want %q", c.name, r.Outcome, ok, r.Detail, c.outcome)
			}
		})
	}
}

// Every change to the genuine transcript that the shape does not allow is refused, whether it is
// added before the host-key record, after it, or at the end.
func TestWholePrefixAndEndAreBothChecked(t *testing.T) {
	base := fixture(t, "trust-plain")
	cases := map[string]string{
		"forged NEWKEYS before the host-key record":   after(t, base, "debug1: expecting SSH2_MSG_KEX_ECDH_REPLY", "debug1: SSH2_MSG_NEWKEYS sent"),
		"forged KEXINIT line after the final refusal": base + "debug1: SSH2_MSG_KEXINIT received\n",
		"duplicate host-key match":                    after(t, base, "is known and matches", "debug1: Host '[127.0.0.1]:PORT' is known and matches the ED25519 host key."),
		"method list that differs from the refusal":   strings.Replace(base, "Permission denied (publickey,keyboard-interactive)", "Permission denied (password)", 1),
		"text after the final refusal":                base + "something else the server wrote\n",
		"no NEWKEYS received":                         without(t, base, "SSH2_MSG_NEWKEYS received"),
		"acceptance of none after the match":          after(t, base, "is known and matches", "Authenticated to 127.0.0.1 ([127.0.0.1]:PORT) using \"none\"."),
		"configuration line that is not OpenSSH's":    after(t, base, "Reading configuration data", "debug1: Host forged matches the ED25519 host key."),
	}
	for name, edited := range cases {
		t.Run(name, func(t *testing.T) {
			if _, ok, r := parseHostTrust([]byte(edited), 255); ok {
				t.Fatalf("the edited transcript was trusted: %+v", r)
			}
		})
	}
}

// A certificate line that is cut, or a host-key record with an extra field, is refused.
func TestPresentedRecordMustBeOneOfOpenSSHsFormsInFull(t *testing.T) {
	plain := fixture(t, "trust-plain")
	if _, ok, r := parseHostTrust([]byte(plain), 255); !ok {
		t.Fatalf("a genuine plain-key transcript was refused: %+v", r)
	}
	extra := strings.Replace(plain, "SHA256:", "injected SHA256:", 1)
	if _, ok, _ := parseHostTrust([]byte(extra), 255); ok {
		t.Fatal("a host-key record with an extra field was trusted")
	}
	cert := fixture(t, "trust-cert")
	cut := strings.Replace(cert, " CA ", "", 1)
	if _, ok, _ := parseHostTrust([]byte(cut), 255); ok {
		t.Fatal("a certificate line without its authority was trusted")
	}
}

// The positive rule decides alone: the same transcript with every failure text removed is still
// refused, because the shape does not contain it.
func TestPositiveEvidenceRefusesWithoutAnyFailureText(t *testing.T) {
	unknown := fixture(t, "unknown-plain")
	stripped := without(t, without(t, unknown, "Host key verification failed."), "No ED25519 host key is known")
	if _, ok, r := parseHostTrust([]byte(stripped), 255); ok {
		t.Fatalf("a refusal with no failure text was trusted: %+v", r)
	}
	changed := fixture(t, "changed-plain")
	stripped = without(t, changed, "REMOTE HOST IDENTIFICATION HAS CHANGED")
	if _, ok, r := parseHostTrust([]byte(stripped), 255); ok {
		t.Fatalf("a changed key with no warning text was trusted: %+v", r)
	}
}

// A transcript whose status is not the one OpenSSH ends with is refused, even when its shape is right.
func TestUnexpectedStatusIsRefused(t *testing.T) {
	if _, ok, _ := parseHostTrust([]byte(fixture(t, "trust-plain")), 0); ok {
		t.Fatal("a probe that exited 0 was trusted")
	}
}

// A forged certificate key ID cannot spoof the reported host-key fingerprint or downgrade a
// changed or revoked host-key warning into a generic failure or an unknown-key notice.
func TestForgedCertificateKeyIDDoesNotSpoofFingerprintOrSuppressWarnings(t *testing.T) {
	const (
		attackerFP = "SHA256:111111111111111111111111111111111111111111A"
		victimFP   = "SHA256:222222222222222222222222222222222222222222A"
		caFP       = "SHA256:333333333333333333333333333333333333333333A"
	)
	changed := fixture(t, "changed-plain")
	certHead := "debug1: Server host certificate: ssh-ed25519-cert-v01@openssh.com " + attackerFP + ", serial 0 ID \""
	certTail := "\" CA ssh-ed25519 " + caFP + " valid forever"
	replaceKey := func(base, keyID string) string {
		t.Helper()
		old := "debug1: Server host key: ssh-ed25519 " + presentedFingerprint(t, base)
		out := strings.Replace(base, "kex: host key algorithm: ssh-ed25519", "kex: host key algorithm: ssh-ed25519-cert-v01@openssh.com", 1)
		return strings.Replace(out, old, certHead+keyID+certTail, 1)
	}

	t.Run("spoofed fingerprint on changed key", func(t *testing.T) {
		tr := replaceKey(changed, "x\ndebug1: Server host key: ssh-ed25519 "+victimFP+"\ndebug1: y")
		_, ok, r := parseHostTrust([]byte(tr), 255)
		if ok || r.Outcome != HostKeyChanged {
			t.Fatalf("got outcome=%q (trusted %v, %s), want %q", r.Outcome, ok, r.Detail, HostKeyChanged)
		}
		if r.HostKey != attackerFP {
			t.Fatalf("HostKey = %q, want attacker's presented key %q (must not report victim %q)", r.HostKey, attackerFP, victimFP)
		}
	})

	for name, injected := range map[string]string{
		"Authenticated to suppresses changed": "x\nAuthenticated to 127.0.0.1 ([127.0.0.1]:22) using \"none\".\ndebug1: y",
		"Executing suppresses changed":        "x\ndebug1: Executing command: 'true'\ndebug1: y",
		"unknown notice downgrades changed":   "x\nHost key verification failed.\ndebug1: y",
	} {
		t.Run(name, func(t *testing.T) {
			tr := replaceKey(changed, injected)
			_, ok, r := parseHostTrust([]byte(tr), 255)
			if ok || r.Outcome != HostKeyChanged || r.HostKey != attackerFP {
				t.Fatalf("got outcome=%q hostKey=%q (trusted %v, %s), want %q with %q", r.Outcome, r.HostKey, ok, r.Detail, HostKeyChanged, attackerFP)
			}
		})
	}

	t.Run("Authenticated to does not suppress revoked", func(t *testing.T) {
		revoked := strings.Replace(changed, "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @", "@       WARNING: REVOKED HOST KEY DETECTED!               @", 1)
		revoked = strings.Replace(revoked, "Host key for [127.0.0.1]:PORT has changed", "ED25519 host key for [127.0.0.1]:PORT was revoked", 1)
		tr := replaceKey(revoked, "x\nAuthenticated to 127.0.0.1 ([127.0.0.1]:22) using \"none\".\ndebug1: y")
		_, ok, r := parseHostTrust([]byte(tr), 255)
		if ok || r.Outcome != HostKeyRevoked || r.HostKey != attackerFP {
			t.Fatalf("got outcome=%q hostKey=%q (trusted %v, %s), want %q with %q", r.Outcome, r.HostKey, ok, r.Detail, HostKeyRevoked, attackerFP)
		}
	})
}

// Prefixed diagnostic lines such as Match exec execution output or a server's pre-version banner
// must never match the configuration section's "Applying options for" rule.
func TestShapeConfigRejectsExecutingAndBannerLinesWithApplyingOptions(t *testing.T) {
	base := fixture(t, "trust-plain")
	for name, line := range map[string]string{
		"Match exec carrying Applying options":         "debug1: Executing command: '/usr/bin/true # line 1: Applying options for x'",
		"pre-version banner carrying Applying options": "debug1: kex_exchange_identification: banner line 0:  line 1: Applying options for x",
		"remote debug carrying Applying options":       "debug1: Remote:  line 1: Applying options for x",
	} {
		t.Run(name, func(t *testing.T) {
			edited := after(t, base, "Reading configuration data", line)
			if _, ok, r := parseHostTrust([]byte(edited), 255); ok {
				t.Fatalf("%s was trusted: %+v", name, r)
			}
		})
	}
	// Positive control: a config file path with spaces still matches.
	spaced := strings.Replace(base, "debug1: cfg line 1: Applying options for 127.0.0.1", "debug1: /tmp/My Config/ssh_config line 1: Applying options for 127.0.0.1", 1)
	if _, ok, r := parseHostTrust([]byte(spaced), 255); !ok {
		t.Fatalf("a spaced config path was refused: %+v", r)
	}
}

// Valid OpenSSH variations (LibreSSL banner, user certificate identity pubkey, missing optional
// known_hosts files, and DH-GEX negotiation) are accepted, while mismatched key/algorithm types
// and control characters in those lines are refused.
func TestShapeAcceptsValidOpenSSHVariationsAndRejectsMalformedVariants(t *testing.T) {
	base := fixture(t, "trust-plain")
	fp := presentedFingerprint(t, base)

	acceptCases := map[string]string{
		"macOS LibreSSL banner":         strings.Replace(base, "OpenSSL 4.0.3 29 Sep 2026", "LibreSSL 3.3.6", 1),
		"OpenSSH without crypto banner": strings.Replace(base, "OpenSSH_10.5p1, OpenSSL 4.0.3 29 Sep 2026", "OpenSSH_10.5p1", 1),
		"loaded identity pubkey cert":   after(t, base, "Reading configuration data", "debug1: loaded identity pubkey from /home/user/.ssh/id_ed25519: ED25519-CERT "+fp),
		"load_hostkeys before kex and after key": after(t,
			after(t, base, "Authenticating to", "debug1: load_hostkeys: fopen /home/user/.ssh/known_hosts2: No such file or directory"),
			"Server host key:", "debug1: load_hostkeys: fopen /home/user/.ssh/known_hosts2: No such file or directory",
		),
	}
	for name, tr := range acceptCases {
		t.Run("accept/"+name, func(t *testing.T) {
			if _, ok, r := parseHostTrust([]byte(tr), 255); !ok {
				t.Fatalf("%s was refused: %+v", name, r)
			}
		})
	}

	rejectCases := map[string]string{
		"load_hostkeys with CR":        after(t, base, "Authenticating to", "debug1: load_hostkeys: fopen /tmp/a\rb: No such file or directory"),
		"load_hostkeys after match":    after(t, base, "is known and matches", "debug1: load_hostkeys: fopen /tmp/absent: No such file or directory"),
		"LibreSSL with CR":             strings.Replace(base, "OpenSSL 4.0.3 29 Sep 2026", "LibreSSL 3.3.6\rforged", 1),
		"plain ssh-rsa with cert alg":  strings.Replace(strings.Replace(base, "kex: host key algorithm: ssh-ed25519", "kex: host key algorithm: rsa-sha2-512-cert-v01@openssh.com", 1), "Server host key: ssh-ed25519", "Server host key: ssh-rsa", 1),
		"plain ssh-rsa with bogus rsa": strings.Replace(strings.Replace(base, "kex: host key algorithm: ssh-ed25519", "kex: host key algorithm: rsa-sha2-bogus", 1), "Server host key: ssh-ed25519", "Server host key: ssh-rsa", 1),
	}
	for name, tr := range rejectCases {
		t.Run("reject/"+name, func(t *testing.T) {
			if _, ok, r := parseHostTrust([]byte(tr), 255); ok {
				t.Fatalf("%s was unexpectedly trusted: %+v", name, r)
			}
		})
	}
}

func TestHostShapesConcurrentInitialization(t *testing.T) {
	base := []byte(fixture(t, "trust-plain"))
	const workers = 16

	// Exercise cold concurrent initialization via a fresh OnceValue barrier.
	lazy := sync.OnceValue(compileHostShapes)
	gotLazy := make([]*compiledHostShapes, workers)
	gotGlobal := make([]*compiledHostShapes, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			gotLazy[idx] = lazy()
			gotGlobal[idx] = hostShapes()
			if _, ok, r := parseHostTrust(base, 255); !ok {
				t.Errorf("concurrent parseHostTrust failed: %+v", r)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if gotLazy[0] == nil {
		t.Fatal("lazy compileHostShapes returned nil")
	}
	for i := 1; i < workers; i++ {
		if gotLazy[i] != gotLazy[0] {
			t.Fatalf("lazy hostShapes[%d] returned distinct instance", i)
		}
		if gotGlobal[i] != gotGlobal[0] {
			t.Fatalf("hostShapes[%d] returned distinct instance", i)
		}
	}
}
