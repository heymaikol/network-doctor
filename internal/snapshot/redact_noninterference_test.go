package snapshot

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// secretSwaps are pairs of secrets that a recognizer of names reads
// differently: one of each pair is, or holds, a host, an address, an account,
// a path or an alias of support output's own.
var secretSwaps = [][2]string{
	{"mapleXexample", "maple.example"},
	{"redwood", "maple.example"},
	{"redwood", "maple"},
	{"mapleXexampleXorchard", "maple.example.orchard"},
	{"mapleXexample", "alice@maple.b"},
	{"aXbXcXd", "192.0.2.7"},
	{"aXbXcXd", "198.18.0.1"},
	{"10X0X0X1", "10.0.0.1"},
	{"2001Xdb8XX1", "2001:db8::1"},
	{"hostX5Xinvalid", "host-5.invalid"},
	{"hostX6Xinvalid", "host-6.invalid"},
	{"interfaceX1", "interface-1"},
	{"XhomeXalice", "/home/alice"},
	{"httpsXXXmapleXexample", "https://maple.example"},
	{"02X00X00X00X00X01", "02:00:00:00:00:01"},
}

// secretTexts hold a secret at %s, each in a construct support-v1 documents.
var secretTexts = []string{
	"token=%s, retrying", "password: %s", `password="%s", retrying`, "password='%s' again", `\"api-key\": \"%s\"`,
	"Authorization: Bearer %s", "Cookie: session=%s; id=%s", "https://user:%s@files.example/", "https://files.example/a?token=%s",
	"-----BEGIN PRIVATE KEY-----%s-----END PRIVATE KEY-----", "DB_PASSWORD=%s exit 1", "token={%s, {%s}}",
}

// The artifacts a text is put in, each with visible names after it.
var secretPlaces = map[string]func(text string) ([]byte, error){
	"snapshot": func(text string) ([]byte, error) {
		s := supportFixture()
		s.Checks[0].Detail, s.Checks[0].Fix = text, visibleNames
		return Encode(SanitizeForSupport(s))
	},
	"attempt": func(text string) ([]byte, error) {
		s := supportFixture()
		s.Checks[0].Observed.Attempts[0].Error = text
		s.Diagnosis.Summary = visibleNames
		return Encode(SanitizeForSupport(s))
	},
	"incident": func(text string) ([]byte, error) {
		s, before := supportFixture(), supportFixture()
		before.CreatedAt, before.OK, before.Diagnosis.FailedStage = "2026-08-25T16:59:55Z", true, ""
		before.Checks[0].Status, before.Checks[0].Fix = StatusPass, visibleNames
		s.Checks[0].Detail = text
		s.Incident = &Incident{StartedAt: s.CreatedAt, Passes: 1, Before: &before}
		return Encode(SanitizeForSupport(s))
	},
	"profile": func(text string) ([]byte, error) {
		p := profileFixture()
		p.Components[0].Snapshot.Checks[0].Detail = text
		p.Components[1].Snapshot.Checks[0].Fix = visibleNames
		return EncodeProfile(SanitizeProfileForSupport(p))
	},
}

const visibleNames = "check orchard.example again, then 192.0.2.80, 203.0.113.9 and /srv/orchard as user=carol"

// TestSupportOutputDoesNotDependOnASecret changes nothing but a secret, and
// the whole artifact has to stay the same, the numbers of its aliases too.
func TestSupportOutputDoesNotDependOnASecret(t *testing.T) {
	skipUnderRace(t)
	t.Parallel()
	pinLocalIdentity(t)
	for place, encode := range secretPlaces {
		for _, text := range secretTexts {
			for _, swap := range secretSwaps {
				if strings.Contains(text, "%s@") && strings.Contains(swap[1], "/") {
					// Written so, the "/" ends the userinfo and it is no secret.
					continue
				}
				var out [2][]byte
				for i, secret := range swap {
					b, err := encode(strings.ReplaceAll(text, "%s", secret))
					if err != nil {
						t.Fatalf("%s: %q with %q: %v", place, text, secret, err)
					}
					out[i] = b
				}
				if !bytes.Equal(out[0], out[1]) {
					t.Errorf("%s: %q tells %q from %q:\n%s", place, text, swap[0], swap[1], firstDifference(out[0], out[1]))
				}
			}
		}
	}
}

// TestSupportOutputDoesNotDependOnRandomSecrets does the same with several
// texts in one artifact and secrets made of the pieces names are made of.
func TestSupportOutputDoesNotDependOnRandomSecrets(t *testing.T) {
	skipUnderRace(t)
	t.Parallel()
	pinLocalIdentity(t)
	random := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // The same cases each time.
	secret := func() string {
		pieces := []string{"maple", "nas9", "10", "192", "example", "invalid", "x", "b7"}
		var b strings.Builder
		for i := range 1 + random.IntN(5) {
			if i > 0 {
				b.WriteString([]string{".", "-", "_", "X", "."}[random.IntN(5)])
			}
			b.WriteString(pieces[random.IntN(len(pieces))])
		}
		return b.String()
	}
	for range 2000 {
		texts := make([]string, 3)
		for i := range texts {
			texts[i] = secretTexts[random.IntN(len(secretTexts))]
		}
		var out [2][]byte
		var used [2]string
		for i := range out {
			s := supportFixture()
			filled := make([]string, len(texts))
			for k, text := range texts {
				filled[k] = strings.ReplaceAll(text, "%s", secret())
			}
			s.Checks[0].Detail, s.Checks[0].Fix = filled[0]+"\nreached first.orchard\n"+filled[1], visibleNames
			s.Diagnosis.Summary = filled[2]
			used[i] = fmt.Sprintf("%q", filled)
			b, err := Encode(SanitizeForSupport(s))
			if err != nil {
				t.Fatal(err)
			}
			out[i] = b
		}
		if !bytes.Equal(out[0], out[1]) {
			t.Fatalf("%s and %s differ:\n%s", used[0], used[1], firstDifference(out[0], out[1]))
		}
	}
}

// TestNameInsideASecretIsKnownElsewhere holds the other side: what a secret
// holds is still found where a text shows it on its own, and gets the next
// free alias there.
func TestNameInsideASecretIsKnownElsewhere(t *testing.T) {
	pinLocalIdentity(t)
	s := supportFixture()
	s.Checks[0].Detail = "token=hostname=orchardbox, retrying"
	s.Checks[0].Fix = "ask orchardbox about cedar.example"
	got := SanitizeForSupport(s).Checks[0]
	if strings.Contains(got.Detail+got.Fix, "orchardbox") {
		t.Fatalf("kept the name: %q, %q", got.Detail, got.Fix)
	}
	words := strings.Fields(got.Fix)
	if !strings.HasPrefix(words[1], "host-") || !strings.HasPrefix(words[3], "host-") || words[1] == words[3] {
		t.Fatalf("want two host aliases, got %q", got.Fix)
	}
}

// TestHostInsideASecretTakesInItsPath has a host that only a secret holds and
// that stands elsewhere with a path. The path goes, as for any other host.
func TestHostInsideASecretTakesInItsPath(t *testing.T) {
	pinLocalIdentity(t)
	s := supportFixture()
	s.Checks[0].Detail = "token=https://orchardbox/x, retrying"
	s.Checks[0].Fix = "ask orchardbox/cellar again"
	if got := SanitizeForSupport(s).Checks[0].Fix; got != "ask host-4.invalid/path again" {
		t.Fatalf("kept a part of the host: %q", got)
	}
}

func firstDifference(a, b []byte) string {
	x, y := strings.Split(string(a), "\n"), strings.Split(string(b), "\n")
	for i := range min(len(x), len(y)) {
		if x[i] != y[i] {
			return x[i] + "\n" + y[i]
		}
	}
	return fmt.Sprintf("%d and %d lines", len(x), len(y))
}
