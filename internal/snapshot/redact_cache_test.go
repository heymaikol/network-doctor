package snapshot

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// allocatingRedactor is a redactor past collection, holding only the pinned
// local identity, so each test decides what is mapped after the replacement
// table was first built.
func allocatingRedactor(t *testing.T) *redactor {
	t.Helper()
	pinLocalIdentity(t)
	r := newRedactor()
	r.finishCollection()
	if r.replaceKnown("warm") != "warm" || r.replacements == nil {
		t.Fatal("replacement table was not built from the seeded identity")
	}
	return r
}

func TestReplacementTableCachesEmptyResult(t *testing.T) {
	r := &redactor{
		aliases: map[string]map[string]string{},
		ips:     map[string]string{},
	}

	if got := r.replacementTable(); got == nil {
		t.Fatal("empty replacement table was not cached")
	}
	if r.replacements == nil {
		t.Fatal("empty replacement table left cache invalid")
	}

	if got := r.replacementTable(); got == nil {
		t.Fatal("cached empty replacement table was lost")
	}
}

func TestReplacementTableSeesAliasAddedAfterItWasBuilt(t *testing.T) {
	r := allocatingRedactor(t)
	alias := r.alias("interface", "bench-wg0")
	if got, want := r.replaceKnown("via bench-wg0"), "via "+alias; got != want {
		t.Fatalf("replaceKnown = %q, want %q", got, want)
	}
}

func TestReplacementTableSeesAddressAddedAfterItWasBuilt(t *testing.T) {
	r := allocatingRedactor(t)
	alias := r.address("10.77.0.9")
	if got, want := r.replaceKnown("gateway 10.77.0.9 down"), "gateway "+alias+" down"; got != want {
		t.Fatalf("replaceKnown = %q, want %q", got, want)
	}
}

// A second spelling of a mapped host takes the existing alias without
// allocating one, and the table still has to learn the new spelling.
func TestReplacementTableSeesEquivalentSpellingAddedAfterItWasBuilt(t *testing.T) {
	r := allocatingRedactor(t)
	alias := r.alias("host", "Corp.Example")
	if got, want := r.replaceKnown("corp.example. failed"), alias+". failed"; got != want {
		t.Fatalf("before its dotted spelling was mapped: %q, want %q", got, want)
	}
	if got := r.alias("host", "corp.example."); got != alias {
		t.Fatalf("equivalent spelling alias = %q, want %q", got, alias)
	}
	if got, want := r.replaceKnown("corp.example. failed"), alias+" failed"; got != want {
		t.Fatalf("replaceKnown = %q, want %q", got, want)
	}
}

// The local short name is mapped by finishCollection itself rather than by
// alias(), after the collection pass already ran the text pass.
func TestReplacementTableSeesLocalShortNameMappedByFinishCollection(t *testing.T) {
	pinLocalIdentity(t)
	r := newRedactor()
	r.text("sanitizer-test-box is up")
	r.finishCollection()
	alias := r.aliases["host"]["sanitizer-test-box.example"]
	if got, want := r.replaceKnown("sanitizer-test-box is up"), alias+" is up"; alias == "" || got != want {
		t.Fatalf("replaceKnown = %q, want %q", got, want)
	}
}

func TestReplacementTableIsKeptWhenAMappingChanges(t *testing.T) {
	r := allocatingRedactor(t)
	r.alias("interface", "bench-wg0")
	r.text("first field")
	built := r.replacements
	r.text("second field")
	r.text("third field names bench-wg0")
	if built == nil || r.replacements != built {
		t.Fatal("replacement table was rebuilt without a mapping change")
	}
	// Built again for each new address, a file of addresses costs the square of
	// its length.
	alias := r.address("10.77.0.9")
	if got, want := r.text("fourth field names 10.77.0.9"), "fourth field names "+alias; got != want {
		t.Fatalf("text = %q, want %q", got, want)
	}
	if r.replacements != built {
		t.Fatal("replacement table was rebuilt for a new address")
	}
}

// The longest value is found first, and of two mappings that hold one spelling
// the first in byte order, then the first target. The table must not depend on
// the order it was filled in. This pins determinism only: which pseudonym free
// text gets for a spelling that is also a recorded address is replaceKnown's
// rule, tested with the value semantics.
func TestReplacementTableOrder(t *testing.T) {
	for range 20 {
		r := &redactor{aliases: map[string]map[string]string{}, ips: map[string]string{}, issuedIPAliases: map[string]bool{}}
		r.aliases["value"] = map[string]string{"b": "x", "ab": "x", "a": "x", "ba": "x", "abc": "x", "nas": "value-1"}
		r.aliases["interface"] = map[string]string{"192.0.2.1": "interface-1"}
		r.aliases["user"] = map[string]string{"NAS": "user-1"}
		r.aliases["host"] = map[string]string{"nas": "host-1.invalid"}
		r.mapIP("192.0.2.1", "10.0.0.1")
		table := r.replacementTable()
		for first, want := range map[byte][]int{'1': {9}, 'a': {3, 2, 1}, 'b': {2, 1}, 'n': {3}, 'N': {3}, 'c': nil} {
			if got := table.lengths[first]; !slices.Equal(got, want) {
				t.Fatalf("lengths of %q = %v, want %v", first, got, want)
			}
		}
		for text, want := range map[string]replacement{
			"192.0.2.1": {from: "192.0.2.1", to: "10.0.0.1"},
			"nas":       {from: "NAS", to: "user-1", fold: true},
			"Nas":       {from: "NAS", to: "user-1", fold: true},
			"abc":       {from: "abc", to: "x"},
		} {
			if got, ok := table.find(text, foldCase(text)); !ok || got != want {
				t.Fatalf("%q = %v, want %v", text, got, want)
			}
		}
	}
}

// scannedSpans finds known values the way it was done before the table: every
// value at every place, longest first.
func scannedSpans(r *redactor, value string) []span {
	var pairs []replacement
	for kind, values := range r.aliases {
		for from, to := range values {
			pairs = append(pairs, replacement{from: from, to: to, fold: kind == "host" || kind == "user"})
		}
	}
	for from, to := range r.ips {
		pairs = append(pairs, replacement{from: from, to: to, fold: false})
	}
	slices.SortFunc(pairs, func(a, b replacement) int {
		return cmp.Or(cmp.Compare(len(b.from), len(a.from)), cmp.Compare(a.from, b.from), cmp.Compare(a.to, b.to))
	})
	var spans []span
	for i := range len(value) {
		for _, pair := range pairs {
			n := len(pair.from)
			if n == 0 || n > len(value)-i || !standsAlone(value, i, n) {
				continue
			}
			text := value[i : i+n]
			if c := text[0] ^ pair.from[0]; text != pair.from && (!pair.fold || !strings.EqualFold(text, pair.from) || c != 0 && c != 0x20) {
				continue
			}
			if end := i + n; len(spans) == 0 || end > spans[len(spans)-1].end {
				spans = append(spans, span{kind: spanKnown, from: i, start: i, end: end, known: pair})
			}
			break
		}
	}
	return spans
}

func TestReplacementTableFindsWhatAScanFinds(t *testing.T) {
	random := rand.New(rand.NewPCG(7, 1)) //nolint:gosec // G404: the tables have to be the same in every run.
	parts := []string{"nas", "NAS", "Nas", "a", "A", "b", ".", "-", " ", "_", "1", "10.0.0.1", "ſ", "s", "S", "k", "K", "\u212a", "é", "É", "\xff", "\ufffd", "\u201c", ":", "/", "\n"}
	word := func(n int) string {
		var b strings.Builder
		for range 1 + random.IntN(n) {
			b.WriteString(parts[random.IntN(len(parts))])
		}
		return b.String()
	}
	found := 0
	for range 20000 {
		r := &redactor{aliases: map[string]map[string]string{}, aliasKeys: map[string]string{}, ips: map[string]string{}, issuedIPAliases: map[string]bool{}}
		if random.IntN(2) == 0 {
			r.replacementTable() // filled one by one, not all at once
		}
		for i := range 1 + random.IntN(12) {
			kind := []string{"host", "user", "value", "interface", "ssid"}[random.IntN(5)]
			r.mapAlias(kind, word(3), fmt.Sprint(kind, "-", i))
		}
		r.mapIP("10.0.0.1", "10.9.9.9")
		text := word(14)
		got := slices.DeleteFunc(r.knownSpans(text), func(s span) bool { return s.kind != spanKnown })
		if want := scannedSpans(r, text); !slices.Equal(got, want) {
			t.Fatalf("%q with %v\n got %v\nwant %v", text, r.aliases, got, want)
		}
		found += len(got)
	}
	if found < 10000 {
		t.Fatalf("only %d values found", found)
	}
}

// replaceKnown writes value with only its known values replaced, the way
// write does for a known value nothing overlaps.
func (r *redactor) replaceKnown(value string) string {
	var b strings.Builder
	written := 0
	for _, s := range r.knownSpans(value) {
		b.WriteString(value[written:s.start] + r.knownAlias(s.known))
		written = s.end
	}
	return b.String() + value[written:]
}

// TestFoldPlacesCutsAFoldedTextWhereItsCharactersBegin holds that a part of a
// text folded whole is what the part folds to. Two cases of a letter can differ
// in length, and a byte that is no character is folded to three.
func TestFoldPlacesCutsAFoldedTextWhereItsCharactersBegin(t *testing.T) {
	text := "Nas \u212a\u017fK\u0130i\u201cz\u023a\u2c65\xe9\xff\xe2\x80q\U0001f600Z"
	folded, at := foldPlaces(text)
	for from := range text {
		for n := range text[from:] {
			if part := text[from : from+n]; folded[at[from]:at[from+n]] != foldCase(part) {
				t.Errorf("%q folds to %q, want %q", part, folded[at[from]:at[from+n]], foldCase(part))
			}
		}
		if folded[at[from]:at[len(text)]] != foldCase(text[from:]) {
			t.Errorf("%q folds to %q, want %q", text[from:], folded[at[from]:at[len(text)]], foldCase(text[from:]))
		}
	}
	if inside := strings.Index(text, "\u201c") + 1; at[inside] != -1 || at[inside+1] != -1 {
		t.Errorf("the bytes inside a quote are at %d and %d, want -1", at[inside], at[inside+1])
	}
}
