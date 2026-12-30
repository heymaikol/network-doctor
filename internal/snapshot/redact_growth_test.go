package snapshot

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// Another computer can send a run with as many different values as its answer
// has room for. Preparing it for support has to grow with that number and not
// with its square, or a few megabytes keep the program busy for hours.

// allocated returns the bytes a support copy of s allocates. Unlike time, they
// are the same on a busy machine.
func allocated(s Snapshot) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	SanitizeForSupport(s)
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestSupportWorkGrowsWithTheNumberOfValues(t *testing.T) {
	pinLocalIdentity(t)
	address := func(i int) string { return fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255) }
	routes := func(n int, route func(int) Route) Snapshot {
		o := Observed{}
		for i := range n {
			o.Routes = append(o.Routes, route(i))
		}
		return Snapshot{Checks: []Check{{Observed: &o}}}
	}
	for name, shape := range map[string]func(int) Snapshot{
		"networks": func(n int) Snapshot {
			return routes(n, func(i int) Route { return Route{Prefix: address(i<<8) + "/24"} })
		},
		"IPv6 networks": func(n int) Snapshot {
			return routes(n, func(i int) Route { return Route{Prefix: fmt.Sprintf("fd00:0:%x::/64", i)} })
		},
		"new addresses between texts": func(n int) Snapshot {
			o := Observed{}
			for i := range n {
				o.Attempts = append(o.Attempts, Attempt{IP: address(i), Error: "refused"})
			}
			return Snapshot{Checks: []Check{{Observed: &o}}}
		},
		// "H1.." gives "H1." another pseudonym while the texts are written.
		"names that change between texts": func(n int) Snapshot {
			o := Observed{}
			for i := range n / 8 {
				o.Attempts = append(o.Attempts, Attempt{Error: fmt.Sprintf("https://h%d./ https://h%d../ https://H%d./ https://H%d../", i, i, i, i)})
			}
			return Snapshot{Checks: []Check{{Observed: &o}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			few, many := allocated(shape(1000)), allocated(shape(8000))
			t.Logf("%d and %d bytes", few, many)
			if many > 16*few {
				t.Fatalf("8 times the values take %d times the work", many/few)
			}
		})
	}
}

// Every pseudonym of a network can be the address of another recorded machine.
// That is found out once and not for each address in it.
func TestSupportSearchesAFullNetworkOnce(t *testing.T) {
	pinLocalIdentity(t)
	full := func(inside int) Snapshot {
		o := Observed{Routes: []Route{{Prefix: "10.0.0.0/16"}}}
		// 10.1.0.0 is free, or the network would get another pseudonym.
		for i := 1; i < 1<<16; i++ {
			o.Addresses = append(o.Addresses, fmt.Sprintf("10.1.%d.%d", i>>8, i&255))
		}
		for i := range inside {
			o.Addresses = append(o.Addresses, fmt.Sprintf("10.0.%d.%d", i>>8, i&255))
		}
		return Snapshot{Checks: []Check{{Observed: &o}}}
	}
	alone, more := allocated(full(1)), allocated(full(512))
	t.Logf("%d and %d bytes", alone, more)
	if more > 2*alone {
		t.Fatalf("511 more addresses take %d times the work of 65,536", more/alone)
	}
}

// The search for known values is counted, because a scan allocates nothing.
func TestSupportSearchGrowsWithTheText(t *testing.T) {
	pinLocalIdentity(t)
	work := func(n int) int {
		var text strings.Builder
		for i := range n {
			fmt.Fprintf(&text, "h%d.example ", i)
		}
		_, r := inspectSupport(t, Snapshot{Checks: []Check{{Detail: text.String()}}})
		return r.knownWork
	}
	few, many := work(1000), work(8000)
	if few == 0 || many > 16*few {
		t.Fatalf("8 times the names take %d steps and not %d", many, few)
	}
}

// Each address is looked up once for each width of a network, so a width that
// a thousand networks share is held once.
func TestSupportHoldsEachWidthOnce(t *testing.T) {
	pinLocalIdentity(t)
	o := Observed{}
	for i := range 1000 {
		o.Routes = append(o.Routes, Route{Prefix: fmt.Sprintf("10.%d.%d.0/%d", i>>8, i&255, 24+i%2)})
	}
	_, r := inspectSupport(t, Snapshot{Checks: []Check{{Observed: &o}}})
	if len(r.prefixWidths) != 2 {
		t.Fatalf("2 widths are held %d times", len(r.prefixWidths))
	}
}

// Names that each have a length of their own are looked for one by one. Past
// maxKnownWork the texts go, and no name in them stays.
func TestSupportSearchStopsAtItsBound(t *testing.T) {
	t.Parallel()
	pinLocalIdentity(t)
	o := Observed{}
	for n := 1; n <= 3000; n++ {
		o.Routes = append(o.Routes, Route{Interface: "a." + strings.Repeat("b", n)})
	}
	s := Snapshot{Checks: []Check{
		{Detail: "a.bbb is down", Observed: &o},
		{Detail: strings.Repeat("a.c ", 40000)},
		{Detail: "a.bbb is down"},
	}}
	safe, r := inspectSupport(t, s)
	if got := safe.Checks[0].Detail; !strings.HasSuffix(got, " is down") || strings.Contains(got, "a.bbb") {
		t.Errorf("before the bound: %q", got)
	}
	for _, check := range safe.Checks[1:] {
		if check.Detail != "<redacted>" {
			t.Errorf("past the bound: %.60q", check.Detail)
		}
	}
	if r.knownWork > maxKnownWork+1<<12 {
		t.Errorf("%d steps, bound %d", r.knownWork, maxKnownWork)
	}
	if again := SanitizeForSupport(s); again.Checks[0].Detail != safe.Checks[0].Detail || again.Checks[2].Detail != safe.Checks[2].Detail {
		t.Error("the bound is not reached at the same place each time")
	}
}

// The bound counts a step for each place a known name could begin, and none
// inside a word. A field that is empty stays so past it.
func TestSupportSearchCountsWhereANameCanBegin(t *testing.T) {
	pinLocalIdentity(t)
	const text = "aaaa a.b a_a.b is up"
	for _, test := range []struct {
		left int
		want string
	}{{3, "aaaa ALIAS a_a.b is up"}, {2, "<redacted>"}, {0, "<redacted>"}, {-1, "<redacted>"}} {
		r := newRedactor()
		r.alias("host", "a.b")
		r.finishCollection()
		want := strings.Replace(test.want, "ALIAS", r.alias("host", "a.b"), 1)
		r.knownWork = maxKnownWork - test.left
		if got := r.text(text); got != want {
			t.Errorf("%d steps left: %q, want %q", test.left, got, want)
		}
		if got := r.text(""); got != "" {
			t.Errorf("%d steps left: an empty field reads %q", test.left, got)
		}
	}
}
