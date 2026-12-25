package snapshot

import (
	"fmt"
	"runtime"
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
