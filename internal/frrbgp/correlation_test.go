package frrbgp

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const correlationBundle = "../../testdata/frr/10.7.0/bgp/correlation-v2-timeline/noreplace-proof-bundle.json"

// TestDecodeCorrelation decodes a genuine bundle and refuses each kind of
// input the forwarding reading could misplace.
func TestDecodeCorrelation(t *testing.T) {
	good, err := os.ReadFile(correlationBundle)
	if err != nil {
		t.Fatal(err)
	}
	b, err := DecodeCorrelation(good)
	if err != nil {
		t.Fatal(err)
	}
	if !b.Capture.Complete || len(b.Selections) == 0 || len(b.Operations) == 0 || len(b.Claims) == 0 || len(b.Sources) != 2 {
		t.Fatalf("decoded %d selections, %d operations, %d claims, %d sources", len(b.Selections), len(b.Operations), len(b.Claims), len(b.Sources))
	}
	refused := `{"schema":"netdoc-frr-correlation/v2","capture":{"complete":false},"refusals":[{"reason":"unsupported producer build, schema, or operating system"}]}`
	if r, err := DecodeCorrelation([]byte(refused)); err != nil || r.Capture.Complete || len(r.Refusals) != 1 {
		t.Fatalf("a refused capture must decode with its reason: %v %+v", err, r)
	}
	// replace swaps the first occurrence of old in the genuine bundle.
	replace := func(old, new string) []byte {
		if !bytes.Contains(good, []byte(old)) {
			t.Fatalf("the bundle has no %q", old)
		}
		return bytes.Replace(good, []byte(old), []byte(new), 1)
	}
	for _, c := range []struct {
		name string
		data []byte
		want string
	}{
		{"too large", append(bytes.Repeat([]byte(" "), 1<<20), good...), "limit is"},
		{"invalid UTF-8", append([]byte{0xff}, good...), "not valid UTF-8"},
		{"repeated key", append([]byte(`{"schema":"x",`), good[1:]...), `duplicate key "schema"`},
		{"key repeated in another case", append([]byte(`{"Schema":"x",`), good[1:]...), `duplicate key "schema"`},
		{"truncated", good[:len(good)/2], "bundle is truncated"},
		{"data after the object", append(append([]byte{}, good...), "{}"...), "data follows the bundle"},
		{"version 1", replace(`"netdoc-frr-correlation/v2"`, `"netdoc-frr-correlation/v1"`), "is not"},
		{"empty claim identity", replace(`"route_id": "`, `"route_id": "", "x": "`), "the first in claims"},
		{"selections out of order", mutate(t, good, func(b map[string]any) {
			s := b["selections"].([]any)
			b["selections"] = append([]any{s[len(s)-1]}, s[:len(s)-1]...)
		}), "the first in selections"},
		{"repeated operation ID", mutate(t, good, func(b map[string]any) {
			o := records(b, "operations")
			o[1]["operation_id"] = o[0]["operation_id"]
		}), "the first in operations"},
		{"repeated resolution ID", mutate(t, good, func(b map[string]any) {
			r := records(b, "resolutions")
			r[1]["resolution_id"] = r[0]["resolution_id"]
		}), "the first in resolutions"},
		{"second installation claim for one operation", mutate(t, good, func(b map[string]any) { repeatClaim(b, ClaimInstalled) }), "the first in claims"},
		{"second resolution claim for one resolution", mutate(t, good, func(b map[string]any) { repeatClaim(b, ClaimResolved) }), "the first in claims"},
		{"prefix with host bits", mutate(t, good, func(b map[string]any) { records(b, "selections")[0]["prefix"] = "10.10.9.7/24" }), "the first in selections"},
		{"zero monotonic time", mutate(t, good, func(b map[string]any) { records(b, "routes")[0]["monotonic_ns"] = 0 }), "the first in routes"},
		{"monotonic time past wall time", mutate(t, good, func(b map[string]any) {
			r := records(b, "routes")[0]
			r["monotonic_ns"] = r["utc_ns"].(float64) + 1e9
		}), "the first in routes"},
		{"completion before queueing", mutate(t, good, func(b map[string]any) {
			for _, o := range records(b, "operations") {
				if o["completed_utc_ns"] != nil {
					o["completed_utc_ns"], o["completed_monotonic_ns"] = o["queued_utc_ns"].(float64)-1e6, o["queued_monotonic_ns"].(float64)-1e6
					return
				}
			}
		}), "the first in operations"},
		{"half a completion time", replace(`"completed_monotonic_ns": `, `"completed_monotonic_ns": null, "x": `), "the first in operations"},
		{"not an object", []byte(`[]`), "correlation bundle"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := DecodeCorrelation(c.data); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
		})
	}
}

// mutate returns the bundle after edit. Times pass through float64, which
// rounds them but keeps their order.
func mutate(t *testing.T, data []byte, edit func(map[string]any)) []byte {
	t.Helper()
	var b map[string]any
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatal(err)
	}
	edit(b)
	out, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func records(b map[string]any, name string) []map[string]any {
	var out []map[string]any
	for _, r := range b[name].([]any) {
		out = append(out, r.(map[string]any))
	}
	return out
}

// repeatClaim appends a copy of the first claim of type typ.
func repeatClaim(b map[string]any, typ string) {
	for _, c := range records(b, "claims") {
		if c["type"] == typ {
			b["claims"] = append(b["claims"].([]any), c)
			return
		}
	}
}
