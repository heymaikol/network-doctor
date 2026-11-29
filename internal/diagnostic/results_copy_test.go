package diagnostic

import (
	"fmt"
	"net"
	"reflect"
	"testing"
)

// sharedReference walks a value and its copy together and reports the first
// slice, map or pointer that the two reach through the same memory. Interfaces
// are skipped, since an error value is never written after it is made, and
// the value types of the standard library's time and net/netip carry handles
// that are immutable by construction.
func sharedReference(orig, clone reflect.Value, path string) (string, bool) {
	switch orig.Kind() {
	case reflect.Pointer:
		if orig.IsNil() {
			return "", false
		}
		if orig.Pointer() == clone.Pointer() {
			return path, true
		}
		return sharedReference(orig.Elem(), clone.Elem(), "*"+path)
	case reflect.Slice:
		if orig.IsNil() || orig.Len() == 0 {
			return "", false
		}
		if orig.Pointer() == clone.Pointer() {
			return path, true
		}
		for i := range orig.Len() {
			if p, ok := sharedReference(orig.Index(i), clone.Index(i), fmt.Sprintf("%s[%d]", path, i)); ok {
				return p, true
			}
		}
	case reflect.Map:
		if orig.IsNil() {
			return "", false
		}
		if orig.Pointer() == clone.Pointer() {
			return path, true
		}
		iter := orig.MapRange()
		for iter.Next() {
			cv := clone.MapIndex(iter.Key())
			if !cv.IsValid() {
				continue
			}
			if p, ok := sharedReference(iter.Value(), cv, fmt.Sprintf("%s[%v]", path, iter.Key())); ok {
				return p, true
			}
		}
	case reflect.Struct:
		if t := orig.Type(); t.PkgPath() == "time" || t.PkgPath() == "net/netip" {
			return "", false
		}
		for i := range orig.NumField() {
			name := orig.Type().Field(i).Name
			if p, ok := sharedReference(orig.Field(i), clone.Field(i), path+"."+name); ok {
				return p, true
			}
		}
	}
	return "", false
}

// The copy must share no slice, map or pointer with the result it was taken
// from, or a later write to the live run would reach the copy.
func TestCloneResultsSharesNoReferenceWithItsSource(t *testing.T) {
	original := maximalResult()
	original.alternateDefaults[counterfactualIPv4][0].gateway = net.ParseIP("10.20.0.1")
	source := map[ProbeID]ProbeResult{ProbeDNSPublic: original}

	// The walker must see references at all, or the check below proves nothing.
	src := reflect.ValueOf(original)
	if _, ok := sharedReference(src, src, "ProbeResult"); !ok {
		t.Fatal("the walker finds no references in a result that holds several")
	}

	clone := CloneResults(source)
	if path, shared := sharedReference(src, reflect.ValueOf(clone[ProbeDNSPublic]), "ProbeResult"); shared {
		t.Errorf("the copy shares %s with its source", path)
	}
}

// The copy keeps every field the source had, including the runtime-only ones
// that the reuse provenance and the retest diff read.
func TestCloneResultsKeepsEveryField(t *testing.T) {
	source := map[ProbeID]ProbeResult{ProbeDNSPublic: maximalResult()}
	if got := CloneResults(source)[ProbeDNSPublic]; !reflect.DeepEqual(got, source[ProbeDNSPublic]) {
		t.Errorf("the copy differs from its source:\n got %+v\nwant %+v", got, source[ProbeDNSPublic])
	}
}
