package ui

import "testing"

var toolboxLabelAllocSink string

// A chord's formatted label may allocate; checking whether the chord is
// reachable must not allocate an extra token slice. A shadowed chord need
// not build a label at all. Compare to the formatter on the same compiler.
func TestDeferredToolboxChordLabelAllocations(t *testing.T) {
	const seq = "g x"
	m := newModel(nil, true)
	p := clonePreset(defaultPreset)
	p[ctxList][actRestart] = []string{seq}
	p[ctxList][actTop] = []string{"home"}
	m.keys = newKeymap(p)
	if got := m.toolboxKeyLabel(actRestart); got != displaySeq(seq) {
		t.Fatalf("reachable chord = %q", got)
	}
	bound := m.keys.keysFor(ctxList, actRestart)[0]
	formatAllocs := testing.AllocsPerRun(100, func() { toolboxLabelAllocSink = displaySeq(bound) })
	reachableAllocs := testing.AllocsPerRun(100, func() { toolboxLabelAllocSink = m.toolboxKeyLabel(actRestart) })
	if reachableAllocs > formatAllocs {
		t.Errorf("reachability added allocations: %.0f vs %.0f for formatting", reachableAllocs, formatAllocs)
	}
	p[ctxList][actTop] = []string{"g"}
	m.keys = newKeymap(p)
	if got := m.toolboxKeyLabel(actRestart); got != "" {
		t.Fatalf("shadowed chord = %q", got)
	}
	if got := testing.AllocsPerRun(100, func() { toolboxLabelAllocSink = m.toolboxKeyLabel(actRestart) }); got != 0 {
		t.Errorf("shadowed chord allocated %.0f times", got)
	}
	t.Logf("formatter=%.0f reachable=%.0f", formatAllocs, reachableAllocs)
}
