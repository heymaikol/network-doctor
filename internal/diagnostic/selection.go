package diagnostic

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
)

// ProbeSelection filters a built probe DAG by stable ID.
type ProbeSelection struct {
	Check map[ProbeID]struct{}
	Skip  map[ProbeID]struct{}
	// NoReferenceEgress drops every node the graph marked as built-in
	// reference egress, and with it, through the same closure Skip already
	// walks, everything that depended on one.
	//
	// It is a flag rather than a set of IDs because which IDs those are is a
	// property of the run: a DNS row asked about the user's target is not the
	// row that resolves a compiled-in name because there is no target. The
	// graph that was built is what knows, so this reads Probe.Reference rather
	// than a list resolved somewhere else and possibly for another run. That
	// matters in the TUI, where a target switch rebuilds the graph in a shape
	// the command line never saw.
	NoReferenceEgress bool
}

// BuildProbesFromSources builds and filters the graph, including probes that
// require explicit selection for this target.
func (s ProbeSelection) BuildProbesFromSources(t *Target, sources *SourceAddresses, publicDNS string, publicDNSAuto bool) []Probe {
	return s.Apply(BuildProbesFromSources(t, sources, publicDNS, publicDNSAuto, slices.Collect(maps.Keys(s.Check))...))
}

// StableProbe describes one probe accepted by --check and --skip, using the
// row's base name without a run-specific target.
type StableProbe struct {
	ID   ProbeID
	Name string
}

type stableInventory struct {
	probes   []StableProbe
	ids      []ProbeID
	known    map[ProbeID]struct{}
	validCSV string
}

// stableProbeInventory builds the static inventory once lazily instead of
// reconstructing a full probe DAG per protocol on every validation or flag check.
var stableProbeInventory = sync.OnceValue(func() *stableInventory {
	const host = "example.invalid"
	target := &Target{Host: host, Port: 443}
	hostPort := fmt.Sprintf("%s:%d", target.Host, target.Port)
	seen := map[ProbeID]struct{}{}
	var stable []StableProbe
	add := func(probes []Probe) {
		for _, p := range probes {
			if _, ok := seen[p.ID]; ok {
				continue
			}
			seen[p.ID] = struct{}{}
			name := strings.TrimSuffix(p.Name, " "+hostPort)
			name = strings.TrimSuffix(name, " "+host)
			stable = append(stable, StableProbe{ID: p.ID, Name: name})
		}
	}
	for proto := range protoNames {
		target.Proto = Proto(proto)
		// Inventory includes opt-in checks and preserves their published order.
		add(defaultOps.buildProbes(target, DefaultPublicDNS, true, ProbePMTU))
	}
	add(defaultOps.buildProbes(nil, DefaultPublicDNS, true))
	ids := make([]ProbeID, len(stable))
	valid := make([]string, len(stable))
	for i, probe := range stable {
		ids[i] = probe.ID
		valid[i] = string(probe.ID)
	}
	return &stableInventory{
		probes:   stable,
		ids:      ids,
		known:    seen,
		validCSV: strings.Join(valid, ","),
	}
})

// Validate rejects IDs that are not stable nodes in any normal probe DAG.
func (s ProbeSelection) Validate() error {
	if len(s.Check) == 0 && len(s.Skip) == 0 {
		return nil
	}
	inv := stableProbeInventory()
	for _, group := range [2]struct {
		name string
		ids  map[ProbeID]struct{}
	}{{"check", s.Check}, {"skip", s.Skip}} {
		var unknown []string
		for id := range group.ids {
			if _, ok := inv.known[id]; !ok {
				unknown = append(unknown, string(id))
			}
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			return fmt.Errorf("--%s: unknown probe ID %q; valid IDs: %s", group.name, unknown[0], inv.validCSV)
		}
	}
	return nil
}

// StableProbes derives the public inventory from the same descriptor builder
// used for runs. Building descriptors performs no probe work.
func StableProbes() []StableProbe {
	return slices.Clone(stableProbeInventory().probes)
}

func selectableProbeIDs() []ProbeID {
	return slices.Clone(stableProbeInventory().ids)
}

func probeIndexOf(probes []Probe, id ProbeID) int {
	for i := len(probes) - 1; i >= 0; i-- {
		if probes[i].ID == id {
			return i
		}
	}
	return -1
}

// Apply returns the selected DAG in its original order. Check pulls in the
// actual dependency closure; Skip removes a node and every node that can no
// longer satisfy its dependencies.
func (s ProbeSelection) Apply(probes []Probe) []Probe {
	hasSkip := len(s.Skip) > 0
	if s.NoReferenceEgress && !hasSkip {
		for _, p := range probes {
			if p.Reference {
				hasSkip = true
				break
			}
		}
	}
	if len(s.Check) == 0 && !hasSkip {
		return probes
	}
	n := len(probes)
	var keepStack [32]bool
	var keep []bool
	if n <= len(keepStack) {
		keep = keepStack[:n]
	} else {
		keep = make([]bool, n)
	}
	var add func(ProbeID)
	add = func(id ProbeID) {
		idx := probeIndexOf(probes, id)
		if idx < 0 || keep[idx] {
			return
		}
		keep[idx] = true
		for _, dep := range probes[idx].Deps {
			add(dep)
		}
	}
	if len(s.Check) == 0 {
		for i := range keep {
			keep[i] = true
		}
	} else {
		for i, p := range probes {
			if _, ok := s.Check[p.ID]; ok {
				add(probes[i].ID)
			}
		}
	}
	for i, p := range probes {
		if !keep[i] {
			continue
		}
		if s.NoReferenceEgress && p.Reference {
			keep[i] = false
			continue
		}
		if _, skipped := s.Skip[p.ID]; skipped {
			keep[i] = false
		}
	}

	for changed := true; changed; {
		changed = false
		for i, p := range probes {
			if !keep[i] {
				continue
			}
			for _, dep := range p.Deps {
				depIdx := probeIndexOf(probes, dep)
				if depIdx < 0 || !keep[depIdx] {
					keep[i] = false
					changed = true
					break
				}
			}
		}
	}
	if len(s.Check) > 0 {
		var neededStack [32]bool
		var needed []bool
		if n <= len(neededStack) {
			needed = neededStack[:n]
		} else {
			needed = make([]bool, n)
		}
		var addNeeded func(ProbeID)
		addNeeded = func(id ProbeID) {
			idx := probeIndexOf(probes, id)
			if idx < 0 || !keep[idx] || needed[idx] {
				return
			}
			needed[idx] = true
			for _, dep := range probes[idx].Deps {
				addNeeded(dep)
			}
		}
		for _, p := range probes {
			if _, requested := s.Check[p.ID]; requested {
				addNeeded(p.ID)
			}
		}
		keep = needed
	}

	kept := 0
	for _, k := range keep {
		if k {
			kept++
		}
	}
	selected := make([]Probe, 0, kept)
	for i, p := range probes {
		if keep[i] {
			selected = append(selected, p)
		}
	}
	armLinks(selected)
	return selected
}
