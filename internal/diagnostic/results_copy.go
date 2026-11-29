package diagnostic

// CloneResults returns a copy of res that shares no memory with it. Each result
// is copied with every slice, map and pointer it holds, so the copy stays as it
// was taken however the results it came from are changed afterwards.
func CloneResults(res map[ProbeID]ProbeResult) map[ProbeID]ProbeResult {
	out := make(map[ProbeID]ProbeResult, len(res))
	for id, r := range res {
		out[id] = cloneProbeResult(r)
	}
	return out
}
