package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heymaikol/network-doctor/v2/internal/simulation"
)

// shardFile writes shard index of a two-shard dry run, with the timing_unit
// marker removed when unmarked is set: the document a pre-fix binary wrote.
func shardFile(t *testing.T, index int, unmarked bool) string {
	t.Helper()
	base, err := simulation.LibraryScenario("healthy-routed-network")
	if err != nil {
		t.Fatal(err)
	}
	shard := simulation.HuntShard{Index: index, Count: 2}
	result := simulation.RunHunt(context.Background(), "healthy-routed-network", base, nil,
		simulation.HuntOptions{Cases: 4, Seed: 20260917, MaxFaults: 2, DryRun: true, Shard: &shard})
	var buf bytes.Buffer
	if err := result.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	if unmarked {
		var members map[string]json.RawMessage
		if err := json.Unmarshal(data, &members); err != nil {
			t.Fatal(err)
		}
		delete(members, "timing_unit")
		if data, err = json.Marshal(members); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), fmt.Sprintf("shard-%d.json", index))
	writeFile(t, path, data)
	return path
}

// TestHuntMergeRefusesAPreFixShardAndNamesIt sends one current shard and one
// pre-fix shard through the command. The refusal has to name the file and say
// to regenerate it, and nothing may be written. The control pair of current
// shards merges, so the marker is the only thing that differs.
func TestHuntMergeRefusesAPreFixShardAndNamesIt(t *testing.T) {
	current := shardFile(t, 0, false)
	preFix := shardFile(t, 1, true)

	var stdout, stderr bytes.Buffer
	if code := run([]string{"hunt", "merge", current, preFix}, &stdout, &stderr); code == exitOK {
		t.Fatal("a pre-fix shard merged with a current one")
	}
	msg := stderr.String()
	for _, want := range []string{"read hunt result " + preFix, "has no timing_unit", "regenerate it with this netdoc-sim"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("stderr lacks %q:\n%s", want, msg)
		}
	}
	if stdout.Len() != 0 {
		t.Fatalf("a refused merge wrote a result:\n%s", stdout.String())
	}

	control := shardFile(t, 1, false)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"hunt", "merge", current, control}, &stdout, &stderr); code != exitOK {
		t.Fatalf("the control pair of current shards exits %d: %s", code, stderr.String())
	}
}
