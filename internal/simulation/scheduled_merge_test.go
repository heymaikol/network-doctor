package simulation

import (
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A scheduled event is a YAML mapping, and YAML merge keys are part of the scenario
// format that main accepts. The strict field check must see the keys a merge brings
// in, explicit keys must override merged ones, and a merged trigger must be
// classified by the same rules as a written one.

func TestBoundaryMergedEventsFollowYAMLMergeRules(t *testing.T) {
	cases := []struct {
		name, events, want string // want is empty when the scenario must parse
	}{
		{"accepts a merge with an explicit override", "&a {at: 1s, state: down}, {<<: *a, at: 2s, state: up}", ""},
		{"accepts several merge sources", "{<<: [{at: 1s}, {state: down}]}", ""},
		{"accepts a merged named anchor", "{<<: {before_test: second, state: down}}", ""},
		{"rejects an aliased unquoted number", "{before_test: &n 1, state: down}, {before_test: *n, state: up}", "before_test must be a YAML string"},
		{"rejects a merged unknown field", "{<<: {at: 1s, state: down, bogus: 1}}", "bogus"},
		{"rejects a merge that brings both triggers", "{<<: {at: 1s, before_test: second, state: down}}", "mutually exclusive"},
		{"rejects a merged trigger that an explicit key conflicts with", "{<<: {at: 1s, state: down}, before_test: second}", "mutually exclusive"},
		{"rejects a trigger conflict across merge sources", "{<<: [{at: 1s}, {before_test: second, state: down}]}", "mutually exclusive"},
		{"rejects a merge that brings no trigger", "{<<: {state: down}}", "one of at or before_test is required"},
		{"rejects a merged empty at", `{<<: {at: "", state: down}}`, "at must not be empty"},
		{"rejects a merged empty anchor", `{<<: {before_test: "", state: down}}`, "before_test must name a test"},
		{"rejects a merged unquoted anchor", "{<<: {before_test: 1, state: down}}", "before_test must be a YAML string"},
		{"rejects a duplicate explicit key", "{at: 1s, at: 2s, state: down}", "already defined"},
		{"rejects a merge that is not a mapping", "{<<: 5, at: 1s, state: down}", "merge"},
		{"rejects a quoted merge key", `{"<<": {at: 1s}, state: down}`, "not found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseScenario(strings.NewReader(bvScenario(bvLink(tc.events))))
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// An alias is judged by the scalar it names. The alias is decoded on its own, because
// two events aimed at one test would fail the ordering rule before this check.
func TestScheduledEventAcceptsAliasedAnchorName(t *testing.T) {
	var seq []yaml.Node
	if err := yaml.Unmarshal([]byte("- &n second\n- {before_test: *n, state: down}\n"), &seq); err != nil {
		t.Fatal(err)
	}
	var got ScheduledEvent
	if err := seq[1].Decode(&got); err != nil {
		t.Fatalf("aliased test name refused: %v", err)
	}
	if got.BeforeTest != "second" || !got.beforeSet {
		t.Fatalf("got %+v, want before_test second with the key present", got)
	}
}

// A merged event decodes to exactly what the flattened mapping decodes to, including
// which trigger keys were written.
func TestScheduledEventMergeMatchesFlattened(t *testing.T) {
	pairs := []struct{ merged, flat string }{
		{"{<<: {at: 1s, state: down}, state: up}", "{at: 1s, state: up}"},
		{"{<<: [{at: 1s}, {state: down}]}", "{at: 1s, state: down}"},
		{"{<<: [{at: 1s, state: down}, {state: up}]}", "{at: 1s, state: down}"},
		{"{<<: {before_test: second, state: down}}", "{before_test: second, state: down}"},
		{`{<<: {at: "", state: down}}`, `{at: "", state: down}`},
	}
	for _, p := range pairs {
		var got, want ScheduledEvent
		if err := yaml.Unmarshal([]byte(p.merged), &got); err != nil {
			t.Fatalf("%s: %v", p.merged, err)
		}
		if err := yaml.Unmarshal([]byte(p.flat), &want); err != nil {
			t.Fatalf("%s: %v", p.flat, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s decodes to %+v, want the flattened %+v", p.merged, got, want)
		}
	}
}
