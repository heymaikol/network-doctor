package ui

import (
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
)

// TestTheFirstStepHasItsKeysNextToIt holds that a reader who did the plain
// first step finds how to go on in the next row, once, and before anything
// technical. An answer without that step keeps the keys at its end.
func TestTheFirstStepHasItsKeysNextToIt(t *testing.T) {
	for _, tc := range []struct {
		name, keys string
		unbound    []keyAction
	}{
		{"both keys", "  Press R to retest, or w to save a report for someone technical", nil},
		{"no report key", "  Press R to retest", []keyAction{actSave}},
		{"no retest key", "  Press w to save a report for someone technical", []keyAction{actRetest}},
		{"no key", "", []keyAction{actSave, actRetest}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := answerScenarios(t)[1].build(t)
			keys := clonePreset(defaultPreset)
			for _, act := range tc.unbound {
				delete(keys[ctxList], act)
			}
			m.keys = newKeymap(keys)
			full := ansi.Strip(m.answerBlockFor(true))
			_, after, ok := strings.Cut(full, "\n  Try first: ")
			if !ok {
				t.Fatalf("no first step:\n%s", full)
			}
			follows := "\n  Technical: "
			if tc.keys != "" {
				follows = "\n" + tc.keys + "\n" + follows
			}
			_, technical, ok := strings.Cut(after, follows)
			if !ok {
				t.Fatalf("the first step is not followed by %q:\n%s", follows, full)
			}
			if strings.Contains(technical, "to retest") || strings.Contains(technical, "save a report") {
				t.Errorf("a key is offered twice:\n%s", full)
			}
			short := ansi.Strip(m.answerBlockFor(false))
			if strings.Contains(short, "\n\n") || strings.Contains(short, "Then press R to retest") != m.keys.bound(ctxList, actRetest) {
				t.Errorf("the short answer has a gap or the wrong retest line:\n%s", short)
			}
		})
	}
}

// TestAPausedRunOffersOnlyKeysThatWork holds that the answer names no key a
// paused Watch run refuses: retest, and the report while a pass is finishing.
func TestAPausedRunOffersOnlyKeysThatWork(t *testing.T) {
	m := answerScenarios(t)[1].build(t)
	m.watch, m.paused = true, true
	m.lastPassAt = time.Now()
	m.pausedAt, m.published = m.lastPassAt, maps.Clone(m.results)
	answers := func() string { return ansi.Strip(m.answerBlockFor(true) + "\n" + m.answerBlockFor(false)) }
	if got := answers(); strings.Contains(got, "to retest") || strings.Count(got, "Press w to save a report") != 1 {
		t.Errorf("paused after a finished pass:\n%s", got)
	}
	delete(m.results, m.probes[len(m.probes)-1].ID)
	if got := answers(); !strings.Contains(got, "Try first: ") || strings.Contains(got, "to retest") || strings.Contains(got, "save a report") {
		t.Errorf("paused while a pass is finishing:\n%s", got)
	}
}
