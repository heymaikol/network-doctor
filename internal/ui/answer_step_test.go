package ui

import (
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// TestTheFirstStepHasItsKeysNextToIt holds that a reader who did the plain
// first step finds how to go on in the next row, once, and that nothing
// technical follows it unless it was asked for or no key can ask for it.
func TestTheFirstStepHasItsKeysNextToIt(t *testing.T) {
	const report = "w to save a report for someone technical"
	for _, tc := range []struct {
		name, closed, open string
		unbound            []keyAction
	}{
		{"all keys", "Press R to retest, e to see why, or " + report, "Press R to retest, e to hide why, or " + report, nil},
		{"no report key", "Press R to retest, or e to see why", "Press R to retest, or e to hide why", []keyAction{actSave}},
		{"no retest key", "Press e to see why, or " + report, "Press e to hide why, or " + report, []keyAction{actRetest}},
		{"only the explain key", "Press e to see why", "Press e to hide why", []keyAction{actSave, actRetest}},
		{"no explain key", "", "Press R to retest, or " + report, []keyAction{actExplain}},
		{"no key", "", "", []keyAction{actSave, actRetest, actExplain}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := answerScenarios(t)[1].build(t)
			keys := clonePreset(defaultPreset)
			for _, act := range tc.unbound {
				delete(keys[ctxList], act)
			}
			m.keys = newKeymap(keys)
			step := func() (full, after string) {
				full = ansi.Strip(m.answerBlockFor(true))
				_, after, ok := strings.Cut(full, "\n  Try first: ")
				if !ok {
					t.Fatalf("no first step:\n%s", full)
				}
				return full, after
			}
			full, after := step()
			if tc.closed != "" {
				if !strings.HasSuffix(after, "\n  "+tc.closed) || strings.Contains(full, "Technical: ") {
					t.Errorf("the answer does not end with %q:\n%s", tc.closed, full)
				}
				if short := ansi.Strip(m.answerBlockFor(false)); !strings.HasSuffix(short, after) || len(short) >= len(full) {
					t.Errorf("the short answer does not keep the step and drop the meaning:\n%s", short)
				}
				m = pressed(t, m, keyPress("e"))
				full, after = step()
			}
			follows := "\n  Technical: "
			if tc.open != "" {
				follows = "\n  " + tc.open + "\n" + follows
			}
			_, technical, ok := strings.Cut(after, follows)
			if !ok {
				t.Fatalf("the first step is not followed by %q:\n%s", follows, full)
			}
			if strings.Contains(technical, "to retest") || strings.Contains(technical, "save a report") {
				t.Errorf("a key is offered twice:\n%s", full)
			}
			short := ansi.Strip(m.answerBlockFor(false))
			if strings.Contains(short, "\n\n") || strings.Contains(short, "Try first: ") || strings.Contains(short, "Then press R to retest") != m.keys.bound(ctxList, actRetest) {
				t.Errorf("the short answer has a gap or the wrong retest line:\n%s", short)
			}
		})
	}
}

// TestTheExplainKeySwapsPlainForTechnical holds that a failure is told either
// in plain words or in technical ones, that the choice outlives the cursor and
// the run, and that an answer with nothing technical to open keeps its words.
func TestTheExplainKeySwapsPlainForTechnical(t *testing.T) {
	m := answerScenarios(t)[1].build(t)
	plain := answerLead(diagnostic.Explain(m.target, m.probeOrder(), m.results).Meaning)
	check := func(when string, open bool) {
		t.Helper()
		_, v := renderAt(t, m)
		v = ansi.Strip(v)
		if strings.Contains(v, plain) == open || strings.Contains(v, "Technical: ") != open || strings.Contains(v, "Run: ") != open {
			t.Errorf("%s: want technical=%v:\n%s", when, open, v)
		}
	}
	check("at first", false)
	m = pressed(t, m, keyPress("e"))
	check("after e", true)
	m = pressed(t, m, keyPress("j"))
	check("after moving the cursor", true)
	m.resetPresentation()
	check("after another run", true)
	m = pressed(t, m, keyPress("e"))
	check("after closing it", false)

	// A refusal has an answer of its own, which must not close the account.
	refused := pressed(t, answerScenarios(t)[6].build(t), keyPress("e"))
	for _, when := range []string{"after e", "after moving the cursor", "after another run"} {
		switch when {
		case "after moving the cursor":
			refused = pressed(t, refused, keyPress("j"))
		case "after another run":
			refused.resetPresentation()
		}
		_, v := renderAt(t, refused)
		if v = ansi.Strip(v); !strings.Contains(v, "Technical: ") || !strings.Contains(v, "e to hide why") {
			t.Errorf("refusal %s: the account closed on its own:\n%s", when, v)
		}
	}
	_, v := renderAt(t, pressed(t, refused, keyPress("e")))
	if v = ansi.Strip(v); strings.Contains(v, "Technical: ") {
		t.Errorf("one press did not close the account of a refusal:\n%s", v)
	}

	// Expanded checks always show the account, so the key only opens and closes
	// the explanation of the row.
	for _, chosen := range []bool{false, true} {
		wide := answerScenarios(t)[1].build(t)
		wide.reasons = chosen
		wide = pressed(t, wide, keyPress("a"))
		for _, open := range []bool{true, false} {
			if wide = pressed(t, wide, keyPress("e")); wide.explaining != open || wide.reasons != chosen {
				t.Errorf("expanded: explaining = %v, want %v; account = %v, want %v", wide.explaining, open, wide.reasons, chosen)
			}
		}
	}

	healthy := answerScenarios(t)[0].build(t)
	healthy.reasons = true
	if v := ansi.Strip(healthy.answerBlock()); !strings.Contains(v, "does not guarantee") {
		t.Errorf("a healthy answer lost its limit:\n%s", v)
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
	if got := answers(); strings.Contains(got, "to retest") || strings.Count(got, "Press e to see why, or w to save a report") != 2 {
		t.Errorf("paused after a finished pass:\n%s", got)
	}
	delete(m.results, m.probes[len(m.probes)-1].ID)
	if got := answers(); !strings.Contains(got, "Try first: ") || strings.Contains(got, "to retest") || strings.Contains(got, "save a report") {
		t.Errorf("paused while a pass is finishing:\n%s", got)
	}
}
