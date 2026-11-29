package ui

import "testing"

// The completed retest records the generation whose run produced it.
func TestCompletedRetestRemembersItsGeneration(t *testing.T) {
	got := retestOf(t, completePlainRun(t, &tuiLink{}))
	if got.retestResult == nil {
		t.Fatal("the completed retest kept no pair")
	}
	if got.retestResult.gen != got.generation {
		t.Errorf("pair records generation %d, the retest ran in %d", got.retestResult.gen, got.generation)
	}
}

// An automatic Watch pass moves the generation on. The pair stays, so the Actions
// menu can still open it, but its generation no longer matches the screen's.
func TestAnAutomaticPassKeepsThePairButMovesItsGeneration(t *testing.T) {
	m := retestOf(t, tuiWatchSetup(t, newFakeWatchClock(), &tuiLink{}))
	if m.retestResult == nil {
		t.Fatal("the completed retest kept no pair")
	}
	done := m.retestResult.gen
	after := startWatchPass(t, m)
	if after.retestResult == nil {
		t.Fatal("an automatic pass cleared the retest pair")
	}
	if after.generation == done {
		t.Fatal("the automatic pass did not move the generation on")
	}
	if after.retestResult.gen != done {
		t.Errorf("an automatic pass rewrote the pair's generation to %d, want %d", after.retestResult.gen, done)
	}
}
