package snapshot

import "testing"

// skipUnderRace leaves out a long test that runs on one goroutine. The race
// detector has nothing to find in it and makes it several times slower, up to
// the ten minutes a package has. Every build without the detector runs it.
func skipUnderRace(t *testing.T) {
	t.Helper()
	if raceBuild {
		t.Skip("runs on one goroutine: nothing for the race detector to find")
	}
}
