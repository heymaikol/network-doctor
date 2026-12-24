//go:build !race

// These two measure time, which the race detector stretches about sixfold. The
// sanitizer runs on one goroutine, so there is nothing for it to find here.

package snapshot

import (
	"strings"
	"testing"
	"time"
)

// TestSupportReadsWhatFollowsAnAddressOnce holds that the text after a name is
// not searched again for each name. A run of colons is one address after the
// other, and 128 KB of them took minutes.
func TestSupportReadsWhatFollowsAnAddressOnce(t *testing.T) {
	s := supportFixture()
	s.Checks[0].Detail = strings.Repeat("::", 64<<10)
	start := time.Now()
	SanitizeForSupport(s)
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("128 KB of colons took %v", took)
	}
}

// TestSupportReadsWhatFollowsASchemeOnce holds the same of what is quoted after
// each "Basic", which can be the rest of the text.
func TestSupportReadsWhatFollowsASchemeOnce(t *testing.T) {
	s := supportFixture()
	s.Checks[0].Detail = strings.Repeat("Basic\t\"", 64<<10)
	start := time.Now()
	SanitizeForSupport(s)
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("448 KB of schemes took %v", took)
	}
}
