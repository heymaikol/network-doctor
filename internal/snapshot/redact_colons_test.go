//go:build !race

// These measure time, which the race detector stretches about sixfold. The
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

// A text that repeats one beginning is read on from where the last one ended,
// and not from each beginning to the end of the text.
func TestSupportReadsARepeatedBeginningOnce(t *testing.T) {
	pinLocalIdentity(t)
	for _, text := range []string{"Cookie: ", "user=", "http://", "nas.", "token=\u201c", "--token \u2018"} {
		read := func(size int) time.Duration {
			r := newRedactor()
			r.collectAlias("host", "nas")
			r.finishCollection()
			start := time.Now()
			r.read(strings.Repeat(text, size/len(text)))
			return time.Since(start)
		}
		few := min(read(2_000), read(2_000), read(2_000))
		many := make(chan time.Duration, 1)
		go func() { many <- read(200_000) }()
		// 100 times the text takes about 100 times as long, and not 10,000 times.
		select {
		case took := <-many:
			t.Logf("%q: %v and %v", text, few, took)
		case <-time.After(400*few + time.Second/2):
			t.Fatalf("%q: 100 times the text takes more than 400 times as long as %v", text, few)
		}
	}
}

// TestSupportReadsOnFromEachHiddenPartOnce has texts in which every hidden part
// runs on through all that follow it.
func TestSupportReadsOnFromEachHiddenPartOnce(t *testing.T) {
	pinLocalIdentity(t)
	for _, text := range []string{"x.y@nas'", `host:\"a@b&amp;`} {
		read := func(size int) time.Duration {
			s := supportFixture()
			s.Checks[0].Detail = strings.Repeat(text, size/len(text))
			start := time.Now()
			SanitizeForSupport(s)
			return time.Since(start)
		}
		few := min(read(8<<10), read(8<<10), read(8<<10))
		// 32 times the text takes about 32 times as long, and not 1,000 times.
		if many := read(256 << 10); many > 100*few+time.Second/2 {
			t.Errorf("%q: %v, and 32 times the text %v", text, few, many)
		}
	}
}
