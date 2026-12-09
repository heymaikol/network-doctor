package ui

import (
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func TestViewMatchesPriorLayoutRetry(t *testing.T) {
	target, err := diagnostic.ParseTarget("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	m := newModel(target, false)
	doneResults(&m, diagnostic.ProbeTargetTCP)
	m.now = func() time.Time { return time.Unix(1700000000, 0).UTC() }
	m.refreshAnalysis()
	hitDuplicates := 0
	for _, theme := range []Theme{defaultTheme, resolveTheme("monochrome")} {
		m.setTheme(theme)
		for _, w := range []int{32, 60, 80, 120, 200} {
			for _, h := range []int{8, 10, 16, 24, 40} {
				for _, actions := range []bool{false, true} {
					m.width, m.height, m.actionsOpen = w, h, actions
					elaborate := !m.actionsOpen && !m.summaryOnScreen()
					want, kept := m.layout(elaborate)
					if !kept {
						want, _ = m.layout(false)
						if !elaborate {
							hitDuplicates++
						}
					}
					if got := m.View(); got != want {
						t.Fatalf("%s %dx%d actions=%t changed frame output", theme.Name, w, h, actions)
					}
				}
			}
		}
	}
	if hitDuplicates == 0 {
		t.Fatal("test did not cover duplicate layout")
	}
}
