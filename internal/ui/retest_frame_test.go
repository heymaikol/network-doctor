package ui

import "testing"

// frameModel is a finished comparison open in the viewer at a height that makes
// it scroll, under one key preset.
func frameModel(t *testing.T, km Keymap) model {
	t.Helper()
	before, after := viewerFlip()
	m := model{
		retestResult: viewerPair(t, before, after, viewerBeforeAt, viewerAfterAt),
		width:        80,
		height:       14,
		keys:         km,
	}
	u, _ := m.openRetestCompare()
	return asModel(t, u)
}

// TestRetestViewerHonorsItsKeyBindings: under every preset, the keys the viewer
// is bound to move and close it, the same keys the Check details viewer uses.
func TestRetestViewerHonorsItsKeyBindings(t *testing.T) {
	for _, preset := range KeyPresets() {
		t.Run(preset, func(t *testing.T) {
			km, err := PresetKeymap(preset)
			if err != nil {
				t.Fatal(err)
			}
			m := frameModel(t, km)
			if m.retestView == nil {
				t.Fatal("the comparison did not open")
			}
			if m.retestVP.TotalLineCount() <= m.retestVP.Height {
				t.Fatalf("the comparison fits without scrolling: %d lines in %d rows", m.retestVP.TotalLineCount(), m.retestVP.Height)
			}
			press := func(act keyAction) model {
				for _, seq := range km.keysFor(ctxViewer, act)[:1] {
					for _, part := range splitSeq(seq) {
						m = sendKey(t, m, part)
					}
				}
				return m
			}
			bottom := m.retestVP.TotalLineCount() - m.retestVP.Height
			if got := press(actBottom).retestVP.YOffset; got != bottom {
				t.Errorf("bottom binding %v left the viewer at line %d, want %d", km.keysFor(ctxViewer, actBottom), got, bottom)
			}
			if got := press(actTop).retestVP.YOffset; got != 0 {
				t.Errorf("top binding %v left the viewer at line %d, want 0", km.keysFor(ctxViewer, actTop), got)
			}
			if got := press(actDown).retestVP.YOffset; got != 1 {
				t.Errorf("down binding %v left the viewer at line %d, want 1", km.keysFor(ctxViewer, actDown), got)
			}
			if press(actBack).retestView != nil {
				t.Errorf("back binding %v did not close the comparison", km.keysFor(ctxViewer, actBack))
			}
		})
	}
}
