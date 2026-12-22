package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestRetestLaunchNoticeRetiresAfterItsOwnAcceptedResult(t *testing.T) {
	for _, p := range []string{"default", "vim"} {
		t.Run(p, func(t *testing.T) {
			m := completePlainRun(t, &tuiLink{})
			m.keys, _ = PresetKeymap(p)
			next, cmd := m.Update(keyMsg("R"))
			active := asModel(t, next)
			if cmd == nil || !strings.HasPrefix(active.notice, "retesting ") {
				t.Fatal("R must give feedback while the run is in flight")
			}
			done := settleWatch(t, active, cmd)
			if !done.allDone() || done.retestResult == nil || strings.HasPrefix(done.notice, "retesting ") {
				t.Fatalf("valid completed comparison retained running notice: %q", done.notice)
			}
		})
	}
}

func TestRetestCompletionAndOldExpiryLeaveNewerNoticeIntact(t *testing.T) {
	m := completePlainRun(t, &tuiLink{})
	next, cmd := m.Update(keyMsg("R"))
	active := asModel(t, next)
	if cmd == nil || !strings.HasPrefix(active.notice, "retesting ") {
		t.Fatal("test needs a Retest launch notice")
	}
	old := active.noticeDeadline
	next, _ = active.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	withQuit := asModel(t, next)
	newer := withQuit.noticeDeadline
	if withQuit.notice != ctrlCNotice || newer.Equal(old) {
		t.Fatal("Ctrl+C did not establish a distinct notice")
	}
	done := settleWatch(t, withQuit, cmd)
	if !done.allDone() || done.notice != ctrlCNotice || !done.noticeDeadline.Equal(newer) {
		t.Fatalf("completed Retest replaced newer feedback: %q", done.notice)
	}
	next, _ = done.Update(noticeDoneMsg{deadline: old})
	delayed := asModel(t, next)
	if delayed.notice != ctrlCNotice || !delayed.noticeDeadline.Equal(newer) {
		t.Fatal("stale expiry cleared newer feedback")
	}
	next, _ = delayed.Update(noticeDoneMsg{deadline: newer})
	if after := asModel(t, next); after.notice != "" {
		t.Fatal("own expiry did not clear notice")
	}
}
