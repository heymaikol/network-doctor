package ui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

func watchFreshErrorClosureFixture(t *testing.T) model {
	c := newFakeWatchClock()
	previous := WatchEvery
	WatchEvery = time.Millisecond
	t.Cleanup(func() { WatchEvery = previous })
	target := mustTarget(t, "https://scope.example")
	m := NewWithSelection(target, nil, false, true, "", "test", diagnostic.DefaultPublicDNS, true, diagnostic.ProbeSelection{},
		func(m *model) { m.now = c.Now; m.routeEvents = false; m.updateCheck = nil }).(model)
	m.graph = func(*diagnostic.Target) []diagnostic.Probe {
		rows := tuiFakeProbes(target, &tuiLink{})
		for i := range rows {
			if rows[i].ID == diagnostic.ProbeHTTPS {
				rows[i].Run = func(context.Context, map[diagnostic.ProbeID]diagnostic.ProbeResult) diagnostic.ProbeResult {
					return diagnostic.ProbeResult{Status: diagnostic.StatusPass, Dur: time.Millisecond, HTTPStatusCode: 503, Detail: "HTTPS 503 (synthetic response)"}
				}
			}
		}
		return rows
	}
	m.buildPass()
	m = settleWatch(t, m, m.Init())
	c.advance(time.Minute)
	m = togglePause(t, m)
	c.advance(5 * time.Minute)
	next, cmd := m.toggleWatchPause()
	m = resumeWatchPass(t, asModel(t, next), cmd)
	if lbl, code, reuse := m.httpAnswer(diagnostic.VerdictOK); lbl != "HTTPS" || code != 503 || reuse {
		t.Fatalf("fixture: %s %d reuse=%v", lbl, code, reuse)
	}
	for i, row := range m.probes {
		if row.ID == diagnostic.ProbeHTTPS {
			m.selected = i
			break
		}
	}
	return m
}

func TestWatchShortReplyLedgerBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name           string
		w              int
		change         func(*model)
		wanted, ledger bool
	}{
		{"60 fits", 60, nil, true, true}, {"80 fits", 80, nil, true, true}, {"40 stock", 40, nil, false, false},
		{"selected diff", 80, func(m *model) { m.selected = 0 }, true, true},
		{"401 stock", 80, func(m *model) {
			for _, rs := range []map[diagnostic.ProbeID]diagnostic.ProbeResult{m.results, m.published} {
				r := rs[diagnostic.ProbeHTTPS]
				r.HTTPStatusCode = 401
				rs[diagnostic.ProbeHTTPS] = r
			}
		}, true, false},
		{"untyped stock", 80, func(m *model) {
			for _, rs := range []map[diagnostic.ProbeID]diagnostic.ProbeResult{m.results, m.published} {
				r := rs[diagnostic.ProbeHTTPS]
				r.HTTPStatusCode = 0
				rs[diagnostic.ProbeHTTPS] = r
			}
		}, true, false},
		{"unmeasured publication", 80, func(m *model) {
			r := m.published[diagnostic.ProbeHTTPS]
			r.Dur = 0
			m.published[diagnostic.ProbeHTTPS] = r
		}, true, false},
		{"stale generation", 80, func(m *model) { m.generation++ }, false, false},
		{"route straddled", 80, func(m *model) { m.watchSession.Invalidate() }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := watchFreshErrorClosureFixture(t)
			m.width, m.height = tc.w, 8
			if tc.change != nil {
				tc.change(&m)
			}
			out, ok := m.watchObservationSwitchboard()
			has := strings.Contains(out, "Check got an error reply (503)")
			if ok != tc.wanted || has != tc.ledger {
				t.Fatalf("render=%v ledger=%v\n%s", ok, has, out)
			}
			if has && (!strings.Contains(out, m.probes[m.selected].Name) || !strings.Contains(out, "Page and sign-in were not tested.")) {
				t.Fatal(out)
			}
		})
	}
}
