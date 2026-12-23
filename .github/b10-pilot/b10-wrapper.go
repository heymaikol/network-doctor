package ui

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

type b10PTY struct {
	m      model
	ack    io.Writer
	events []string
	want   map[diagnostic.ProbeID]diagnostic.ProbeResult
	at     int
}

type b10PTYAck struct {
	Event                   string
	Width, Height           int
	Selected                int
	Details, Actions, Board bool
	Cue                     string
	View                    string
}

func (w b10PTY) Init() tea.Cmd { return nil } // Not product model.Init.
func (w b10PTY) View() string {
	if w.m.width == 0 || w.m.height == 0 {
		return ""
	}
	return w.m.View()
}
func (w b10PTY) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var event string
	what := []string{"down", "up", "details", "details-exit", "actions", "actions-exit"}
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if w.at != 0 || w.m.width != 0 { // A same-size duplicate notification needs no ACK.
			if msg.Width == w.m.width && msg.Height == w.m.height {
				return w, nil
			}
			panic("unexpected PTY resize")
		}
		event = "initial"
	case tea.KeyMsg:
		if w.at == len(what) && msg.Type == tea.KeyRunes && !msg.Alt && !msg.Paste && msg.String() == "Q" {
			return w, tea.Quit // Harness teardown only; never routed to model.
		}
		if w.at >= len(what) || msg.Alt || msg.Paste || msg.String() != w.events[w.at] {
			panic(fmt.Sprintf("unexpected physical key: %v at %d", msg, w.at))
		}
		if w.at < 2 && (w.events[w.at] == "down" || w.events[w.at] == "up") &&
			msg.Type != []tea.KeyType{tea.KeyDown, tea.KeyUp}[w.at] {
			panic("movement was not received as a physical arrow")
		}
		if (w.at == 3 || w.at == 5) && msg.Type != tea.KeyEsc {
			panic("expected physical Esc")
		}
		event = what[w.at]
		w.at++
	default:
		return w, nil // No timer, job, watch, probe or async message enters the model.
	}
	before := w.m
	// Only scalar synthetic result fields are present. Independent maps are
	// required; comparing before.results to the value-copy receiver aliases it.
	beforeResults := maps.Clone(before.results)
	beforePublished := maps.Clone(before.published)
	n, cmd := w.m.Update(msg)
	if cmd != nil {
		panic("unexpected model command; never run")
	}
	var ok bool
	w.m, ok = n.(model)
	if !ok || w.m.pass != before.pass || w.m.accepted != before.accepted ||
		w.m.generation != before.generation || w.m.target != nil || w.m.hasJob() ||
		len(w.m.tools) != 0 || len(w.m.pendingKeys) != 0 || w.m.entering ||
		w.m.confirmTool != nil || w.m.histPath != "" || w.m.themePath != "" ||
		!reflect.DeepEqual(w.m.results, beforeResults) ||
		!reflect.DeepEqual(w.m.published, beforePublished) ||
		!reflect.DeepEqual(w.m.results, w.want) ||
		!reflect.DeepEqual(w.m.published, w.want) {
		panic("inert state/effect boundary violated")
	}
	_, board := w.m.watchObservationSwitchboard()
	board = board && !w.m.detailsViewing && !w.m.actionsOpen
	if err := json.NewEncoder(w.ack).Encode(b10PTYAck{
		Event: event, Width: w.m.width, Height: w.m.height, Selected: w.m.selected,
		Details: w.m.detailsViewing, Actions: w.m.actionsOpen, Board: board,
		Cue: w.m.keys.pairLabel(ctxList, actUp, actDown) + " select", View: w.m.View(),
	}); err != nil {
		panic(err)
	}
	return w, nil
}

func TestPrivate826WatchCuePhysicalPTY(t *testing.T) {
	fd, err := strconv.Atoi(os.Getenv("ND_B10_ACK"))
	if err != nil || fd < 3 || diagnostic.SystemUnbiasedClock != nil {
		t.Fatal("private harness requires a dedicated ACK fd and no host-clock callback")
	}
	ack := os.NewFile(uintptr(fd), "fixture ACK")
	if ack == nil {
		t.Fatal("missing ACK fd")
	}
	defer ack.Close()
	preset := os.Getenv("ND_B10_KEYS")
	var keys Keymap
	movement := []string{"down", "up"}
	switch preset {
	case "default", "vim":
		var err error
		keys, err = PresetKeymap(preset)
		if err != nil {
			t.Fatal(err)
		}
	case "custom":
		p := clonePreset(defaultPreset)
		p[ctxList][actUp], p[ctxList][actDown] = []string{"x"}, []string{"z"}
		keys, movement = newKeymap(p), []string{"z", "x"}
	default:
		t.Fatal("unsupported fixture map")
	}
	actual := map[string]keyAction{movement[0]: actDown, movement[1]: actUp, "D": actCheckDetails, " ": actActions}
	for token, want := range actual {
		if act, ok := keys.lookup(ctxList, []string{token}); !ok || act != want || keys.isPrefix(ctxList, []string{token}) {
			t.Fatalf("unsafe fixture binding %q", token)
		}
	}
	if act, ok := keys.lookup(ctxViewer, []string{"esc"}); !ok || act != actClearFilter ||
		keys.isPrefix(ctxViewer, []string{"esc"}) {
		t.Fatal("unsafe Details escape")
	}
	from := time.Date(2026, 12, 21, 9, 41, 0, 0, time.UTC)
	to := time.Date(2026, 12, 21, 9, 47, 0, 0, time.UTC)
	clock := func() time.Time { return to }
	base := []diagnostic.Probe{
		{ID: diagnostic.ProbeIface, Name: "Interface"},
		{ID: diagnostic.ProbeSSID, Name: "Wi-Fi network", Deps: []diagnostic.ProbeID{diagnostic.ProbeIface}},
	}
	results := map[diagnostic.ProbeID]diagnostic.ProbeResult{
		diagnostic.ProbeIface: {Status: diagnostic.StatusFail, Dur: time.Millisecond, Detail: "Synthetic interface failure"},
		diagnostic.ProbeSSID:  {Status: diagnostic.StatusSkip},
	}
	switch os.Getenv("ND_B10_PLAN") {
	case "single":
	case "double":
		base = append(base, diagnostic.Probe{ID: diagnostic.ProbeInternet, Name: "Internet", Deps: []diagnostic.ProbeID{diagnostic.ProbeIface}})
		results[diagnostic.ProbeInternet] = diagnostic.ProbeResult{Status: diagnostic.StatusSkip}
	default:
		t.Fatal("unsupported plan")
	}
	s := diagnostic.NewWatchSession(clock)
	pass := s.Begin(base, time.Second)
	m := model{
		keys: keys, selected: 0, generation: 3, begun: true, watch: true, now: clock,
		watchSession: s, pass: pass, probes: pass.Probes(), results: maps.Clone(results), published: maps.Clone(results),
		accepted: &acceptedRun{at: to}, gapFrom: from, gapTo: to, lastPassAt: to,
		unobserved: []unobservedSpan{{from: from, to: to, closedGeneration: 3}},
	}
	m.setTheme(resolveTheme("Harbor"))
	if !m.actionAvailable(actPause) {
		t.Fatal("fixture must offer the real Pause control")
	}
	last, err := Run(b10PTY{m: m, ack: ack, events: append(movement, "D", "esc", " ", "esc"), want: maps.Clone(results)}, os.Stdin, os.Stdout)
	if err != nil {
		t.Fatal(err)
	}
	end, ok := last.(b10PTY)
	if !ok || end.at != 6 || end.m.detailsViewing || end.m.actionsOpen ||
		!reflect.DeepEqual(end.m.results, results) || !reflect.DeepEqual(end.m.published, results) {
		t.Fatal("physical fixture did not finish safely")
	}
	fmt.Println("PRIVATE_B10_PTY_COMPLETE")
}
