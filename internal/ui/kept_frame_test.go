package ui

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/muesli/termenv"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// A step is a message for a model. It is asked of each model by itself, because
// a message can carry something of its model, such as when its notice ends.
type step struct {
	name string
	msg  func(m *model) tea.Msg
}

func keyed(keys ...string) (steps []step) {
	for _, key := range keys {
		msg := keyPress(key)
		if typ, ok := map[string]tea.KeyType{"left": tea.KeyLeft, "right": tea.KeyRight, "backspace": tea.KeyBackspace}[key]; ok {
			msg = tea.KeyMsg{Type: typ}
		}
		steps = append(steps, step{key, func(*model) tea.Msg { return msg }})
	}
	return steps
}

func resized(width, height int) step {
	return step{fmt.Sprintf("%dx%d", width, height), func(*model) tea.Msg { return tea.WindowSizeMsg{Width: width, Height: height} }}
}

// answered is the next check of the run that comes back, or nothing.
func answered(status diagnostic.Status) step {
	return step{"a check ends: " + status.String(), func(m *model) tea.Msg {
		for _, probe := range m.probes {
			if _, done := m.results[probe.ID]; !done {
				return probeDoneMsg{id: probe.ID, gen: m.generation, res: diagnostic.ProbeResult{ID: probe.ID, Status: status, Detail: "timeout"}}
			}
		}
		return nil
	}}
}

var (
	noticeEnds = step{"the message ends", func(m *model) tea.Msg { return noticeDoneMsg{deadline: m.noticeDeadline} }}
	spins      = step{"the spinner turns", func(m *model) tea.Msg { return m.spinner.Tick() }}
	outputs    = step{"a line comes", func(m *model) tea.Msg {
		return ToolOutputMsg{JobID: "1", Generation: m.generation, Line: "a line that just came"}
	}}
)

// keptAndFresh gives both models the same steps. The first draws as the program
// does. The second has forgotten every drawing before each step and each look,
// so all it shows is drawn from its state. They must agree on every character,
// every colour and every field after every step.
func keptAndFresh(t *testing.T, name string, kept, fresh model, steps []step) model {
	t.Helper()
	path := name
	kept.refreshAnalysis() // as the program has it before every drawing
	fresh.refreshAnalysis()
	for _, s := range steps {
		path += " > " + s.name
		u, _ := kept.Update(s.msg(&kept))
		kept = asModel(t, u)
		fresh.frame = nil
		u, _ = fresh.Update(s.msg(&fresh))
		fresh = asModel(t, u)
		fresh.frame = nil
		if got, want := kept.View(), fresh.View(); got != want {
			t.Fatalf("%s: the kept screen is not the one its state draws:\n%s\nwant:\n%s", path, got, want)
		}
		if at := differ(reflect.ValueOf(kept), reflect.ValueOf(fresh), 0); at != "" {
			t.Fatalf("%s: the state is another one with a kept screen: %s", path, at)
		}
	}
	return kept
}

// differ names the first field in which two states differ. Functions, channels,
// moments and serial numbers are left out: no two models share them.
func differ(a, b reflect.Value, depth int) string {
	if a.Kind() != b.Kind() || a.IsValid() && a.Type() != b.Type() {
		return ": two kinds of value"
	}
	if depth > 12 {
		return ""
	}
	switch a.Kind() {
	case reflect.Struct:
		if a.Type().String() == "time.Time" {
			return ""
		}
		for i := range a.NumField() {
			if field := a.Type().Field(i).Name; !slices.Contains([]string{"frame", "ctx", "id"}, field) {
				if at := differ(a.Field(i), b.Field(i), depth+1); at != "" {
					return "." + field + at
				}
			}
		}
	case reflect.Pointer, reflect.Interface:
		if a.IsNil() || b.IsNil() {
			if a.IsNil() != b.IsNil() {
				return ": only one is nil"
			}
			return ""
		}
		return differ(a.Elem(), b.Elem(), depth+1)
	case reflect.Slice, reflect.Array:
		if a.Len() != b.Len() {
			return fmt.Sprintf(": %d and %d of them", a.Len(), b.Len())
		}
		for i := range a.Len() {
			if at := differ(a.Index(i), b.Index(i), depth+1); at != "" {
				return fmt.Sprintf("[%d]%s", i, at)
			}
		}
	case reflect.Map:
		if a.Len() != b.Len() {
			return fmt.Sprintf(": %d and %d of them", a.Len(), b.Len())
		}
		for _, key := range a.MapKeys() {
			if key.Kind() == reflect.Pointer {
				continue
			}
			if !b.MapIndex(key).IsValid() {
				return fmt.Sprintf("[%v]: only in one", key)
			}
			if at := differ(a.MapIndex(key), b.MapIndex(key), depth+1); at != "" {
				return fmt.Sprintf("[%v]%s", key, at)
			}
		}
	case reflect.Bool, reflect.String, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		if !a.Equal(b) {
			return fmt.Sprintf(": %v and %v", a, b)
		}
	}
	return ""
}

// TestAKeptScreenIsTheFreshOne holds that keeping the last drawing changes
// nothing: neither what is shown nor what a key did.
func TestAKeptScreenIsTheFreshOne(t *testing.T) {
	skipSweepUnderRace(t)
	withTestRenderer(t, termenv.TrueColor, true)
	vimmed := func() model {
		m := answerScenarios(t)[1].build(t)
		m.keys = newKeymap(vimPreset)
		return m
	}
	working := func() model {
		m := checkAndJob(t)
		m.cur.status, m.cur.active = JobRunning, &job{id: "1"}
		return m
	}
	asking := func() model {
		m := menuModel(t)
		at := slices.IndexFunc(m.tools, func(tool Tool) bool { return tool.Confirm })
		m.confirmTool = &m.tools[at]
		return m
	}
	var ending []step
	for range midRun(t).probes {
		ending = append(ending, answered(diagnostic.StatusFail))
	}
	join := func(parts ...[]step) []step { return slices.Concat(parts...) }
	one := func(steps ...step) []step { return steps }
	big, small, tiny := resized(100, 40), resized(40, 8), resized(12, 2)
	for _, tt := range []struct {
		name  string
		build func() model
		steps []step
		check func(t *testing.T, m model)
	}{
		{"the same key again and again", vimmed, join(one(big), keyed("j", "j", "j", "k", "k", "k", "k", "k", "G", "G", "G", "e", "e", "e", "a", "a")), nil},
		{"sizes between keys", vimmed, join(one(big), keyed("j"), one(small), keyed("j"), one(tiny), keyed("j", "e"), one(big), keyed("j", "e"), one(small, big), keyed("k")), nil},
		{"down, then the run ends", func() model { return midRun(t) }, join(one(big), keyed("v", "v", "down"), ending), func(t *testing.T, m model) {
			if !m.allDone() || !m.selMoved || m.selected != 1 {
				t.Errorf("done %v, moved %v, row %d: the cursor of the reader was taken away", m.allDone(), m.selMoved, m.selected)
			}
		}},
		{"no key, then the run ends", func() model { return midRun(t) }, join(one(big), ending), func(t *testing.T, m model) {
			if !m.allDone() || m.selMoved || m.selected != m.focusTarget() {
				t.Errorf("done %v, moved %v, row %d: the cursor is not on the finding", m.allDone(), m.selMoved, m.selected)
			}
		}},
		{"checks end between keys", func() model { return midRun(t) }, join(one(big), keyed("down"), ending[:1], keyed("down"), one(answered(diagnostic.StatusPass), spins), keyed("up"), one(small), ending), nil},
		{"a message comes and goes", vimmed, join(one(small), keyed("ctrl+c"), one(noticeEnds), keyed("j", "ctrl+c", "j"), one(noticeEnds), keyed("j")), nil},
		{"a line comes between keys", working, join(one(big), keyed("down"), one(outputs), keyed("up"), one(outputs, spins), keyed("enter"), one(outputs), keyed("esc"), one(outputs)), nil},
		{"themes: cancel", vimmed, join(one(big), keyed("T", "down", "down", "esc", "j", "T", "down"), one(tiny), keyed("down", "esc"), one(big)), nil},
		{"themes: keep", vimmed, join(one(big), keyed("T", "down", "down", "enter", "j"), one(noticeEnds), keyed("j")), nil},
		{"a question: cancel", asking, join(one(big), keyed("n", "x"), one(small), keyed("x"), one(big), keyed("esc", "down")), nil},
		{"details: half a pair of keys, then back", vimmed, join(one(big), keyed("j", "D", "g", "g", "G", "g"), one(small), keyed("g", "g"), one(tiny), keyed("g", "esc"), one(big), keyed("j")), nil},
		{"half a pair of keys, then an arrow", vimmed, join(one(big), keyed("G", "g", "up", "g", "down")), func(t *testing.T, m model) {
			if rows := m.checkRows(); len(m.pendingKeys) != 0 || m.selected != rows[len(rows)-1] {
				t.Errorf("the arrow left %q waiting, row %d", m.pendingKeys, m.selected)
			}
		}},
		{"details: a check beside it, then back", vimmed, join(one(big), keyed("j", "e", "D", "right", "left", "right", "esc", "j", "D", "esc")), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := keptAndFresh(t, tt.name, tt.build(), tt.build(), tt.steps)
			if tt.check != nil {
				tt.check(t, a)
			}
		})
	}

	// And in every view, menu and dialog, a long mixed run of everything.
	mixed, other := keyboardOwners(t), keyboardOwners(t)
	for name, owner := range mixed {
		r := rand.New(rand.NewPCG(1, uint64(len(name)))) // #nosec G404 -- a repeatable order, no secret
		keys := keyed(append([]string{"ctrl+c", "j", "down", "up", "esc", "D"}, owner.keys...)...)
		events := []step{big, big, resized(120, 30), resized(80, 24), resized(60, 16), small, tiny, noticeEnds, spins,
			answered(diagnostic.StatusPass), answered(diagnostic.StatusFail)}
		steps := []step{big}
		for range 40 {
			from := keys
			if r.IntN(4) == 0 {
				from = events
			}
			steps = append(steps, from[r.IntN(len(from))])
		}
		keptAndFresh(t, name, owner.m, other[name].m, steps)
	}
}
