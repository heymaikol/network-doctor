// Key bindings as data: one table drives dispatch, the help bar, and the
// cheatsheet so the three cannot drift.

package ui

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
)

type keyAction int

const (
	actNone keyAction = iota
	actUp
	actDown
	actTop
	actBottom
	actPageUp
	actPageDown
	actHalfPageUp
	actHalfPageDown
	actOpen
	actBack
	actClearFilter
	actCancelJob
	actSwitchJob
	actCopy
	actSave
	actFilter
	actRestart
	actRetest
	actNetworkMap
	actBluetooth
	actRescanNetwork
	actExpand
	actExplain
	actCheckDetails
	actIncidents
	actCompareRetest
	actPause
	actActions
	actTheme
	actVerifySSH
	actHelp
	actQuit
	numKeyActions
)

type keyContext int

const (
	ctxList keyContext = iota
	ctxViewer
	numContexts
)

type actionDef struct {
	act  keyAction
	name string
	// menu is the Actions menu's wording for this action. An empty one keeps
	// the action off the menu, which is where the movement keys belong: they
	// move the menu itself.
	menu string
	// group is what the action acts on. The Actions menu sorts by it and the
	// cheatsheet sections by it, so both teach one hierarchy. The zero value,
	// groupMove, is navigation, which is also where the viewer-only actions
	// sit unread: the cheatsheet's viewer section is not grouped.
	group actionGroup
	help  map[keyContext]actionHelp
}

type actionHelp struct {
	bar     string
	details string
}

// actionDefs is the shared dispatch context, help text, menu wording, and
// cheatsheet order.
var actionDefs = []actionDef{
	{actUp, "up", "", groupMove, map[keyContext]actionHelp{
		ctxList:   {"select", "previous check or device"},
		ctxViewer: {"scroll", "scroll up"},
	}},
	{actDown, "down", "", groupMove, map[keyContext]actionHelp{
		ctxList:   {"select", "next check or device"},
		ctxViewer: {"scroll", "scroll down"},
	}},
	{actTop, "top", "", groupMove, map[keyContext]actionHelp{
		ctxList:   {"first/last", "first check or device"},
		ctxViewer: {"top/bottom", "jump to top"},
	}},
	{actBottom, "bottom", "", groupMove, map[keyContext]actionHelp{
		ctxList:   {"first/last", "last check or device"},
		ctxViewer: {"top/bottom", "jump to bottom and follow"},
	}},
	{actPageUp, "page-up", "", groupMove, map[keyContext]actionHelp{ctxViewer: {"page", "page up"}}},
	{actPageDown, "page-down", "", groupMove, map[keyContext]actionHelp{ctxViewer: {"page", "page down"}}},
	{actHalfPageUp, "half-page-up", "", groupMove, map[keyContext]actionHelp{ctxViewer: {"half page", "half page up"}}},
	{actHalfPageDown, "half-page-down", "", groupMove, map[keyContext]actionHelp{ctxViewer: {"half page", "half page down"}}},
	// "full output" rather than "open": the Checks bar carries this chip
	// beside the selected check's own key, so it has to name what it opens.
	{actOpen, "open", "Full output", groupRun, map[keyContext]actionHelp{ctxList: {"full output", "full output or device ports"}}},
	{actFilter, "filter", "", groupMove, map[keyContext]actionHelp{ctxViewer: {"filter", "filter lines"}}},
	{actCopy, "copy", "Copy report", groupReport, map[keyContext]actionHelp{
		ctxList:   {"copy", "copy report or portal URL"},
		ctxViewer: {"copy output", "copy output as filtered"},
	}},
	{actSave, "save", "Save report", groupReport, map[keyContext]actionHelp{
		ctxList:   {"save report", "save report"},
		ctxViewer: {"save output", "save output as filtered"},
	}},
	{actSwitchJob, "switch-job", "Switch job", groupRun, map[keyContext]actionHelp{
		ctxList:   {"switch job", "switch job"},
		ctxViewer: {"switch job", "switch job"},
	}},
	{actCancelJob, "cancel-job", "Cancel job", groupRun, map[keyContext]actionHelp{ctxList: {"cancel job", "cancel job or leave device"}}},
	{actNetworkMap, "network-map", "Network map", groupNetwork, map[keyContext]actionHelp{ctxList: {"network map", "find devices on the network"}}},
	{actBluetooth, "bluetooth", "Bluetooth adapters", groupNetwork, map[keyContext]actionHelp{ctxList: {"Bluetooth", "Bluetooth state, no scan"}}},
	{actRescanNetwork, "rescan-network", "Rescan network", groupNetwork, map[keyContext]actionHelp{ctxList: {"", "find the devices again"}}},
	// The menu keeps this order, so what most readers want next comes before
	// the rows about single checks: why, the retest, another address.
	{actExplain, "explain", "Explain why", groupRun, map[keyContext]actionHelp{ctxList: {"why", "reasons for the result"}}},
	{actRetest, "retest", "Retest checks", groupRun, map[keyContext]actionHelp{ctxList: {"retest", "retest, compare in Actions"}}},
	{actRestart, "restart", "Check another address", groupRun, map[keyContext]actionHelp{ctxList: {"another address", "check another address"}}},
	{actCheckDetails, "check-details", "Check details", groupRun, map[keyContext]actionHelp{ctxList: {"details", "everything about a check"}}},
	{actExpand, "expand", "Expand checks", groupRun, map[keyContext]actionHelp{ctxList: {"expand", "show every check"}}},
	{actIncidents, "incidents", "Incidents", groupRun, map[keyContext]actionHelp{ctxList: {"incidents", "failures of this watch"}}},
	{actCompareRetest, "compare-retest", "Compare with last retest", groupRun, map[keyContext]actionHelp{ctxList: {"", "compare with last retest"}}},
	// Watch Mode only: keys.go's lookupKey hides it elsewhere, so p stays ping.
	{actPause, "pause", "Pause watch", groupSession, map[keyContext]actionHelp{ctxList: {"pause", "pause or resume watching"}}},
	{actClearFilter, "clear-filter", "", groupMove, map[keyContext]actionHelp{ctxViewer: {"clear filter", "clear filter or go back"}}},
	{actBack, "back", "", groupMove, map[keyContext]actionHelp{ctxViewer: {"back", "back"}}},
	{actActions, "actions", "", groupSession, map[keyContext]actionHelp{ctxList: {"actions", "menu of what you can do now"}}},
	{actVerifySSH, "verify-ssh", "Verify SSH credentials", groupNetwork, map[keyContext]actionHelp{ctxList: {"verify SSH", "test an SSH login, no shell"}}},
	{actTheme, "theme", "Theme", groupSession, map[keyContext]actionHelp{ctxList: {"theme", "pick a colour theme"}}},
	{actHelp, "help", "Help", groupSession, map[keyContext]actionHelp{ctxList: {"help", "this list of keys"}}},
	{actQuit, "quit", "Quit", groupSession, map[keyContext]actionHelp{ctxList: {"quit", "quit"}}},
}

// actionGroupOf is what act acts on, independent of what is on screen.
func actionGroupOf(act keyAction) actionGroup {
	for _, def := range actionDefs {
		if def.act == act {
			return def.group
		}
	}
	return groupMove
}

func actionHelpFor(ctx keyContext, act keyAction) (actionHelp, bool) {
	for _, def := range actionDefs {
		help, ok := def.help[ctx]
		if def.act == act {
			return help, ok
		}
	}
	return actionHelp{}, false
}

type actionBindings map[keyAction][]string
type keyPreset [numContexts]actionBindings

// defaultPreset preserves the existing TUI key bindings as the default.
var defaultPreset = keyPreset{
	ctxList: {
		actUp:           {"up", "k"},
		actDown:         {"down", "j"},
		actOpen:         {"enter"},
		actCancelJob:    {"esc"},
		actSwitchJob:    {"tab"},
		actCopy:         {"y"},
		actSave:         {"w"},
		actRestart:      {"r"},
		actRetest:       {"R"},
		actNetworkMap:   {"v"},
		actBluetooth:    {"B"},
		actExpand:       {"a"},
		actExplain:      {"e"},
		actCheckDetails: {"D"},
		actIncidents:    {"i"},
		actPause:        {"p"},
		actActions:      {" "},
		actTheme:        {"T"},
		actVerifySSH:    {"S"},
		actHelp:         {"?"},
		actQuit:         {"q"},
	},
	ctxViewer: {
		actUp:          {"up", "k"},
		actDown:        {"down", "j"},
		actTop:         {"home"},
		actBottom:      {"end"},
		actPageUp:      {"pgup"},
		actPageDown:    {"pgdown"},
		actBack:        {"q"},
		actClearFilter: {"esc"},
		actSwitchJob:   {"tab"},
		actCopy:        {"y"},
		actSave:        {"w"},
		actFilter:      {"/"},
	},
}

var vimPreset = func() keyPreset {
	p := clonePreset(defaultPreset)
	p[ctxList][actTop] = []string{"g g"}
	p[ctxList][actBottom] = []string{"G"}
	p[ctxViewer][actTop] = []string{"g g", "home"}
	p[ctxViewer][actBottom] = []string{"G", "end"}
	p[ctxViewer][actPageUp] = []string{"ctrl+b", "pgup"}
	p[ctxViewer][actPageDown] = []string{"ctrl+f", "pgdown"}
	p[ctxViewer][actHalfPageUp] = []string{"ctrl+u"}
	p[ctxViewer][actHalfPageDown] = []string{"ctrl+d"}
	return p
}()

var presets = []struct {
	name   string
	preset keyPreset
}{
	{"default", defaultPreset},
	{"vim", vimPreset},
}

// KeyPresets lists the built-in presets in user-facing order.
func KeyPresets() []string {
	names := make([]string, len(presets))
	for i, preset := range presets {
		names[i] = preset.name
	}
	return names
}

func clonePreset(p keyPreset) keyPreset {
	var out keyPreset
	for ctx, bindings := range p {
		out[ctx] = maps.Clone(bindings)
	}
	return out
}

var (
	presetKeymapsOnce = make([]sync.Once, len(presets))
	presetKeymaps     = make([]Keymap, len(presets))
)

func cachedPresetKeymap(i int) Keymap {
	presetKeymapsOnce[i].Do(func() {
		presetKeymaps[i] = newKeymap(presets[i].preset)
	})
	return presetKeymaps[i]
}

// PresetKeymap resolves one built-in preset. Empty selects the default.
func PresetKeymap(name string) (Keymap, error) {
	if name == "" {
		return cachedPresetKeymap(0), nil
	}
	for i, preset := range presets {
		if preset.name == name {
			return cachedPresetKeymap(i), nil
		}
	}
	return Keymap{}, fmt.Errorf("unknown key preset %q (have: %s)", name, strings.Join(KeyPresets(), ", "))
}

// Keymap resolves keys to actions. Its zero value is the default keymap.
type Keymap struct {
	hash   uint64
	keys   keyPreset // without what no key press can spell
	named  keyPreset // the keys that can run their action: what a screen may name
	byKey  [numContexts]map[string]keyAction
	prefix [numContexts]map[string]bool
}

const (
	fnvOffset64 = 14695981039346656037
	fnvPrime64  = 1099511628211
)

func fnvAddUint64(h, v uint64) uint64 {
	for range 8 {
		h ^= v & 0xff
		h *= fnvPrime64
		v >>= 8
	}
	return h
}

func fnvAddString(h uint64, s string) uint64 {
	h = fnvAddUint64(h, uint64(len(s)))
	for i := range len(s) {
		h ^= uint64(s[i])
		h *= fnvPrime64
	}
	return h
}

func hashKeyPreset(bindings keyPreset) uint64 {
	h := uint64(fnvOffset64)
	for ctx := range numContexts {
		h = fnvAddUint64(h, uint64(ctx))
		for act := range numKeyActions {
			seqs := bindings[ctx][act]
			if len(seqs) == 0 {
				continue
			}
			h = fnvAddUint64(h, uint64(act))
			h = fnvAddUint64(h, uint64(len(seqs)))
			for _, seq := range seqs {
				h = fnvAddString(h, seq)
			}
		}
	}
	return h
}

func newKeymap(bindings keyPreset) Keymap {
	km := Keymap{hash: hashKeyPreset(bindings), keys: clonePreset(bindings)}
	// No key press spells an empty or oddly spaced sequence, and ctrl+c is
	// taken before any binding, so none of these may make a key wait for more.
	for _, actions := range km.keys {
		for act, seqs := range actions {
			actions[act] = slices.DeleteFunc(slices.Clone(seqs), func(seq string) bool {
				parts := splitSeq(seq)
				return len(parts) == 0 || strings.Join(parts, " ") != seq || slices.Contains(parts, "ctrl+c")
			})
		}
	}
	km.named = clonePreset(km.keys)
	for ctx := range numContexts {
		km.byKey[ctx] = map[string]keyAction{}
		km.prefix[ctx] = map[string]bool{}
	}
	for _, def := range actionDefs {
		for ctx := range def.help {
			for _, seq := range bindings[ctx][def.act] {
				if seq != "" {
					km.byKey[ctx][seq] = def.act
				}
			}
			for _, seq := range km.keys[ctx][def.act] {
				parts := splitSeq(seq)
				for i := 1; i < len(parts); i++ {
					km.prefix[ctx][strings.Join(parts[:i], " ")] = true
				}
			}
		}
	}
	// A key bound twice runs one action, and a sequence ends at the first key
	// that runs something.
	for ctx, bindings := range km.named {
		for act, seqs := range bindings {
			bindings[act] = slices.DeleteFunc(slices.Clone(seqs), func(seq string) bool {
				parts := splitSeq(seq)
				for i := 1; i < len(parts); i++ {
					if _, ends := km.byKey[ctx][strings.Join(parts[:i], " ")]; ends {
						return true
					}
				}
				return km.byKey[ctx][seq] != act
			})
		}
	}
	return km
}

func (k Keymap) resolved() Keymap {
	if k.keys[ctxList] == nil {
		return cachedPresetKeymap(0)
	}
	return k
}

func (k Keymap) lookup(ctx keyContext, seq []string) (keyAction, bool) {
	act, ok := k.resolved().byKey[ctx][strings.Join(seq, " ")]
	return act, ok
}

func (k Keymap) lookupSeq(ctx keyContext, seq string) (keyAction, bool) {
	act, ok := k.resolved().byKey[ctx][seq]
	return act, ok
}

// takes says whether a key alone does something in ctx or starts a sequence.
func (k Keymap) takes(ctx keyContext, key string) bool {
	_, bound := k.lookupSeq(ctx, key)
	return bound || k.isPrefix(ctx, []string{key})
}

func (k Keymap) isPrefix(ctx keyContext, seq []string) bool {
	return k.resolved().prefix[ctx][strings.Join(seq, " ")]
}

func (k Keymap) keysFor(ctx keyContext, act keyAction) []string {
	return k.resolved().named[ctx][act]
}

// startsSeq reports whether keys begin a longer sequence for the action.
func (k Keymap) startsSeq(ctx keyContext, act keyAction, keys []string) bool {
	return len(keys) > 0 && slices.ContainsFunc(k.resolved().keys[ctx][act], func(seq string) bool {
		return strings.HasPrefix(seq, strings.Join(keys, " ")+" ")
	})
}

func (k Keymap) bound(ctx keyContext, act keyAction) bool {
	return len(k.keysFor(ctx, act)) > 0
}

func (k Keymap) label(ctx keyContext, act keyAction) string {
	seqs := k.keysFor(ctx, act)
	switch len(seqs) {
	case 0:
		return ""
	case 1:
		return displaySeq(seqs[0])
	}
	out := make([]string, len(seqs))
	for i, seq := range seqs {
		out[i] = displaySeq(seq)
	}
	return strings.Join(out, "/")
}

func (k Keymap) pairLabel(ctx keyContext, a, b keyAction) string {
	first := func(act keyAction) string {
		if seqs := k.keysFor(ctx, act); len(seqs) > 0 {
			return displaySeq(seqs[0])
		}
		return ""
	}
	x, y := first(a), first(b)
	switch {
	case x == "":
		return y
	case y == "":
		return x
	default:
		return x + "/" + y
	}
}

// splitSeq is the keys one binding is made of. A chord is spelled with spaces
// between its keys, so the space binding is its own case rather than something
// Fields could tell apart from a separator.
func splitSeq(seq string) []string {
	if seq == " " {
		return []string{" "}
	}
	return strings.Fields(seq)
}

func isSimpleKeyToken(seq string) bool {
	if seq == "" {
		return false
	}
	for i := range len(seq) {
		if seq[i] <= 0x20 || seq[i] > 0x7e {
			return false
		}
	}
	return true
}

func displaySeq(seq string) string {
	if seq == " " {
		return "space"
	}
	if isSimpleKeyToken(seq) {
		switch seq {
		case "up":
			return "↑"
		case "down":
			return "↓"
		case "left":
			return "←"
		case "right":
			return "→"
		default:
			return seq
		}
	}
	var b strings.Builder
	for _, key := range splitSeq(seq) {
		switch key {
		case " ":
			b.WriteString("space")
		case "up":
			b.WriteString("↑")
		case "down":
			b.WriteString("↓")
		case "left":
			b.WriteString("←")
		case "right":
			b.WriteString("→")
		default:
			b.WriteString(key)
		}
	}
	return b.String()
}
