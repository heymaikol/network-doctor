// The causal path strip: the one line under the answer that draws the target's
// own dependency chain, so a failed rung and the checks that never got to run
// behind it read as one story rather than as five independent failures.
//
// It presents what the diagnosis already decided and interprets nothing: the
// rungs come from the probes this run was actually built with, the glyphs from
// their results, and the brackets around one rung from the diagnosis's own focus.

package ui

import (
	"slices"
	"strings"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// isPathTip reports whether id is a rung a target path can end on: the endpoint
// connect and the protocol checks that sit on top of it. Every other node in
// the DAG hangs off the side of that chain (Path MTU, QUIC, the proxy, the
// second-opinion and encrypted resolvers, Wi-Fi), and sweeping those into one
// line would draw a sequence the run never had.
func isPathTip(id diagnostic.ProbeID) bool {
	switch id {
	case diagnostic.ProbeTargetTCP, diagnostic.ProbeTLS, diagnostic.ProbeHTTP,
		diagnostic.ProbeHTTPS, diagnostic.ProbeSSH, diagnostic.ProbeSMTP:
		return true
	}
	return false
}

// pathLabels are the stops the strip draws, in words that need no networking
// vocabulary. The endpoint connect is named after the host it reaches, and the
// Checks panel below keeps the technical names.
var pathLabels = map[diagnostic.ProbeID]string{
	diagnostic.ProbeIface:    "This computer",
	diagnostic.ProbeInternet: "Internet check",
	diagnostic.ProbeDNS:      "Name lookup",
	diagnostic.ProbeTLS:      "Security",
	diagnostic.ProbeHTTP:     "Website",
	diagnostic.ProbeHTTPS:    "Website",
	diagnostic.ProbeSSH:      "SSH",
	diagnostic.ProbeSMTP:     "Mail server",
}

// pathHostWidth bounds the host's stop. The headline above has the full name.
const pathHostWidth = 24

func (m *model) pathLabel(id diagnostic.ProbeID) string {
	if id == diagnostic.ProbeTargetTCP && m.target != nil {
		return truncateText(m.target.Host, pathHostWidth, "…")
	}
	if label, ok := pathLabels[id]; ok {
		return label
	}
	return string(id)
}

// pathMaxRows is how far the strip may wrap before it stops being something to
// take in at a glance. Past it the line is dropped: the Checks panel below is
// still saying all of this, at length.
const pathMaxRows = 3

// servicePath is the chain this run has to walk to reach the target's service:
// the longest dependency chain ending at one of pathTips, root first. It is
// read off the probes the run was built with, so the protocol, an IP literal,
// --check and --skip all decide it for free, and a node this plan does not have
// can never appear in it.
//
// nil when the plan holds no target rung at all, which is every targetless run
// and any selection that kept none: a generic run has no target path, and
// inventing one would be drawing a claim the run did not make.
func servicePath(probes []diagnostic.Probe) []diagnostic.ProbeID {
	return servicePathInto(probes, nil)
}

func servicePathInto(probes []diagnostic.Probe, dst []diagnostic.ProbeID) []diagnostic.ProbeID {
	var bestTip diagnostic.ProbeID
	bestDepth := 0
	for i := range probes {
		if !isPathTip(probes[i].ID) {
			continue
		}
		// Strictly longer, so a tie keeps the earlier rung: two tips of equal
		// depth are on separate branches (plain HTTP beside the endpoint
		// connect), and the endpoint the target names comes first in the plan.
		if d := depChainDepth(probes, probes[i].ID); d > bestDepth {
			bestDepth = d
			bestTip = probes[i].ID
		}
	}
	if bestDepth == 0 {
		return nil
	}
	return appendDepChain(probes, bestTip, dst)
}

func depChainDepth(probes []diagnostic.Probe, id diagnostic.ProbeID) int {
	idx := -1
	for i := len(probes) - 1; i >= 0; i-- {
		if probes[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return 0
	}
	best := 0
	for _, dep := range probes[idx].Deps {
		if d := depChainDepth(probes, dep); d > best {
			best = d
		}
	}
	return best + 1
}

func appendDepChain(probes []diagnostic.Probe, id diagnostic.ProbeID, dst []diagnostic.ProbeID) []diagnostic.ProbeID {
	idx := -1
	for i := len(probes) - 1; i >= 0; i-- {
		if probes[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return dst
	}
	var bestDep diagnostic.ProbeID
	bestDepth := 0
	for _, dep := range probes[idx].Deps {
		if d := depChainDepth(probes, dep); d > bestDepth {
			bestDepth = d
			bestDep = dep
		}
	}
	if bestDepth > 0 {
		dst = appendDepChain(probes, bestDep, dst)
	}
	return append(dst, id)
}

// pathRoot is the rung the strip puts in brackets as the root cause: the row the
// diagnosis itself focuses on, when that row is on the drawn path and did
// actually fail. Empty otherwise, and empty is a perfectly good answer.
//
// Focus, deliberately, and never Blamed. Blamed falls back to the first failed
// row so a caller always has somewhere to put a cursor, and where the cursor
// sits is not a claim about what caused anything: a diagnosis that names no row
// leaves the strip unmarked. It takes the whole diagnosis rather than reading
// one off the model so that this rule, which is the only assertion the strip
// makes, can be pinned on its own.
func pathRoot(d diagnostic.Diagnosis, res map[diagnostic.ProbeID]diagnostic.ProbeResult, path []diagnostic.ProbeID) diagnostic.ProbeID {
	focus := d.Focus()
	if focus == "" || !slices.Contains(path, focus) {
		return ""
	}
	if res[focus].Status != diagnostic.StatusFail {
		return ""
	}
	return focus
}

// pathImpaired reports whether the path holds anything the verdict has not
// already said in one sentence: a rung that failed, that is degraded, or that
// never got to run behind one of those. An end-to-end pass is not a story, and
// neither is a rung that did not apply (DNS against an IP literal), so a clean
// run keeps the one-line answer and the collapsed list it has always had
// instead of gaining a widget that agrees with it.
func pathImpaired(res map[diagnostic.ProbeID]diagnostic.ProbeResult, path []diagnostic.ProbeID) bool {
	for _, id := range path {
		switch res[id].Status {
		case diagnostic.StatusFail, diagnostic.StatusWarn, diagnostic.StatusSkip:
			return true
		}
	}
	return false
}

// pathStops is what the strip draws: the way to the site without the stops
// behind it that nothing tried, and beside it one check that is no part of the
// way. The internet check connects to a server of its own, so it is never drawn
// as a step toward the site. It is there to tell "only this site" from "the
// whole internet", so a site that was reached, or that is on this network, does
// without it. Skipped behind a failed check it found nothing out, and is left to
// the Checks list as well.
//
// A run without a site has no way to draw. Its two questions, the internet and
// names, are asked separately: the one in trouble follows this computer, and
// the other one stands beside it. They keep their places until the run is over.
func (m *model) pathStops(chain []diagnostic.ProbeID) (way []diagnostic.ProbeID, beside diagnostic.ProbeID) {
	asked := func(id diagnostic.ProbeID) bool {
		r, ok := m.results[id]
		return ok && r.Status != diagnostic.StatusSkip
	}
	internet := m.results[diagnostic.ProbeInternet]
	planned := func(id diagnostic.ProbeID) bool {
		return slices.ContainsFunc(m.probes, func(p diagnostic.Probe) bool { return p.ID == id })
	}
	local := diagnostic.LocalTarget(m.target, m.results)
	if internet.Portal != nil && !local {
		// A sign-in page answers for everything behind it.
		return append(chain[:0], diagnostic.ProbeIface, diagnostic.ProbeInternet), ""
	}
	if m.target == nil {
		first, second := diagnostic.ProbeInternet, diagnostic.ProbeDNS
		if !planned(first) || m.allDone() && m.results[second].Status != diagnostic.StatusSkip &&
			pathImpaired(m.results, []diagnostic.ProbeID{second}) && !pathImpaired(m.results, []diagnostic.ProbeID{first}) {
			first, second = second, first
		}
		for _, id := range [...]diagnostic.ProbeID{diagnostic.ProbeIface, first} {
			if planned(id) {
				chain = append(chain, id)
			}
		}
		if planned(second) {
			beside = second
		}
		return chain, beside
	}
	site := slices.Index(chain, diagnostic.ProbeTargetTCP)
	if site < 0 {
		return chain, ""
	}
	for len(chain) > site+1 && m.results[chain[len(chain)-1]].Status == diagnostic.StatusSkip {
		chain = chain[:len(chain)-1]
	}
	if connect := m.results[diagnostic.ProbeTargetTCP].Status; asked(diagnostic.ProbeInternet) && !local &&
		(connect == diagnostic.StatusFail || connect == diagnostic.StatusSkip) {
		beside = diagnostic.ProbeInternet
	}
	return chain, beside
}

// pathRungs is what the strip has to draw, from left to right, or nil when it
// stays away.
func (m *model) pathRungs(buf []diagnostic.ProbeID) (path []diagnostic.ProbeID, beside diagnostic.ProbeID) {
	if !m.allDone() {
		return nil, "" // the strip explains the answer, and there is no answer yet
	}
	// A single node is a rung rather than a path, and an intact path is the
	// verdict's line to deliver on its own.
	chain := servicePathInto(m.probes, buf)
	if chain == nil {
		chain = buf[:0]
	}
	path, beside = m.pathStops(chain)
	if m.target == nil {
		// Its two questions stand alone, so one that was never asked is no part
		// of the line. The boxes keep their places and show it as not run.
		unasked := func(id diagnostic.ProbeID) bool {
			return id != diagnostic.ProbeIface && m.results[id].Status == diagnostic.StatusSkip
		}
		path = slices.DeleteFunc(path, unasked)
		if unasked(beside) {
			beside = ""
		}
	}
	if len(path) < 2 {
		return nil, ""
	}
	if beside != "" {
		path = append(path, beside)
	}
	if !pathImpaired(m.results, path) {
		return nil, ""
	}
	return path, beside
}

// pathView is the strip itself, unterminated and empty whenever there is
// nothing truthful, useful or readable to draw: an unfinished run, one with no
// target path, one whose path is intact, or a terminal too narrow to lay the
// rungs out without shredding them. It wraps only between rungs, never inside
// one, and continuation lines open with the arrow that carried them there. The
// check beside the path has no arrow, and is left to the Checks list where it
// would need a row of its own, unless it is what went wrong.
func (m *model) pathView() string {
	var b strings.Builder
	if m.drawPath(&b) == 0 {
		return ""
	}
	return b.String()
}

// drawPath writes the strip to b and returns the rows it takes, 0 for none. With
// a nil b it only counts them, so that a layout can plan with the strip and draw
// it once it is known to stay.
func (m *model) drawPath(b *strings.Builder) int {
	var pathBuf [8]diagnostic.ProbeID
	path, beside := m.pathRungs(pathBuf[:0])
	if path == nil {
		return 0
	}
	root := pathRoot(m.diagnosis(), m.results, path)
	rows, col := 1, 0
	for i, id := range path {
		label := m.pathLabel(id)
		w := 2 + textWidth(label) // the status glyph and its space
		if id == root {
			w += 2
		}
		if i > 0 {
			w += 2
			before, link := byte(' '), "→ "
			if id == beside {
				link = "· "
			}
			switch {
			case col+1+w <= m.width:
				col++
			case id == beside && id != root:
				return rows
			default:
				before, rows, col = '\n', rows+1, 0
			}
			if b != nil {
				b.WriteByte(before)
				b.WriteString(m.st.renderFaint(link))
			}
		}
		if col += w; col > m.width || rows > pathMaxRows {
			return 0
		}
		if b == nil {
			continue
		}
		switch {
		case id == root:
			// Brackets as well as colour, for the reader or the terminal that
			// cannot tell colours apart.
			b.WriteString(m.st.renderStatusBold(diagnostic.StatusFail, "["+probeGlyph(diagnostic.StatusFail)+" "+label+"]"))
			continue
		case m.results[id].Status == diagnostic.StatusSkip:
			// A skipped rung is downstream of one that already failed. The
			// glyph says so, and dimming the label keeps it from reading as a
			// failure of its own.
			label = m.st.renderFaint(label)
		}
		b.WriteString(m.glyph(id) + " " + label)
	}
	return rows
}

// pathBox is one place in the boxed picture. note says what happened there.
type pathBox struct {
	label, note string
	status      diagnostic.Status
	root        bool
	silent      bool // it failed, and no answer from it says where
	apart       bool // it stands beside the way, and no line leads to it
	waiting     bool // nothing is known yet, so not even the line to it
	busy        bool // a check of it has not finished
}

// inner is the width between the edges.
func (b pathBox) inner() int { return max(textWidth(b.label), textWidth(b.note)) + 2 }

// joined reports whether something came back, so the line reaches the box.
func (b pathBox) joined() bool {
	return !b.apart && !b.waiting && !b.silent && b.status != diagnostic.StatusSkip
}

// pathNote words a failure as what came back. No words means nothing usable
// did, so the picture must not claim to know where it was lost.
func pathNote(r diagnostic.ProbeResult) string {
	switch {
	case r.Portal != nil:
		return "sign-in page?" // who sent the reply is not known
	case r.NotConnected():
		return "not connected"
	case r.DNSNotFound:
		return "name not found"
	case r.Cause == diagnostic.ConnectivityCauseUnexpectedResponse:
		return "unexpected reply"
	case r.Cause == diagnostic.ConnectionCauseRefused:
		return "refused"
	case r.Cause == diagnostic.ConnectionCauseReset, r.Cause == diagnostic.ConnectionCauseClosed:
		return "cut off"
	}
	return ""
}

// pathBoxes is the same path with room to spare: a box for each place and a
// line for what lies between them, with nothing wrapped: three rows, and a fourth
// when a box has a note. Empty when the screen is too narrow, and pathView still
// says it in one row.
//
//	━━━ something came back from the place it leads to
//	╌?╌ nothing usable did, and where it was lost is not known
//	╌╌╌ nothing tried it, or nothing has answered yet
//
// No line leads to the check beside the way, because it is no part of it.
//
// Security and the page itself are checks of the site, not places after it, so
// the site's box carries the first of them that went wrong. A check that does
// not apply, such as looking up an address that needs no lookup, has no box.
//
// The boxes are there from the start of a run and fill in as its checks finish,
// and a run that went well keeps them: that is the good news in one look.
func (m *model) pathBoxes() string {
	if !m.chainRan() && !m.allDone() {
		return ""
	}
	var pathBuf [8]diagnostic.ProbeID
	path, beside := m.pathStops(servicePathInto(m.probes, pathBuf[:0]))
	if beside != "" {
		path = append(path, beside)
	}
	root := pathRoot(m.diagnosis(), m.results, path)
	var boxBuf [8]pathBox
	boxes := boxBuf[:0]
	site := false
	for _, id := range path {
		r, done := m.results[id]
		// An address needs no lookup, which is known before that check says so.
		if r.Status == diagnostic.StatusNA || id == diagnostic.ProbeDNS && m.target != nil && m.target.IP != nil {
			continue
		}
		if site && id != beside {
			last := &boxes[len(boxes)-1]
			last.busy = last.busy || !done
			if last.status != diagnostic.StatusFail && (r.Status == diagnostic.StatusFail || m.shownStatus(id) == diagnostic.StatusWarn) {
				last.status, last.root = m.shownStatus(id), id == root
				last.note = strings.ToLower(m.pathLabel(id)) + " problem"
				// A reply says less than a failed check: see the answer's words.
				if r.HTTPStatusCode == 511 {
					last.note = "may need sign-in"
				} else if httpWarns(r.HTTPStatusCode) {
					last.note = "error reply"
				}
			}
			continue
		}
		site = site || id == diagnostic.ProbeTargetTCP
		b := pathBox{label: truncateText(m.pathLabel(id), pathHostWidth, "…"), status: m.shownStatus(id), root: id == root, apart: id == beside, waiting: !done, busy: !done}
		if r.Status == diagnostic.StatusFail || r.Downgraded() {
			b.note = pathNote(r)
			if b.silent = b.note == ""; b.silent {
				b.note = "no answer"
				// A name server that reports an error did answer.
				if id == diagnostic.ProbeIface || id == diagnostic.ProbeDNS && r.Cause != diagnostic.DNSCauseTimeout {
					b.note = "check failed"
				}
			}
		}
		boxes = append(boxes, b)
	}
	if len(boxes) < 2 {
		return ""
	}
	width := 3 * (len(boxes) - 1)
	for _, b := range boxes {
		width += b.inner() + 2
	}
	if width > m.width {
		return ""
	}
	var top, middle, bottom, notes strings.Builder
	for _, row := range []*strings.Builder{&top, &middle, &bottom, &notes} {
		row.Grow(4 * width)
	}
	gap := 0 // spaces owed to the notes row, written once a note follows
	for i, b := range boxes {
		if i > 0 {
			link, st := "━━━", diagnostic.StatusSkip
			switch {
			case b.apart:
				link = "   "
			case b.silent:
				link, st = "╌?╌", b.status
			case !b.joined():
				link = "╌╌╌"
			}
			top.WriteString("   ")
			m.st.writeEdge(&middle, st, link)
			bottom.WriteString("   ")
			gap += 3
		}
		// Heavy lines mark the root cause without colour.
		frame, rule := "╭╮│╰╯┥┝", pathRule
		if b.root {
			frame, rule = "┏┓┃┗┛┫┣", pathRuleHeavy
		}
		part := func(n int) string { return frame[3*n : 3*n+3] } // each is three bytes
		in, out := part(2), part(2)
		if i > 0 && b.joined() {
			in = part(5)
		}
		if i < len(boxes)-1 && boxes[i+1].joined() {
			out = part(6)
		}
		inner := b.inner()
		m.st.writeEdge(&top, b.status, part(0), rule[:3*inner], part(1))

		left := (inner - textWidth(b.label)) / 2
		m.st.writeEdge(&middle, b.status, in)
		middle.WriteString(padSpaces(left))
		if b.waiting || b.status == diagnostic.StatusSkip {
			m.st.writeEdge(&middle, b.status, b.label)
		} else {
			middle.WriteString(b.label)
		}
		middle.WriteString(padSpaces(inner - left - textWidth(b.label)))
		m.st.writeEdge(&middle, b.status, out)

		left = (inner - 3) / 2
		m.st.writeEdge(&bottom, b.status, part(3), rule[:3*left], " ")
		if b.busy && b.status != diagnostic.StatusFail {
			bottom.WriteString(m.st.renderFaint("·"))
		} else {
			bottom.WriteString(m.st.renderStatusGlyph(b.status))
		}
		m.st.writeEdge(&bottom, b.status, " ", rule[:3*(inner-3-left)], part(4))

		if b.note == "" {
			gap += inner + 2
			continue
		}
		left = (inner + 2 - textWidth(b.note)) / 2
		notes.WriteString(padSpaces(gap + left))
		m.st.writeEdge(&notes, b.status, b.note)
		gap = inner + 2 - left - textWidth(b.note)
	}
	drawn := top.String() + "\n" + middle.String() + "\n" + bottom.String()
	if notes.Len() > 0 {
		drawn += "\n" + notes.String()
	}
	return drawn
}

// boxesBodyMin is how many rows stay below the boxes, so that the first lines
// about the selected check are read without a key.
const boxesBodyMin = 10

// The rules reach across the widest box: pathHostWidth and its two spaces.
const (
	pathRule      = "──────────────────────────"
	pathRuleHeavy = "━━━━━━━━━━━━━━━━━━━━━━━━━━"
)
