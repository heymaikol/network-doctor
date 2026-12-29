package ui

import (
	"slices"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// httpWarns reports whether a reply is an error at the other end. Codes below 500
// are ordinary answers to a HEAD of "/" from a working site (sign-in, not found,
// method not allowed, rate limit).
func httpWarns(code int) bool { return code >= 500 }

// httpProbe is the check whose reply speaks for the target, and the name the
// answer calls it. When HTTPS is selected, its companion HTTP probe is not
// evidence of an error at the HTTPS endpoint. If only that companion is
// selected, name the port it actually measures.
func (m *model) httpProbe() (id diagnostic.ProbeID, label string, ok bool) {
	if m.target == nil {
		return "", "", false
	}
	selected := func(id diagnostic.ProbeID) bool {
		return slices.ContainsFunc(m.probes, func(p diagnostic.Probe) bool { return p.ID == id })
	}
	id, label = diagnostic.ProbeHTTP, "HTTP"
	switch m.target.Proto {
	case diagnostic.ProtoTLSHTTP:
		if selected(diagnostic.ProbeHTTPS) {
			id, label = diagnostic.ProbeHTTPS, "HTTPS"
		} else {
			label = "HTTP on port 80"
		}
	case diagnostic.ProtoHTTP:
	default:
		return "", "", false
	}
	return id, label, selected(id)
}

// httpReply is the status code that check holds: observed on this pass, or
// reused by Watch from an earlier one. Zero when it holds neither.
func (m *model) httpReply(id diagnostic.ProbeID) (code int, reused bool) {
	r := m.results[id]
	if code, fresh := r.FreshHTTPResponseCode(); fresh {
		return code, false
	}
	if _, from := r.ReusedFrom(); m.watch && from && r.Dur == 0 && r.Status == diagnostic.StatusPass &&
		r.HTTPStatusCode >= 100 && r.HTTPStatusCode <= 599 {
		return r.HTTPStatusCode, true
	}
	return 0, false
}

// shownStatus is the mark a check wears. The check the answer reads warns on an
// error reply although it passed: it measured the connection.
func (m *model) shownStatus(id diagnostic.ProbeID) diagnostic.Status {
	r := m.results[id]
	// The status test comes first: rows are drawn often, and few hold such a code.
	if httpWarns(r.HTTPStatusCode) {
		if speaks, _, ok := m.httpProbe(); ok && speaks == id {
			if code, _ := m.httpReply(id); httpWarns(code) {
				return diagnostic.StatusWarn
			}
		}
	}
	return r.Status
}

// answerStatus is the mark the answer wears. The verdict is unchanged: it says
// what was measured about the connection.
func (m *model) answerStatus(verdict string) diagnostic.Status {
	if _, code, _ := m.httpAnswer(verdict); httpWarns(code) {
		return diagnostic.StatusWarn
	}
	return verdictStatus(verdict)
}

// httpAnswer qualifies an otherwise-green connection answer without changing
// the verdict. Watch labels each answer by freshness, not as an application
// health transition. A one-shot run only calls out fresh replies that httpWarns.
func (m *model) httpAnswer(verdict string) (label string, code int, reused bool) {
	id, label, ok := m.httpProbe()
	if verdict != diagnostic.VerdictOK || !ok {
		return "", 0, false
	}
	code, reused = m.httpReply(id)
	if code == 0 || !reused && !m.watch && !httpWarns(code) {
		return "", 0, false
	}
	return label, code, reused
}
