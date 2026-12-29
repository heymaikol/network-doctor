package ui

import (
	"slices"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// httpWarns reports whether a reply is an error at the other end. Codes below 500
// are ordinary answers to a HEAD of "/" from a working site (sign-in, not found,
// method not allowed, rate limit).
func httpWarns(code int) bool { return code >= 500 }

// shownStatus is the mark a check wears. Such a reply warns the reader although
// the check itself, which measured the connection, passed.
func shownStatus(r diagnostic.ProbeResult) diagnostic.Status {
	if r.Status == diagnostic.StatusPass && httpWarns(r.HTTPStatusCode) {
		return diagnostic.StatusWarn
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
// When HTTPS is selected, its companion HTTP probe is
// not evidence of an error at the HTTPS endpoint. If only that companion is
// selected, name the port it actually measures.
func (m *model) httpAnswer(verdict string) (label string, code int, reused bool) {
	if verdict != diagnostic.VerdictOK || m.target == nil {
		return "", 0, false
	}
	order := m.currentAnalysis().order
	id, label := diagnostic.ProbeHTTP, "HTTP"
	switch m.target.Proto {
	case diagnostic.ProtoTLSHTTP:
		if slices.Contains(order, diagnostic.ProbeHTTPS) {
			id, label = diagnostic.ProbeHTTPS, "HTTPS"
		} else {
			label = "HTTP on port 80"
		}
	case diagnostic.ProtoHTTP:
	default:
		return "", 0, false
	}
	if !slices.Contains(order, id) {
		return "", 0, false
	}
	r := m.results[id]
	if code, fresh := r.FreshHTTPResponseCode(); fresh && (m.watch || httpWarns(code)) {
		return label, code, false
	}
	if _, reused := r.ReusedFrom(); m.watch && reused && r.Dur == 0 && r.Status == diagnostic.StatusPass &&
		r.HTTPStatusCode >= 100 && r.HTTPStatusCode <= 599 {
		return label, r.HTTPStatusCode, true
	}
	return "", 0, false
}
