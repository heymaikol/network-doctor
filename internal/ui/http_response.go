package ui

import (
	"slices"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// httpAnswer qualifies an otherwise-green connection answer without changing
// the verdict. Only a fresh server error is called out, until a Watch session
// has measured one: from then on Watch labels each answer by freshness, so that
// a later or reused one does not read as an application health transition.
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
	if code, fresh := r.FreshHTTPResponseCode(); fresh && (m.serverErrorSeen || code >= 500) {
		return label, code, false
	}
	if _, reused := r.ReusedFrom(); m.serverErrorSeen && reused && r.Dur == 0 && r.Status == diagnostic.StatusPass &&
		r.HTTPStatusCode >= 100 && r.HTTPStatusCode <= 599 {
		return label, r.HTTPStatusCode, true
	}
	return "", 0, false
}
