package ui

import (
	"slices"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
)

// freshHTTPServerError qualifies an otherwise-green connection answer without
// changing the verdict. When HTTPS is selected, its companion HTTP probe is
// not evidence of an error at the HTTPS endpoint. If only that companion is
// selected, name the port it actually measures.
func (m model) freshHTTPServerError(verdict string) (label string, code int) {
	if verdict != diagnostic.VerdictOK || m.target == nil {
		return "", 0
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
		return "", 0
	}
	if !slices.Contains(order, id) {
		return "", 0
	}
	if code, fresh := m.results[id].FreshHTTPResponseCode(); fresh && code >= 500 {
		return label, code
	}
	return "", 0
}
