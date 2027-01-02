package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/heymaikol/network-doctor/v2/internal/diagnostic"
	"github.com/heymaikol/network-doctor/v2/internal/textsafe"
)

// watchObservationSwitchboard exposes two pieces of evidence independently:
// a recorded sample and a range in which no pass was confirmed. Neither
// asserts outage duration or an exact time of change. The model owns both
// timestamps and resets them together for a new diagnostic question.
// Admit only the fresh result that closes the gap: later fresh passes must
// not bring back an older layout after a regular or reused result has appeared.
func (m *model) watchObservationSwitchboard() (string, bool) {
	if !m.watch || m.height < 7 || m.height > 8 || m.width < 60 ||
		(m.notice != "" && m.notice != ctrlCNotice) || m.paused || m.actionsOpen || m.entering || m.theming || m.verifying ||
		m.confirmTool != nil || m.networkMap || m.hasJob() || m.retestView != nil ||
		m.retestInlineShown() || m.accepted == nil || len(m.published) == 0 ||
		!m.allDone() || m.pass == nil || !m.pass.Fresh() || m.pass.Straddled() || m.gapFrom.IsZero() || !m.gapFrom.Before(m.gapTo) ||
		!m.lastPassAt.Equal(m.gapTo) || len(m.unobserved) == 0 {
		return "", false
	}
	closing := m.unobserved[len(m.unobserved)-1]
	// A clock can repeat. Only the accepted generation that closed this
	// span gets the compact handoff, even if another pass shares its time.
	if closing.closedGeneration != m.generation || !closing.from.Equal(m.gapFrom) || !closing.to.Equal(m.gapTo) {
		return "", false
	}
	_, verdict := m.diagnose()
	// Formatting retains date and seconds when the latest sample is not on
	// the same UTC day as the observation gap.
	current := m.lastPassAt.UTC()
	sameDay := current.Format("2006-01-02") == m.gapFrom.UTC().Format("2006-01-02")
	clock := watchClock(current)
	if !sameDay {
		clock = current.Format("2006-01-02 15:04:05") + watchZone
	}
	focus := "Selected check: none"
	var hints []string
	if keys := m.checkMoveKeys(); keys != "" {
		hints = append(hints, keys, "select")
	}
	if m.selected >= 0 && m.selected < len(m.probes) {
		p := m.probes[m.selected]
		focus = "Selected check: " + textsafe.Clean(p.Name)
		if key := m.keys.label(ctxList, actCheckDetails); key != "" && m.actionAvailable(actCheckDetails) {
			hints = append(hints, key, "selected details")
		}
	}
	if key := m.keys.label(ctxList, actPause); key != "" && m.actionAvailable(actPause) {
		hints = append(hints, key, "pause")
	}
	if key := m.keys.label(ctxList, actActions); key != "" {
		hints = append(hints, key, "actions")
	}
	footer := m.quitNoticeFooter(m.chordHint(renderHelpKeys(&m.st, m.width, hints...)))
	interval := watchSwitchInterval(m.gapFrom, m.gapTo)
	selected := truncateText(focus, m.width, "…")
	replyCode := m.watchFreshHTTPSReplyError(verdict)
	var lines []string
	if replyCode != 0 {
		lines = []string{
			m.st.renderPanelTitle("Watch: latest HTTPS check"),
			fmt.Sprintf("%s | Check got an error reply (%d)", clock, replyCode),
			"Page and sign-in were not tested.",
			"",
			"No Watch result between " + interval,
			selected,
			footer,
		}
	} else {
		var status string
		switch verdict {
		case diagnostic.VerdictNetwork, diagnostic.VerdictService, diagnostic.VerdictDNS:
			status = m.st.renderFail("Failing")
		case diagnostic.VerdictDegraded:
			status = m.st.renderWarn("Warning")
		case diagnostic.VerdictOK:
			status = m.st.renderPass("Passed")
			if m.answerStatus(verdict) == diagnostic.StatusWarn {
				status = m.st.renderWarn("Warning")
			}
		default:
			return "", false
		}
		// Keep the full verdict until the width gate; don't clip it.
		heading, _, _ := strings.Cut(m.bannerFor(false), "\n")
		lines = []string{heading, m.st.renderPanelTitle("What Watch knows"), "   + Recorded: " + status + " at " + clock, "   ? No Watch result between " + interval, "", selected, footer}
	}
	if strings.Count(footer, "\n")+len(lines) > m.height {
		return "", false
	}
	for _, line := range lines {
		if textWidth(line) > m.width {
			return "", false
		}
	}
	return strings.Join(lines, "\n"), true
}

// A readable HTTP error can still be a passing transport check. Use the
// selected fresh HTTPS reply only when it matches the published result.
func (m *model) watchFreshHTTPSReplyError(verdict string) int {
	if m.published[diagnostic.ProbeHTTPS].HTTPStatusCode < 500 {
		return 0
	}
	recorded, fresh := m.published[diagnostic.ProbeHTTPS].FreshHTTPResponseCode()
	if !fresh {
		return 0
	}
	label, code, reused := m.httpAnswer(verdict)
	if label != "HTTPS" || reused || code != recorded {
		return 0
	}
	return code
}

func watchSwitchInterval(a, b time.Time) string {
	a, b = a.UTC(), b.UTC()
	if a.Year() != b.Year() {
		return a.Format("2006-01-02 15:04:05") + " and " + b.Format("2006-01-02 15:04:05") + watchZone
	}
	if a.YearDay() != b.YearDay() {
		return a.Format("Jan 02 15:04:05") + " and " + b.Format("Jan 02 15:04:05") + watchZone
	}
	return a.Format("15:04:05") + " and " + b.Format("15:04:05") + watchZone
}
