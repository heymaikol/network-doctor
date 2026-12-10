package snapshot

import (
	"errors"
	"fmt"
	"strings"
)

var errSupportV2Write = errors.New("this writer cannot export support-v2 artifacts")

func usesSupportV2(r *Redaction) bool {
	return r != nil && r.Policy == SupportRedactionPolicyV2
}

func legacyWritable(s Snapshot) error {
	if s.Schema == SupportSnapshotSchemaV2 || usesSupportV2(s.Redaction) {
		return errSupportV2Write
	}
	if i := s.Incident; i != nil {
		if i.Relative != nil {
			return errSupportV2Write
		}
		for _, state := range []*Snapshot{i.Before, i.During, i.Recovered} {
			if state != nil && (state.Schema == SupportSnapshotSchemaV2 || usesSupportV2(state.Redaction)) {
				return errSupportV2Write
			}
		}
	}
	return nil
}

func validateArtifactProvenance(v2 bool, createdAt string, tool Tool, r *Redaction) error {
	if !v2 {
		if err := validateProvenance(createdAt, tool); err != nil {
			return err
		}
		if r != nil && (!r.Sanitized || r.Policy != SupportRedactionPolicy) {
			return fmt.Errorf("snapshot has invalid redaction metadata")
		}
		return nil
	}
	if !usesSupportV2(r) || !r.Sanitized {
		return fmt.Errorf("support-v2 snapshot has invalid redaction metadata")
	}
	if createdAt != "" {
		return fmt.Errorf("support-v2 snapshot cannot contain wall time")
	}
	// A release and platform family retain interpretation/remediation context.
	// Architecture and other build provenance are optional for this policy.
	if strings.TrimSpace(tool.Version) == "" || strings.TrimSpace(tool.OS) == "" {
		return fmt.Errorf("support-v2 snapshot has incomplete tool provenance")
	}
	return nil
}

func validateIncidentOffsets(i Incident) error {
	r := i.Relative
	if r == nil || i.StartedAt != "" || i.EndedAt != "" {
		return fmt.Errorf("support-v2 incident must use relative chronology only")
	}
	if (r.BeforeMs != nil && i.Before == nil) ||
		(r.DuringMs != nil && i.During == nil) ||
		(r.RecoveredMs != nil && i.Recovered == nil) {
		return fmt.Errorf("incident offset has no matching observation")
	}
	if (r.BeforeMs != nil && *r.BeforeMs > 0) ||
		(r.DuringMs != nil && *r.DuringMs < 0) ||
		(r.RecoveredMs != nil && *r.RecoveredMs < 0) ||
		(r.DuringMs != nil && r.RecoveredMs != nil && *r.DuringMs > *r.RecoveredMs) {
		return fmt.Errorf("incident offsets contradict observation order")
	}
	return nil
}

const (
	AttemptConnected = "connected"
	AttemptFailed    = "failed"
	AttemptUnknown   = "unknown"
)

// Connected keeps the legacy inference scoped to records without typed outcome.
func (a Attempt) Connected() bool {
	return a.Outcome == AttemptConnected || a.Outcome == "" && a.Error == ""
}

// Failed does not use absent detail as evidence in support-v2.
func (a Attempt) Failed() bool {
	return a.Outcome == AttemptFailed || a.Outcome == "" && a.Error != ""
}

func validateAttemptOutcome(a Attempt, v2 bool) error {
	if !v2 {
		if a.Outcome != "" {
			return errors.New("legacy attempt cannot contain a typed outcome")
		}
		return nil
	}
	if a.Error != "" {
		return errors.New("support-v2 attempt cannot contain external error text")
	}
	switch a.Outcome {
	case AttemptConnected:
		if a.Cause == "" && !a.Aborted {
			return nil
		}
	case AttemptFailed:
		switch a.Cause {
		case "connection_refused", "connection_reset", "connection_closed",
			"timeout", "unreachable", "lan_binding_unavailable", "canceled", "quic_handshake_failure":
			return nil
		}
	case AttemptUnknown:
		if a.Cause == "" {
			return nil
		}
	}
	return errors.New("support-v2 attempt has absent, contradictory or unknown outcome")
}
