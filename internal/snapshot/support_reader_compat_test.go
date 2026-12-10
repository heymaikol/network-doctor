package snapshot

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// Reader rollout must not rewrite old captures or reinterpret raw/v1 policy.
// Reuse existing synthetic fixtures, including an incident with nested records.
func TestSupportReaderRetainsLegacyBytes(t *testing.T) {
	tool := Tool{Version: "dev", OS: "linux", Arch: "amd64"}
	onset := Snapshot{Tool: tool, CreatedAt: "2026-08-25T12:03:56Z",
		Checks: []Check{outage()}, Diagnosis: outageDiagnosis()}
	recovery := &Snapshot{Tool: tool, CreatedAt: "2026-08-25T12:04:06Z",
		OK: true, Checks: []Check{restored()}}
	incident := onset
	incident.Incident = &Incident{StartedAt: onset.CreatedAt, EndedAt: recovery.CreatedAt,
		Passes: 1, Recovered: recovery}
	for _, tc := range []struct {
		name      string
		make      func() ([]byte, error)
		roundTrip func([]byte) ([]byte, error)
	}{
		{"ordinary", func() ([]byte, error) { return Encode(onset) }, reencodeSupportReaderSnapshot},
		{"support-v1", func() ([]byte, error) { return Encode(SanitizeForSupport(onset)) }, reencodeSupportReaderSnapshot},
		{"incident", func() ([]byte, error) { return Encode(incident) }, reencodeSupportReaderSnapshot},
		{"support-v1-incident", func() ([]byte, error) { return Encode(SanitizeForSupport(incident)) }, reencodeSupportReaderSnapshot},
		{"profile", func() ([]byte, error) { return EncodeProfile(profileFixture()) }, reencodeSupportReaderProfile},
		{"support-v1-profile", func() ([]byte, error) { return EncodeProfile(SanitizeProfileForSupport(profileFixture())) }, reencodeSupportReaderProfile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := tc.make()
			if err != nil {
				t.Fatal(err)
			}
			var head struct {
				CreatedAt string     `json:"created_at"`
				Redaction *Redaction `json:"redaction"`
			}
			if err := json.Unmarshal(data, &head); err != nil {
				t.Fatal(err)
			}
			support := strings.HasPrefix(tc.name, "support-v1")
			if head.CreatedAt == "" || support != (head.Redaction != nil) ||
				support && (!head.Redaction.Sanitized || head.Redaction.Policy != "support-v1") {
				t.Fatalf("legacy time or policy changed: %+v", head)
			}
			got, err := tc.roundTrip(data)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("legacy artifact changed on re-encode: %v", err)
			}
		})
	}
}

func reencodeSupportReaderSnapshot(data []byte) ([]byte, error) {
	s, err := Decode(data)
	if err != nil {
		return nil, err
	}
	return Encode(s)
}

func reencodeSupportReaderProfile(data []byte) ([]byte, error) {
	p, err := DecodeProfile(data)
	if err != nil {
		return nil, err
	}
	return EncodeProfile(p)
}

func TestSupportReaderV2IncidentKeepsUnknownDistinctFromZero(t *testing.T) {
	const policy = SupportRedactionPolicyV2
	v2 := Redaction{Sanitized: true, Policy: policy}
	tool := Tool{Version: "v2.5.0", OS: "linux"}
	recovered := Snapshot{Schema: SupportSnapshotSchemaV2, Tool: tool, Redaction: &v2,
		OK: true, Checks: []Check{restored()}}
	onset := Snapshot{Schema: SupportSnapshotSchemaV2, Tool: tool, Redaction: &v2,
		Checks: []Check{outage()}, Diagnosis: outageDiagnosis(),
		Incident: &Incident{Passes: 1, Recovered: &recovered, Relative: &IncidentOffsets{}}}
	decode := func(s Snapshot) (Snapshot, error) {
		data, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return Decode(data)
	}
	if got, err := decode(onset); err != nil || got.Incident.Recovered == nil || got.Incident.Relative.RecoveredMs != nil {
		t.Fatalf("unknown recovery interval: %+v, %v", got.Incident, err)
	}
	var zero int64
	onset.Incident.Relative.RecoveredMs = &zero
	if got, err := decode(onset); err != nil || got.Incident.Relative.RecoveredMs == nil || *got.Incident.Relative.RecoveredMs != 0 {
		t.Fatalf("observed zero recovery interval: %+v, %v", got.Incident, err)
	}
	if _, err := Encode(onset); err == nil {
		t.Fatal("legacy encoder accepted v2 incident")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Snapshot)
	}{
		{"policy", func(s *Snapshot) { s.Redaction = nil }},
		{"wall clock", func(s *Snapshot) { s.CreatedAt = "2026-08-25T12:00:00Z" }},
		{"nested mismatch", func(s *Snapshot) { s.Incident.Recovered.Schema = Schema }},
		{"dangling offset", func(s *Snapshot) { s.Incident.Recovered = nil }},
		{"negative recovery", func(s *Snapshot) { n := int64(-1); s.Incident.Relative.RecoveredMs = &n }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(onset)
			if err != nil {
				t.Fatal(err)
			}
			var copyOf Snapshot
			if err := json.Unmarshal(data, &copyOf); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&copyOf)
			if _, err := decode(copyOf); err == nil {
				t.Fatal("accepted contradictory incident")
			}
		})
	}
}

func TestSupportReaderV2RequiresTypedAttemptOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		attempt   Attempt
		want      bool
		connected bool
		failed    bool
	}{
		{"connected", Attempt{Outcome: AttemptConnected}, true, true, false},
		{"refused", Attempt{Outcome: AttemptFailed, Cause: "connection_refused"}, true, false, true},
		{"unknown", Attempt{Outcome: AttemptUnknown}, true, false, false},
		{"absent", Attempt{}, false, false, false},
		{"unknown type", Attempt{Outcome: "other"}, false, false, false},
		{"missing cause", Attempt{Outcome: AttemptFailed}, false, false, false},
		{"external text", Attempt{Outcome: AttemptUnknown, Error: "SYNTH_PRIVATE_NOTE"}, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := tc.attempt
			a.IP = "192.0.2.22"
			check := restored()
			check.Observed = &Observed{Attempts: []Attempt{a}}
			s := Snapshot{Schema: SupportSnapshotSchemaV2, Tool: Tool{Version: "v2.5.0", OS: "linux"},
				Redaction: &Redaction{Sanitized: true, Policy: SupportRedactionPolicyV2},
				Checks:    []Check{check}, OK: true}
			data, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Decode(data)
			if (err == nil) != tc.want {
				t.Fatalf("decode error = %v, want success %v", err, tc.want)
			}
			if tc.want {
				result := got.Checks[0].Observed.Attempts[0]
				if result.Connected() != tc.connected || result.Failed() != tc.failed {
					t.Fatalf("outcome read as %q: connected=%v failed=%v", result.Outcome, result.Connected(), result.Failed())
				}
			}
		})
	}
}

func TestSupportReaderV2ProfileRejectsLegacyComponents(t *testing.T) {
	p := profileFixture()
	p.Schema, p.CreatedAt = SupportProfileSchemaV2, ""
	v2 := Redaction{Sanitized: true, Policy: SupportRedactionPolicyV2}
	p.Redaction = &v2
	for i := range p.Components {
		s := &p.Components[i].Snapshot
		s.Schema, s.CreatedAt, s.Redaction = SupportSnapshotSchemaV2, "", &v2
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeProfile(data); err != nil || len(got.Components) != len(p.Components) {
		t.Fatalf("valid support-v2 profile: %v", err)
	}
	if _, err := EncodeProfile(p); err == nil {
		t.Fatal("legacy encoder accepted v2 profile")
	}
	p.Components[0].Snapshot.Incident = &Incident{Passes: 1, Relative: &IncidentOffsets{}}
	data, err = json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProfile(data); err == nil || !strings.Contains(err.Error(), "must be an ordinary snapshot") {
		t.Fatalf("profile accepted an incident component or failed for a different reason: %v", err)
	}
	p.Components[0].Snapshot = profileFixture().Components[0].Snapshot
	data, err = json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProfile(data); err == nil {
		t.Fatal("reader accepted a legacy component in a support-v2 profile")
	}
}
