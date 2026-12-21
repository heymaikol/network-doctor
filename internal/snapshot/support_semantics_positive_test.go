package snapshot

import (
	"bytes"
	"reflect"
	"testing"
)

func TestSupportJSONKeepsDiagnosticSemantics(t *testing.T) {
	pinLocalIdentity(t)
	const (
		safeName   = "TCP connection"
		safeDetail = "Connection check complete."
		canary     = "SYNTH_SUPPORT_EXPORT_DUMMY"
	)
	p := profileFixture()
	for i := range p.Components {
		s := &p.Components[i].Snapshot
		s.Checks[0].Name, s.Checks[0].Detail = safeName, safeDetail
		s.Checks[0].Fix = "token=" + canary
		s.Diagnosis.Summary = safeDetail
	}

	checkRun := func(t *testing.T, got, want Snapshot) {
		t.Helper()
		if got.Schema != Schema || got.Redaction == nil || !got.Redaction.Sanitized || len(got.Checks) != 1 {
			t.Fatal("snapshot schema, redaction metadata or check count changed")
		}
		wantCheck := want.Checks[0]
		wantCheck.Fix = "token=<redacted>"
		if !reflect.DeepEqual(got.Checks[0], wantCheck) {
			t.Fatal("safe check fields or the expected masking changed")
		}
		if !reflect.DeepEqual(got.Diagnosis, want.Diagnosis) || got.OK != want.OK {
			t.Fatal("diagnosis or run status changed")
		}
		if got.Target == nil || got.Target.Port != 22 || !got.Target.PortExplicit || got.Target.Protocol != "ssh" ||
			got.Target.Host == "" || got.Target.Host == want.Target.Host {
			t.Fatal("safe target fields or host anonymization changed")
		}
	}

	t.Run("snapshot", func(t *testing.T) {
		want := p.Components[0].Snapshot
		data, err := Encode(SanitizeForSupport(want))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(canary)) {
			t.Fatal("dummy token escaped masking")
		}
		got, err := Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		checkRun(t, got, want)
	})

	t.Run("profile", func(t *testing.T) {
		data, err := EncodeProfile(SanitizeProfileForSupport(p))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(canary)) {
			t.Fatal("dummy token escaped masking")
		}
		got, err := DecodeProfile(data)
		if err != nil {
			t.Fatal(err)
		}
		if got.Schema != ProfileSchema || got.Redaction == nil || !got.Redaction.Sanitized ||
			got.Profile != p.Profile || got.OK != p.OK || !reflect.DeepEqual(got.Aggregate, p.Aggregate) ||
			len(got.Components) != len(p.Components) {
			t.Fatal("safe profile envelope fields changed")
		}
		for i, c := range got.Components {
			want := p.Components[i]
			if c.ID != want.ID || c.Label != want.Label || c.Focus != want.Focus || c.Status != want.Status || c.Fallback != want.Fallback {
				t.Fatal("safe profile component fields changed")
			}
			checkRun(t, c.Snapshot, want.Snapshot)
		}
		if got.Components[0].Snapshot.Target.Host != got.Components[1].Snapshot.Target.Host {
			t.Fatal("shared host identifier lost cross-run consistency")
		}
	})
}
