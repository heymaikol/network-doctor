package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func validBenchSnapshot(checks int) Snapshot {
	s := Snapshot{
		Schema:    Schema,
		CreatedAt: "2026-08-26T12:00:00Z",
		Tool:      Tool{Version: "dev", OS: "linux", Arch: "amd64"},
		Target:    &Target{Raw: "https://api.example.com:443", Host: "api.example.com", Port: 443, Protocol: "https", PortExplicit: true},
		Diagnosis: Diagnosis{Verdict: "healthy", Summary: "All checks passed"},
		OK:        true,
	}
	s.Checks = make([]Check, 0, checks)
	for i := range checks {
		a, b := i/250, i%250
		address := fmt.Sprintf("10.%d.%d.10", a, b)
		iface := fmt.Sprintf("eth%d", i%8)
		s.Checks = append(s.Checks, Check{
			ID:         fmt.Sprintf("check_%d", i),
			Name:       fmt.Sprintf("TCP svc%d.example.com", i),
			Status:     StatusPass,
			Ran:        true,
			DurationMs: 3,
			Detail:     fmt.Sprintf("connected to %s:443 via %s in 3ms", address, iface),
			Observed: &Observed{
				Addresses:  []string{address},
				SelectedIP: address,
				Interface:  iface,
				Routes: []Route{{
					Destination: address,
					Family:      "ipv4",
					Interface:   iface,
					Gateway:     fmt.Sprintf("10.%d.%d.1", a, b),
					Prefix:      fmt.Sprintf("10.%d.%d.0/24", a, b),
				}},
			},
		})
	}
	return s
}

func TestDecodeAndDecodeProfileErrorParity(t *testing.T) {
	t.Run("snapshot", func(t *testing.T) {
		for _, raw := range []string{"not json", `{"schema":`, `[]`, `"text"`, `123`, `{"schema":123}`} {
			_, err := Decode([]byte(raw))
			if err == nil || !strings.Contains(err.Error(), "not a Network Doctor snapshot:") {
				t.Errorf("Decode(%q) = %v, want not-a-snapshot error", raw, err)
			}
		}
		for _, tc := range []struct {
			raw, want string
		}{
			{`null`, ""},
			{`{}`, ""},
			{`{"schema":"netdoc.snapshot.v99","checks":"wrong-type"}`, "netdoc.snapshot.v99"},
			{`{"schema":"` + Schema + `","schema":"netdoc.snapshot.v99"}`, "netdoc.snapshot.v99"},
		} {
			_, err := Decode([]byte(tc.raw))
			var unsupported UnsupportedSchemaError
			if !errors.As(err, &unsupported) || unsupported.Found != tc.want {
				t.Errorf("Decode(%q) = %v, want UnsupportedSchemaError{%q}", tc.raw, err, tc.want)
			}
		}
		_, err := Decode([]byte(`{"schema":"` + Schema + `","checks":"wrong-type"}`))
		var typeErr *json.UnmarshalTypeError
		if !errors.As(err, &typeErr) {
			t.Errorf("Decode(supported schema + bad field type) = %v, want *json.UnmarshalTypeError", err)
		}
	})

	t.Run("profile", func(t *testing.T) {
		for _, raw := range []string{"not json", `{"schema":`, `[]`, `"text"`, `123`, `{"schema":123}`} {
			_, err := DecodeProfile([]byte(raw))
			if err == nil || !strings.Contains(err.Error(), "not a Network Doctor profile snapshot:") {
				t.Errorf("DecodeProfile(%q) = %v, want not-a-profile-snapshot error", raw, err)
			}
		}
		for _, tc := range []struct {
			raw, want string
		}{
			{`null`, ""},
			{`{}`, ""},
			{`{"schema":"netdoc.profile.v99","components":"wrong-type"}`, "netdoc.profile.v99"},
			{`{"schema":"` + ProfileSchema + `","schema":"netdoc.profile.v99"}`, "netdoc.profile.v99"},
		} {
			_, err := DecodeProfile([]byte(tc.raw))
			var unsupported UnsupportedProfileSchemaError
			if !errors.As(err, &unsupported) || unsupported.Found != tc.want {
				t.Errorf("DecodeProfile(%q) = %v, want UnsupportedProfileSchemaError{%q}", tc.raw, err, tc.want)
			}
		}
		_, err := DecodeProfile([]byte(`{"schema":"` + ProfileSchema + `","components":"wrong-type"}`))
		var typeErr *json.UnmarshalTypeError
		if !errors.As(err, &typeErr) {
			t.Errorf("DecodeProfile(supported schema + bad field type) = %v, want *json.UnmarshalTypeError", err)
		}
	})
}

func benchmarkDecodeSnapshot(b *testing.B, checks int) {
	data, err := Encode(validBenchSnapshot(checks))
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := Decode(data); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeSmall(b *testing.B) { benchmarkDecodeSnapshot(b, 12) }
func BenchmarkDecodeLarge(b *testing.B) { benchmarkDecodeSnapshot(b, 200) }
func BenchmarkDecodeHuge(b *testing.B)  { benchmarkDecodeSnapshot(b, 800) }

func BenchmarkDecodeProfile(b *testing.B) {
	p := profileFixture()
	extra := validBenchSnapshot(100)
	p.Components[1].Snapshot.Checks = append(p.Components[1].Snapshot.Checks, extra.Checks...)
	data, err := EncodeProfile(p)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := DecodeProfile(data); err != nil {
			b.Fatal(err)
		}
	}
}
