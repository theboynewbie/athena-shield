package proxy

import (
	"testing"

	"golang.org/x/crypto/acme"
)

func TestTLSManagerACMEConfig(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"admin@example.com", ""},
		{"user@EXAMPLE.ORG", ""},
		{"test@my.domain.local", ""},
		{"invalid-email", ""},
		{"ops@kampus.ac.id", "ops@kampus.ac.id"},
	}
	for _, tc := range cases {
		if got := sanitizeACMEEmail(tc.in); got != tc.want {
			t.Fatalf("sanitizeACMEEmail(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	tm := NewTLSManager(t.TempDir(), "admin@example.com")
	tlsCfg := tm.TLSConfig()
	hasALPN := false
	for _, p := range tlsCfg.NextProtos {
		if p == acme.ALPNProto {
			hasALPN = true
			break
		}
	}
	if !hasALPN {
		t.Fatalf("expected %q in TLSConfig.NextProtos, got %v", acme.ALPNProto, tlsCfg.NextProtos)
	}
}
