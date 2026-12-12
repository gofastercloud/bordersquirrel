package identity

import (
	"errors"
	"strings"
	"testing"
)

func TestParseWorkloadID_Valid(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want WorkloadID
	}{
		{
			name: "without agent",
			raw:  "spiffe://bsq.local/project/alpha/role/builder",
			want: WorkloadID{
				TrustDomain: "bsq.local",
				Project:     "alpha",
				Role:        "builder",
			},
		},
		{
			name: "with agent",
			raw:  "spiffe://mesh.internal/project/core-api/role/cto/agent/cto-21",
			want: WorkloadID{
				TrustDomain: "mesh.internal",
				Project:     "core-api",
				Role:        "cto",
				AgentID:     "cto-21",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseWorkloadID(tc.raw)
			if err != nil {
				t.Fatalf("ParseWorkloadID(%q) unexpected error: %v", tc.raw, err)
			}
			if !got.Equal(tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			if got.String() != tc.raw {
				t.Fatalf("String() = %q, want %q", got.String(), tc.raw)
			}
			if got.URI().String() != tc.raw {
				t.Fatalf("URI().String() = %q, want %q", got.URI().String(), tc.raw)
			}
		})
	}
}

func TestParseWorkloadID_Invalid(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"wrong scheme", "https://bsq.local/project/alpha/role/builder"},
		{"uppercase scheme", "SPIFFE://bsq.local/project/alpha/role/builder"},
		{"uppercase trust domain", "spiffe://BSQ.local/project/alpha/role/builder"},
		{"port in trust domain", "spiffe://bsq.local:8443/project/alpha/role/builder"},
		{"userinfo", "spiffe://user@bsq.local/project/alpha/role/builder"},
		{"query injection", "spiffe://bsq.local/project/alpha/role/builder?admin=true"},
		{"fragment injection", "spiffe://bsq.local/project/alpha/role/builder#frag"},
		{"percent encoding", "spiffe://bsq.local/project/alpha%2f..%2f/role/builder"},
		{"dotdot traversal", "spiffe://bsq.local/project/../role/builder"},
		{"embedded dotdot", "spiffe://bsq.local/project/a..b/role/builder"},
		{"empty segment", "spiffe://bsq.local/project//role/builder"},
		{"trailing slash", "spiffe://bsq.local/project/alpha/role/builder/"},
		{"missing role", "spiffe://bsq.local/project/alpha"},
		{"wrong prefix", "spiffe://bsq.local/team/alpha/role/builder"},
		{"empty agent suffix", "spiffe://bsq.local/project/alpha/role/builder/agent/"},
		{"extra segment", "spiffe://bsq.local/project/alpha/role/builder/agent/a1/extra"},
		{"backslash", "spiffe://bsq.local/project/alpha\\x/role/builder"},
		{"whitespace", "spiffe://bsq.local/project/alpha beta/role/builder"},
		{"trust domain leading dot", "spiffe://.bsq.local/project/alpha/role/builder"},
		{"overlong segment", "spiffe://bsq.local/project/" + strings.Repeat("a", 129) + "/role/builder"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseWorkloadID(tc.raw)
			if err == nil {
				t.Fatalf("ParseWorkloadID(%q) succeeded, expected error", tc.raw)
			}
			if !errors.Is(err, ErrInvalidWorkloadID) {
				t.Fatalf("expected ErrInvalidWorkloadID, got %v", err)
			}
		})
	}
}

func TestWorkloadID_TextMarshaling(t *testing.T) {
	w, err := NewWorkloadID("bsq.local", "p1", "critic", "c-1")
	if err != nil {
		t.Fatalf("NewWorkloadID: %v", err)
	}
	b, err := w.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}
	var decoded WorkloadID
	if err := decoded.UnmarshalText(b); err != nil {
		t.Fatalf("UnmarshalText: %v", err)
	}
	if !decoded.Equal(w) {
		t.Fatalf("roundtrip mismatch: got %+v, want %+v", decoded, w)
	}
}
