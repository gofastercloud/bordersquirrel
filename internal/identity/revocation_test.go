package identity

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestRevocationStore_CascadingInvalidation(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ta, err := GenerateTokenAuthority("spiffe://bsq.local/project/alpha/role/authority")
	if err != nil {
		t.Fatalf("GenerateTokenAuthority: %v", err)
	}
	ta.SetClock(func() time.Time { return now })

	rootTok, rootClaims, err := ta.MintDelegation(DelegationClaims{
		Sub:           "human:dave",
		Aud:           "spiffe://bsq.local/project/alpha/role/cto",
		Exp:           now.Add(30 * time.Minute).Unix(),
		RootSessionID: "sess-cascade",
		RootGrantID:   "grant-cascade",
		AuthorizationDetails: []AuthorizationDetail{
			{
				Type:          "worktree_grant",
				Project:       "alpha",
				Actions:       []string{"read", "write"},
				OwnedPaths:    []string{"internal/identity/**"},
				NetworkPolicy: NetworkPolicyLoopback,
			},
		},
	})
	if err != nil {
		t.Fatalf("MintDelegation: %v", err)
	}

	hop1Actor := "spiffe://bsq.local/project/alpha/role/cto/agent/cto-21"
	hop1Tok, _, err := ta.ExchangeToken(rootTok, ExchangeRequest{
		Actor:    ActorClaim{Sub: hop1Actor, Role: "cto", Project: "alpha"},
		Audience: "spiffe://bsq.local/project/alpha/role/builder",
	})
	if err != nil {
		t.Fatalf("ExchangeToken hop 1: %v", err)
	}

	hop2Actor := "spiffe://bsq.local/project/alpha/role/builder/agent/b-1"
	hop2Tok, hop2Claims, err := ta.ExchangeToken(hop1Tok, ExchangeRequest{
		Actor:    ActorClaim{Sub: hop2Actor, Role: "builder", Project: "alpha"},
		Audience: "spiffe://bsq.local/project/alpha/role/critic",
	})
	if err != nil {
		t.Fatalf("ExchangeToken hop 2: %v", err)
	}

	t.Run("revoke root session invalidates all downstream", func(t *testing.T) {
		store := NewRevocationStore()
		_ = store.RevokeRootSession("sess-cascade")

		if _, err := ta.VerifyDelegation(hop2Tok, VerifyDelegationOptions{
			ExpectedAudience: "spiffe://bsq.local/project/alpha/role/critic",
			Revocations:      store,
		}); !errors.Is(err, ErrTokenRevoked) {
			t.Fatalf("expected ErrTokenRevoked, got %v", err)
		}
	})

	t.Run("revoke root grant invalidates all downstream", func(t *testing.T) {
		store := NewRevocationStore()
		_ = store.RevokeRootGrant("grant-cascade")

		if _, err := ta.VerifyDelegation(hop2Tok, VerifyDelegationOptions{
			ExpectedAudience: "spiffe://bsq.local/project/alpha/role/critic",
			Revocations:      store,
		}); !errors.Is(err, ErrTokenRevoked) {
			t.Fatalf("expected ErrTokenRevoked, got %v", err)
		}
	})

	t.Run("revoke intermediate hop actor invalidates downstream", func(t *testing.T) {
		store := NewRevocationStore()
		_ = store.RevokeWorkload(hop1Actor)

		if _, err := ta.VerifyDelegation(hop2Tok, VerifyDelegationOptions{
			ExpectedAudience: "spiffe://bsq.local/project/alpha/role/critic",
			Revocations:      store,
		}); !errors.Is(err, ErrTokenRevoked) {
			t.Fatalf("expected ErrTokenRevoked, got %v", err)
		}
	})

	t.Run("revoke leaf token jti only invalidates leaf", func(t *testing.T) {
		store := NewRevocationStore()
		_ = store.RevokeToken(hop2Claims.JTI)

		if _, err := ta.VerifyDelegation(hop2Tok, VerifyDelegationOptions{
			ExpectedAudience: "spiffe://bsq.local/project/alpha/role/critic",
			Revocations:      store,
		}); !errors.Is(err, ErrTokenRevoked) {
			t.Fatalf("expected ErrTokenRevoked for leaf, got %v", err)
		}
		if _, err := ta.VerifyDelegation(rootTok, VerifyDelegationOptions{
			ExpectedAudience: rootClaims.Aud,
			Revocations:      store,
		}); err != nil {
			t.Fatalf("root token should remain valid, got %v", err)
		}
	})
}

func TestRevocationStore_AtomicJSONLPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "revocations.jsonl")

	store, err := OpenRevocationStore(path)
	if err != nil {
		t.Fatalf("OpenRevocationStore: %v", err)
	}
	if err := store.RevokeRootSession("sess-1"); err != nil {
		t.Fatalf("RevokeRootSession: %v", err)
	}
	if err := store.RevokeWorkload("spiffe://bsq.local/project/alpha/role/builder/agent/b-9"); err != nil {
		t.Fatalf("RevokeWorkload: %v", err)
	}

	reloaded, err := OpenRevocationStore(path)
	if err != nil {
		t.Fatalf("OpenRevocationStore reload: %v", err)
	}
	if !reloaded.IsRootSessionRevoked("sess-1") {
		t.Fatal("expected sess-1 to remain revoked after reload")
	}
	if !reloaded.IsWorkloadRevoked("spiffe://bsq.local/project/alpha/role/builder/agent/b-9") {
		t.Fatal("expected workload to remain revoked after reload")
	}
}
