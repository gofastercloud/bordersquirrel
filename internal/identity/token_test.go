package identity

import (
	"errors"
	"testing"
	"time"
)

func TestDelegationToken_MintVerifyAndExchange(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ta, err := GenerateTokenAuthority("spiffe://bsq.local/project/alpha/role/authority")
	if err != nil {
		t.Fatalf("GenerateTokenAuthority: %v", err)
	}
	ta.SetClock(func() time.Time { return now })

	dpopKey, err := GenerateDPoPKey()
	if err != nil {
		t.Fatalf("GenerateDPoPKey: %v", err)
	}

	rootClaims := DelegationClaims{
		Sub:           "human:dave",
		Aud:           "spiffe://bsq.local/project/alpha/role/cto",
		Exp:           now.Add(30 * time.Minute).Unix(),
		RootSessionID: "sess-1",
		RootGrantID:   "grant-1",
		Cnf:           &ConfirmationClaim{JKT: dpopKey.Thumbprint()},
		AuthorizationDetails: []AuthorizationDetail{
			{
				Type:            "worktree_grant",
				Project:         "alpha",
				Role:            "cto",
				Actions:         []string{"read", "write", "test"},
				OwnedPaths:      []string{"internal/identity/**"},
				AllowedTools:    []string{"read_file", "edit_file", "run_command"},
				AllowedBinaries: []string{"go", "git"},
				NetworkPolicy:   NetworkPolicyAllowlist,
				EgressAllowlist: []string{"api.github.com", "proxy.golang.org"},
			},
		},
	}

	rootTok, minted, err := ta.MintDelegation(rootClaims)
	if err != nil {
		t.Fatalf("MintDelegation: %v", err)
	}
	if minted.JTI == "" {
		t.Fatal("expected generated JTI")
	}

	// Verify with matching RFC 8707 audience
	verified, err := ta.VerifyDelegation(rootTok, VerifyDelegationOptions{
		ExpectedAudience: "spiffe://bsq.local/project/alpha/role/cto",
	})
	if err != nil {
		t.Fatalf("VerifyDelegation: %v", err)
	}
	if verified.Sub != "human:dave" {
		t.Fatalf("sub = %q, want human:dave", verified.Sub)
	}

	// RFC 8707 audience mismatch rejected
	if _, err := ta.VerifyDelegation(rootTok, VerifyDelegationOptions{
		ExpectedAudience: "spiffe://bsq.local/project/alpha/role/other",
	}); !errors.Is(err, ErrAudienceMismatch) {
		t.Fatalf("expected ErrAudienceMismatch, got %v", err)
	}

	// Multi-hop exchange (CTO -> Builder) with monotonic attenuation
	builderDPoP, _ := GenerateDPoPKey()
	childTok, childClaims, err := ta.ExchangeToken(rootTok, ExchangeRequest{
		Actor: ActorClaim{
			Sub:     "spiffe://bsq.local/project/alpha/role/cto/agent/cto-1",
			Role:    "cto",
			Project: "alpha",
		},
		Audience:     "spiffe://bsq.local/project/alpha/role/builder",
		TTL:          15 * time.Minute,
		Confirmation: &ConfirmationClaim{JKT: builderDPoP.Thumbprint()},
		AuthorizationDetails: []AuthorizationDetail{
			{
				Type:            "worktree_grant",
				Project:         "alpha",
				Role:            "cto",
				Actions:         []string{"read", "write"},
				OwnedPaths:      []string{"internal/identity/spiffe.go"},
				AllowedTools:    []string{"read_file", "edit_file"},
				AllowedBinaries: []string{"go"},
				NetworkPolicy:   NetworkPolicyLoopback,
			},
		},
	})
	if err != nil {
		t.Fatalf("ExchangeToken: %v", err)
	}
	if childClaims.Sub != "human:dave" || childClaims.RootSessionID != "sess-1" || childClaims.RootGrantID != "grant-1" {
		t.Fatalf("root claims not preserved: %+v", childClaims)
	}
	if childClaims.Act == nil || childClaims.Act.Sub != "spiffe://bsq.local/project/alpha/role/cto/agent/cto-1" {
		t.Fatalf("unexpected act chain: %+v", childClaims.Act)
	}

	// Hop 2 (Builder -> Critic): verify actor chain preserves prior actor
	hop2Tok, hop2Claims, err := ta.ExchangeToken(childTok, ExchangeRequest{
		Actor: ActorClaim{
			Sub:     "spiffe://bsq.local/project/alpha/role/builder/agent/b-1",
			Role:    "builder",
			Project: "alpha",
		},
		Audience: "spiffe://bsq.local/project/alpha/role/critic",
		TTL:      5 * time.Minute,
		AuthorizationDetails: []AuthorizationDetail{
			{
				Type:          "worktree_grant",
				Project:       "alpha",
				Role:          "cto",
				Actions:       []string{"read"},
				OwnedPaths:    []string{"internal/identity/spiffe.go"},
				AllowedTools:  []string{"read_file"},
				NetworkPolicy: NetworkPolicyNone,
			},
		},
	})
	if err != nil {
		t.Fatalf("ExchangeToken hop 2: %v", err)
	}
	if hop2Claims.Act == nil || hop2Claims.Act.Act == nil ||
		hop2Claims.Act.Sub != "spiffe://bsq.local/project/alpha/role/builder/agent/b-1" ||
		hop2Claims.Act.Act.Sub != "spiffe://bsq.local/project/alpha/role/cto/agent/cto-1" {
		t.Fatalf("expected 2-hop act chain, got %+v", hop2Claims.Act)
	}
	if _, err := ta.VerifyDelegation(hop2Tok, VerifyDelegationOptions{
		ExpectedAudience: "spiffe://bsq.local/project/alpha/role/critic",
	}); err != nil {
		t.Fatalf("VerifyDelegation hop 2: %v", err)
	}
}

func TestExchangeToken_PrivilegeEscalationRejected(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ta, _ := GenerateTokenAuthority("spiffe://bsq.local/project/alpha/role/authority")
	ta.SetClock(func() time.Time { return now })

	parentTok, _, err := ta.MintDelegation(DelegationClaims{
		Sub:           "human:dave",
		Aud:           "spiffe://bsq.local/project/alpha/role/cto",
		Exp:           now.Add(15 * time.Minute).Unix(),
		RootSessionID: "sess-1",
		RootGrantID:   "grant-1",
		AuthorizationDetails: []AuthorizationDetail{
			{
				Type:            "worktree_grant",
				Project:         "alpha",
				Role:            "builder",
				Actions:         []string{"read", "write"},
				OwnedPaths:      []string{"internal/identity/**"},
				AllowedTools:    []string{"read_file", "edit_file"},
				AllowedBinaries: []string{"go"},
				NetworkPolicy:   NetworkPolicyLoopback,
			},
		},
	})
	if err != nil {
		t.Fatalf("MintDelegation: %v", err)
	}

	actor := ActorClaim{Sub: "spiffe://bsq.local/project/alpha/role/cto/agent/cto-1"}

	cases := []struct {
		name string
		req  ExchangeRequest
	}{
		{
			name: "longer TTL",
			req: ExchangeRequest{
				Actor:    actor,
				Audience: "spiffe://bsq.local/project/alpha/role/builder",
				TTL:      30 * time.Minute,
			},
		},
		{
			name: "extra tool",
			req: ExchangeRequest{
				Actor:    actor,
				Audience: "spiffe://bsq.local/project/alpha/role/builder",
				AuthorizationDetails: []AuthorizationDetail{
					{
						Type:          "worktree_grant",
						Project:       "alpha",
						Role:          "builder",
						AllowedTools:  []string{"read_file", "run_command"},
						NetworkPolicy: NetworkPolicyLoopback,
					},
				},
			},
		},
		{
			name: "broader path",
			req: ExchangeRequest{
				Actor:    actor,
				Audience: "spiffe://bsq.local/project/alpha/role/builder",
				AuthorizationDetails: []AuthorizationDetail{
					{
						Type:          "worktree_grant",
						Project:       "alpha",
						Role:          "builder",
						OwnedPaths:    []string{"internal/**"},
						NetworkPolicy: NetworkPolicyLoopback,
					},
				},
			},
		},
		{
			name: "path traversal",
			req: ExchangeRequest{
				Actor:    actor,
				Audience: "spiffe://bsq.local/project/alpha/role/builder",
				AuthorizationDetails: []AuthorizationDetail{
					{
						Type:          "worktree_grant",
						Project:       "alpha",
						Role:          "builder",
						OwnedPaths:    []string{"internal/identity/../policy/grant.go"},
						NetworkPolicy: NetworkPolicyLoopback,
					},
				},
			},
		},
		{
			name: "broader network policy",
			req: ExchangeRequest{
				Actor:    actor,
				Audience: "spiffe://bsq.local/project/alpha/role/builder",
				AuthorizationDetails: []AuthorizationDetail{
					{
						Type:            "worktree_grant",
						Project:         "alpha",
						Role:            "builder",
						NetworkPolicy:   NetworkPolicyAllowlist,
						EgressAllowlist: []string{"evil.example"},
					},
				},
			},
		},
		{
			name: "dropped actor / nested act injection",
			req: ExchangeRequest{
				Actor: ActorClaim{
					Sub: "spiffe://bsq.local/project/alpha/role/cto/agent/cto-1",
					Act: &ActorClaim{Sub: "spoofed"},
				},
				Audience: "spiffe://bsq.local/project/alpha/role/builder",
			},
		},
		{
			name: "project escape",
			req: ExchangeRequest{
				Actor:    actor,
				Audience: "spiffe://bsq.local/project/beta/role/builder",
				AuthorizationDetails: []AuthorizationDetail{
					{
						Type:          "worktree_grant",
						Project:       "beta",
						Role:          "builder",
						NetworkPolicy: NetworkPolicyNone,
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ta.ExchangeToken(parentTok, tc.req)
			if !errors.Is(err, ErrPrivilegeEscalation) {
				t.Fatalf("expected ErrPrivilegeEscalation, got %v", err)
			}
		})
	}
}
