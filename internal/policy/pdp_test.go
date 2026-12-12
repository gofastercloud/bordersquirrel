package policy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type panicRoundTripper struct{}

func (panicRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	panic("unexpected HTTP request when BSQ_POLICY_ENDPOINT is unset")
}

func TestEvaluateExternalPDP_UnsetEndpointMakesZeroNetworkCalls(t *testing.T) {
	t.Setenv(EnvPolicyEndpoint, "")

	panicClient := &http.Client{Transport: panicRoundTripper{}}
	resp, err := EvaluateExternalPDP(context.Background(), PDPConfig{
		Endpoint:   "   ",
		HTTPClient: panicClient,
	}, PDPRequest{Tool: "read_file", Role: RoleBuilder})
	if err != nil {
		t.Fatalf("expected nil error for unset endpoint, got %v", err)
	}
	if resp.Decision != PDPDecisionAllow {
		t.Fatalf("expected ALLOW for unset endpoint, got %s", resp.Decision)
	}

	wt := t.TempDir()
	dec := EvaluatePolicy(PolicyRequest{
		Role: RoleBuilder,
		Grant: &WorktreeGrant{
			Version:      WorktreeGrantVersion2,
			RunID:        "r1",
			Session:      "s1",
			Role:         RoleBuilder,
			TaskID:       "t1",
			AgentID:      "b1",
			WorktreeRoot: wt,
			AllowedGlobs: []string{"internal/**"},
		},
		Cwd:       wt,
		ToolName:  "read_file",
		Args:      map[string]any{"Path": wt + "/README.md"},
		PDPConfig: &PDPConfig{Endpoint: "", HTTPClient: panicClient},
	})
	if !dec.Allowed {
		t.Fatalf("expected built-in allow when endpoint unset, got denied: %s", dec.Reason)
	}
}

func TestLoadPDPConfigFromEnv(t *testing.T) {
	cfg := LoadPDPConfigFromEnv(func(k string) string {
		switch k {
		case EnvPolicyEndpoint:
			return "  https://pdp.local/v1/data/bsq/allow  "
		case EnvPolicyTimeoutMS:
			return "750"
		default:
			return ""
		}
	})
	if cfg.Endpoint != "https://pdp.local/v1/data/bsq/allow" {
		t.Fatalf("unexpected endpoint: %q", cfg.Endpoint)
	}
	if cfg.Timeout != 750*time.Millisecond {
		t.Fatalf("expected 750ms timeout, got %v", cfg.Timeout)
	}

	def := LoadPDPConfigFromEnv(func(string) string { return "bad" })
	if def.Timeout != DefaultPDPTimeout {
		t.Fatalf("expected default timeout %v, got %v", DefaultPDPTimeout, def.Timeout)
	}

	clamped := LoadPDPConfigFromEnv(func(k string) string {
		if k == EnvPolicyTimeoutMS {
			return "999999"
		}
		return ""
	})
	if clamped.Timeout != MaxPDPTimeout {
		t.Fatalf("expected clamped timeout %v, got %v", MaxPDPTimeout, clamped.Timeout)
	}
}

func TestEvaluateExternalPDP_OPAResponseFormats(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		wantDec  PDPDecision
		wantText string
	}{
		{name: "opa bool true", body: `{"result": true}`, wantDec: PDPDecisionAllow},
		{name: "opa bool false", body: `{"result": false}`, wantDec: PDPDecisionDeny, wantText: "denied"},
		{name: "opa object allow true", body: `{"result": {"allow": true}}`, wantDec: PDPDecisionAllow},
		{name: "opa object allow false", body: `{"result": {"allow": false, "reason": "rego deny"}}`, wantDec: PDPDecisionDeny, wantText: "rego deny"},
		{name: "opa object decision allow", body: `{"result": {"decision": "allow"}}`, wantDec: PDPDecisionAllow},
		{name: "opa object decision deny", body: `{"result": {"decision": "deny", "reason": "policy forbid"}}`, wantDec: PDPDecisionDeny, wantText: "policy forbid"},
		{name: "opa object auth required", body: `{"result": {"decision": "AUTH_REQUIRED", "reason": "Face ID step-up"}}`, wantDec: PDPDecisionAuthRequired, wantText: "Face ID step-up"},
		{name: "opa monotonic allow false beats decision allow", body: `{"result": {"allow": false, "decision": "ALLOW"}}`, wantDec: PDPDecisionDeny},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Fatalf("expected POST, got %s", r.Method)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			resp, err := EvaluateExternalPDP(context.Background(), PDPConfig{
				Endpoint: srv.URL,
				Timeout:  time.Second,
			}, PDPRequest{Tool: "read_file", Role: RoleBuilder})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if resp.Decision != tc.wantDec {
				t.Fatalf("expected %s, got %s (reason=%q)", tc.wantDec, resp.Decision, resp.Reason)
			}
			if tc.wantText != "" && !strings.Contains(resp.Reason, tc.wantText) {
				t.Fatalf("expected reason to contain %q, got %q", tc.wantText, resp.Reason)
			}
		})
	}
}

func TestEvaluateExternalPDP_CedarResponseFormats(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		wantDec PDPDecision
	}{
		{name: "cedar allow", body: `{"decision": "ALLOW"}`, wantDec: PDPDecisionAllow},
		{name: "cedar deny", body: `{"decision": "DENY", "reason": "forbidden action"}`, wantDec: PDPDecisionDeny},
		{name: "cedar auth required", body: `{"decision": "AUTH_REQUIRED", "reason": "step-up required"}`, wantDec: PDPDecisionAuthRequired},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			resp, err := EvaluateExternalPDP(context.Background(), PDPConfig{
				Endpoint: srv.URL,
			}, PDPRequest{Tool: "Bash", Role: RoleBuilder})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if resp.Decision != tc.wantDec {
				t.Fatalf("expected %s, got %s", tc.wantDec, resp.Decision)
			}
		})
	}
}

func TestEvaluateExternalPDP_FailClosedCases(t *testing.T) {
	t.Run("http 500", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		resp, err := EvaluateExternalPDP(context.Background(), PDPConfig{Endpoint: srv.URL}, PDPRequest{})
		if err == nil || resp.Decision != PDPDecisionDeny {
			t.Fatalf("expected fail-closed DENY on HTTP 500, got %+v err=%v", resp, err)
		}
	})

	t.Run("http 403", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}))
		defer srv.Close()

		resp, err := EvaluateExternalPDP(context.Background(), PDPConfig{Endpoint: srv.URL}, PDPRequest{})
		if err == nil || resp.Decision != PDPDecisionDeny {
			t.Fatalf("expected fail-closed DENY on HTTP 403, got %+v err=%v", resp, err)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(150 * time.Millisecond)
			_, _ = w.Write([]byte(`{"decision":"ALLOW"}`))
		}))
		defer srv.Close()

		resp, err := EvaluateExternalPDP(context.Background(), PDPConfig{
			Endpoint: srv.URL,
			Timeout:  25 * time.Millisecond,
		}, PDPRequest{})
		if err == nil || resp.Decision != PDPDecisionDeny {
			t.Fatalf("expected fail-closed DENY on timeout, got %+v err=%v", resp, err)
		}
	})

	t.Run("connection refused", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		closedURL := srv.URL
		srv.Close()

		resp, err := EvaluateExternalPDP(context.Background(), PDPConfig{
			Endpoint: closedURL,
			Timeout:  500 * time.Millisecond,
		}, PDPRequest{})
		if err == nil || resp.Decision != PDPDecisionDeny {
			t.Fatalf("expected fail-closed DENY on connection refused, got %+v err=%v", resp, err)
		}
	})

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "invalid json", body: `{broken`},
		{name: "empty json", body: `{}`},
		{name: "empty body", body: ``},
		{name: "null result", body: `{"result": null}`},
		{name: "empty result obj", body: `{"result": {}}`},
		{name: "unrecognised decision", body: `{"decision": "MAYBE"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			resp, err := EvaluateExternalPDP(context.Background(), PDPConfig{Endpoint: srv.URL}, PDPRequest{})
			if err == nil || resp.Decision != PDPDecisionDeny {
				t.Fatalf("expected fail-closed DENY for %s, got %+v err=%v", tc.name, resp, err)
			}
		})
	}

	t.Run("invalid endpoint url", func(t *testing.T) {
		resp, err := EvaluateExternalPDP(context.Background(), PDPConfig{Endpoint: "ftp://bad.local/pdp"}, PDPRequest{})
		if err == nil || resp.Decision != PDPDecisionDeny {
			t.Fatalf("expected fail-closed DENY for invalid URL, got %+v err=%v", resp, err)
		}
	})
}

func TestEvaluatePolicy_MonotonicAndCanonicalPayload(t *testing.T) {
	wt := t.TempDir()
	grant := &WorktreeGrant{
		Version:       WorktreeGrantVersion2,
		RunID:         "r1",
		Session:       "s1",
		Role:          RoleBuilder,
		TaskID:        "t1",
		AgentID:       "b1",
		WorktreeRoot:  wt,
		AllowedGlobs:  []string{"internal/policy/**"},
		Sub:           "spiffe://bordersquirrel.local/agent/b1",
		Act:           NewActorChain(ActorClaim{Sub: "agent:b1", Role: RoleBuilder}, ActorClaim{Sub: "agent:cto", Role: RoleCTO}),
		Aud:           []string{"bsq-policy"},
		AllowedTools:  []string{"read_file", "edit_file", "Bash"},
		NetworkPolicy: NetworkPolicyLoopback,
		Signature:     "super-secret-hmac-signature-must-not-leak",
	}

	var calls atomic.Int32
	var capturedBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var raw map[string]any
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		b, _ := json.Marshal(raw)
		capturedBody = string(b)
		_, _ = w.Write([]byte(`{"result": true}`))
	}))
	defer srv.Close()

	// 1. Built-in credential denylist MUST still deny even when external PDP returns ALLOW,
	//    and MUST NOT even invoke the external PDP.
	credDec := EvaluatePolicy(PolicyRequest{
		Role:      RoleBuilder,
		Grant:     grant,
		Cwd:       wt,
		ToolName:  "read_file",
		Args:      map[string]any{"Path": wt + "/.env"},
		PDPConfig: &PDPConfig{Endpoint: srv.URL},
	})
	if credDec.Allowed {
		t.Fatalf("expected built-in credential denylist to deny .env read")
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 external PDP calls when built-in denies, got %d", calls.Load())
	}

	// 2. Built-in destructive command MUST still deny even when external PDP returns ALLOW.
	forcePushDec := EvaluatePolicy(PolicyRequest{
		Role:      RoleBuilder,
		Grant:     grant,
		Cwd:       wt,
		ToolName:  "Bash",
		Args:      map[string]any{"command": "git push --force origin main"},
		PDPConfig: &PDPConfig{Endpoint: srv.URL},
	})
	if forcePushDec.Allowed {
		t.Fatalf("expected built-in policy to deny git push --force")
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 external PDP calls on built-in shell deny, got %d", calls.Load())
	}

	// 3. When built-in allows and BSQ_POLICY_ENDPOINT is set via env, payload contains RAR/grant v2 metadata and no signature.
	t.Setenv(EnvPolicyEndpoint, srv.URL)
	allowDec := EvaluatePolicy(PolicyRequest{
		Role:       RoleBuilder,
		Grant:      grant,
		Cwd:        wt,
		Project:    "bordersquirrel",
		TargetRepo: "gofastercloud/bordersquirrel",
		ToolName:   "edit_file",
		Args:       map[string]any{"Path": wt + "/internal/policy/pdp.go"},
	})
	if !allowDec.Allowed {
		t.Fatalf("expected allow when built-in and external PDP both allow, got %s", allowDec.Reason)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 external PDP call, got %d", calls.Load())
	}
	if strings.Contains(capturedBody, grant.Signature) {
		t.Fatalf("external PDP payload must never include grant signature")
	}
	for _, expected := range []string{`"sub":"spiffe://bordersquirrel.local/agent/b1"`, `"network_policy":"loopback"`, `"project":"bordersquirrel"`} {
		if !strings.Contains(capturedBody, expected) {
			t.Fatalf("expected canonical payload %s to contain %s", capturedBody, expected)
		}
	}
}

func TestEvaluatePolicy_ExternalPDPDenyAndAuthRequired(t *testing.T) {
	wt := t.TempDir()
	baseReq := PolicyRequest{
		Role:     RoleBuilder,
		Cwd:      wt,
		ToolName: "read_file",
		Args:     map[string]any{"Path": wt + "/README.md"},
	}

	denySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"decision":"DENY","reason":"outside business hours"}`))
	}))
	defer denySrv.Close()

	baseReq.PDPConfig = &PDPConfig{Endpoint: denySrv.URL}
	dec := EvaluatePolicy(baseReq)
	if dec.Allowed || dec.RequireApproval {
		t.Fatalf("expected hard deny, got %+v", dec)
	}
	if !strings.Contains(dec.Reason, "outside business hours") {
		t.Fatalf("unexpected reason: %q", dec.Reason)
	}

	stepUpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"decision":"AUTH_REQUIRED","reason":"Face ID required for prod deploy"}`))
	}))
	defer stepUpSrv.Close()

	baseReq.PDPConfig = &PDPConfig{Endpoint: stepUpSrv.URL}
	stepDec := EvaluatePolicy(baseReq)
	if stepDec.Allowed || !stepDec.RequireApproval {
		t.Fatalf("expected Allowed=false and RequireApproval=true, got %+v", stepDec)
	}

	errClient := &http.Client{Transport: roundTripErr{err: errors.New("dial tcp: connection refused")}}
	baseReq.PDPConfig = &PDPConfig{Endpoint: "https://pdp.local/allow", HTTPClient: errClient}
	errDec := EvaluatePolicy(baseReq)
	if errDec.Allowed {
		t.Fatalf("expected fail-closed deny on transport error, got %+v", errDec)
	}
}

type roundTripErr struct{ err error }

func (r roundTripErr) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, r.err
}
