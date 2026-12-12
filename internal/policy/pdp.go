package policy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gofastercloud/bordersquirrel/internal/bsq"
)

const (
	// EnvPolicyEndpoint configures an optional external Policy Decision Point (OPA / Cedar / AVP).
	EnvPolicyEndpoint = "BSQ_POLICY_ENDPOINT"
	// EnvPolicyTimeoutMS configures the bounded HTTP timeout in milliseconds for BSQ_POLICY_ENDPOINT.
	EnvPolicyTimeoutMS = "BSQ_POLICY_TIMEOUT_MS"

	// DefaultPDPTimeout is the default bounded timeout for external PDP calls.
	DefaultPDPTimeout = 2000 * time.Millisecond
	// MaxPDPTimeout is the upper bound for external PDP HTTP timeouts.
	MaxPDPTimeout = 30000 * time.Millisecond

	maxPDPResponseBytes = 64 * 1024
)

// PDPDecision represents the normalised verdict returned by an external PDP.
type PDPDecision string

const (
	PDPDecisionAllow        PDPDecision = "ALLOW"
	PDPDecisionDeny         PDPDecision = "DENY"
	PDPDecisionAuthRequired PDPDecision = "AUTH_REQUIRED"
)

// PDPConfig configures optional external PDP evaluation.
// When Endpoint is empty or whitespace, external PDP evaluation is inactive and makes zero network calls.
type PDPConfig struct {
	Endpoint   string
	Timeout    time.Duration
	HTTPClient *http.Client
	TLSConfig  *tls.Config
}

// PDPRequest is the canonical JSON payload sent to an external PDP.
// It carries capability and delegation metadata only, never secrets or file contents.
type PDPRequest struct {
	Tool          string      `json:"tool,omitempty"`
	Action        ActionKind  `json:"action,omitempty"`
	Role          string      `json:"role,omitempty"`
	Project       string      `json:"project,omitempty"`
	Session       string      `json:"session,omitempty"`
	TaskID        string      `json:"task_id,omitempty"`
	AgentID       string      `json:"agent_id,omitempty"`
	Sub           string      `json:"sub,omitempty"`
	Act           *ActorClaim `json:"act,omitempty"`
	Aud           []string    `json:"aud,omitempty"`
	Paths         []string    `json:"paths,omitempty"`
	OwnedPaths    []string    `json:"owned_paths,omitempty"`
	AllowedTools  []string    `json:"allowed_tools,omitempty"`
	NetworkPolicy string      `json:"network_policy,omitempty"`
	TargetRepo    string      `json:"target_repo,omitempty"`
}

// PDPResponse is the parsed, fail-closed outcome from an external PDP.
type PDPResponse struct {
	Decision PDPDecision `json:"decision"`
	Reason   string      `json:"reason,omitempty"`
}

// LoadPDPConfigFromEnv reads BSQ_POLICY_ENDPOINT and BSQ_POLICY_TIMEOUT_MS using getenv
// (defaulting to os.Getenv when nil).
func LoadPDPConfigFromEnv(getenv func(string) string) PDPConfig {
	if getenv == nil {
		getenv = os.Getenv
	}
	endpoint := strings.TrimSpace(getenv(EnvPolicyEndpoint))
	timeout := DefaultPDPTimeout
	if raw := strings.TrimSpace(getenv(EnvPolicyTimeoutMS)); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms > 0 {
			timeout = time.Duration(ms) * time.Millisecond
		}
	}
	if timeout > MaxPDPTimeout {
		timeout = MaxPDPTimeout
	}
	return PDPConfig{
		Endpoint: endpoint,
		Timeout:  timeout,
	}
}

// EvaluateExternalPDP queries an external OPA REST API or Cedar/AVP verdict endpoint.
// When cfg.Endpoint is empty, it returns ALLOW without performing any network I/O.
// All transport errors, timeouts, non-200 HTTP statuses, and malformed/unrecognised responses fail closed (DENY).
func EvaluateExternalPDP(ctx context.Context, cfg PDPConfig, req PDPRequest) (PDPResponse, error) {
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		return PDPResponse{Decision: PDPDecisionAllow}, nil
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		err := fmt.Errorf("invalid BSQ_POLICY_ENDPOINT %q", endpoint)
		return PDPResponse{Decision: PDPDecisionDeny, Reason: err.Error()}, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultPDPTimeout
	}
	if timeout > MaxPDPTimeout {
		timeout = MaxPDPTimeout
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	body, err := json.Marshal(req)
	if err != nil {
		return PDPResponse{Decision: PDPDecisionDeny, Reason: fmt.Sprintf("marshal PDP request: %v", err)}, err
	}

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return PDPResponse{Decision: PDPDecisionDeny, Reason: fmt.Sprintf("build PDP request: %v", err)}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
		if cfg.TLSConfig != nil {
			client.Transport = &http.Transport{TLSClientConfig: cfg.TLSConfig}
		}
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return PDPResponse{Decision: PDPDecisionDeny, Reason: fmt.Sprintf("external PDP request failed: %v", err)}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("external PDP returned HTTP %d", resp.StatusCode)
		return PDPResponse{Decision: PDPDecisionDeny, Reason: err.Error()}, err
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPDPResponseBytes+1))
	if err != nil {
		return PDPResponse{Decision: PDPDecisionDeny, Reason: fmt.Sprintf("read external PDP response: %v", err)}, err
	}
	if len(raw) > maxPDPResponseBytes {
		err := errors.New("external PDP response exceeded 64KiB limit")
		return PDPResponse{Decision: PDPDecisionDeny, Reason: err.Error()}, err
	}

	verdict, err := parsePDPVerdict(raw)
	if err != nil {
		return PDPResponse{Decision: PDPDecisionDeny, Reason: err.Error()}, err
	}
	return verdict, nil
}

type rawPDPVerdict struct {
	Decision string          `json:"decision"`
	Reason   string          `json:"reason"`
	Result   json.RawMessage `json:"result"`
}

type rawOPAResultObj struct {
	Allow    *bool  `json:"allow"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

func parsePDPVerdict(raw []byte) (PDPResponse, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return PDPResponse{}, errors.New("external PDP returned empty response")
	}
	var top rawPDPVerdict
	if err := json.Unmarshal(raw, &top); err != nil {
		return PDPResponse{}, fmt.Errorf("external PDP returned invalid JSON: %w", err)
	}

	// Cedar / AVP-style top-level verdict: {"decision": "ALLOW"|"DENY"|"AUTH_REQUIRED", "reason": "..."}
	if strings.TrimSpace(top.Decision) != "" {
		dec, err := normalisePDPDecision(top.Decision)
		if err != nil {
			return PDPResponse{}, err
		}
		return PDPResponse{
			Decision: dec,
			Reason:   defaultPDPReason(dec, top.Reason),
		}, nil
	}

	// OPA REST API style: {"result": true|false} or {"result": {"allow": bool, "decision": "...", "reason": "..."}}
	resRaw := bytes.TrimSpace(top.Result)
	if len(resRaw) == 0 || bytes.Equal(resRaw, []byte("null")) {
		return PDPResponse{}, errors.New("external PDP response missing decision/result")
	}

	var allowBool bool
	if err := json.Unmarshal(resRaw, &allowBool); err == nil {
		if allowBool {
			return PDPResponse{Decision: PDPDecisionAllow}, nil
		}
		return PDPResponse{Decision: PDPDecisionDeny, Reason: "external PDP denied request"}, nil
	}

	var obj rawOPAResultObj
	if err := json.Unmarshal(resRaw, &obj); err != nil {
		return PDPResponse{}, fmt.Errorf("external PDP returned unrecognised result: %w", err)
	}
	reason := bsq.FirstNonEmpty(obj.Reason, top.Reason)
	if strings.TrimSpace(obj.Decision) != "" {
		dec, err := normalisePDPDecision(obj.Decision)
		if err != nil {
			return PDPResponse{}, err
		}
		// Monotonic safeguard: if both allow=false and decision=ALLOW are present, deny.
		if obj.Allow != nil && !*obj.Allow && dec == PDPDecisionAllow {
			dec = PDPDecisionDeny
		}
		return PDPResponse{
			Decision: dec,
			Reason:   defaultPDPReason(dec, reason),
		}, nil
	}
	if obj.Allow != nil {
		if *obj.Allow {
			return PDPResponse{Decision: PDPDecisionAllow, Reason: strings.TrimSpace(reason)}, nil
		}
		return PDPResponse{Decision: PDPDecisionDeny, Reason: defaultPDPReason(PDPDecisionDeny, reason)}, nil
	}

	return PDPResponse{}, errors.New("external PDP result object missing allow or decision")
}

func normalisePDPDecision(raw string) (PDPDecision, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "ALLOW":
		return PDPDecisionAllow, nil
	case "DENY":
		return PDPDecisionDeny, nil
	case "AUTH_REQUIRED":
		return PDPDecisionAuthRequired, nil
	default:
		return "", fmt.Errorf("external PDP returned unrecognised decision %q", raw)
	}
}

func defaultPDPReason(dec PDPDecision, reason string) string {
	if r := strings.TrimSpace(reason); r != "" {
		return r
	}
	switch dec {
	case PDPDecisionDeny:
		return "external PDP denied request"
	case PDPDecisionAuthRequired:
		return "external PDP requires step-up approval (AUTH_REQUIRED)"
	default:
		return ""
	}
}

func buildPDPRequest(req PolicyRequest, act ToolAction) PDPRequest {
	pdpReq := PDPRequest{
		Tool:       req.ToolName,
		Action:     act.Kind,
		Role:       req.Role,
		Project:    req.Project,
		Paths:      act.Paths,
		TargetRepo: req.TargetRepo,
	}
	if req.Grant != nil {
		pdpReq.Session = req.Grant.Session
		pdpReq.TaskID = req.Grant.TaskID
		pdpReq.AgentID = req.Grant.AgentID
		pdpReq.Sub = req.Grant.Sub
		pdpReq.Act = req.Grant.Act
		pdpReq.Aud = req.Grant.Aud
		pdpReq.OwnedPaths = req.Grant.AllowedGlobs
		pdpReq.AllowedTools = req.Grant.AllowedTools
		pdpReq.NetworkPolicy = req.Grant.NetworkPolicy
	}
	return pdpReq
}
