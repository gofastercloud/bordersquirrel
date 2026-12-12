// Package policy provides a thin, stable, zero-external-dependency public API
// for in-process PreToolUse policy evaluation and shell command lexing.
package policy

import (
	"context"

	"github.com/gofastercloud/bordersquirrel/internal/policy"
)

// ActionKind classifies a normalised tool invocation.
type ActionKind = policy.ActionKind

const (
	ActionFileRead   = policy.ActionFileRead
	ActionFileWrite  = policy.ActionFileWrite
	ActionShellExec  = policy.ActionShellExec
	ActionSwarmSpawn = policy.ActionSwarmSpawn
	ActionOther      = policy.ActionOther
)

// Request holds all inputs required for in-process PreToolUse evaluation.
type Request = policy.PolicyRequest

// Decision is the deterministic outcome of Evaluate.
type Decision = policy.PolicyDecision

// ToolAction is the backend-agnostic representation of a tool call.
type ToolAction = policy.ToolAction

// ShellProgram is the result of lexing a shell command string.
type ShellProgram = policy.ShellProgram

// ShellCommand represents a single simple command in a parsed shell program.
type ShellCommand = policy.ShellCommand

// PDPDecision represents the normalised verdict returned by an external PDP.
type PDPDecision = policy.PDPDecision

const (
	PDPDecisionAllow        = policy.PDPDecisionAllow
	PDPDecisionDeny         = policy.PDPDecisionDeny
	PDPDecisionAuthRequired = policy.PDPDecisionAuthRequired
)

// PDPConfig configures optional external PDP evaluation.
type PDPConfig = policy.PDPConfig

// PDPRequest is the canonical JSON payload sent to an external PDP.
type PDPRequest = policy.PDPRequest

// PDPResponse is the parsed, fail-closed outcome from an external PDP.
type PDPResponse = policy.PDPResponse

// LoadPDPConfigFromEnv reads BSQ_POLICY_ENDPOINT and BSQ_POLICY_TIMEOUT_MS.
func LoadPDPConfigFromEnv(getenv func(string) string) PDPConfig {
	return policy.LoadPDPConfigFromEnv(getenv)
}

// EvaluateExternalPDP queries an external OPA REST API or Cedar/AVP verdict endpoint.
func EvaluateExternalPDP(ctx context.Context, cfg PDPConfig, req PDPRequest) (PDPResponse, error) {
	return policy.EvaluateExternalPDP(ctx, cfg, req)
}

// Evaluate enforces role, path, credential, tool/MCP/binary allowlist,
// and loopback-only rules strictly in-process.
func Evaluate(req Request) Decision {
	return policy.EvaluatePolicy(req)
}

// NormaliseToolCall maps Antigravity and Claude Code tool calls into a ToolAction.
func NormaliseToolCall(toolName string, args map[string]any) ToolAction {
	return policy.NormaliseToolCall(toolName, args)
}

// LexShell tokenises a shell command string using a pure-Go state machine.
func LexShell(command string) (ShellProgram, error) {
	return policy.LexShell(command)
}

// MatchGlob matches a slash-separated path against a glob pattern supporting '**'.
func MatchGlob(pattern, relPath string) bool {
	return policy.MatchGlob(pattern, relPath)
}

// IsMCPTool reports whether toolName identifies an MCP server tool invocation.
func IsMCPTool(toolName string) bool {
	return policy.IsMCPTool(toolName)
}

// FormatAgyOutput formats a Decision for Antigravity's PreToolUse hook.
func FormatAgyOutput(d Decision) []byte {
	return policy.FormatAgyPreToolUseOutput(d)
}

// FormatClaudeOutput formats a Decision for Claude Code's PreToolUse hook.
func FormatClaudeOutput(d Decision, updatedCommand string) []byte {
	return policy.FormatClaudePreToolUseOutput(d, updatedCommand)
}
