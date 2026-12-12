---
id: SDR-0009
title: Agent Workload Identity, Scoped Delegation, and Fail-Closed External PDP Seam
status: proposed
date: 2026-12-13
owners:
  - bordersquirrel-maintainers
tags:
  - security
  - zero-trust
  - workload-identity
  - delegation
  - pdp
  - webauthn
links:
  - SDR-0001
  - SDR-0004
risk_level: high
threats:
  - "STRIDE: Spoofing, Tampering, Elevation of Privilege, Repudiation"
  - "OWASP Agentic: ASI01, ASI03, ASI07"
  - "MITRE ATT&CK: T1550, T1078"
controls:
  - "SPIFFE/WIMSE workload identity and mTLS transport authentication between distributed agent runtimes"
  - "RFC 8693 nested actor chain (act), RFC 8707 resource indicators (aud), RFC 9396 rich authorisation (RAR), and RFC 9449 DPoP sender-constrained proofs"
  - "WebAuthn / Face ID step-up authorisation for AUTH_REQUIRED verdicts and high-risk actions"
  - "Cascading delegation revocation propagated across parent-to-child agent grants"
  - "Opt-in, fail-closed, monotonic BSQ_POLICY_ENDPOINT external PDP seam (OPA REST API and Cedar/AVP verdicts)"
review_by: 2027-06-13
source: engineering
inferred: false
confidence: high
evidence:
  - "internal/policy/grant.go:32-58"
  - "internal/policy/grant_v2.go:23-87"
  - "internal/policy/pdp.go:75-215"
  - "internal/policy/policy.go:141-175"
  - "internal/web/webauthn.go"
---

# SDR-0009: Agent Workload Identity, Scoped Delegation, and Fail-Closed External PDP Seam

## Context

As BorderSquirrel scales from single-host worktree sessions to multi-agent and cross-host fleets, static bearer tokens and coarse role labels are insufficient against confused-deputy attacks, lateral movement, and token replay. Specifically:

1. **Identity spoofing & replay:** A compromised or misbehaving worker holding a copied token could impersonate a higher-privilege Coordinator, PM, or CTO across host or session boundaries.
2. **Unbounded delegation:** Multi-tier delegation (`human -> CoS -> CTO -> builder`) requires cryptographic attenuation and an auditable actor chain so downstream agents cannot escalate beyond upstream capabilities.
3. **External enterprise policy integration:** Organisations adopting BorderSquirrel may require central policy enforcement (Open Policy Agent or AWS Cedar / Verified Permissions) without sacrificing local `<15ms` zero-dependency evaluation or allowing an external PDP to weaken built-in credential and destructive-command guardrails.

## Decision

Adopt a layered zero-trust workload identity and monotonic policy architecture built exclusively on Go 1.24 stdlib primitives:

1. **SPIFFE / WIMSE Workload Identity & mTLS:** Bind agent workloads to cryptographic SPIFFE IDs (`spiffe://<trust-domain>/...`) carried in `WorktreeGrant.Sub` (`internal/policy/grant.go:49`) and verified over mutual TLS (mTLS) for inter-host and receiver-gate transport, eliminating ambient bearer-token trust.
2. **Standards-Aligned Scoped Delegation (RFC 8693 / 8707 / 9396 / 9449):**
   - `WorktreeGrant` v2 (`internal/policy/grant_v2.go:23-87`) models RFC 8693 nested `act` delegation chains (`ActorClaim`), RFC 8707 `aud` target resource indicators, and RFC 9396 rich authorisation details (`allowed_tools`, `allowed_mcp_tools`, `allowed_binaries`, `network_policy`, `egress_allowlist`, `syscall_profile`).
   - Sender-constrained proof-of-possession (RFC 9449 DPoP) binds delegated credentials to the presenting workload's ephemeral keypair so stolen tokens cannot be replayed from another process or host.
3. **Human-in-the-Loop Face ID / WebAuthn Step-Up & Cascading Revocation:**
   - High-risk operations or external PDP `AUTH_REQUIRED` verdicts (`PolicyDecision.RequireApproval`) require explicit step-up verification backed by the WebAuthn gate (`internal/web/webauthn.go`).
   - Revoking a parent grant or session cascades immediately to all descendant delegated grants so compromised sub-trees are invalidated atomically.
4. **Opt-In, Fail-Closed, Monotonic `BSQ_POLICY_ENDPOINT` PDP Seam:**
   - The built-in pure-Go evaluator remains the fast (`<15ms`), zero-network default. When `BSQ_POLICY_ENDPOINT` is unset or whitespace, zero HTTP calls are made (`internal/policy/pdp.go:99-105`).
   - When configured, `EvaluateExternalPDP` (`internal/policy/pdp.go:99-175`) posts canonical capability metadata (`PDPRequest`, never secrets or grant signatures) with a bounded timeout (`BSQ_POLICY_TIMEOUT_MS`, default `2000ms`), supporting both OPA REST API (`/v1/data/...`) and Cedar/AVP verdict payloads (`ALLOW`, `DENY`, `AUTH_REQUIRED`).
   - **Fail-closed & Monotonic:** Network errors, timeouts, non-200 HTTP statuses, or malformed/unrecognised JSON always fail closed (`DENY`). `EvaluatePolicy` (`internal/policy/policy.go:141-175`) invokes the external PDP only after the built-in evaluator allows, so an external PDP can only tighten (deny or require step-up approval) and can never override built-in credential denylists or destructive-command blocks.

## Consequences

- **Positive:** Prevents confused-deputy privilege escalation across multi-tier agent swarms, blocks stolen-token replay via sender constraints, and provides a clean zero-dependency enterprise PDP seam without regressing local hook latency.
- **Trade-offs:** Enabling `BSQ_POLICY_ENDPOINT` introduces a bounded network round-trip on allowed tool calls and will block agent tool execution if the external PDP is unreachable (intentional fail-closed posture).
- **Verification:** Covered by `internal/policy/pdp_test.go` (zero-call guarantee, OPA/Cedar verdict parsing, fail-closed fault injection, and monotonicity invariants) and `internal/policy/grant_v2_test.go`.
