# Security Policy

## Reporting a Vulnerability

If you find a security issue in BorderSquirrel (`bsq`), please **do not** open a public GitHub issue.

Instead, report it privately via GitHub's **Security Advisories** ("Report a vulnerability" on the repository's **Security** tab) so we can investigate and ship a fix before details are public.

Include:
- A clear description of the issue and potential impact.
- Steps to reproduce or a minimal proof of concept.
- The `bsq --version` (or `flightdeck --version`) and OS/architecture you tested on.

## Supported Versions

Security fixes are applied to the latest `main` branch and included in the next release.

## Security Design Notes

A few things BorderSquirrel already enforces by default:
- `bsq web` (and the `flightdeck` symlink) binds strictly to `127.0.0.1` (loopback) and relies on `tailscale serve` for tailnet access; `bsq doctor` flags public Tailscale Funnels.
- `bsq grant` uses host-scoped HMAC-signed manifests (`0600` key) to enforce role, task, and file-ownership boundaries in `PreToolUse` hooks.
- Ephemeral port leases (`BSQ_PORT_*` / `FLIGHTDECK_PORT_*`) enforce loopback-only binds unless explicitly overridden.

## Zero-Trust Workload Identity, Delegation, and External PDP Seam

- **Scoped Delegation & Workload Identity:** `WorktreeGrant` v2 capability manifests bind agent workloads to SPIFFE-style `sub` identities, RFC 8693 nested `act` delegation chains, RFC 8707 `aud` resource indicators, and RFC 9396 tool/network/syscall constraints, paired with sender-constrained proofs (DPoP) and cascading revocation for distributed runtimes.
- **Step-Up Authorisation:** High-risk actions and `AUTH_REQUIRED` verdicts gate on WebAuthn / Face ID step-up approval before execution.
- **Opt-In External PDP (`BSQ_POLICY_ENDPOINT`):** The built-in pure-Go evaluator is the zero-dependency, sub-15ms default and makes zero network calls unless `BSQ_POLICY_ENDPOINT` is configured. When enabled, `BSQ_POLICY_ENDPOINT` (bounded by `BSQ_POLICY_TIMEOUT_MS`, default `2000ms`) posts capability metadata only (never secrets) to OPA REST API or Cedar/AVP endpoints, **fails closed** on any transport/timeout/parse error, and is strictly **monotonic** (it can only tighten decisions or require step-up approval, never override built-in credential denylists or hard denies). See [SDR-0009](docs/decisions/sdr/SDR-0009-agent-workload-identity.md).
