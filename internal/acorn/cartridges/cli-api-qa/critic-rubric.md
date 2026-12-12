# Blind CLI & API QA Critic Rubric (`cli-api-qa`)

Evaluate every CLI/API contract QA PR cold. Classify every finding strictly as `BLOCKING` or `ADVISORY`.

## BLOCKING (Fails PR)
1. **Broken CLI Contract**: Non-zero exit code on valid input, zero exit code on invalid input, JSON parse failure on `--json` output, or diagnostic noise leaking into `stdout`.
2. **Auth & Tenant Isolation Bypass**: Missing 401/403 enforcement on unauthenticated or cross-tenant requests, or missing tests for auth boundaries.
3. **External Network Dependency**: Any test or repro hitting non-loopback hosts instead of `127.0.0.1` / `httptest.Server` / `BSQ_PORT_*`.
4. **Flaky or Untracked Skips**: Time-dependent assertions without deterministic synchronization, or `t.Skip` without a tracking issue (`#N`).

## ADVISORY (Logged, Does Not Block Merge)
1. **Additional Fuzz Edge Cases**: Extra boundary inputs (deeply nested JSON, max-int/min-int) recommended for follow-up coverage.
2. **Help Text Polish**: Minor wording or formatting improvements in CLI `--help` output.
