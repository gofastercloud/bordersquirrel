---
name: cli-api-contract-qa
description: Black-box CLI and HTTP/JSON/GraphQL/gRPC contract, boundary, auth, idempotency, and resilience QA on loopback fixtures.
---

# CLI & API Contract QA

1. **Loopback-Only Boundary**: Run all HTTP/gRPC/GraphQL servers on `127.0.0.1` (`httptest.Server` or `BSQ_PORT_*`). Never probe external hosts.
2. **CLI Surface Matrix**: Verify `--help`, exit codes (`0` vs non-zero), `--json` machine-readable output, `stdout`/`stderr` separation, and `flag > env > config > default` precedence.
3. **API Contract & Auth Matrix**: Verify OpenAPI/schema conformance, 401/403/tenant isolation, rate-limit/retry/idempotency semantics, and boundary/fuzz inputs.
4. **Deliverables**: Minimal one-line repro commands and permanent deterministic regression tests.
