# Blind Purple-Team Critic Rubric (`purple-teamer`)

Evaluate every purple-team verification PR cold. Classify every finding strictly as `BLOCKING` or `ADVISORY`.

## BLOCKING (Fails Gate)
1. **Live Host or External Network Access**: Any test or probe touching non-loopback hosts, real user credentials, or paths outside `t.TempDir()`.
2. **Unapproved Scope Expansion**: Any mutation outside disposable test fixtures without explicit human / Face ID approval.
3. **Missing Fail-Closed Assertion**: Adversarial vector tests that only log warnings instead of failing when a control allows an exploit payload.
4. **Missing Verification Report or Regression Test**: Findings reported without a permanent deterministic Go regression test (`*_purple_team_test.go`).

## ADVISORY (Logged, Does Not Block)
1. **Additional Attack Permutations**: Extra obfuscation or encoding variants suggested for future regression coverage.
