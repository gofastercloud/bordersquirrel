---
name: purple-team-verification
description: Sandboxed adversarial red/blue security control verification using disposable t.TempDir() fixtures, loopback-only network, and permanent Go regression tests.
---

# Purple-Team Verification

1. **Strict Sandbox & Fixture Isolation**: Run exclusively in disposable `t.TempDir()` fixtures with `network_policy` `none` or `loopback`. Never touch live hosts or real credentials.
2. **Human / Face ID Approval Gate**: Escalate before any scope expansion beyond read-only repo + temp fixtures.
3. **Mandatory Vectors**: Verify shell/PreToolUse bypasses, indirect prompt injection, `acorn install` / `org_pack` symlink TOCTOU, host hook/settings planting, `.git/config`/hook escapes, and network/DNS exfiltration.
4. **Deliverables**: Permanent `*_purple_team_test.go` regression tests and a signed purple-team verification report under `security/purple-team/`.
