# BorderSquirrel Acorns Catalogue

BorderSquirrel Acorns are declarative domain cartridges (`acorn.json`, role personas, a blind Critic rubric, and bundled skills) that specialise the `CoS → CTO → Builders` swarm without hardcoding domain logic into the core Go runtime.

## Tier Taxonomy

| Tier | Constant | Purpose |
| :--- | :--- | :--- |
| **Tier 1** | `TierCore` (`1`) | Core software engineering & verification built-ins |
| **Tier 2** | `TierBusiness` (`2`) | Opt-in specialist QA, security, and product Acorns |
| **Tier 3** | `TierExternal` (`3`) | External publishing & creative production Acorns |
| **Tier 4** | `TierCustom` (`4`) | User-installed or org-pack custom Acorns |

---

## Tier 1 — Software Core

- **`architect`**: Software architecture, C4 diagrams, SABSA trust boundaries, TOGAF viewpoints/NFRs, and MADR decision records.
- **`devops`**: Infrastructure-as-Code, CI/CD hygiene, container/Kubernetes manifests, and operational runbooks.
- **`proof`**: Formal specification and machine-checked proof verification (forbids `sorry` / `admit` placeholders).
- **`qa-engineer`**: Developer-facing test automation, E2E test suites, regression hygiene, and flake triage (enforces tracked test skips).
- **`security`**: Threat modelling (STRIDE / OWASP ASI01–ASI10), Mermaid DFDs, and secure-by-design architecture reviews.
- **`technical-writer`**: Documentation hygiene, heading/fence/link integrity, and technical guides.
- **`visual-reviewer`**: PR-level UI/UX static & contrast gate (viewport meta, `<img>` alt text, WCAG 2.2 AA contrast, focus indicators, and single-viewport Playwright smoke checks).
- **`web-designer`**: Static & marketing web design, HTML/CSS/content post frontmatter, and responsive layout hygiene.

---

## Tier 2 — Opt-In Specialist Acorns

### `visual-qa`
- **Focus:** Exploratory & cross-viewport Visual QA across multi-step user journeys.
- **Scope:** Desktop (`1440x900`), tablet (`768x1024`), and mobile (`390x844`) viewports; light and dark themes; `150%`/`200%` zoom and font scaling; visual-diff baselines; WCAG 2.2 keyboard-only traversal; Cumulative Layout Shift (CLS); and empty, loading, error, and overflow states.
- **Runtime & Models:** Neon defaults (`gemini-4-neon-high` / `gemini-4-neon-medium`), `preview_port: true`, Playwright headless browser harness.
- **Outputs:** Annotated screenshot packs and crisp repro tickets (`artifact_mode: proof`, `read_only_repo: true`).
- **Boundary vs `visual-reviewer` & `qa-engineer`:**
  - `visual-reviewer` is the fast **PR-level static & contrast gate** on HTML/CSS diffs.
  - `qa-engineer` owns **functional unit/integration/E2E test code** and test hygiene.
  - `visual-qa` performs **exploratory, multi-step visual & accessibility journeys** across viewports, themes, zoom levels, and edge states.

### `cli-api-qa`
- **Focus:** Black-box CLI and HTTP/JSON/GraphQL/gRPC API contract, boundary, and resilience QA.
- **Scope:** CLI flags, `--help` accuracy, exit codes, `--json` schema stability, `stdout`/`stderr` separation, and env-var precedence; OpenAPI conformance, 401/403 auth & cross-tenant isolation, rate-limit/retry/idempotency semantics, and boundary/fuzz inputs.
- **Runtime & Models:** Neon defaults, `preview_port: true`, loopback-only (`127.0.0.1` / `localhost`) network allowlist.
- **Outputs:** Minimal one-line repro commands and permanent deterministic regression tests (`artifact_mode: code`).
- **Boundary vs `qa-engineer`:**
  - `qa-engineer` maintains general repo test suites and CI test hygiene.
  - `cli-api-qa` acts as an **adversarial black-box contract consumer** probing CLI ergonomics, schema drift, auth/tenant boundaries, and API resilience over loopback.

### `purple-teamer`
- **Focus:** Sandboxed adversarial red/blue security and control verification.
- **Scope:** Shell/PreToolUse bypasses, indirect prompt injection, `bsq acorn install` / `org_pack` symlink TOCTOU races, host hook/settings planting (`.gemini/**`, `.claude/**`, `.bsq/worktree-grant.json`), `.git/config`/hook escapes, and network/DNS exfiltration probes.
- **Runtime & Models:** Neon defaults, `read_only_repo: true`, loopback-only / `none` network policy, disposable `t.TempDir()` fixtures only, and **mandatory human / Face ID approval** for any scope expansion.
- **Outputs:** Permanent `*_purple_team_test.go` Go regression tests and a signed purple-team verification report (`artifact_mode: proof`).
- **Boundary vs `security`:**
  - `security` owns **design-time threat modelling** and architecture/DFD reviews.
  - `purple-teamer` executes **live sandboxed red/blue exploit probes** against controls and locks them in as permanent Go regression tests.

---

## Tier 3 — Externals & Publishing

- **`press`**: Publishing, editorial, and release communications workflows.
- **`studio`**: Creative media, demo video, and visual asset production workflows.
