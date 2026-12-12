# Authoring & Publishing Third-Party Acorns

An **Acorn** is a portable, declarative domain cartridge for BorderSquirrel (`bsq`) that packages role personas, a Critic review rubric, mechanical grant defaults, deterministic verification commands, and progressive-disclosure skills into a single directory.

## Tier 1–4 Acorn Taxonomy

BorderSquirrel organises Acorns into four tiers (`tier` in `acorn.json`):

| Tier | Category | Built-In / Usage |
| :--- | :--- | :--- |
| **Tier 1** | **Software Core** | Shown by default in `bsq acorn list`: `architect` *(alias `software-architect`)*, `devops`, `proof`, `qa-engineer`, `security` *(alias `threat-model`)*, `technical-writer`, `visual-reviewer`, `web-designer` *(aliases `web-agency`, `hostmaster`)*. |
| **Tier 2** | **Business & Product** | Reserved for product and business domain cartridges (via `--org-pack` or user install). |
| **Tier 3** | **Externals & Publishing** | Shown with `bsq acorn list --all` or `--tier 3`: `press` (long-form books & whitepapers) and `studio` (executive decks & visual explainers). |
| **Tier 4** | **Third-Party & Custom** | Default tier for `bsq acorn init <name>` and user-installed cartridges (`bsq acorn install`). |

Deprecated legacy names (`software-architect`, `threat-model`, `web-agency`, `hostmaster`) continue to resolve transparently via `aliases` unless an exact org- or user-tier override exists.

## 4-Layer Cartridge Architecture

```text
my-acorn/
├── acorn.json                 # Required manifest (<= 64 KiB, strict JSON)
├── critic-rubric.md           # Optional Critic review rubric (<= 16 KiB)
├── personas/                  # Optional role personas (<= 16 KiB each)
│   ├── cos.md
│   ├── cto.md
│   ├── builder.md
│   └── critic.md
└── skills/                    # Optional progressive-disclosure skills
    └── <skill-name>/
        └── SKILL.md
```

You can scaffold a new Tier 4 cartridge directly with:

```sh
bsq acorn init my-acorn --mode code --tier 4
```

### `acorn.json` Manifest

`acorn.json` is decoded with `DisallowUnknownFields()`, so unrecognised keys fail closed:

```json
{
  "name": "my-acorn",
  "version": "0.1.0",
  "tier": 4,
  "aliases": ["legacy-my-acorn"],
  "description": "Domain cartridge for my workflow",
  "artifact_mode": "code",
  "models": {
    "cos": "Gemini 4 Neon (Medium)",
    "cto": "gemini-4-neon-high",
    "worker": "gemini-4-neon-medium",
    "critic": "gemini-4-neon-high"
  },
  "routing": {
    "when_to_use": "Domain-specific workflows matching these files or signals",
    "when_not_to_use": "Tasks better served by sibling Acorns",
    "file_globs": ["internal/my-domain/**", "**/*.myext"],
    "signals": ["my-domain", "keyword"]
  },
  "grant_defaults": {
    "read_only_repo": false,
    "allowed_write_globs": ["internal/**", "docs/**"],
    "locked_globs": ["go.mod"]
  },
  "verify": {
    "revert_check": true,
    "layer1_commands": [
      {
        "name": "go-vet",
        "command": "go",
        "args": ["vet", "./..."],
        "severity": "blocking"
      }
    ]
  },
  "runtime": {
    "preview_port": false
  },
  "backfill": {
    "description": "Infer governance drafts with provenance.",
    "artifacts": ["docs/requirements/functional/FR-*.md"],
    "inputs": ["CHANGELOG.md", "git log"],
    "provenance": ["source: backfill", "inferred: true", "status: proposed"],
    "guardrails": ["Never overwrite existing accepted docs."],
    "prompt": "Infer FR docs with provenance."
  }
}
```

Valid `artifact_mode` values are `code` (default), `proof`, and `document`.

### Role Model Defaults (`models`) & Backend Gating

An optional `models` object in `acorn.json` sets per-role default models for `cos`, `cto`, `worker`, and `critic`. Values must be non-empty, trimmed identifiers without shell metacharacters or path traversal.

BorderSquirrel resolves each role's model in strict **4-tier precedence**:

1. **Explicit CLI flag** (`--cos-model`, `--cto-model`, `--worker-model`, `--critic-model`)
2. **Team-roster member override** or repository/project `bsq.env` (`BSQ_COS_MODEL`, `BSQ_CTO_MODEL`, `BSQ_WORKER_MODEL`, `BSQ_CRITIC_MODEL`)
3. **Acorn manifest `models.<role>`** (Tier 3)
4. **Global environment defaults** (`BSQ_*_MODEL`) followed by backend defaults (`DefaultModelsForBackend`)

**Backend gating:** Tier 3 Agy Gemini defaults (such as `gemini-4-neon-high` or `Gemini 4 Neon (Medium)`) are applied only when `--backend` is `agy` (or unset). When running `--backend claude`, Agy Gemini Acorn defaults are skipped so they never override the active backend's Tier 4 defaults, while Tier 1 CLI flags and Tier 2 `bsq.env` / roster overrides continue to apply.

### Declarative Governance Backfill (`backfill`)

An optional `backfill` block configures `bsq acorn backfill --acorn <name>` with `description`, `artifacts`, `inputs`, `provenance`, `guardrails`, and a required non-empty `prompt`. Backfilled drafts must never clobber existing accepted documents and must carry `status: proposed`, `source: backfill`, `inferred: true`, `confidence`, and non-empty `evidence` anchors.

### Self-Describing Routing (`routing`) & Zero-Token Matching

An optional `routing` block lets every Acorn declare when it should—and should not—be summoned:

- `when_to_use` (<= 512 bytes, single line): concise summary of the Acorn's target domain.
- `when_not_to_use` (<= 512 bytes, single line): explicit disambiguation boundary against sibling Acorns.
- `file_globs` (<= 64 relative glob patterns, supporting `**`): repository paths that trigger this Acorn.
- `signals` (<= 64 terms): issue/PR keywords matched with word boundaries.

BorderSquirrel injects a compact Decision Table of installed Tier 1, Tier 2, and Tier 4 Acorns into `SessionStart` hooks for PM, CoS, and CTO sessions, and exposes zero-token deterministic routing via the CLI:

```sh
# Print the compact routing Decision Table (add --all for Tier 3)
bsq acorn list --guide

# Match a Git diff, file list, GitHub issue, or signal terms to Acorns
bsq acorn match --diff main..HEAD
bsq acorn match --files internal/web/app.css,site/index.html --json
bsq acorn match --issue 42 --signals stride,sarif
```

## 3-Tier Resolution & Monotonic Precedence

BorderSquirrel resolves cartridges strictly in this order:

1. **Org pack** (`--org-pack <dir>/acorns/<name>`) — highest precedence
2. **User tier** (`~/.config/bsq/acorns/<name>` or `$XDG_CONFIG_HOME/bsq/acorns/<name>`)
3. **Built-in cartridges** — embedded in the `bsq` binary

Precedence is **monotonic**: a lower tier (user or built-in) can never weaken `--org-pack` constraints or bypass BorderSquirrel's unconditional safety floor.

## Security Boundaries (Fail-Closed)

Every third-party Acorn is verified **before** installation into `~/.config/bsq/acorns/`:

- **Zero arbitrary code execution on install:** `bsq acorn install` clones with `core.hooksPath=/dev/null`, `core.fsmonitor=false`, and `core.autocrlf=false`, strips `.git/` before verification, and never runs repository scripts.
- **Unconditional credential denylist:** `grant_defaults.allowed_write_globs` and `locked_globs` must never target `~/.ssh`, `~/.aws`, `.env*`, `/etc/shadow`, `id_rsa`, or `id_ed25519`.
- **No raw shell execution or traversal:** `verify.layer1_commands` must invoke binaries directly with `args` (never `sh -c`, `bash -c`, `cmd /c`, or `..` path traversal).
- **Filesystem containment & bounds:** Symlinks anywhere inside the cartridge tree are rejected, all text files must be valid UTF-8, and manifest (`64 KiB`), persona (`16 KiB`), rubric (`16 KiB`), and skill (`512 KiB` per skill) size caps are enforced.

## Aligning with Monotonic Standards

Initialise repository-level coding and publishing standards alongside your cartridge:

```sh
bsq acorn standards init
```

Standards compose monotonically with your Acorn's `critic-rubric.md` and `personas/` without duplicating rules.

## Local Testing & Validation

```sh
# Verify structure, schema, bounds, and security invariants
bsq acorn verify ./my-acorn

# Run deterministic Layer-1 cartridge checks (e.g. architect, security, devops,
# qa-engineer, web-designer, visual-reviewer, technical-writer, proof,
# studio-density, studio-overflow)
bsq acorn check technical-writer .
bsq acorn check visual-reviewer . [--url http://127.0.0.1:4173] [--skip-playwright]

# Run the headless Playwright desktop (1440x900) & mobile (390x844) UI/UX gate on a PR
bsq review land <PR#> --visual

# Launch a session with the cartridge active
bsq up --acorn my-acorn
```

## Publishing & Sharing via Git

Host your Acorn directory at the root of a Git repository and tag a release:

```sh
git tag v1.0.0
git push origin v1.0.0
```

Users can then install, inspect, and remove it cleanly:

```sh
# Install pinned to a tag or commit SHA
bsq acorn install https://github.com/<org>/<acorn>@v1.0.0

# List active cartridges across org, user, and built-in tiers (--all for Tiers 1-4)
bsq acorn list --all

# Remove a user-installed cartridge (never touches built-in or org packs)
bsq acorn remove my-acorn
```

## Using the Built-In `acorn-builder` Skill

BorderSquirrel ships an embedded progressive-disclosure skill (`acorn-builder`, category `meta`) that agents automatically detect when `acorn.json` is present in a workspace. It guides scaffolding, security checks, standards alignment, and release tagging without loading unnecessary context.
