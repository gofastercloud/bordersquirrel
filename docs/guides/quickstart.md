# BorderSquirrel Quickstart (3 Minutes)

Get a working BorderSquirrel (`bsq`) workspace running in under three minutes—whether you are starting a brand-new project or onboarding an existing repository.

## Prerequisites

Run `bsq doctor` first to verify your local environment (`rex`, `agy` or `claude`, `gh` / `bsq gh setup`, OS sandbox, and git hooks). Every warning or failure prints an exact copy-pasteable fix command.

```sh
bsq install
bsq doctor
```

---

## Path A: New Project (3 Minutes)

1. **Initialise the project directory:**

   ```sh
   mkdir my-project
   cd my-project
   git init -b main
   bsq init
   ```

   `bsq init` detects an empty directory (greenfield mode), asks for your stack (`go`, `node`, `python`, `rust`, or `generic`) and preset (Pure Software Factory or an optional Acorn domain pack), and scaffolds:
   - `bsq.env` — minimal project configuration
   - `.bsq/standards.md` — starter engineering standards
   - `.githooks/pre-push` — executable fast local verification hook (with `core.hooksPath` wired automatically)

   For non-interactive / scripted setup:

   ```sh
   bsq init --yes --stack go --project my-project
   ```

2. **Launch the workspace:**

   ```sh
   bsq up
   ```

   - Use `bsq up --standalone` for a single-repo `BS-<repo>` Chief of Staff session.
   - Use `bsq down` to shut down cleanly and reap ephemeral port leases.

---

## Path B: Existing Repository (3 Minutes)

1. **Scan and additively configure your repository:**

   ```sh
   cd your-existing-repo
   bsq init
   ```

   `bsq init` runs a non-destructive scan (languages/stacks, linters, `.github/workflows`, `AGENTS.md`, git hooks, and GitHub remote) and scaffolds only missing BorderSquirrel files (`bsq.env`, `.bsq/standards.md`, `.githooks/pre-push`). Existing `AGENTS.md`, `bsq.env`, and hooks are **never** overwritten.

   Preview changes first with `--dry-run` (or `--json` for automation):

   ```sh
   bsq init --dry-run
   ```

2. **(Optional) Backfill architecture & security docs:**

   ```sh
   bsq acorn backfill
   ```

3. **Launch the workspace:**

   ```sh
   bsq up
   ```

---

## First-Session Cheat-Sheet

- **Mental model:** `CoS (orchestrator) -> CTO -> Builders` (you talk to CoS; CoS briefs CTO; Builders open focused PRs on feature branches).
- **Rex leader key (`ctrl+alt+d`):**
  - `a` — open pending approvals/escalations
  - `d` — toggle floating review drawer
  - `b` — inspect PM <-> CoS Fleet Board
  - `s` — open unwrapped command snippet drawer (`bsq clip`)
  - `h` — show all shortcuts
- **Web PWA console:** Run `bsq web` and open `http://127.0.0.1:19501/bsq`.
- **Clean shutdown:** `bsq down`.
