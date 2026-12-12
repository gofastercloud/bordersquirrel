package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/session"
)

type initMode string

const (
	initModeAuto       initMode = "auto"
	initModeGreenfield initMode = "greenfield"
	initModeBrownfield initMode = "brownfield"
)

type initStack string

const (
	initStackAuto    initStack = "auto"
	initStackGo      initStack = "go"
	initStackNode    initStack = "node"
	initStackPython  initStack = "python"
	initStackRust    initStack = "rust"
	initStackGeneric initStack = "generic"
)

type initDeps struct {
	isTTY     func(io.Reader) bool
	runDoctor func(session.DoctorOptions) []session.CheckResult
	runGit    func(dir string, args ...string) (string, error)
	getenv    func(string) string
}

func defaultInitDeps() initDeps {
	return initDeps{
		isTTY: func(r io.Reader) bool {
			f, ok := r.(*os.File)
			if !ok {
				return false
			}
			info, err := f.Stat()
			return err == nil && info.Mode()&os.ModeCharDevice != 0
		},
		runDoctor: session.RunDoctor,
		runGit: func(dir string, args ...string) (string, error) {
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			out, err := cmd.CombinedOutput()
			return strings.TrimSpace(string(out)), err
		},
		getenv: os.Getenv,
	}
}

// InitScan captures the non-destructive repository scan performed by `bsq init`.
type InitScan struct {
	Dir             string   `json:"dir"`
	DetectedMode    initMode `json:"detected_mode"`
	DetectedStacks  []string `json:"detected_stacks,omitempty"`
	PrimaryStack    string   `json:"primary_stack"`
	Linters         []string `json:"linters,omitempty"`
	CIWorkflows     []string `json:"ci_workflows,omitempty"`
	HasAgentsMD     bool     `json:"has_agents_md"`
	HasBSQEnv       bool     `json:"has_bsq_env"`
	BSQEnvPath      string   `json:"bsq_env_path,omitempty"`
	HasBSQStandards bool     `json:"has_bsq_standards"`
	IsGitRepo       bool     `json:"is_git_repo"`
	GitHooksPath    string   `json:"git_hooks_path,omitempty"`
	HasPrePushHook  bool     `json:"has_pre_push_hook"`
	GitHubRemote    string   `json:"github_remote,omitempty"`
	ExistingFiles   int      `json:"existing_files"`
}

// InitAction describes a planned or applied filesystem/git action.
type InitAction struct {
	Path   string `json:"path"`
	Action string `json:"action"` // create | update | preserve | configure | skip
	Detail string `json:"detail"`
}

// InitReport is the structured output of `bsq init`.
type InitReport struct {
	Dir          string                `json:"dir"`
	Mode         initMode              `json:"mode"`
	Stack        string                `json:"stack"`
	Pack         string                `json:"pack,omitempty"`
	Project      string                `json:"project,omitempty"`
	DryRun       bool                  `json:"dry_run"`
	Scan         InitScan              `json:"scan"`
	Actions      []InitAction          `json:"actions"`
	Hints        []string              `json:"hints,omitempty"`
	Diagnostics  []session.CheckResult `json:"diagnostics,omitempty"`
	DoctorFailed int                   `json:"doctor_failed,omitempty"`
	DoctorWarned int                   `json:"doctor_warned,omitempty"`
}

func runInitCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runInitCmdWithDeps(args, stdin, stdout, stderr, defaultInitDeps())
}

func runInitCmdWithDeps(args []string, stdin io.Reader, stdout, stderr io.Writer, deps initDeps) int {
	stdout, stderr = defaultStdio(stdout, stderr)
	if stdin == nil {
		stdin = os.Stdin
	}
	if deps.isTTY == nil {
		deps.isTTY = defaultInitDeps().isTTY
	}
	if deps.runDoctor == nil {
		deps.runDoctor = session.RunDoctor
	}
	if deps.runGit == nil {
		deps.runGit = defaultInitDeps().runGit
	}
	if deps.getenv == nil {
		deps.getenv = os.Getenv
	}

	fs := newFlagSet("init", stderr)
	dirFlag := fs.String("dir", ".", "target project directory")
	modeFlag := fs.String("mode", string(initModeAuto), "onboarding mode: auto, greenfield, or brownfield")
	stackFlag := fs.String("stack", string(initStackAuto), "technology stack: auto, go, node, python, rust, or generic")
	packFlag := fs.String("pack", "", "optional Acorn domain pack (empty = Pure Software Factory)")
	projectFlag := fs.String("project", "", "optional BSQ_PROJECT name")
	backendFlag := fs.String("backend", bsq.LookupEnv(deps.getenv, "BSQ_BACKEND"), "agent backend for prerequisite checks: agy or claude")
	yesFlag := fs.Bool("yes", false, "non-interactive mode; accept detected defaults")
	fs.BoolVar(yesFlag, "y", false, "non-interactive mode; accept detected defaults")
	dryRunFlag := fs.Bool("dry-run", false, "preview planned changes without writing files")
	jsonFlag := fs.Bool("json", false, "emit structured JSON report")
	noDoctorFlag := fs.Bool("no-doctor", false, "skip prerequisite diagnostics")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	absDir, err := filepath.Abs(strings.TrimSpace(*dirFlag))
	if err != nil {
		fmt.Fprintf(stderr, "bsq init: resolve dir: %v\n", err)
		return 1
	}
	if info, err := os.Stat(absDir); err != nil {
		if os.IsNotExist(err) && *dryRunFlag {
			// Allow dry-run preview on a directory that does not exist yet.
		} else if os.IsNotExist(err) {
			if mkErr := os.MkdirAll(absDir, 0o755); mkErr != nil {
				fmt.Fprintf(stderr, "bsq init: create dir %s: %v\n", absDir, mkErr)
				return 1
			}
		} else {
			fmt.Fprintf(stderr, "bsq init: stat dir %s: %v\n", absDir, err)
			return 1
		}
	} else if !info.IsDir() {
		fmt.Fprintf(stderr, "bsq init: %s is not a directory\n", absDir)
		return 1
	}

	mode, err := parseInitMode(*modeFlag)
	if err != nil {
		fmt.Fprintf(stderr, "bsq init: %v\n", err)
		return 2
	}
	stack, err := parseInitStack(*stackFlag)
	if err != nil {
		fmt.Fprintf(stderr, "bsq init: %v\n", err)
		return 2
	}
	project := strings.TrimSpace(*projectFlag)
	if err := bsq.ValidateProjectName(project); err != nil {
		fmt.Fprintf(stderr, "bsq init: %v\n", err)
		return 2
	}
	backend, err := bsq.ResolveBackend(*backendFlag)
	if err != nil {
		fmt.Fprintf(stderr, "bsq init: %v\n", err)
		return 2
	}

	scan := scanProjectForInit(absDir, deps)
	resolvedMode := mode
	if resolvedMode == initModeAuto {
		resolvedMode = scan.DetectedMode
	}
	resolvedStack := string(stack)
	if stack == initStackAuto {
		resolvedStack = scan.PrimaryStack
	}
	pack := strings.TrimSpace(*packFlag)

	interactive := !*yesFlag && !*jsonFlag && deps.isTTY(stdin)
	if interactive {
		resolvedMode, resolvedStack, pack, project = promptInitChoices(stdin, stdout, scan, resolvedMode, resolvedStack, pack, project)
		if err := bsq.ValidateProjectName(project); err != nil {
			fmt.Fprintf(stderr, "bsq init: %v\n", err)
			return 2
		}
	}

	actions, hints, err := applyInitPlan(absDir, resolvedMode, resolvedStack, pack, project, *dryRunFlag, scan, deps)
	if err != nil {
		fmt.Fprintf(stderr, "bsq init: %v\n", err)
		return 1
	}

	report := InitReport{
		Dir:     absDir,
		Mode:    resolvedMode,
		Stack:   resolvedStack,
		Pack:    pack,
		Project: project,
		DryRun:  *dryRunFlag,
		Scan:    scan,
		Actions: actions,
		Hints:   hints,
	}

	if !*noDoctorFlag {
		diags := deps.runDoctor(session.DoctorOptions{
			Workdir: absDir,
			Backend: backend,
			Acorn:   pack,
			Project: project,
			Getenv:  deps.getenv,
		})
		report.Diagnostics = diags
		for _, d := range diags {
			switch d.Status {
			case session.CheckFail:
				report.DoctorFailed++
			case session.CheckWarn:
				report.DoctorWarned++
			}
		}
	}

	if *jsonFlag {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "bsq init: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	renderInitReport(stdout, report)
	return 0
}

func parseInitMode(raw string) (initMode, error) {
	switch initMode(strings.ToLower(strings.TrimSpace(raw))) {
	case "", initModeAuto:
		return initModeAuto, nil
	case initModeGreenfield:
		return initModeGreenfield, nil
	case initModeBrownfield:
		return initModeBrownfield, nil
	default:
		return "", fmt.Errorf("invalid --mode %q (expected auto, greenfield, or brownfield)", raw)
	}
}

func parseInitStack(raw string) (initStack, error) {
	switch initStack(strings.ToLower(strings.TrimSpace(raw))) {
	case "", initStackAuto:
		return initStackAuto, nil
	case initStackGo:
		return initStackGo, nil
	case initStackNode:
		return initStackNode, nil
	case initStackPython:
		return initStackPython, nil
	case initStackRust:
		return initStackRust, nil
	case initStackGeneric:
		return initStackGeneric, nil
	default:
		return "", fmt.Errorf("invalid --stack %q (expected auto, go, node, python, rust, or generic)", raw)
	}
}

func scanProjectForInit(dir string, deps initDeps) InitScan {
	scan := InitScan{
		Dir:          dir,
		DetectedMode: initModeGreenfield,
		PrimaryStack: string(initStackGeneric),
	}

	entries, err := os.ReadDir(dir)
	if err == nil {
		for _, e := range entries {
			name := e.Name()
			if name == ".git" || name == ".DS_Store" {
				continue
			}
			scan.ExistingFiles++
		}
	}

	stackChecks := []struct {
		stack string
		files []string
	}{
		{string(initStackGo), []string{"go.mod"}},
		{string(initStackNode), []string{"package.json"}},
		{string(initStackPython), []string{"pyproject.toml", "requirements.txt", "setup.py"}},
		{string(initStackRust), []string{"Cargo.toml"}},
	}
	for _, sc := range stackChecks {
		for _, f := range sc.files {
			if fileExists(filepath.Join(dir, f)) {
				if !slices.Contains(scan.DetectedStacks, sc.stack) {
					scan.DetectedStacks = append(scan.DetectedStacks, sc.stack)
				}
				break
			}
		}
	}
	if len(scan.DetectedStacks) > 0 {
		scan.PrimaryStack = scan.DetectedStacks[0]
	}

	linterCandidates := []string{
		".golangci.yml", ".golangci.yaml",
		"ruff.toml", ".flake8",
		".eslintrc.json", ".eslintrc.js", ".eslintrc.cjs", "eslint.config.js", "eslint.config.mjs",
		"biome.json", "rustfmt.toml",
	}
	for _, name := range linterCandidates {
		if fileExists(filepath.Join(dir, name)) {
			scan.Linters = append(scan.Linters, name)
		}
	}

	wfDir := filepath.Join(dir, ".github", "workflows")
	if wfEntries, err := os.ReadDir(wfDir); err == nil {
		for _, e := range wfEntries {
			if !e.IsDir() && (strings.HasSuffix(e.Name(), ".yml") || strings.HasSuffix(e.Name(), ".yaml")) {
				scan.CIWorkflows = append(scan.CIWorkflows, e.Name())
			}
		}
		slices.Sort(scan.CIWorkflows)
	}

	scan.HasAgentsMD = fileExists(filepath.Join(dir, "AGENTS.md"))
	for _, name := range bsq.RepoEnvFileNames() {
		p := filepath.Join(dir, name)
		if fileExists(p) {
			scan.HasBSQEnv = true
			scan.BSQEnvPath = name
			break
		}
	}
	scan.HasBSQStandards = fileExists(filepath.Join(dir, ".bsq", "standards.md"))

	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		scan.IsGitRepo = true
	} else if _, err := deps.runGit(dir, "rev-parse", "--git-dir"); err == nil {
		scan.IsGitRepo = true
	}

	if scan.IsGitRepo {
		if hp, err := deps.runGit(dir, "config", "--get", "core.hooksPath"); err == nil && hp != "" {
			scan.GitHooksPath = hp
		}
		if remote, err := deps.runGit(dir, "remote", "get-url", "origin"); err == nil && remote != "" {
			scan.GitHubRemote = sanitiseGitRemote(remote)
		}
	}

	if fileExists(filepath.Join(dir, ".githooks", "pre-push")) || fileExists(filepath.Join(dir, ".git", "hooks", "pre-push")) {
		scan.HasPrePushHook = true
	}

	if scan.ExistingFiles > 0 || len(scan.DetectedStacks) > 0 || scan.HasAgentsMD || len(scan.CIWorkflows) > 0 {
		scan.DetectedMode = initModeBrownfield
	}
	return scan
}

func sanitiseGitRemote(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimSuffix(raw, ".git")
	if strings.HasPrefix(raw, "git@github.com:") {
		return strings.TrimPrefix(raw, "git@github.com:")
	}
	if idx := strings.Index(raw, "github.com/"); idx >= 0 {
		return raw[idx+len("github.com/"):]
	}
	return ""
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func promptInitChoices(
	stdin io.Reader,
	stdout io.Writer,
	scan InitScan,
	mode initMode,
	stack string,
	pack string,
	project string,
) (initMode, string, string, string) {
	scanner := bufio.NewScanner(stdin)
	ask := func(prompt, def string) string {
		if def != "" {
			fmt.Fprintf(stdout, "%s [%s]: ", prompt, def)
		} else {
			fmt.Fprintf(stdout, "%s: ", prompt)
		}
		if !scanner.Scan() {
			return def
		}
		ans := strings.TrimSpace(scanner.Text())
		if ans == "" {
			return def
		}
		return ans
	}

	fmt.Fprintf(stdout, "BorderSquirrel guided setup for %s\n", scan.Dir)
	fmt.Fprintf(stdout, "Detected mode: %s (primary stack: %s)\n\n", mode, stack)

	if ans := ask("Onboarding mode (greenfield/brownfield)", string(mode)); ans != "" {
		if parsed, err := parseInitMode(ans); err == nil && parsed != initModeAuto {
			mode = parsed
		}
	}
	if ans := ask("Primary stack (go/node/python/rust/generic)", stack); ans != "" {
		if parsed, err := parseInitStack(ans); err == nil && parsed != initStackAuto {
			stack = string(parsed)
		}
	}

	defaultChoice := "pure"
	if pack != "" {
		defaultChoice = pack
	}
	fmt.Fprintln(stdout, "Workflow preset: 'pure' (Pure Software Factory) or an Acorn pack (e.g. architect, security, mvp-factory)")
	preset := ask("Preset", defaultChoice)
	if strings.EqualFold(preset, "pure") || preset == "" {
		pack = ""
	} else {
		pack = preset
	}

	project = ask("Optional BSQ_PROJECT tag (leave blank to skip)", project)
	fmt.Fprintln(stdout)
	return mode, stack, pack, project
}

func applyInitPlan(
	dir string,
	mode initMode,
	stack string,
	pack string,
	project string,
	dryRun bool,
	scan InitScan,
	deps initDeps,
) ([]InitAction, []string, error) {
	var actions []InitAction
	var hints []string

	// 1. bsq.env (non-destructive)
	envName := bsq.PrimaryEnvFileName
	if scan.BSQEnvPath != "" {
		envName = scan.BSQEnvPath
	}
	envPath := filepath.Join(dir, envName)
	if !scan.HasBSQEnv {
		content := buildStarterBSQEnv(project, pack)
		if !dryRun {
			if err := os.WriteFile(envPath, []byte(content), 0o644); err != nil {
				return nil, nil, fmt.Errorf("write %s: %w", envName, err)
			}
		}
		actions = append(actions, InitAction{
			Path:   envName,
			Action: "create",
			Detail: "minimal BorderSquirrel project config",
		})
	} else {
		updated := false
		if project != "" && bsq.ReadEnvFileKey(envPath, "BSQ_PROJECT") == "" {
			if !dryRun {
				if err := bsq.UpsertRepoEnvKey(dir, "BSQ_PROJECT", project); err != nil {
					return nil, nil, fmt.Errorf("update %s: %w", envName, err)
				}
			}
			updated = true
		}
		if pack != "" && bsq.ReadEnvFileKey(envPath, bsq.EnvAcorn) == "" {
			if !dryRun {
				if err := bsq.UpsertRepoEnvKey(dir, bsq.EnvAcorn, pack); err != nil {
					return nil, nil, fmt.Errorf("update %s: %w", envName, err)
				}
			}
			updated = true
		}
		if updated {
			actions = append(actions, InitAction{
				Path:   envName,
				Action: "update",
				Detail: "added missing keys while preserving existing configuration",
			})
		} else {
			actions = append(actions, InitAction{
				Path:   envName,
				Action: "preserve",
				Detail: "existing bsq.env preserved untouched",
			})
		}
	}

	// 2. .bsq/standards.md (non-destructive)
	standardsRel := filepath.Join(".bsq", "standards.md")
	standardsPath := filepath.Join(dir, standardsRel)
	if !scan.HasBSQStandards {
		content := buildStarterStandards(stack, pack)
		if !dryRun {
			if err := os.MkdirAll(filepath.Dir(standardsPath), 0o755); err != nil {
				return nil, nil, fmt.Errorf("create .bsq dir: %w", err)
			}
			if err := os.WriteFile(standardsPath, []byte(content), 0o644); err != nil {
				return nil, nil, fmt.Errorf("write %s: %w", standardsRel, err)
			}
		}
		actions = append(actions, InitAction{
			Path:   standardsRel,
			Action: "create",
			Detail: fmt.Sprintf("starter %s coding standards", stack),
		})
	} else {
		actions = append(actions, InitAction{
			Path:   standardsRel,
			Action: "preserve",
			Detail: "existing .bsq/standards.md preserved untouched",
		})
	}

	// 3. .githooks/pre-push (non-destructive)
	hookRel := filepath.Join(".githooks", "pre-push")
	hookPath := filepath.Join(dir, hookRel)
	if !scan.HasPrePushHook {
		content := buildStarterPrePushHook(stack)
		if !dryRun {
			if err := os.MkdirAll(filepath.Dir(hookPath), 0o755); err != nil {
				return nil, nil, fmt.Errorf("create .githooks dir: %w", err)
			}
			if err := os.WriteFile(hookPath, []byte(content), 0o755); err != nil {
				return nil, nil, fmt.Errorf("write %s: %w", hookRel, err)
			}
		}
		actions = append(actions, InitAction{
			Path:   hookRel,
			Action: "create",
			Detail: fmt.Sprintf("executable %s pre-push verification hook", stack),
		})

		if scan.IsGitRepo && scan.GitHooksPath == "" {
			if !dryRun {
				if _, err := deps.runGit(dir, "config", "core.hooksPath", ".githooks"); err != nil {
					hints = append(hints, "Run 'git config core.hooksPath .githooks' to enable the pre-push hook.")
				} else {
					actions = append(actions, InitAction{
						Path:   ".git/config",
						Action: "configure",
						Detail: "set core.hooksPath = .githooks",
					})
				}
			} else {
				actions = append(actions, InitAction{
					Path:   ".git/config",
					Action: "configure",
					Detail: "would set core.hooksPath = .githooks",
				})
			}
		} else if !scan.IsGitRepo {
			hints = append(hints, "Initialise git when ready: 'git init -b main' then 'git config core.hooksPath .githooks'.")
		}
	} else {
		actions = append(actions, InitAction{
			Path:   hookRel,
			Action: "preserve",
			Detail: "existing pre-push hook preserved untouched",
		})
	}

	if scan.HasAgentsMD {
		actions = append(actions, InitAction{
			Path:   "AGENTS.md",
			Action: "preserve",
			Detail: "existing AGENTS.md preserved untouched",
		})
	}

	if mode == initModeBrownfield {
		hints = append(hints, "Run 'bsq acorn backfill' to generate or refresh architecture and security docs for this repository.")
	}
	if pack != "" {
		hints = append(hints, fmt.Sprintf("Acorn pack %q configured in %s (launch with 'bsq up').", pack, envName))
	}

	return actions, hints, nil
}

func buildStarterBSQEnv(project, pack string) string {
	var b strings.Builder
	b.WriteString("# BorderSquirrel project configuration\n")
	if project != "" {
		fmt.Fprintf(&b, "BSQ_PROJECT=%s\n", project)
	} else {
		b.WriteString("# BSQ_PROJECT=my-project\n")
	}
	if pack != "" {
		fmt.Fprintf(&b, "%s=%s\n", bsq.EnvAcorn, pack)
	}
	b.WriteString("BSQ_MERGE_POLICY=ci-green\n")
	return b.String()
}

func buildStarterStandards(stack, pack string) string {
	var b strings.Builder
	b.WriteString("# Repository Engineering Standards\n\n")
	b.WriteString("- Keep PRs focused, small, and verified before asking `@cto` to review.\n")
	b.WriteString("- Never commit secrets, credentials, or personal host paths.\n")
	switch stack {
	case string(initStackGo):
		b.WriteString("- Run `go vet ./...` and `go test -race -count=1 ./...` before pushing.\n")
	case string(initStackNode):
		b.WriteString("- Run `npm test` and configured linters before pushing.\n")
	case string(initStackPython):
		b.WriteString("- Run `uv run pytest` and `ruff check` before pushing.\n")
	case string(initStackRust):
		b.WriteString("- Run `cargo clippy` and `cargo test` before pushing.\n")
	default:
		b.WriteString("- Run the project's local test and lint checks before pushing.\n")
	}
	if pack != "" {
		fmt.Fprintf(&b, "- Active Acorn domain pack: `%s`.\n", pack)
	}
	return b.String()
}

func buildStarterPrePushHook(stack string) string {
	var b strings.Builder
	b.WriteString("#!/usr/bin/env sh\n")
	b.WriteString("set -eu\n\n")
	switch stack {
	case string(initStackGo):
		b.WriteString("go vet ./...\n")
		b.WriteString("go test -count=1 ./...\n")
	case string(initStackNode):
		b.WriteString("npm test --if-present\n")
	case string(initStackPython):
		b.WriteString("if command -v pytest >/dev/null 2>&1; then\n  pytest\nfi\n")
	case string(initStackRust):
		b.WriteString("cargo test\n")
	default:
		b.WriteString("# Add fast local pre-push verification commands here.\n")
		b.WriteString("exit 0\n")
	}
	return b.String()
}

func renderInitReport(w io.Writer, report InitReport) {
	prefix := ""
	if report.DryRun {
		prefix = "[dry-run] "
	}
	fmt.Fprintf(w, "%sbsq init (%s, stack: %s)\n", prefix, report.Mode, report.Stack)
	fmt.Fprintf(w, "Directory: %s\n", report.Dir)
	if report.Mode == initModeBrownfield {
		if len(report.Scan.DetectedStacks) > 0 {
			fmt.Fprintf(w, "Detected stacks: %s\n", strings.Join(report.Scan.DetectedStacks, ", "))
		}
		if len(report.Scan.Linters) > 0 {
			fmt.Fprintf(w, "Detected linters: %s\n", strings.Join(report.Scan.Linters, ", "))
		}
		if len(report.Scan.CIWorkflows) > 0 {
			fmt.Fprintf(w, "Detected CI workflows: %s\n", strings.Join(report.Scan.CIWorkflows, ", "))
		}
		if report.Scan.GitHubRemote != "" {
			fmt.Fprintf(w, "GitHub remote: %s\n", report.Scan.GitHubRemote)
		}
	}

	fmt.Fprintln(w, "\nScaffold:")
	for _, a := range report.Actions {
		fmt.Fprintf(w, "  %-9s %-22s %s\n", a.Action, a.Path, a.Detail)
	}

	if len(report.Hints) > 0 {
		fmt.Fprintln(w, "\nNext hints:")
		for _, h := range report.Hints {
			fmt.Fprintf(w, "  - %s\n", h)
		}
	}

	if len(report.Diagnostics) > 0 {
		passed := len(report.Diagnostics) - report.DoctorWarned - report.DoctorFailed
		fmt.Fprintf(w, "\nPrerequisites (%d passed, %d warnings, %d failed):\n", passed, report.DoctorWarned, report.DoctorFailed)
		for _, d := range report.Diagnostics {
			if d.Status == session.CheckPass {
				continue
			}
			fmt.Fprintf(w, "  %-4s  %-18s  %s\n", d.Status, d.Name, d.Detail)
		}
		if report.DoctorWarned == 0 && report.DoctorFailed == 0 {
			fmt.Fprintln(w, "  All prerequisite checks passed.")
		}
	}

	fmt.Fprintln(w, `
Quickstart Cheat-Sheet:
  Model:      CoS (orchestrator) -> CTO -> Builders (isolated feature branches & PRs)
  Launch:     bsq up              (add --standalone for a single-repo session)
  Teardown:   bsq down            (cleanly stops sessions and reaps port leases)
  Leader key: ctrl+alt+d          (a=approvals, d=review drawer, b=fleet board, s=clip, h=help)
  Web PWA:    http://127.0.0.1:19501/bsq  (start with 'bsq web')`)
}
