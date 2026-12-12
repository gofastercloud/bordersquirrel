// Command cli implements the `bsq` (compatibility symlink: `flightdeck`)
// BorderSquirrel Rex + Chief of Staff workspace binary (Google Antigravity `agy`
// default or Claude Code Agent Teams via `--backend claude`).
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gofastercloud/bordersquirrel/internal/boards"
	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/dash"
	"github.com/gofastercloud/bordersquirrel/internal/fleet"
	"github.com/gofastercloud/bordersquirrel/internal/gate"
	"github.com/gofastercloud/bordersquirrel/internal/gh"
	"github.com/gofastercloud/bordersquirrel/internal/hook"
	"github.com/gofastercloud/bordersquirrel/internal/report"
	"github.com/gofastercloud/bordersquirrel/internal/rexosc"
	"github.com/gofastercloud/bordersquirrel/internal/session"
)

func formatVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		v = "dev"
	}
	return "bsq " + v
}

func usage() {
	printUsage(os.Stderr, false)
}

func printUsage(w io.Writer, includeAll bool) {
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintln(w, `Usage: bsq <command> [flags] (compatibility symlink: flightdeck)

BorderSquirrel — Rex + Chief of Staff workspace CLI

Workspace:
  up       Launch 4-pane BS-<repo> or BS-PM-<project> Rex workspace
  down     Cleanly shut down a running project or session
  ls       List active BorderSquirrel Rex sessions
  reset    Replace a single BorderSquirrel pane in-place
  clip     Save, copy, or open an unwrapped command snippet drawer

Fleet & Web:
  fleet    Cross-host fleet status, dashboard, messaging, rollout, promote, and watch
  web      Run or manage the loopback Tailscale web console and daemon

Quality, Review & Reporting:
  review   Floating review drawer, PR landing, merge queue, linting, and spec contracts
  report   Executive summary, delivery/quality stats, and telemetry retro
  acorn    Manage and verify Acorn domain cartridges, standards, and backfill

Setup & Maintenance:
  install  Register BorderSquirrel hooks, CoS rules, and Rex skill
  upgrade  Upgrade bsq (and flightdeck symlink) to the latest GitHub release
  doctor   Verify local or remote BorderSquirrel environment and hooks
  version  Print the bsq version (also --version, -v)

Run 'bsq help --all' to list hidden pane, hook, and 'bsq internal' plumbing commands.`)

	if includeAll {
		fmt.Fprintln(w, `
Hidden Pane & Hook Plumbing:
  dash            Live agent & /swarm dashboard (and optional Blinkt! driver)
  prs             Clickable OSC 8 GitHub Pull Request dashboard
  issues          Priority-sorted OSC 8 GitHub Issues dashboard
  tests           Auto-updating project test dashboard
  hook            Handle PreInvocation/UserPromptSubmit ("working") and Stop ("stop") hooks
  git-credential  Git credential helper backed by GitHub App auth
  gh              Run GitHub CLI with GitHub App token injection
  lsp             Navigate code via LSP (def, refs, hover, syms, status)
  release         Validate and cut SemVer releases (next, check, cut)

Internal Plumbing (bsq internal <cmd>):
  critic   Record or inspect Critic review verdicts
  eval     Run deterministic 5-task golden benchmark harness
  gc       Reap expired-lease, merged worktrees and local branches safely
  grant    Manage HMAC-signed worktree grants for PreToolUse enforcement
  ledger   Inspect, tail, compact, or replay the crash-durable run ledger
  repomap  Generate deterministic AST/symbol repository map`)
	}
}

func termSizeFromEnv() (width, height int) {
	width = 80
	if v := os.Getenv("COLUMNS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 20 {
			width = n
		}
	}
	if v := os.Getenv("LINES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 20 {
			height = n
		}
	}
	return width, height
}

type cliContext struct {
	version string
	stdin   io.Reader
	stdout  io.Writer
	stderr  io.Writer
}

type cliEntry struct {
	run                func(ctx cliContext, args []string) int
	deprecatedFor      string
	ttyOnlyDeprecation bool
}

func topLevelCommands() map[string]cliEntry {
	return map[string]cliEntry{
		// 14 visible commands
		"up":    {run: func(ctx cliContext, args []string) int { return runUpCmd(args, ctx.version, ctx.stderr) }},
		"down":  {run: func(ctx cliContext, args []string) int { return runDownCmd(args, ctx.stdout, ctx.stderr) }},
		"ls":    {run: func(ctx cliContext, args []string) int { return runLsCmd(args, ctx.stderr) }},
		"reset": {run: func(ctx cliContext, args []string) int { return runResetCmd(args, ctx.stderr) }},
		"clip":  {run: func(ctx cliContext, args []string) int { return runClipCmd(args, ctx.stdout, ctx.stderr) }},
		"fleet": {run: func(ctx cliContext, args []string) int {
			return runFleetCmdWithDeps(args, ctx.stdin, ctx.stdout, ctx.stderr, fleetCmdDeps{})
		}},
		"web":     {run: func(ctx cliContext, args []string) int { return runWebCmd(args, ctx.stdout, ctx.stderr) }},
		"review":  {run: func(ctx cliContext, args []string) int { return runReviewCmd(args, ctx.stdout, ctx.stderr) }},
		"report":  {run: func(ctx cliContext, args []string) int { return runReportCmd(args, ctx.stdout, ctx.stderr) }},
		"acorn":   {run: func(ctx cliContext, args []string) int { return runAcornCmd(args, ctx.stdout, ctx.stderr) }},
		"install": {run: func(ctx cliContext, args []string) int { return runInstallCmd(args, ctx.stderr) }},
		"init":    {run: func(ctx cliContext, args []string) int { return runInitCmd(args, ctx.stdin, ctx.stdout, ctx.stderr) }},
		"upgrade": {run: func(ctx cliContext, args []string) int { return runUpgradeCmd(args, ctx.version, ctx.stderr) }},
		"doctor":  {run: func(ctx cliContext, args []string) int { return runDoctorCmd(args, ctx.stdout, ctx.stderr, nil) }},
		"version": {run: func(ctx cliContext, args []string) int {
			fmt.Fprintln(ctx.stdout, formatVersion(ctx.version))
			return 0
		}},
		"--version": {run: func(ctx cliContext, args []string) int {
			fmt.Fprintln(ctx.stdout, formatVersion(ctx.version))
			return 0
		}},
		"-v": {run: func(ctx cliContext, args []string) int {
			fmt.Fprintln(ctx.stdout, formatVersion(ctx.version))
			return 0
		}},

		// 9 permanent silent hidden top-level commands
		"dash":   {run: func(ctx cliContext, args []string) int { return runDashCmd(args, ctx.stderr) }},
		"prs":    {run: func(ctx cliContext, args []string) int { return runPRsCmd(args, ctx.stderr) }},
		"issues": {run: func(ctx cliContext, args []string) int { return runIssuesCmd(args, ctx.stderr) }},
		"tests":  {run: func(ctx cliContext, args []string) int { return runTestsCmd(args, ctx.stderr) }},
		"hook":   {run: func(ctx cliContext, args []string) int { return runHookCmd(args, ctx.stdin, ctx.stdout) }},
		"git-credential": {run: func(ctx cliContext, args []string) int {
			return runGitCredentialSubcommand(args, ctx.stdin, ctx.stdout, ctx.stderr)
		}},
		"gh": {run: func(ctx cliContext, args []string) int {
			return runGHSubcommand(args, ctx.stdin, ctx.stdout, ctx.stderr)
		}},
		"lsp":     {run: func(ctx cliContext, args []string) int { return runLSPCmd(args, ctx.stdout, ctx.stderr, nil) }},
		"release": {run: func(ctx cliContext, args []string) int { return runReleaseCmd(args, ctx.stdout, ctx.stderr) }},

		// internal command + 5 silent v1.4 compatibility aliases
		"internal": {run: func(ctx cliContext, args []string) int {
			return runInternalCmd(args, ctx.version, ctx.stdout, ctx.stderr)
		}},
		"critic":  {run: func(ctx cliContext, args []string) int { return runCriticCmd(args, ctx.stdout, ctx.stderr) }},
		"eval":    {run: func(ctx cliContext, args []string) int { return runEvalCmd(args, ctx.version, ctx.stdout, ctx.stderr) }},
		"grant":   {run: func(ctx cliContext, args []string) int { return runGrantCmd(args, ctx.stdout, ctx.stderr) }},
		"ledger":  {run: func(ctx cliContext, args []string) int { return runLedgerCmd(args, ctx.stdout, ctx.stderr) }},
		"repomap": {run: func(ctx cliContext, args []string) int { return runRepomapCmd(args, ctx.stdout, ctx.stderr, nil) }},

		// 11 merged soft-alias top-level commands
		"summary":         {deprecatedFor: "report summary", run: func(ctx cliContext, args []string) int { return runSummaryCmd(args, ctx.stdout, ctx.stderr, nil) }},
		"stats":           {deprecatedFor: "report stats", run: func(ctx cliContext, args []string) int { return runStatsCmd(args, ctx.stdout, ctx.stderr, nil) }},
		"retro":           {deprecatedFor: "report retro", run: func(ctx cliContext, args []string) int { return runRetroCmd(args, ctx.stdout, ctx.stderr) }},
		"verify-and-land": {deprecatedFor: "review land", run: func(ctx cliContext, args []string) int { return runVerifyAndLandCmd(args, ctx.stdout, ctx.stderr) }},
		"mq":              {deprecatedFor: "review mq", run: func(ctx cliContext, args []string) int { return runMQCmd(args, ctx.stdout, ctx.stderr) }},
		"lint":            {deprecatedFor: "review lint", run: func(ctx cliContext, args []string) int { return runLintCmd(args, ctx.stdout, ctx.stderr, nil) }},
		"spec":            {deprecatedFor: "review spec", run: func(ctx cliContext, args []string) int { return runSpecCmd(args, ctx.stdout, ctx.stderr) }},
		"standards":       {deprecatedFor: "acorn standards", run: func(ctx cliContext, args []string) int { return runStandardsCmd(args, ctx.stdout, ctx.stderr) }},
		"backfill":        {deprecatedFor: "acorn backfill", run: func(ctx cliContext, args []string) int { return runBackfillSubcommand(args, ctx.stdout, ctx.stderr) }},
		"promote":         {deprecatedFor: "fleet promote", run: func(ctx cliContext, args []string) int { return runPromoteCmd(args, ctx.stdout, ctx.stderr) }},
		"watch":           {deprecatedFor: "fleet watch", ttyOnlyDeprecation: true, run: func(ctx cliContext, args []string) int { return runWatchCmd(args, ctx.stdout, ctx.stderr) }},

		// Extracted migration notice
		"orders": {run: func(ctx cliContext, args []string) int { return runOrdersCmd(ctx.stderr) }},
	}
}

// Main runs the bsq / flightdeck CLI entrypoint and returns the process exit code.
func Main(argv []string, version string) int {
	return runMain(argv, version, os.Stdin, os.Stdout, os.Stderr)
}

func runMain(argv []string, version string, stdin io.Reader, stdout, stderr io.Writer) int {
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout, stderr = defaultStdio(stdout, stderr)
	if len(argv) < 2 {
		printUsage(stderr, false)
		return 2
	}

	sub, args := argv[1], argv[2:]
	if sub == "-h" || sub == "--help" || sub == "help" {
		printUsage(stderr, slices.Contains(args, "--all"))
		return 0
	}

	entry, ok := topLevelCommands()[sub]
	if !ok {
		fmt.Fprintf(stderr, "unknown subcommand %q\n", sub)
		printUsage(stderr, false)
		return 2
	}
	if entry.deprecatedFor != "" && (!entry.ttyOnlyDeprecation || isTerminalWriter(stderr)) {
		emitDeprecation(stderr, sub, entry.deprecatedFor, args)
	}
	return entry.run(cliContext{version: version, stdin: stdin, stdout: stdout, stderr: stderr}, args)
}

func runUpCmd(args []string, version string, stderr io.Writer) int {
	parsed, err := parseUpFlags(args, os.Getenv)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "bsq up: %v\n", err)
		return 1
	}
	project, err := bsq.ResolveProject(parsed.Project, parsed.Workdir, os.Getenv)
	if err != nil {
		return errExit(stderr, "bsq up", err)
	}
	if err := session.RunUp(session.UpOptions{
		Session: parsed.Session, Project: project, Role: bsq.LookupEnv(nil, "BSQ_ROLE"),
		PM: parsed.PM, Standalone: parsed.Standalone, Force: parsed.Force, Refresh: parsed.Refresh,
		Member: parsed.Member, BinaryVersion: version, Workdir: parsed.Workdir, Repos: parsed.Repos,
		Backend: parsed.Backend, Runtime: parsed.Runtime, MergePolicy: parsed.MergePolicy, MaxParallelBuilders: parsed.MaxParallelBuilders,
		YOLO: parsed.YOLO, CosModel: parsed.CosModel, CtoModel: parsed.CtoModel,
		WorkerModel: parsed.WorkerModel, CriticModel: parsed.CriticModel, TestCmd: parsed.TestCmd,
		BlinktAddr: parsed.BlinktAddr, OrgPackDir: parsed.OrgPackDir, Acorn: parsed.Acorn,
	}); err != nil {
		return errExit(stderr, "bsq up", err)
	}
	return 0
}

func runDashCmd(args []string, stderr io.Writer) int {
	fs := newFlagSet("dash", stderr)
	session := fs.String("session", bsq.ResolveSessionEnv(os.Getenv), "BorderSquirrel session label")
	projectFlag := fs.String("project", "", "project tag for JSON output (defaults to BSQ_PROJECT or bsq.env)")
	backendFlag := fs.String("backend", bsq.LookupEnv(nil, "BSQ_BACKEND"), "agent backend: agy or claude")
	brainDir := fs.String("brain", dash.DefaultBrainDir(), "Antigravity brain directory")
	claudeDir := fs.String("claude-dir", dash.DefaultClaudeDir(), "Claude Code config directory")
	workdir := fs.String("workdir", "", "working directory for Claude project lookup")
	lookback := fs.Duration("lookback", 60*time.Minute, "include conversations active within this duration")
	sinceNow := fs.Bool("since-now", false, "only track conversations active from startup onward")
	interval := fs.Duration("interval", 2*time.Second, "refresh interval")
	blinktOn := fs.Bool("blinkt", true, "drive local Blinkt! service if reachable")
	blinktAddr := fs.String("blinkt-addr", os.Getenv("BLINKT_ADDR"), "Blinkt control API address")
	quotaInterval := fs.Duration("quota-interval", 60*time.Second, "quota poll interval (0 to disable)")
	once := fs.Bool("once", false, "render once and exit")
	jsonOut := fs.Bool("json", false, "output snapshot as JSON (implies --once)")
	yoloFlag := fs.Bool("yolo", bsq.ResolveYOLOEnv(os.Getenv), "display YOLO mode badge in dashboard header")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	backend, err := bsq.ResolveBackend(*backendFlag)
	if err != nil {
		return errExit(stderr, "bsq dash", err)
	}
	resolvedWorkdir := *workdir
	if resolvedWorkdir == "" {
		resolvedWorkdir, _ = os.Getwd()
	}
	project, err := bsq.ResolveProject(*projectFlag, resolvedWorkdir, os.Getenv)
	if err != nil {
		return errExit(stderr, "bsq dash", err)
	}

	return runDash(dashOptions{
		session: *session, project: project, role: bsq.LookupEnv(nil, "BSQ_ROLE"),
		backend: backend, brainDir: *brainDir, claudeDir: *claudeDir, workdir: resolvedWorkdir,
		lookback: *lookback, sinceNow: *sinceNow, interval: *interval,
		blinktOn: *blinktOn, blinktAddr: *blinktAddr, quotaInterval: *quotaInterval,
		once: *once || *jsonOut, json: *jsonOut, yolo: *yoloFlag,
	})
}

func runPRsCmd(args []string, stderr io.Writer) int {
	fs := newFlagSet("prs", stderr)
	once := fs.Bool("once", false, "render once and exit")
	interval := fs.Duration("interval", bsq.DefaultPRsPoll, "refresh interval")
	projectFlag := fs.String("project", "", "project tag to aggregate repos across all project sessions")
	var repoFlags stringSliceFlag
	fs.Var(&repoFlags, "repo", "GitHub repository in OWNER/REPO format (repeatable)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	project := strings.TrimSpace(*projectFlag)
	if err := bsq.ValidateProjectName(project); err != nil {
		return errExit(stderr, "bsq prs", err)
	}
	explicit := append(append([]string(nil), repoFlags...), fs.Args()...)
	resumeToken, sigCh, stop := startBoardResume(*once, "", func() []string {
		return bsq.BuildPRsResumeArgv(rexosc.ResolveExecutable(), *interval, explicit)
	})
	defer stop()

	if project != "" {
		detect := func() []string { return fleet.DetectProjectRepos(project, explicit, fleet.FleetOptions{}) }
		boards.RunPRBoard(nil, detect, *interval, *once, os.Stdout, nil)
	} else {
		detect := func() []string { return gh.DetectRepos(explicit) }
		boards.RunPRBoard(detect(), detect, *interval, *once, os.Stdout, nil)
	}
	clearResumeOnInterrupt(sigCh, resumeToken)
	return 0
}

func runIssuesCmd(args []string, stderr io.Writer) int {
	fs := newFlagSet("issues", stderr)
	once := fs.Bool("once", false, "render once and exit")
	poll := fs.Duration("poll", 0, "refresh poll interval (defaults to BSQ_ISSUES_POLL or 90s)")
	limit := fs.Int64("limit", 0, "maximum open issues to fetch per repo (defaults to BSQ_ISSUES_LIMIT or 50)")
	projectFlag := fs.String("project", "", "project tag (defaults to current repo; combine with --all-repos to aggregate)")
	allRepos := fs.Bool("all-repos", false, "aggregate open issues across all repositories in --project")
	var repoFlags stringSliceFlag
	fs.Var(&repoFlags, "repo", "GitHub repository in OWNER/REPO format (repeatable)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	project := strings.TrimSpace(*projectFlag)
	if err := bsq.ValidateProjectName(project); err != nil {
		return errExit(stderr, "bsq issues", err)
	}
	explicit := append(append([]string(nil), repoFlags...), fs.Args()...)
	workdir := absWorkingDir("")
	var explicitPoll *time.Duration
	if *poll > 0 {
		explicitPoll = poll
	}
	resolvedPoll := bsq.ResolveDurationConfig(explicitPoll, workdir, bsq.EnvIssuesPoll, bsq.DefaultIssuesPoll, false, os.Getenv)
	resolvedLimit := bsq.ResolveInt64Config(*limit, workdir, bsq.EnvIssuesLimit, bsq.DefaultIssuesLimit, os.Getenv)

	resumeToken, sigCh, stop := startBoardResume(*once, workdir, func() []string {
		return bsq.BuildIssuesResumeArgv(rexosc.ResolveExecutable(), resolvedPoll, project, explicit, *allRepos)
	})
	defer stop()

	detect := func() []string {
		return boards.ResolveIssuesRepos(project, explicit, *allRepos, fleet.FleetOptions{})
	}
	fetcher := boards.DefaultIssueFetcherWithLimit(resolvedLimit)
	if len(explicit) > 0 && !*allRepos {
		boards.RunIssuesBoard(explicit, detect, resolvedPoll, *once, os.Stdout, fetcher)
	} else {
		boards.RunIssuesBoard(detect(), detect, resolvedPoll, *once, os.Stdout, fetcher)
	}
	clearResumeOnInterrupt(sigCh, resumeToken)
	return 0
}

func runTestsCmd(args []string, stderr io.Writer) int {
	fs := newFlagSet("tests", stderr)
	once := fs.Bool("once", false, "run once and exit")
	workdirFlag := fs.String("workdir", "", "project working directory (defaults to positional arg or .)")
	cmdOverride := fs.String("cmd", bsq.LookupEnv(nil, "BSQ_TEST_CMD"), "override auto-detected test command")
	poll := fs.Duration("poll", 3*time.Second, "fingerprint poll interval")
	timeoutFlag := fs.Duration("timeout", 0, "max duration for a single test run (0 resolves via BSQ_TEST_TIMEOUT, bsq.env, or platform default)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	workdir := strings.TrimSpace(*workdirFlag)
	if workdir == "" {
		workdir = "."
		if fs.NArg() > 0 {
			workdir = fs.Arg(0)
		}
	}
	resolvedTimeout := *timeoutFlag
	if resolvedTimeout <= 0 {
		resolvedTimeout = bsq.DefaultTestTimeout(workdir)
	}
	absDir := absWorkingDir(workdir)
	resumeToken, sigCh, stop := startBoardResume(*once, absDir, func() []string {
		return bsq.BuildTestsResumeArgv(rexosc.ResolveExecutable(), absDir, *cmdOverride, *poll, resolvedTimeout)
	})
	defer stop()

	code := boards.RunTestBoard(workdir, *cmdOverride, *poll, resolvedTimeout, *once, os.Stdout)
	clearResumeOnInterrupt(sigCh, resumeToken)
	return code
}

func reviewUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: bsq review [subcommand] [flags] [-- CMD...]

Subcommands:
  drawer  Toggle, show, minimise, or close a floating review layer (default)
  land    Run Critic bounce loop, MQ verify, CI check, and landing for a PR
  mq      Manage the serialised & bisecting CTO merge queue
  lint    Run pluggable language and org/repo linters
  spec    Manage pre-build spec contracts`)
}

func runReviewCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "drawer":
			return runReviewDrawerCmd(args[1:], stdout, stderr)
		case "land":
			return runVerifyAndLandCmd(args[1:], stdout, stderr)
		case "mq":
			return runMQCmd(args[1:], stdout, stderr)
		case "lint":
			return runLintCmd(args[1:], stdout, stderr, nil)
		case "spec":
			return runSpecCmd(args[1:], stdout, stderr)
		case "-h", "--help", "help":
			reviewUsage(stdout)
			return 0
		}
	}
	return runReviewDrawerCmd(args, stdout, stderr)
}

func runReviewDrawerCmd(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("review", stderr)
	session := fs.String("session", bsq.ResolveSessionEnv(os.Getenv), "target Rex session name or ID")
	mode := fs.String("mode", "", "review mode: pr, git, retro, builder, critic, mq, or custom")
	prNum := fs.Int("pr", 0, "PR number for pr mode")
	builder := fs.String("builder", "", "builder name for builder mode")
	minimize := fs.Bool("minimize", false, "minimise existing floating review layer")
	show := fs.Bool("show", false, "restore or open floating review layer")
	closeLayer := fs.Bool("close", false, "close existing floating review layer")
	replace := fs.Bool("replace", false, "replace existing floating review layer")
	orgPackFlag := fs.String("org-pack", "", "optional read-only organisation pack directory (defaults to BSQ_ORG_PACK_DIR)")
	acornFlag := fs.String("acorn", "", "optional Acorn domain cartridge name (defaults to BSQ_ACORN)")
	backendFlag := fs.String("backend", bsq.LookupEnv(nil, "BSQ_BACKEND"), "agent backend for retro mode: agy or claude")
	recordVerdictFlag := fs.String("record-verdict", "", "record a critic verdict (PASS or FAIL) for --pr and exit")
	bouncesFlag := fs.Int("bounces", 0, "prior FAIL bounce rounds for --record-verdict")
	summaryFlag := fs.String("summary", "", "summary for --record-verdict")
	modelFlag := fs.String("model", "", "critic model for --record-verdict")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if strings.TrimSpace(*recordVerdictFlag) != "" {
		recArgs := []string{"record", "--pr", fmt.Sprintf("%d", *prNum), "--verdict", *recordVerdictFlag, "--bounces", fmt.Sprintf("%d", *bouncesFlag)}
		if strings.TrimSpace(*summaryFlag) != "" {
			recArgs = append(recArgs, "--summary", *summaryFlag)
		}
		if strings.TrimSpace(*modelFlag) != "" {
			recArgs = append(recArgs, "--model", *modelFlag)
		}
		return runCriticCmd(recArgs, stdout, stderr)
	}
	if v := strings.TrimSpace(*orgPackFlag); v != "" {
		_ = os.Setenv(bsq.EnvOrgPackDir, v)
	}
	if v := strings.TrimSpace(*acornFlag); v != "" {
		_ = os.Setenv(bsq.EnvAcorn, v)
	}

	actionCount := 0
	action := gate.ReviewToggle
	for _, opt := range []struct {
		on  bool
		act gate.ReviewAction
	}{
		{*minimize, gate.ReviewMinimize},
		{*show, gate.ReviewShow},
		{*closeLayer, gate.ReviewClose},
	} {
		if opt.on {
			action = opt.act
			actionCount++
		}
	}
	if actionCount > 1 {
		fmt.Fprintln(stderr, "bsq review: --minimize, --show, and --close are mutually exclusive")
		return 2
	}
	backend, err := bsq.ResolveBackend(*backendFlag)
	if err != nil {
		return errExit(stderr, "bsq review", err)
	}
	msg, err := gate.RunReview(gate.ReviewOptions{
		Session: *session, Backend: backend, Mode: gate.ReviewMode(*mode),
		PRNumber: *prNum, Builder: *builder, CustomCmd: fs.Args(),
		Action: action, Replace: *replace, Acorn: strings.TrimSpace(*acornFlag),
	})
	if err != nil {
		return errExit(stderr, "bsq review", err)
	}
	fmt.Fprintln(stdout, msg)
	return 0
}

func runClipCmd(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("clip", stderr)
	sessionFlag := fs.String("session", bsq.ResolveSessionEnv(os.Getenv), "target session name (defaults to BSQ_SESSION or \"default\")")
	windowFlag := fs.String("window", "", "target Rex window ID or label for multi-window project sessions")
	hostFlag := fs.String("host", "", "target Rex host for remote snippet/transcript operations")
	setVal := fs.String("set", "", "save unwrapped command snippet (or \"-\" to read from stdin)")
	copyFlag := fs.Bool("copy", false, "copy saved snippet to system clipboard")
	lastResponseFlag := fs.Bool("last-response", false, "copy the most recent orchestrator assistant response to clipboard")
	workdirFlag := fs.String("workdir", "", "working directory for transcript discovery (defaults to current directory)")
	backendFlag := fs.String("backend", bsq.LookupEnv(nil, "BSQ_BACKEND"), "agent backend for --last-response: auto, agy, or claude")
	stdoutFlag := fs.Bool("stdout", false, "print --last-response text to stdout instead of copying to clipboard")
	viewFlag := fs.Bool("view", false, "run interactive snippet viewer")
	drawerFlag := fs.Bool("drawer", false, "open or toggle floating snippet drawer (default)")
	closeFlag := fs.Bool("close", false, "close existing floating snippet drawer")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	setProvided := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "set" {
			setProvided = true
		}
	})

	actionCount := 0
	action := session.ClipDrawer
	for _, opt := range []struct {
		on  bool
		act session.ClipAction
	}{
		{setProvided, session.ClipSet},
		{*copyFlag, session.ClipCopy},
		{*lastResponseFlag, session.ClipLastResponse},
		{*viewFlag && !*lastResponseFlag, session.ClipView},
		{*drawerFlag, session.ClipDrawer},
		{*closeFlag, session.ClipClose},
	} {
		if opt.on {
			action = opt.act
			actionCount++
		}
	}
	if actionCount > 1 {
		fmt.Fprintln(stderr, "bsq clip: --set, --copy, --last-response, --view, --drawer, and --close are mutually exclusive")
		return 2
	}
	if *stdoutFlag && (!*lastResponseFlag || *viewFlag) {
		fmt.Fprintln(stderr, "bsq clip: --stdout requires --last-response and cannot be combined with --view")
		return 2
	}

	msg, err := session.RunClip(session.ClipOptions{
		Session: *sessionFlag, Window: strings.TrimSpace(*windowFlag), Host: strings.TrimSpace(*hostFlag),
		Action: action, SetValue: *setVal, Workdir: *workdirFlag, Backend: *backendFlag,
		Stdout: *stdoutFlag, View: *viewFlag,
	})
	if err != nil {
		return errExit(stderr, "bsq clip", err)
	}
	if msg != "" {
		fmt.Fprintln(stdout, msg)
	}
	return 0
}

func runHookCmd(args []string, stdin io.Reader, stdout io.Writer) int {
	event := "working"
	if len(args) > 0 {
		event = args[0]
	}
	hook.RunHook(event, stdin, stdout, "/dev/tty", os.Getenv)
	return 0
}

func runResetCmd(args []string, stderr io.Writer) int {
	fs := newFlagSet("reset", stderr)
	sessionFlag := fs.String("session", bsq.ResolveSessionEnv(os.Getenv), "target Rex session name (defaults to BSQ_SESSION)")
	windowFlag := fs.String("window", "", "target Rex window ID or label for multi-window project sessions")
	runtimeFlag := fs.String("runtime", bsq.LookupEnv(nil, bsq.EnvRuntime), "session runtime: rex, tmux, or headless")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	block := "orchestrator"
	if fs.NArg() > 0 {
		block = fs.Arg(0)
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "bsq reset: usage: bsq reset [--session <S>] [--window <W>] [--runtime <rex|tmux|headless>] [orchestrator|agents|fleet|prs|issues|tests]")
		return 2
	}
	rt, err := bsq.ResolveRuntime(*runtimeFlag)
	if err != nil {
		fmt.Fprintf(stderr, "bsq reset: %v\n", err)
		return 2
	}
	if err := session.RunReset(session.ResetOptions{
		Session: strings.TrimSpace(*sessionFlag), Window: strings.TrimSpace(*windowFlag), Block: block, Runtime: rt,
	}); err != nil {
		return errExit(stderr, "bsq reset", err)
	}
	return 0
}

func runPromoteCmd(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("promote", stderr)
	projectFlag := fs.String("project", "", "target project name (required)")
	sessionFlag := fs.String("session", "", "source BS-<repo> Rex session name (defaults to BSQ_SESSION or current repo)")
	workdirFlag := fs.String("workdir", "", "repository working directory for bsq.env (defaults to session workspace or current directory)")
	yoloFlag := fs.Bool("yolo", false, "enable YOLO mode when launching BS-PM-<project> (auto-inherited from source session if active)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	msg, err := session.RunPromote(session.PromoteOptions{
		Project: strings.TrimSpace(*projectFlag), Session: strings.TrimSpace(*sessionFlag),
		Workdir: strings.TrimSpace(*workdirFlag), YOLO: *yoloFlag,
	})
	if err != nil {
		return errExit(stderr, "bsq promote", err)
	}
	fmt.Fprintln(stdout, msg)
	return 0
}

func runLsCmd(args []string, stderr io.Writer) int {
	fs := newFlagSet("ls", stderr)
	projectFlag := fs.String("project", "", "filter sessions by project tag")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if err := session.RunListWithOptions(session.ListOptions{Project: strings.TrimSpace(*projectFlag)}); err != nil {
		return errExit(stderr, "bsq ls", err)
	}
	return 0
}

func runInstallCmd(args []string, stderr io.Writer) int {
	fs := newFlagSet("install", stderr)
	binPath := fs.String("bin", "", "path to bsq binary (defaults to ~/.local/bin/bsq)")
	backendFlag := fs.String("backend", bsq.LookupEnv(nil, "BSQ_BACKEND"), "agent backend: agy or claude")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	backend, err := bsq.ResolveBackend(*backendFlag)
	if err != nil {
		return errExit(stderr, "bsq install", err)
	}
	if err := session.RunInstallBackend(*binPath, backend); err != nil {
		return errExit(stderr, "bsq install", err)
	}
	return 0
}

func runUpgradeCmd(args []string, version string, stderr io.Writer) int {
	fs := newFlagSet("upgrade", stderr)
	checkFlag := fs.Bool("check", false, "check if a newer release is available without modifying the binary")
	backendFlag := fs.String("backend", bsq.LookupEnv(nil, "BSQ_BACKEND"), "agent backend to refresh hooks for: agy or claude")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	var backend bsq.Backend
	if strings.TrimSpace(*backendFlag) != "" {
		b, err := bsq.ResolveBackend(*backendFlag)
		if err != nil {
			return errExit(stderr, "bsq upgrade", err)
		}
		backend = b
	}
	if err := bsq.RunUpgrade(bsq.UpgradeOptions{
		CurrentVersion: version, CheckOnly: *checkFlag, Backend: backend, InstallBackend: session.RunInstallBackend,
	}); err != nil {
		return errExit(stderr, "bsq upgrade", err)
	}
	return 0
}

func runOrdersCmd(stderr io.Writer) int {
	fmt.Fprintln(stderr, "bsq orders has been removed from core BorderSquirrel.")
	fmt.Fprintln(stderr, "Schedule recurring automation with OS timers (systemd --user or launchd) calling bsq CLI directly, or use an optional bsq-orders addon.")
	fmt.Fprintln(stderr, "See docs/guides/scheduled-automation.md for examples.")
	return 2
}

func reportUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: bsq report <subcommand> [flags]

Subcommands:
  summary  Show executive summary of Shipped, In Flight, and Up Next
  stats    Show delivery, Critic quality, code quality, and token rollups
  retro    Summarise recent /swarm or Agent Teams telemetry`)
}

func runReportCmd(args []string, stdout, stderr io.Writer) int {
	stdout, stderr = defaultStdio(stdout, stderr)
	if len(args) == 0 {
		reportUsage(stderr)
		return 2
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "summary":
		return runSummaryCmd(rest, stdout, stderr, nil)
	case "stats":
		return runStatsCmd(rest, stdout, stderr, nil)
	case "retro":
		return runRetroCmd(rest, stdout, stderr)
	case "-h", "--help", "help":
		reportUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "bsq report: unknown subcommand %q\n", sub)
		reportUsage(stderr)
		return 2
	}
}

func internalUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: bsq internal <subcommand> [flags]

Subcommands:
  critic   Record or inspect Critic review verdicts
  eval     Run deterministic 5-task golden benchmark harness
  gc       Reap expired-lease, merged worktrees and local branches safely
  grant    Manage HMAC-signed worktree grants for PreToolUse enforcement
  ledger   Inspect, tail, compact, or replay the crash-durable run ledger
  repomap  Generate deterministic AST/symbol repository map`)
}

func runInternalCmd(args []string, version string, stdout, stderr io.Writer) int {
	stdout, stderr = defaultStdio(stdout, stderr)
	if len(args) == 0 {
		internalUsage(stderr)
		return 2
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "critic":
		return runCriticCmd(rest, stdout, stderr)
	case "eval":
		return runEvalCmd(rest, version, stdout, stderr)
	case "gc":
		return runGCCmd(rest, stdout, stderr)
	case "grant":
		return runGrantCmd(rest, stdout, stderr)
	case "ledger":
		return runLedgerCmd(rest, stdout, stderr)
	case "repomap":
		return runRepomapCmd(rest, stdout, stderr, nil)
	case "-h", "--help", "help":
		internalUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "bsq internal: unknown subcommand %q\n", sub)
		internalUsage(stderr)
		return 2
	}
}

type dashOptions struct {
	session       string
	project       string
	role          string
	backend       bsq.Backend
	brainDir      string
	claudeDir     string
	workdir       string
	lookback      time.Duration
	sinceNow      bool
	interval      time.Duration
	blinktOn      bool
	blinktAddr    string
	quotaInterval time.Duration
	once          bool
	json          bool
	yolo          bool
}

func runDash(opts dashOptions) int {
	if opts.json {
		opts.once = true
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var quotaPoller *dash.QuotaPoller
	if !opts.json {
		quotaPoller = startQuotaPoller(ctx, opts.backend, opts.quotaInterval, opts.once)
	}

	var since time.Time
	if opts.sinceNow {
		since = time.Now().Add(-15 * time.Second)
	} else if opts.lookback > 0 {
		since = time.Now().Add(-opts.lookback)
	}

	var blinkt *dash.BlinktClient
	if opts.blinktOn && !opts.once {
		blinkt = dash.NewBlinktClient(opts.blinktAddr, opts.session)
		blinkt.Probe()
	}

	var statusEmitter *dash.StatusEmitter
	var resumeToken string
	if !opts.once {
		resumeToken = rexosc.ConsumeResumeToken()
		argv := bsq.BuildDashResumeArgv(
			rexosc.ResolveExecutable(), opts.session, opts.backend,
			opts.brainDir, opts.claudeDir, opts.workdir,
			opts.lookback, opts.sinceNow, opts.interval,
			opts.blinktOn, opts.blinktAddr, opts.quotaInterval,
		)
		_ = rexosc.EmitResume(os.Stdout, resumeToken, argv, absWorkingDir(""))
		fmt.Print("\033[?1049h\033[?25l")
		defer fmt.Print("\033[?25h\033[?1049l")
		statusEmitter = dash.NewStatusEmitter(os.Stdout)
		defer statusEmitter.ClearAll()
	}
	defer func() {
		if blinkt != nil {
			blinkt.Clear()
		}
	}()

	prevWorkers := 0
	renderTick := func() int {
		now := time.Now()
		if !opts.sinceNow && opts.lookback > 0 {
			since = now.Add(-opts.lookback)
		}
		var snap dash.Snapshot
		if opts.backend == bsq.BackendClaude {
			snap = dash.ScanClaude(dash.ClaudeScanOptions{
				ClaudeDir: opts.claudeDir, Workdir: opts.workdir, Since: since, Now: now,
			})
		} else {
			snap = dash.ScanBrain(dash.ScanOptions{
				BrainDir: opts.brainDir, Session: opts.session, Workdir: opts.workdir,
				Role: opts.role, StrictSession: strings.EqualFold(opts.role, "pm"), Since: since, Now: now,
			})
			if quotaPoller != nil {
				snap.Quota = quotaPoller.Snapshot()
			}
		}
		if strings.TrimSpace(opts.workdir) != "" {
			if wtCount, brCount, err := bsq.CountWorktreesAndBranches(opts.workdir); err == nil {
				snap.WorktreeCount = wtCount
				snap.LocalBranchCount = brCount
			}
		}

		if opts.json {
			data, err := dash.FormatJSON(snap, dash.JSONOptions{
				Session: opts.session, Project: opts.project, Role: opts.role, Workspace: opts.workdir,
			})
			if err != nil {
				return errExit(os.Stderr, "bsq dash: json", err)
			}
			fmt.Println(string(data))
			return 0
		}

		if blinkt != nil && blinkt.Reachable {
			blinkt.RenewBase(snap.ActiveWorkers)
			if snap.ActiveWorkers > prevWorkers {
				blinkt.TriggerEffect("wipe-right", "green", "worker-started")
			} else if snap.ActiveWorkers < prevWorkers {
				blinkt.TriggerEffect("wipe-left", "red", "worker-finished")
			}
			prevWorkers = snap.ActiveWorkers
		}

		w, h := termSize()
		out := dash.Render(snap, dash.RenderOptions{
			Session: opts.session, Width: w, Height: h,
			BlinktActive: blinkt != nil && blinkt.Reachable, YOLO: opts.yolo,
			WorktreeCount: snap.WorktreeCount, LocalBranchCount: snap.LocalBranchCount,
		})
		if !opts.once {
			fmt.Print("\033[H\033[2J")
		}
		fmt.Print(out)
		if statusEmitter != nil {
			statusEmitter.Emit(snap)
		}
		return 0
	}

	if code := renderTick(); code != 0 {
		return code
	}
	if opts.once {
		return 0
	}

	loopCtx, immediateCh, stopSignals := watchDashSignals(ctx, func() {
		_ = rexosc.EmitResumeClear(os.Stdout, resumeToken)
	})
	defer stopSignals()

	pollInterval := opts.interval
	if pollInterval <= 0 {
		pollInterval = dash.DefaultPollInterval
	}
	reconcileInterval := dash.DefaultReconcileInterval
	if pollInterval > reconcileInterval {
		reconcileInterval = pollInterval
	}

	eventClient := fleet.NewRexEventClient(fleet.RexEventClientOptions{
		Session:           opts.session,
		All:               opts.session == "",
		ReconcileInterval: -1,
	})
	evCh, unsub := eventClient.Subscribe()
	defer unsub()
	go func() {
		_ = eventClient.Run(loopCtx)
	}()

	eventTrigger := make(chan struct{}, 1)
	go func() {
		defer close(eventTrigger)
		streamHealthy := false
		fallbackTicker := time.NewTicker(pollInterval)
		defer fallbackTicker.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case ev, ok := <-evCh:
				if !ok {
					return
				}
				if ev.Kind == fleet.RexEventStreamError {
					streamHealthy = false
				} else {
					streamHealthy = true
					dash.NotifyTrigger(eventTrigger)
				}
			case <-fallbackTicker.C:
				if !streamHealthy {
					dash.NotifyTrigger(eventTrigger)
				}
			}
		}
	}()

	var exitCode atomic.Int32
	errDashExit := errors.New("dash render exit")
	_ = dash.RunRefreshLoop(loopCtx, dash.RefreshLoopOptions{
		PollInterval:      pollInterval,
		ReconcileInterval: reconcileInterval,
		EventTrigger:      eventTrigger,
		ImmediateTrigger:  immediateCh,
		SkipInitial:       true,
	}, func(context.Context) error {
		if code := renderTick(); code != 0 {
			exitCode.Store(int32(code))
			return errDashExit
		}
		return nil
	})
	return int(exitCode.Load())
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }

func (s *stringSliceFlag) Set(v string) error {
	if v = strings.TrimSpace(v); v != "" {
		*s = append(*s, v)
	}
	return nil
}

func absWorkingDir(dir string) string {
	if dir == "" {
		cwd, err := os.Getwd()
		if err == nil && filepath.IsAbs(cwd) {
			return cwd
		}
		return ""
	}
	abs, err := filepath.Abs(dir)
	if err == nil && filepath.IsAbs(abs) {
		return abs
	}
	return ""
}

func watchExitSignals() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	return ch, func() { signal.Stop(ch) }
}

func startBoardResume(once bool, workdir string, buildArgv func() []string) (string, <-chan os.Signal, func()) {
	if once {
		return "", nil, func() {}
	}
	token := rexosc.ConsumeResumeToken()
	_ = rexosc.EmitResume(os.Stdout, token, buildArgv(), absWorkingDir(workdir))
	sigCh, stop := watchExitSignals()
	return token, sigCh, stop
}

func watchDashSignals(ctx context.Context, onSIGINT func()) (context.Context, <-chan struct{}, func()) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	winchCh := make(chan os.Signal, 1)
	notifyResize(winchCh)
	loopCtx, loopCancel := context.WithCancel(ctx)
	immediateCh := make(chan struct{}, 1)
	go func() {
		for {
			select {
			case sig := <-sigCh:
				if sig == syscall.SIGINT && onSIGINT != nil {
					onSIGINT()
				}
				loopCancel()
				return
			case <-winchCh:
				dash.NotifyTrigger(immediateCh)
			case <-loopCtx.Done():
				return
			}
		}
	}()
	return loopCtx, immediateCh, func() {
		loopCancel()
		signal.Stop(sigCh)
		signal.Stop(winchCh)
	}
}

func startQuotaPoller(ctx context.Context, backend bsq.Backend, interval time.Duration, once bool) *dash.QuotaPoller {
	if backend == bsq.BackendClaude || interval <= 0 {
		return nil
	}
	qp := dash.NewQuotaPoller()
	qp.Interval = interval
	if once {
		qp.FetchOnce(ctx)
	} else {
		go qp.Start(ctx)
	}
	return qp
}

func clearResumeOnInterrupt(sigCh <-chan os.Signal, token string) {
	if sigCh == nil || token == "" {
		return
	}
	select {
	case sig := <-sigCh:
		if sig == syscall.SIGINT {
			_ = rexosc.EmitResumeClear(os.Stdout, token)
		}
	default:
	}
}

func fleetUsage(w io.Writer) {
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintln(w, `Usage: bsq fleet <subcommand> [flags]

Subcommands:
  status   Show cross-host fleet sessions (--project <X>, --json, --local-only, --verbose)
  dash     Live 1-row-per-session fleet dashboard (--project <X>, --backend <agy|claude>, --interval 15s, --quota-interval 60s, --once, --local-only)
  send     Send a message to a session via the Fleet Board (--project <X>, --host <H>, --direct, --wake|--no-wake <session> <message...>)
  post     Post a message to the project Fleet Board (--project <X>, --to <session|@all> <message...>)
  read     Read messages from the project Fleet Board (--project <X>, --since <N>, --unread, --mark-read, --json)
  board    Show or toggle the PM <-> CoS Fleet Board (--project <X>, --drawer, --close, --limit N, --view, --ingest-json <path|->)
  retro    Aggregate cross-project retro across all sessions (--project <X>, --last N, --json, --local-only, --verbose)
  rollout  Warn-first rolling upgrade across active local and remote projects (--target, --projects, --remote, --timeout, --dry-run, --yes, --json)
  promote  Convert a live BS-<repo> session into a tab inside BS-PM-<project> (--project <X>, --session <S>, --yolo)
  watch    Proactively monitor GitHub PRs/checks/issues and dispatch isolated workers (daemon print|install|uninstall)`)
}

type fleetCmdDeps struct {
	discover     func(fleet.FleetOptions) fleet.FleetReport
	fleetSend    func(fleet.FleetSendOptions) error
	readUnread   func(project, session string, markRead bool) ([]bsq.FleetBoardMessage, error)
	readMessages func(project string, sinceSeq int64, toFilter string) ([]bsq.FleetBoardMessage, error)
	runBoard     func(fleet.FleetBoardOptions) error
	getenv       func(string) string
}

func runFleetCmd(args []string) int {
	return runFleetCmdWithDeps(args, os.Stdin, os.Stdout, os.Stderr, fleetCmdDeps{})
}

func runFleetCmdWithDeps(args []string, stdin io.Reader, stdout, stderr io.Writer, deps fleetCmdDeps) int {
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout, stderr = defaultStdio(stdout, stderr)
	if deps.discover == nil {
		deps.discover = fleet.DiscoverFleet
	}
	if deps.fleetSend == nil {
		deps.fleetSend = fleet.FleetSend
	}
	if deps.readUnread == nil {
		deps.readUnread = bsq.ReadUnreadFleetMessages
	}
	if deps.readMessages == nil {
		deps.readMessages = bsq.ReadFleetMessages
	}
	if deps.runBoard == nil {
		deps.runBoard = fleet.RunFleetBoard
	}
	if deps.getenv == nil {
		deps.getenv = os.Getenv
	}
	if len(args) == 0 {
		fleetUsage(stderr)
		return 2
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "status":
		fs := newFlagSet("fleet status", stderr)
		projectFlag := fs.String("project", "", "filter by project tag (defaults to BSQ_PROJECT or bsq.env)")
		jsonOut := fs.Bool("json", false, "output FleetReport as JSON")
		localOnly := fs.Bool("local-only", false, "skip remote Rex hosts")
		verbose := fs.Bool("verbose", false, "show test failure context and age in TESTS column")
		if code, ok := parseFlags(fs, rest); !ok {
			return code
		}

		project, err := bsq.ResolveProject(*projectFlag, ".", deps.getenv)
		if err != nil {
			return errExit(stderr, "bsq fleet status", err)
		}
		report := deps.discover(fleet.FleetOptions{Project: project, LocalOnly: *localOnly})
		if err := report.LocalError(); err != nil {
			return errExit(stderr, "bsq fleet status", err)
		}
		if *jsonOut {
			return writeJSON(stdout, stderr, "bsq fleet status", report)
		}
		var rlReset time.Time
		if st, blocked := gh.CurrentGHRateLimitStatus(""); blocked {
			rlReset = st.ResetAt
		}
		fmt.Fprint(stdout, fleet.RenderFleetStatusWithOptions(report, fleet.FleetStatusRenderOptions{
			Verbose: *verbose, Workdir: ".", RateLimitResetAt: rlReset,
		}))

	case "rollout":
		return runFleetRolloutCmd(rest, stdin, stdout, stderr, fleetRolloutDeps{getenv: deps.getenv})

	case "retro":
		fs := newFlagSet("fleet retro", os.Stderr)
		projectFlag := fs.String("project", "", "required project tag (defaults to BSQ_PROJECT or bsq.env)")
		lastFlag := fs.Int("last", 3, "number of recent swarms per session to include")
		jsonOut := fs.Bool("json", false, "output FleetRetroReport as JSON")
		localOnly := fs.Bool("local-only", false, "skip remote Rex hosts")
		verbose := fs.Bool("verbose", false, "include informational sections (e.g. read-only inherited workers)")
		if code, ok := parseFlags(fs, rest); !ok {
			return code
		}

		project, err := bsq.ResolveProject(*projectFlag, ".", os.Getenv)
		if err != nil {
			return errExit(os.Stderr, "bsq fleet retro", err)
		}
		if project == "" {
			fmt.Fprintln(os.Stderr, "bsq fleet retro: project is required (--project, BSQ_PROJECT, or bsq.env)")
			return 1
		}
		rep, err := report.CollectFleetRetro(report.FleetRetroOptions{
			Project: project, Last: *lastFlag, LocalOnly: *localOnly,
		})
		if err != nil {
			return errExit(os.Stderr, "bsq fleet retro", err)
		}
		if *jsonOut {
			return writeJSON(os.Stdout, os.Stderr, "bsq fleet retro", rep)
		}
		fmt.Print(report.RenderFleetRetroWithOptions(rep, report.FleetRetroRenderOptions{Verbose: *verbose}))

	case "dash":
		fs := newFlagSet("fleet dash", os.Stderr)
		projectFlag := fs.String("project", "", "filter by project tag (defaults to BSQ_PROJECT or bsq.env)")
		backendFlag := fs.String("backend", bsq.LookupEnv(nil, "BSQ_BACKEND"), "agent backend (agy or claude)")
		interval := fs.Duration("interval", bsq.DefaultFleetDashInterval, "refresh interval")
		quotaInterval := fs.Duration("quota-interval", 60*time.Second, "quota poll interval (0 to disable)")
		once := fs.Bool("once", false, "render once and exit")
		localOnly := fs.Bool("local-only", false, "skip remote Rex hosts")
		if code, ok := parseFlags(fs, rest); !ok {
			return code
		}

		project, err := bsq.ResolveProject(*projectFlag, ".", os.Getenv)
		if err != nil {
			fmt.Fprintf(os.Stderr, "bsq fleet dash: %v\n", err)
			return 1
		}
		backend, err := bsq.ResolveBackend(*backendFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "bsq fleet dash: %v\n", err)
			return 1
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		quotaPoller := startQuotaPoller(ctx, backend, *quotaInterval, *once)

		if !*once {
			fmt.Print("\033[?1049h\033[?25l")
			defer fmt.Print("\033[?25h\033[?1049l")
		}

		var lastSweep time.Time
		renderOnce := func() {
			report := fleet.DiscoverFleet(fleet.FleetOptions{
				Project:   project,
				LocalOnly: *localOnly,
			})
			if !*once && time.Since(lastSweep) >= 60*time.Second {
				lastSweep = time.Now()
				if sweepRes, sweepErr := fleet.SweepUnreadHighSignalWakes(fleet.FleetWakeSweepOptions{
					Project:   project,
					LocalOnly: *localOnly,
					Report:    &report,
				}); sweepErr != nil {
					report.Warnings = append(report.Warnings, fmt.Sprintf("wake sweep: %v", sweepErr))
				} else if len(sweepRes.Errors) > 0 {
					report.Warnings = append(report.Warnings, fmt.Sprintf("wake sweep: %s", strings.Join(sweepRes.Errors, "; ")))
				}
				if compactRes, compactErr := fleet.SweepCoSCompaction(ctx, fleet.CoSCompactOptions{
					Project:   project,
					LocalOnly: *localOnly,
					Report:    &report,
				}); compactErr != nil {
					report.Warnings = append(report.Warnings, fmt.Sprintf("cos compact sweep: %v", compactErr))
				} else if len(compactRes.Errors) > 0 {
					report.Warnings = append(report.Warnings, fmt.Sprintf("cos compact sweep: %s", strings.Join(compactRes.Errors, "; ")))
				}
			}
			fleet.ApplyDeadmanOverlay("", &report)
			w, _ := termSize()
			var quota *dash.QuotaSnapshot
			if quotaPoller != nil {
				quota = quotaPoller.Snapshot()
			}
			var rlReset time.Time
			if st, blocked := gh.CurrentGHRateLimitStatus(""); blocked {
				rlReset = st.ResetAt
			}
			out := fleet.RenderFleetDashWithOptions(report, fleet.FleetDashRenderOptions{
				Width:            w,
				Backend:          backend,
				Quota:            quota,
				Workdir:          ".",
				RateLimitResetAt: rlReset,
			})
			if !*once {
				fmt.Print("\033[H\033[2J")
			}
			fmt.Print(out)
		}

		if *once {
			_ = fleet.RunFleetDash(ctx, fleet.FleetDashOptions{
				Once: true,
				Render: func(context.Context) error {
					renderOnce()
					return nil
				},
			})
			return 0
		}

		loopCtx, immediateCh, stopSignals := watchDashSignals(ctx, nil)
		defer stopSignals()

		var hosts []string
		if *localOnly {
			hosts = []string{"local"}
		} else {
			hosts = ResolveWebRexEventHosts(loopCtx, WebRexEventHubOptions{
				Project:  project,
				Discover: fleet.DiscoverFleet,
			})
		}
		hub := fleet.NewRexEventHub(fleet.RexEventClientOptions{
			All:               true,
			ReconcileInterval: -1,
		})
		for _, h := range hosts {
			hub.AddHost(h)
		}

		_ = fleet.RunFleetDash(loopCtx, fleet.FleetDashOptions{
			Interval:         *interval,
			EventHub:         hub,
			ImmediateTrigger: immediateCh,
			Render: func(context.Context) error {
				renderOnce()
				return nil
			},
		})
		return 0

	case "send":
		fs := newFlagSet("fleet send", stderr)
		projectFlag := fs.String("project", "", "required project tag (defaults to BSQ_PROJECT or bsq.env)")
		hostFlag := fs.String("host", "", "disambiguate target Rex host")
		directFlag := fs.Bool("direct", false, "inject directly into the target orchestrator terminal instead of the Fleet Board")
		wakeFlag := fs.Bool("wake", false, "post to Fleet Board and force wake-up injection even if working or non-dispatch")
		noWakeFlag := fs.Bool("no-wake", false, "post to Fleet Board only without auto-waking idle or waiting sessions")
		if code, ok := parseFlags(fs, rest); !ok {
			return code
		}

		if *wakeFlag && *noWakeFlag {
			fmt.Fprintln(stderr, "bsq fleet send: --wake and --no-wake are mutually exclusive")
			return 2
		}
		if *directFlag && (*wakeFlag || *noWakeFlag) {
			fmt.Fprintln(stderr, "bsq fleet send: --direct cannot be combined with --wake or --no-wake")
			return 2
		}

		pos := fs.Args()
		if len(pos) < 2 {
			fmt.Fprintln(stderr, "Usage: bsq fleet send [--project <X>] [--host <H>] [--direct] [--wake|--no-wake] <session> <message...>")
			return 2
		}
		project, err := bsq.ResolveProject(*projectFlag, ".", deps.getenv)
		if err != nil {
			return errExit(stderr, "bsq fleet send", err)
		}
		if err := deps.fleetSend(fleet.FleetSendOptions{
			Project: project, Host: strings.TrimSpace(*hostFlag),
			Session: pos[0], Message: strings.Join(pos[1:], " "),
			Direct: *directFlag, ForceWake: *wakeFlag, DisableWake: *noWakeFlag,
			Workdir: ".", Getenv: deps.getenv,
		}); err != nil {
			return errExit(stderr, "bsq fleet send", err)
		}

	case "post":
		fs := newFlagSet("fleet post", os.Stderr)
		projectFlag := fs.String("project", "", "required project tag (defaults to BSQ_PROJECT or bsq.env)")
		toFlag := fs.String("to", "@all", "target session name or @all")
		if code, ok := parseFlags(fs, rest); !ok {
			return code
		}

		pos := fs.Args()
		if len(pos) < 1 {
			fmt.Fprintln(os.Stderr, "Usage: bsq fleet post [--project <X>] [--to <session|@all>] <message...>")
			return 2
		}
		project, err := bsq.ResolveProject(*projectFlag, ".", os.Getenv)
		if err != nil {
			return errExit(os.Stderr, "bsq fleet post", err)
		}
		if project == "" {
			fmt.Fprintln(os.Stderr, "bsq fleet post: project is required (--project, BSQ_PROJECT, or bsq.env)")
			return 1
		}
		from := bsq.ResolveSessionEnv(os.Getenv)
		if from == "" {
			from = "unknown"
		}
		msg, err := bsq.AppendFleetMessage(project, from, *toFlag, strings.Join(pos, " "))
		if err != nil {
			return errExit(os.Stderr, "bsq fleet post", err)
		}
		fmt.Printf("Posted #%d to %s board (%s -> %s).\n", msg.Seq, msg.Project, msg.From, msg.To)

	case "read":
		fs := newFlagSet("fleet read", stderr)
		projectFlag := fs.String("project", "", "required project tag (defaults to BSQ_PROJECT or bsq.env)")
		sinceFlag := fs.Int64("since", 0, "return messages with seq > N")
		unreadFlag := fs.Bool("unread", false, "return only unread messages for BSQ_SESSION (or @all)")
		markReadFlag := fs.Bool("mark-read", false, "advance the per-session read cursor when --unread is set")
		jsonOut := fs.Bool("json", false, "output messages as JSON")
		if code, ok := parseFlags(fs, rest); !ok {
			return code
		}

		project, err := bsq.ResolveProject(*projectFlag, ".", deps.getenv)
		if err != nil {
			return errExit(stderr, "bsq fleet read", err)
		}
		if project == "" {
			fmt.Fprintln(stderr, "bsq fleet read: project is required (--project, BSQ_PROJECT, or bsq.env)")
			return 1
		}
		var msgs []bsq.FleetBoardMessage
		if *unreadFlag {
			session := bsq.ResolveSessionEnv(deps.getenv)
			if session == "" {
				fmt.Fprintln(stderr, "bsq fleet read: --unread requires BSQ_SESSION")
				return 1
			}
			msgs, err = deps.readUnread(project, session, *markReadFlag)
		} else {
			msgs, err = deps.readMessages(project, *sinceFlag, "")
		}
		if err != nil {
			return errExit(stderr, "bsq fleet read", err)
		}
		if *jsonOut {
			if msgs == nil {
				msgs = []bsq.FleetBoardMessage{}
			}
			return writeJSON(stdout, stderr, "bsq fleet read", msgs)
		}
		w, _ := termSize()
		fmt.Fprint(stdout, fleet.RenderFleetBoard(project, msgs, w))

	case "board":
		return runFleetBoardCmdWith(rest, stdin, stdout, stderr, deps.runBoard)

	case "promote":
		return runPromoteCmd(rest, stdout, stderr)

	case "watch":
		return runWatchCmd(rest, stdout, stderr)

	case "-h", "--help", "help":
		fleetUsage(stdout)

	default:
		fmt.Fprintf(stderr, "unknown fleet subcommand %q\n", sub)
		fleetUsage(stderr)
		return 2
	}
	return 0
}

func runDoctorCmd(args []string, stdout, stderr io.Writer, remoteRunner session.RemoteDoctorRunner) int {
	stdout, stderr = defaultStdio(stdout, stderr)
	fs := newFlagSet("doctor", stderr)
	backendFlag := fs.String("backend", bsq.LookupEnv(nil, "BSQ_BACKEND"), "agent backend: agy or claude")
	remoteFlag := fs.String("remote", "", "probe a remote Rex host instead of local environment")
	timeoutFlag := fs.Duration("timeout", 0, "Rex remote probe timeout (0 resolves via BSQ_REX_TIMEOUT)")
	skewFlag := fs.Duration("clock-skew-tolerance", 0, "allowable clock skew tolerance (0 resolves via BSQ_CLOCK_SKEW_TOLERANCE)")
	acornFlag := fs.String("acorn", "", "optional Acorn domain cartridge name (defaults to BSQ_ACORN)")
	orgPackFlag := fs.String("org-pack", "", "optional read-only organisation pack directory (defaults to BSQ_ORG_PACK_DIR)")
	projectFlag := fs.String("project", "", "optional project tag to check multi-repo visibility and issue sovereignty")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	project := strings.TrimSpace(*projectFlag)
	if err := bsq.ValidateProjectName(project); err != nil {
		fmt.Fprintf(stderr, "bsq doctor: %v\n", err)
		return 1
	}

	backend, err := bsq.ResolveBackend(*backendFlag)
	if err != nil {
		fmt.Fprintf(stderr, "bsq doctor: %v\n", err)
		return 1
	}

	if remote := strings.TrimSpace(*remoteFlag); remote != "" {
		var explicitTimeout *time.Duration
		if *timeoutFlag > 0 {
			d := *timeoutFlag
			explicitTimeout = &d
		}
		var explicitSkew *time.Duration
		if *skewFlag > 0 {
			d := *skewFlag
			explicitSkew = &d
		}
		rexTimeout := bsq.ResolveDurationConfig(explicitTimeout, ".", bsq.EnvRexTimeout, bsq.DefaultRexTimeout, false, os.Getenv)
		skewTol := bsq.ResolveDurationConfig(explicitSkew, ".", bsq.EnvClockSkewTolerance, bsq.DefaultClockSkewTolerance, true, os.Getenv)
		results := session.RunRemoteDoctor(session.RemoteDoctorOptions{
			Host:               remote,
			Backend:            backend,
			RexTimeout:         rexTimeout,
			ClockSkewTolerance: skewTol,
			Runner:             remoteRunner,
		})
		fmt.Fprint(stdout, session.RenderDoctor(results))
		return session.DoctorExitCode(results)
	}

	results := session.RunDoctor(session.DoctorOptions{
		Backend:    backend,
		BlinktAddr: os.Getenv("BLINKT_ADDR"),
		Acorn:      strings.TrimSpace(*acornFlag),
		OrgPackDir: strings.TrimSpace(*orgPackFlag),
		Project:    project,
	})
	fmt.Fprint(stdout, session.RenderDoctor(results))
	return session.DoctorExitCode(results)
}

func runRetroCmd(args []string, stdout, stderr io.Writer) int {
	stdout, stderr = defaultStdio(stdout, stderr)
	fs := newFlagSet("retro", stderr)
	backendFlag := fs.String("backend", bsq.LookupEnv(nil, "BSQ_BACKEND"), "agent backend: agy or claude")
	brainDir := fs.String("brain", dash.DefaultBrainDir(), "Antigravity brain directory")
	claudeDir := fs.String("claude-dir", dash.DefaultClaudeDir(), "Claude Code config directory")
	last := fs.Int("last", 1, "number of recent swarms to include")
	defaultCwd, _ := os.Getwd()
	cwd := fs.String("cwd", defaultCwd, "scope retro to swarms touching this working directory")
	all := fs.Bool("all", false, "include swarms across all workspaces (disables --cwd scoping)")
	jsonOut := fs.Bool("json", false, "output RetroReport as JSON")
	jsonlOut := fs.Bool("jsonl", false, "output RetroReport as streaming JSON Lines")
	verbose := fs.Bool("verbose", false, "include informational flags (e.g. inherit(ro))")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if *jsonOut && *jsonlOut {
		fmt.Fprintln(stderr, "bsq retro: --json and --jsonl are mutually exclusive")
		return 2
	}

	backend, err := bsq.ResolveBackend(*backendFlag)
	if err != nil {
		return errExit(stderr, "bsq retro", err)
	}
	retroOpts := report.RetroOptions{Workdir: *cwd, Last: *last, All: *all}
	var swarms []report.RetroSwarm
	if backend == bsq.BackendClaude {
		swarms, err = report.CollectRetroClaudeWithOptions(*claudeDir, retroOpts)
	} else {
		swarms, err = report.CollectRetroWithOptions(*brainDir, retroOpts)
	}
	if err != nil {
		return errExit(stderr, "bsq retro", err)
	}

	if *jsonOut || *jsonlOut {
		if swarms == nil {
			swarms = []report.RetroSwarm{}
		}
		workdir := *cwd
		if *all {
			workdir = ""
		}
		rep := report.RetroReport{
			GeneratedAt: time.Now().UTC(), Backend: string(backend), Workdir: workdir, Swarms: swarms,
		}
		if *jsonlOut {
			if err := report.FormatRetroJSONL(rep, stdout); err != nil {
				return errExit(stderr, "bsq retro", err)
			}
			return 0
		}
		return writeJSON(stdout, stderr, "bsq retro", rep)
	}

	fmt.Fprint(stdout, report.RenderRetroWithOptions(swarms, report.RetroRenderOptions{Verbose: *verbose}))
	return 0
}

func runFleetBoardCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runFleetBoardCmdWith(args, stdin, stdout, stderr, fleet.RunFleetBoard)
}

func runFleetBoardCmdWith(args []string, stdin io.Reader, stdout, stderr io.Writer, runBoard func(fleet.FleetBoardOptions) error) int {
	if runBoard == nil {
		runBoard = fleet.RunFleetBoard
	}
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout, stderr = defaultStdio(stdout, stderr)
	fs := newFlagSet("fleet board", stderr)
	projectFlag := fs.String("project", "", "required project tag (defaults to BSQ_PROJECT or bsq.env)")
	drawerFlag := fs.Bool("drawer", false, "open or toggle the floating Rex Fleet Board drawer")
	closeFlag := fs.Bool("close", false, "close the floating Rex Fleet Board drawer")
	limitFlag := fs.Int("limit", 50, "maximum number of recent messages to display")
	viewFlag := fs.Bool("view", false, "run the interactive Fleet Board viewer")
	ingestJSONFlag := fs.String("ingest-json", "", "ingest a FleetBoardMessage JSON payload from <path> or '-' for stdin")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	var in io.Reader
	ingestJSON := false
	if ingestPath := strings.TrimSpace(*ingestJSONFlag); ingestPath != "" {
		ingestJSON = true
		if ingestPath == "-" {
			in = stdin
		} else {
			f, err := os.Open(ingestPath)
			if err != nil {
				return errExit(stderr, "bsq fleet board: open "+ingestPath, err)
			}
			defer f.Close()
			in = f
		}
	}

	w, _ := termSize()
	if err := runBoard(fleet.FleetBoardOptions{
		Project: *projectFlag, Limit: *limitFlag, Width: w,
		Drawer: *drawerFlag, Close: *closeFlag, View: *viewFlag,
		IngestJSON: ingestJSON, In: in, Out: stdout,
	}); err != nil {
		return errExit(stderr, "bsq fleet board", err)
	}
	return 0
}

type parsedUpFlags struct {
	Session             string
	Project             string
	PM                  bool
	Standalone          bool
	Force               bool
	Refresh             bool
	Member              string
	Backend             bsq.Backend
	Runtime             bsq.Runtime
	MaxParallelBuilders int
	MergePolicy         bsq.MergePolicy
	CosModel            string
	CtoModel            string
	WorkerModel         string
	CriticModel         string
	TestCmd             string
	BlinktAddr          string
	OrgPackDir          string
	Acorn               string
	YOLO                bool
	Workdir             string
	Repos               []string
}

func parseUpFlags(args []string, getenv func(string) string) (parsedUpFlags, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	session := fs.String("session", bsq.ResolveUpSessionEnv(getenv), "override Rex session name (default BS-PM-<project>, or BS-<repo> with --standalone)")
	projectFlag := fs.String("project", "", "project tag for fleet grouping (defaults to BSQ_PROJECT or bsq.env)")
	pmFlag := fs.Bool("pm", true, "launch Pure PM mode (BS-PM-<project> workspace + codified team tabs, zero coding agents)")
	standaloneFlag := fs.Bool("standalone", false, "create a standalone BS-<repo> session without a PM")
	forceFlag := fs.Bool("force", false, "proceed even if unreachable hosts prevent verifying single-PM uniqueness (never overrides an existing live PM)")
	refreshFlag := fs.Bool("refresh", false, "safely bounce non-agent TUI panes (fleet/prs/issues/agents/tests) without disrupting active orchestrator panes")
	memberFlag := fs.String("member", "", "summon a codified team roster member (including on_demand specialists) into BS-PM-<project>")
	backendFlag := fs.String("backend", bsq.LookupEnv(getenv, "BSQ_BACKEND"), "agent backend: agy or claude (auto-detected if unset)")
	runtimeFlag := fs.String("runtime", bsq.LookupEnv(getenv, bsq.EnvRuntime), "session runtime: rex, tmux, or headless")
	maxParallelBuildersFlag := fs.Int("max-parallel-builders", 0, "maximum parallel builder workers (defaults to BSQ_MAX_PARALLEL_BUILDERS or 2)")
	mergePolicyFlag := fs.String("merge-policy", bsq.LookupEnv(getenv, "BSQ_MERGE_POLICY"), "CTO PR merge policy: auto, ci-green, or human-approval")
	cosModel := fs.String("cos-model", "", "model for interactive Chief of Staff pane")
	ctoModel := fs.String("cto-model", "", "model for persistent CTO /swarm worker")
	workerModel := fs.String("worker-model", "", "default model for /swarm builder workers")
	criticModel := fs.String("critic-model", "", "default model for adversarial /swarm critic reviewers")
	testCmd := fs.String("test-cmd", bsq.LookupEnv(getenv, "BSQ_TEST_CMD"), "override auto-detected test command")
	blinktAddr := fs.String("blinkt-addr", getenv("BLINKT_ADDR"), "Blinkt control API address")
	orgPackFlag := fs.String("org-pack", "", "optional read-only organisation pack directory (defaults to BSQ_ORG_PACK_DIR)")
	acornFlag := fs.String("acorn", "", "optional Acorn domain cartridge name (defaults to BSQ_ACORN)")
	yoloFlag := fs.Bool("yolo", bsq.ResolveYOLOEnv(getenv), "enable YOLO mode (auto-approve, fast PRs, zero escalations; keeps destructive-git & secrets safety floor)")

	if err := fs.Parse(args); err != nil {
		return parsedUpFlags{}, err
	}

	explicit := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })

	rest := fs.Args()
	workdir := "."
	var repos []string
	if len(rest) > 0 {
		workdir, repos = rest[0], rest[1:]
	}

	member := strings.TrimSpace(*memberFlag)
	pmExplicit, standaloneExplicit := explicit["pm"], explicit["standalone"]
	if pmExplicit && *pmFlag && standaloneExplicit && *standaloneFlag {
		return parsedUpFlags{}, errors.New("cannot combine --pm=true and --standalone")
	}
	if member != "" && (*standaloneFlag || (pmExplicit && !*pmFlag)) {
		if *standaloneFlag {
			return parsedUpFlags{}, errors.New("cannot combine --member with --standalone")
		}
		return parsedUpFlags{}, errors.New("cannot combine --member with --pm=false")
	}

	pm, standalone := *pmFlag, *standaloneFlag
	if *standaloneFlag {
		pm, standalone = false, true
	} else if pmExplicit && !*pmFlag {
		pm = false
		if !standaloneExplicit {
			standalone = true
		}
	} else if !pmExplicit && !standaloneExplicit && member == "" &&
		(bsq.ResolveBoolConfig(nil, workdir, "BSQ_UP_STANDALONE", false, getenv) ||
			bsq.ResolveBoolConfig(nil, workdir, bsq.EnvUpStandalone, bsq.DefaultUpStandalone, getenv)) {
		pm, standalone = false, true
	}

	var backend bsq.Backend
	if strings.TrimSpace(*backendFlag) != "" {
		var err error
		backend, err = bsq.ResolveBackend(*backendFlag)
		if err != nil {
			return parsedUpFlags{}, err
		}
	}
	rt, err := bsq.ResolveRuntimeConfig(*runtimeFlag, workdir, getenv)
	if err != nil {
		return parsedUpFlags{}, err
	}
	mergePolicy, err := bsq.ResolveMergePolicy(*mergePolicyFlag)
	if err != nil {
		return parsedUpFlags{}, err
	}

	return parsedUpFlags{
		Session: *session, Project: *projectFlag, PM: pm, Standalone: standalone,
		Force: *forceFlag, Refresh: *refreshFlag, Member: member, Backend: backend, Runtime: rt,
		MaxParallelBuilders: *maxParallelBuildersFlag, MergePolicy: mergePolicy,
		CosModel: *cosModel, CtoModel: *ctoModel, WorkerModel: *workerModel, CriticModel: *criticModel,
		TestCmd: *testCmd, BlinktAddr: *blinktAddr, OrgPackDir: strings.TrimSpace(*orgPackFlag),
		Acorn: strings.TrimSpace(*acornFlag), YOLO: *yoloFlag, Workdir: workdir, Repos: repos,
	}, nil
}
