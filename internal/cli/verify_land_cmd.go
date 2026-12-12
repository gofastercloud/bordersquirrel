package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/gofastercloud/bordersquirrel/internal/acorn"
	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/gate"
)

type visualModeFlag string

func (v *visualModeFlag) String() string {
	if v == nil || *v == "" {
		return "auto"
	}
	return string(*v)
}

func (v *visualModeFlag) Set(s string) error {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.EqualFold(trimmed, "true") {
		*v = "on"
		return nil
	}
	if strings.EqualFold(trimmed, "false") {
		*v = "off"
		return nil
	}
	norm, err := gate.ResolveVisualMode(trimmed)
	if err != nil {
		return err
	}
	*v = visualModeFlag(norm)
	return nil
}

func (v *visualModeFlag) IsBoolFlag() bool {
	return true
}

func verifyAndLandUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: bsq verify-and-land <PR#> [flags]

Flags:
  --max-bounces N                        Maximum Critic bounce rounds before aborting (default 3)
  --format yaml|json                     Receipt output format (default yaml)
  --merge-policy auto|ci-green|human-approval  Merge policy override
  --workdir <dir>                        Repository working directory (default .)
  --dry-run                              Run Critic, MQ, and CI checks without commenting or merging
  --visual[=auto|on|off]                 Run visual-reviewer UI gate (auto on UI PRs; --visual sets on)
  --visual-cmd <cmd>                     Preview server command for visual-reviewer gate
  --visual-url <url>                     Preview URL for visual-reviewer gate`)
}

type verifyAndLandDeps struct {
	runner         func(context.Context, gate.VerifyAndLandOptions) (gate.VerifyAndLandReceipt, error)
	prChangedFiles func(context.Context, string, int) ([]string, error)
}

func runVerifyAndLandCmd(args []string, stdout, stderr io.Writer) int {
	return runVerifyAndLandCmdWithDeps(args, stdout, stderr, verifyAndLandDeps{
		runner:         gate.RunVerifyAndLand,
		prChangedFiles: fetchPRChangedFiles,
	})
}

func runVerifyAndLandCmdWithRunner(
	args []string,
	stdout, stderr io.Writer,
	runner func(context.Context, gate.VerifyAndLandOptions) (gate.VerifyAndLandReceipt, error),
) int {
	return runVerifyAndLandCmdWithDeps(args, stdout, stderr, verifyAndLandDeps{runner: runner})
}

func runVerifyAndLandCmdWithDeps(
	args []string,
	stdout, stderr io.Writer,
	deps verifyAndLandDeps,
) int {
	stdout, stderr = defaultStdio(stdout, stderr)
	runner := deps.runner
	if runner == nil {
		runner = gate.RunVerifyAndLand
	}

	fs := newFlagSet("verify-and-land", stderr)
	maxBouncesFlag := fs.Int("max-bounces", 0, "maximum Critic bounce rounds")
	formatFlag := fs.String("format", "yaml", "output format: yaml or json")
	policyFlag := fs.String("merge-policy", "", "merge policy: auto, ci-green, or human-approval")
	workdirFlag := fs.String("workdir", ".", "repository working directory")
	dryRunFlag := fs.Bool("dry-run", false, "run verification without commenting or merging")
	visualMode := visualModeFlag("auto")
	fs.Var(&visualMode, "visual", "run visual-reviewer UI gate: auto, on, or off (--visual sets on)")
	visualCmdFlag := fs.String("visual-cmd", "", "preview server command for visual-reviewer gate")
	visualURLFlag := fs.String("visual-url", "", "preview URL for visual-reviewer gate")

	// Support both `bsq verify-and-land <PR#> [flags]` and `bsq verify-and-land [flags] <PR#>`.
	pos, err := parseFlagsMixed(fs, args)
	if err != nil {
		return flagExitCode(err)
	}
	if len(pos) == 0 {
		verifyAndLandUsage(stderr)
		return 2
	}
	prNumber, err := strconv.Atoi(pos[0])
	if err != nil || prNumber <= 0 {
		fmt.Fprintf(stderr, "bsq verify-and-land: invalid PR number %q\n", pos[0])
		return 2
	}

	format := strings.ToLower(strings.TrimSpace(*formatFlag))
	if format == "" {
		format = "yaml"
	}
	if format != "yaml" && format != "json" {
		fmt.Fprintf(stderr, "bsq verify-and-land: unsupported --format %q (must be yaml or json)\n", *formatFlag)
		return 2
	}

	workdir := strings.TrimSpace(*workdirFlag)
	resolvedVisualMode := visualMode.String()
	if resolvedVisualMode == "auto" && deps.prChangedFiles != nil {
		if changed, err := deps.prChangedFiles(context.Background(), workdir, prNumber); err == nil && len(changed) > 0 {
			if isVisualGateSpecialistMatched(changed, acornLoadOpts("", workdir)) {
				resolvedVisualMode = "on"
			}
		}
	}

	receipt, runErr := runner(context.Background(), gate.VerifyAndLandOptions{
		Workdir:       workdir,
		PRNumber:      prNumber,
		MaxBounces:    *maxBouncesFlag,
		MergePolicy:   bsq.MergePolicy(strings.TrimSpace(*policyFlag)),
		Format:        format,
		DryRun:        *dryRunFlag,
		Session:       bsq.ResolveSessionEnv(os.Getenv),
		VisualMode:    resolvedVisualMode,
		VisualCommand: strings.TrimSpace(*visualCmdFlag),
		VisualURL:     strings.TrimSpace(*visualURLFlag),
	})
	formatted, fmtErr := gate.FormatVerifyAndLandReceipt(receipt, format)
	if fmtErr != nil {
		fmt.Fprintf(stderr, "bsq verify-and-land: %v\n", fmtErr)
		return 1
	}
	_, _ = fmt.Fprint(stdout, formatted)
	if runErr != nil {
		return 1
	}
	return 0
}

// matchVerifyLandSpecialists selects specialist Acorn cartridges whose routing
// globs match the given PR/diff file paths.
func matchVerifyLandSpecialists(files []string, opts acorn.LoadOptions) ([]acorn.MatchResult, error) {
	if len(files) == 0 {
		return nil, nil
	}
	acorns, err := acorn.LoadAll(opts)
	if err != nil {
		return nil, err
	}
	return acorn.MatchAcorns(acorns, acorn.MatchInput{Files: files}), nil
}

// isVisualGateSpecialistMatched reports whether the declarative Acorn router
// selects visual-reviewer for the given changed files.
func isVisualGateSpecialistMatched(files []string, opts acorn.LoadOptions) bool {
	matches, err := matchVerifyLandSpecialists(files, opts)
	if err != nil {
		return false
	}
	for _, m := range matches {
		if m.Name == "visual-reviewer" {
			return true
		}
	}
	return false
}

func fetchPRChangedFiles(ctx context.Context, workdir string, prNumber int) ([]string, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	args := []string{"pr", "diff", strconv.Itoa(prNumber), "--name-only"}
	bin := "gh"
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		bin = exe
		args = append([]string{"gh"}, args...)
	}
	cmd := exec.CommandContext(cctx, bin, args...)
	if workdir != "" {
		cmd.Dir = workdir
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, err
	}
	var files []string
	for _, line := range strings.Split(string(out), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			files = append(files, trimmed)
		}
	}
	return files, nil
}
