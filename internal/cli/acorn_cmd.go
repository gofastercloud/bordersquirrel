package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/gofastercloud/bordersquirrel/internal/acorn"
	"github.com/gofastercloud/bordersquirrel/internal/bsq"
)

const acornInstallTimeout = 2 * time.Minute

func acornUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: bsq acorn <subcommand> [flags]

Subcommands:
  list       List available Acorn domain cartridges (--all, --tier <1|2|3|4|all>, --guide, --json, --org-pack <dir>)
  match      Match diff/files/issue/signals to recommended Acorn cartridges (--diff, --files, --issue, --signals, --json)
  show       Show details for a named Acorn cartridge (<name> [--json] [--org-pack <dir>])
  check      Run deterministic Layer-1 Acorn checks (<security|architect|devops|qa-engineer|web-designer|technical-writer|proof|studio-density|studio-overflow> [workdir] [--url <loopback-url>] [--json])
  init       Scaffold a new Tier 4 custom Acorn cartridge (<name> [--dir <path>] [--mode code|document|proof] [--tier 4] [--json])
  install    Install a user-tier Acorn cartridge from a Git URL or local directory (<git-url|local-path> [--force] [--json])
  remove     Remove an installed user-tier Acorn cartridge (<name> [--json])
  verify     Verify an Acorn cartridge directory or installed cartridge (<name|path> [--org-pack <dir>] [--json])
  standards  Analyse, initialise, and inspect coding and publishing standards (init, analyze, show)
  backfill   Plan or run Acorn-guided governance document backfill (--acorn, --workdir, --org-pack, --session, --dry-run, --json)`)
}

func runAcornCmd(args []string, stdout, stderr io.Writer) int {
	stdout, stderr = defaultStdio(stdout, stderr)
	if len(args) == 0 {
		acornUsage(stderr)
		return 2
	}
	sub, rest := strings.TrimSpace(args[0]), args[1:]
	switch sub {
	case "list":
		return runAcornListCmd(rest, stdout, stderr)
	case "match":
		return runAcornMatchCmd(rest, stdout, stderr)
	case "show":
		return runAcornShowCmd(rest, stdout, stderr)
	case "check":
		return runAcornCheckCmd(rest, stdout, stderr)
	case "init":
		return runAcornInitCmd(rest, stdout, stderr)
	case "install":
		return runAcornInstallCmd(rest, stdout, stderr)
	case "remove":
		return runAcornRemoveCmd(rest, stdout, stderr)
	case "verify":
		return runAcornVerifyCmd(rest, stdout, stderr)
	case "standards":
		return runStandardsCmd(rest, stdout, stderr)
	case "backfill":
		return runBackfillSubcommand(rest, stdout, stderr)
	case "-h", "--help", "help":
		acornUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "bsq acorn: unknown subcommand %q\n", sub)
		acornUsage(stderr)
		return 2
	}
}

func parseAcornSingleArg(fs *flag.FlagSet, args []string, errMsg, usageLine string, stderr io.Writer) (string, int, bool) {
	pos, err := parseFlagsMixed(fs, args)
	if err != nil {
		return "", flagExitCode(err), false
	}
	if len(pos) != 1 {
		fmt.Fprintln(stderr, errMsg)
		if usageLine != "" {
			fmt.Fprintln(stderr, usageLine)
		}
		return "", 2, false
	}
	return strings.TrimSpace(pos[0]), 0, true
}

type acornSummaryView struct {
	Name         string             `json:"name"`
	Tier         int                `json:"tier"`
	TierLabel    string             `json:"tier_label"`
	Aliases      []string           `json:"aliases,omitempty"`
	Version      string             `json:"version,omitempty"`
	Source       acorn.SourceKind   `json:"source"`
	SourceTier   string             `json:"source_tier,omitempty"`
	ArtifactMode acorn.ArtifactMode `json:"artifact_mode,omitempty"`
	Description  string             `json:"description,omitempty"`
}

type acornDetailView struct {
	Name          string                `json:"name"`
	Tier          int                   `json:"tier"`
	TierLabel     string                `json:"tier_label"`
	Aliases       []string              `json:"aliases,omitempty"`
	Version       string                `json:"version,omitempty"`
	Source        acorn.SourceKind      `json:"source"`
	ArtifactMode  acorn.ArtifactMode    `json:"artifact_mode,omitempty"`
	Models        *acorn.ModelDefaults  `json:"models,omitempty"`
	Description   string                `json:"description,omitempty"`
	Personas      []string              `json:"personas,omitempty"`
	Skills        []string              `json:"skills,omitempty"`
	GrantDefaults acorn.GrantDefaults   `json:"grant_defaults"`
	RevertCheck   bool                  `json:"revert_check"`
	Layer1Cmds    []acorn.Layer1Command `json:"layer1_commands,omitempty"`
	Runtime       acorn.RuntimeConfig   `json:"runtime"`
}

type acornRemoveView struct {
	Name        string `json:"name"`
	RemovedPath string `json:"removed_path"`
}

type acornInitResult struct {
	Name   string             `json:"name"`
	Tier   int                `json:"tier"`
	Mode   acorn.ArtifactMode `json:"mode"`
	Dir    string             `json:"dir"`
	Report acorn.VerifyReport `json:"report"`
}

func acornLoadOpts(orgPack, workdir string) acorn.LoadOptions {
	if workdir == "" {
		workdir = "."
	}
	return acorn.LoadOptions{
		OrgPackDir: bsq.ResolveOrgPackDir(strings.TrimSpace(orgPack), workdir, os.Getenv),
		Getenv:     os.Getenv,
	}
}

func formatSourceTier(s acorn.SourceKind) string {
	switch s {
	case acorn.SourceOrg:
		return "org-pack"
	case acorn.SourceUser:
		return "user"
	case acorn.SourceBuiltin:
		return "built-in"
	default:
		return string(s)
	}
}

func formatListOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

func formatModelOrInherit(model string) string {
	if strings.TrimSpace(model) == "" {
		return "inherit"
	}
	return model
}

func runAcornListCmd(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("acorn list", stderr)
	jsonFlag := fs.Bool("json", false, "output JSON array")
	allFlag := fs.Bool("all", false, "include built-in Tier 2 and Tier 3 cartridges")
	tierFlag := fs.String("tier", "", "filter by tier (1, 2, 3, 4, or all)")
	guideFlag := fs.Bool("guide", false, "output compact Acorn routing decision table")
	orgPackFlag := fs.String("org-pack", "", "optional organisation pack directory (defaults to BSQ_ORG_PACK_DIR)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "bsq acorn list: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	filterAll, filterTier := *allFlag, 0
	if rawTier := strings.TrimSpace(*tierFlag); rawTier != "" {
		if strings.EqualFold(rawTier, "all") {
			filterAll = true
		} else {
			n, err := strconv.Atoi(strings.TrimPrefix(strings.ToLower(rawTier), "tier-"))
			if err != nil || n < acorn.TierCore || n > acorn.TierCustom {
				fmt.Fprintf(stderr, "bsq acorn list: invalid --tier %q (must be 1, 2, 3, 4, or all)\n", rawTier)
				return 2
			}
			filterTier = n
		}
	}

	allSummaries, err := acorn.List(acornLoadOpts(*orgPackFlag, "."))
	if err != nil {
		fmt.Fprintf(stderr, "bsq acorn list: %v\n", err)
		return 1
	}

	summaries := make([]acorn.Summary, 0, len(allSummaries))
	for _, s := range allSummaries {
		if (filterTier > 0 && s.Tier == filterTier) || (filterTier == 0 && (filterAll || s.Tier == acorn.TierCore || s.Source == acorn.SourceUser || s.Source == acorn.SourceOrg)) {
			summaries = append(summaries, s)
		}
	}

	if *jsonFlag {
		views := make([]acornSummaryView, 0, len(summaries))
		for _, s := range summaries {
			views = append(views, acornSummaryView{
				Name: s.Name, Tier: s.Tier, TierLabel: acorn.FormatTierLabel(s.Tier),
				Aliases: s.Aliases, Version: s.Version, Source: s.Source,
				SourceTier: formatSourceTier(s.Source), ArtifactMode: s.ArtifactMode, Description: s.Description,
			})
		}
		return writeJSON(stdout, stderr, "bsq acorn list", views)
	}
	if *guideFlag {
		table := acorn.RenderSummaryDecisionTable(summaries)
		if table == "" {
			fmt.Fprintln(stdout, "No Acorn cartridges with routing metadata installed.")
			return 0
		}
		fmt.Fprintln(stdout, table)
		return 0
	}
	if len(summaries) == 0 {
		fmt.Fprintln(stdout, "No Acorn cartridges installed.")
		return 0
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tTIER\tVERSION\tSOURCE\tMODE\tDESCRIPTION")
	for _, s := range summaries {
		version := strings.TrimSpace(s.Version)
		if version == "" {
			version = "-"
		}
		mode := string(s.ArtifactMode)
		if mode == "" {
			mode = string(acorn.ArtifactModeCode)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", s.Name, acorn.FormatTierLabel(s.Tier), version, formatSourceTier(s.Source), mode, s.Description)
	}
	_ = tw.Flush()
	return 0
}

func runAcornShowCmd(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("acorn show", stderr)
	jsonFlag := fs.Bool("json", false, "output JSON")
	orgPackFlag := fs.String("org-pack", "", "optional organisation pack directory (defaults to BSQ_ORG_PACK_DIR)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "bsq acorn show: requires <name>")
		return 2
	}

	ac, err := acorn.Load(strings.TrimSpace(fs.Arg(0)), acornLoadOpts(*orgPackFlag, "."))
	if err != nil {
		fmt.Fprintf(stderr, "bsq acorn show: %v\n", err)
		return 1
	}
	if ac.LoadedViaAlias != "" {
		fmt.Fprintf(stderr, "warning: acorn %q is deprecated; use %q instead\n", ac.LoadedViaAlias, ac.Manifest.Name)
	}

	personas := make([]string, 0, len(ac.Personas))
	for role := range ac.Personas {
		personas = append(personas, role)
	}
	sort.Strings(personas)

	skills := make([]string, 0, len(ac.Skills))
	for _, sk := range ac.Skills {
		skills = append(skills, sk.Name)
	}
	sort.Strings(skills)

	mode := ac.Manifest.ArtifactMode
	if mode == "" {
		mode = acorn.ArtifactModeCode
	}
	revertCheck := ac.Manifest.Verify.EffectiveRevertCheck(mode)

	if *jsonFlag {
		return writeJSON(stdout, stderr, "bsq acorn show", acornDetailView{
			Name: ac.Manifest.Name, Tier: ac.Manifest.Tier, TierLabel: acorn.FormatTierLabel(ac.Manifest.Tier),
			Aliases: ac.Manifest.Aliases, Version: ac.Manifest.Version, Source: ac.Source,
			ArtifactMode: mode, Models: ac.Manifest.Models, Description: ac.Manifest.Description,
			Personas: personas, Skills: skills, GrantDefaults: ac.Manifest.GrantDefaults,
			RevertCheck: revertCheck, Layer1Cmds: ac.Manifest.Verify.Layer1Commands, Runtime: ac.Manifest.Runtime,
		})
	}

	fmt.Fprintf(stdout, "Name:          %s\nTier:          %s\n", ac.Manifest.Name, acorn.FormatTierLabel(ac.Manifest.Tier))
	if len(ac.Manifest.Aliases) > 0 {
		fmt.Fprintf(stdout, "Aliases:       %s\n", strings.Join(ac.Manifest.Aliases, ", "))
	}
	if ac.Manifest.Version != "" {
		fmt.Fprintf(stdout, "Version:       %s\n", ac.Manifest.Version)
	}
	fmt.Fprintf(stdout, "Source:        %s\nArtifact Mode: %s\n", ac.Source, mode)
	if m := ac.Manifest.Models; m != nil && (m.CoS != "" || m.CTO != "" || m.Worker != "" || m.Critic != "") {
		fmt.Fprintf(stdout, "Models:        cos=%s cto=%s worker=%s critic=%s\n",
			formatModelOrInherit(m.CoS), formatModelOrInherit(m.CTO), formatModelOrInherit(m.Worker), formatModelOrInherit(m.Critic))
	} else {
		fmt.Fprintln(stdout, "Models:        inherit")
	}
	if ac.Manifest.Description != "" {
		fmt.Fprintf(stdout, "Description:   %s\n", ac.Manifest.Description)
	}
	fmt.Fprintf(stdout, "Personas:      %s\nSkills:        %s\n", formatListOrNone(personas), formatListOrNone(skills))
	fmt.Fprintf(stdout, "Grant Defaults: read_only_repo=%t allow_web_research=%t allowed_write_globs=%s locked_globs=%s\n",
		ac.Manifest.GrantDefaults.ReadOnlyRepo, ac.Manifest.GrantDefaults.AllowWebResearch,
		formatListOrNone(ac.Manifest.GrantDefaults.AllowedWriteGlobs), formatListOrNone(ac.Manifest.GrantDefaults.LockedGlobs))
	fmt.Fprintf(stdout, "Verify:        revert_check=%t layer1_commands=%d\n", revertCheck, len(ac.Manifest.Verify.Layer1Commands))
	for _, cmd := range ac.Manifest.Verify.Layer1Commands {
		fmt.Fprintf(stdout, "  - %s: %s %s\n", cmd.Name, cmd.Command, strings.Join(cmd.Args, " "))
	}
	fmt.Fprintf(stdout, "Runtime:       preview_port=%t watchdog_active_procs=%s\n",
		ac.Manifest.Runtime.PreviewPort, formatListOrNone(ac.Manifest.Runtime.WatchdogActiveProcs))
	if len(ac.Manifest.Runtime.DoctorBinaries) > 0 {
		fmt.Fprintln(stdout, "Doctor Binaries:")
		for _, bin := range ac.Manifest.Runtime.DoctorBinaries {
			req := "optional"
			if bin.Required {
				req = "required"
			}
			if bin.Install != "" {
				fmt.Fprintf(stdout, "  - %s (%s, install: %s)\n", bin.Name, req, bin.Install)
			} else {
				fmt.Fprintf(stdout, "  - %s (%s)\n", bin.Name, req)
			}
		}
	}
	return 0
}

func runAcornCheckCmd(args []string, stdout, stderr io.Writer) int {
	const checkUsage = "Usage: bsq acorn check <acorn-name> [workdir] [--url <loopback-url>] [--cmd <preview-cmd>] [--out <artifact-dir>] [--skip-playwright] [--json]"
	fs := newFlagSet("acorn check", stderr)
	urlFlag := fs.String("url", "", "loopback preview URL for web-designer or visual-reviewer")
	cmdFlag := fs.String("cmd", "", "preview server command for visual-reviewer")
	outFlag := fs.String("out", "", "artifact output directory for visual-reviewer screenshots")
	skipPlaywrightFlag := fs.Bool("skip-playwright", false, "skip command/browser checks in verifier")
	jsonFlag := fs.Bool("json", false, "output JSON report")
	fs.Usage = func() { fmt.Fprintln(stdout, checkUsage) }

	positional, err := parseFlagsMixed(fs, args)
	if err != nil {
		return flagExitCode(err)
	}
	if len(positional) == 0 || len(positional) > 2 || strings.TrimSpace(positional[0]) == "" {
		fmt.Fprintln(stderr, checkUsage)
		return 2
	}

	checkName := strings.TrimSpace(positional[0])
	workdir := "."
	if len(positional) == 2 && strings.TrimSpace(positional[1]) != "" {
		workdir = positional[1]
	}

	previewURL := strings.TrimSpace(*urlFlag)
	if previewURL != "" {
		if err := validateLoopbackPreviewURL(previewURL); err != nil {
			fmt.Fprintf(stderr, "bsq acorn check %s: %v\n", checkName, err)
			return 1
		}
	}

	ac, err := acorn.Load(checkName, acornLoadOpts(os.Getenv("BSQ_ORG_PACK_DIR"), workdir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "invalid") {
			fmt.Fprintf(stderr, "bsq acorn check: unknown check %q (%v)\n", checkName, err)
			return 2
		}
		fmt.Fprintf(stderr, "bsq acorn check %s: %v\n", checkName, err)
		return 1
	}
	if ac.LoadedViaAlias != "" {
		fmt.Fprintf(stderr, "warning: acorn check %q is deprecated; use %q instead\n", ac.LoadedViaAlias, ac.Manifest.Name)
	}

	report, err := acorn.RunVerifier(workdir, ac.Manifest.Verify, acorn.VerifierOptions{
		SkipCommands: *skipPlaywrightFlag,
		AcornName:    ac.Manifest.Name,
		PreviewURL:   previewURL,
		PreviewCmd:   strings.TrimSpace(*cmdFlag),
		OutDir:       strings.TrimSpace(*outFlag),
		CartridgeDir: ac.RootDir,
	})
	if err != nil {
		fmt.Fprintf(stderr, "bsq acorn check %s: %v\n", ac.Manifest.Name, err)
		return 1
	}

	if *jsonFlag {
		if code := writeJSON(stdout, stderr, "bsq acorn check "+ac.Manifest.Name, report); code != 0 {
			return code
		}
	} else {
		for _, f := range report.Findings {
			fmt.Fprintf(stdout, "%s:%d:1: %s: [%s] %s\n", f.File, f.Line, strings.ToLower(f.Severity), f.Rule, f.Message)
		}
		if len(report.SkippedCommands) > 0 {
			fmt.Fprintf(stdout, "skipped commands: %s\n", strings.Join(report.SkippedCommands, ", "))
		}
	}
	if !report.Passed {
		return 1
	}
	return 0
}

func validateLoopbackPreviewURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid preview URL %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("preview URL %q must use http or https scheme", raw)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("preview URL %q must target a loopback host (127.0.0.1, ::1, or localhost)", raw)
}

func runAcornInstallCmd(args []string, stdout, stderr io.Writer) int {
	const installUsage = "Usage: bsq acorn install <git-url|local-path> [--force] [--json]"
	fs := newFlagSet("acorn install", stderr)
	forceFlag := fs.Bool("force", false, "overwrite an existing user-tier Acorn cartridge")
	jsonFlag := fs.Bool("json", false, "output JSON install result")
	fs.Usage = func() { fmt.Fprintln(stdout, installUsage) }

	source, code, ok := parseAcornSingleArg(fs, args, "bsq acorn install: requires <git-url|local-path>", installUsage, stderr)
	if !ok {
		return code
	}

	ctx, cancel := context.WithTimeout(context.Background(), acornInstallTimeout)
	defer cancel()

	res, err := acorn.Install(ctx, source, acorn.InstallOptions{Force: *forceFlag, Getenv: os.Getenv})
	if err != nil {
		return errExit(stderr, "bsq acorn install", err)
	}
	if *jsonFlag {
		return writeJSON(stdout, stderr, "bsq acorn install", res)
	}
	version := strings.TrimSpace(res.Version)
	if version == "" {
		version = "-"
	}
	src := res.Source
	if res.Ref != "" {
		src = fmt.Sprintf("%s (@%s)", res.Source, res.Ref)
	}
	fmt.Fprintf(stdout, "Installed Acorn: %s (version: %s)\nSource:          %s\nInstall Path:    %s\nVerified:        %d personas, %d skills\n",
		res.Name, version, src, res.InstallDir, res.Report.PersonaCount, res.Report.SkillCount)
	return 0
}

func runAcornRemoveCmd(args []string, stdout, stderr io.Writer) int {
	const removeUsage = "Usage: bsq acorn remove <name> [--json]"
	fs := newFlagSet("acorn remove", stderr)
	jsonFlag := fs.Bool("json", false, "output JSON removal result")
	fs.Usage = func() { fmt.Fprintln(stdout, removeUsage) }

	name, code, ok := parseAcornSingleArg(fs, args, "bsq acorn remove: requires <name>", removeUsage, stderr)
	if !ok {
		return code
	}
	removedPath, err := acorn.Remove(name, acorn.InstallOptions{Getenv: os.Getenv})
	if err != nil {
		return errExit(stderr, "bsq acorn remove", err)
	}
	if *jsonFlag {
		return writeJSON(stdout, stderr, "bsq acorn remove", acornRemoveView{Name: name, RemovedPath: removedPath})
	}
	fmt.Fprintf(stdout, "Removed user Acorn %q (%s)\n", name, removedPath)
	return 0
}

func runAcornVerifyCmd(args []string, stdout, stderr io.Writer) int {
	const verifyUsage = "Usage: bsq acorn verify <name|path> [--org-pack <dir>] [--json]"
	fs := newFlagSet("acorn verify", stderr)
	orgPackFlag := fs.String("org-pack", "", "optional organisation pack directory (defaults to BSQ_ORG_PACK_DIR)")
	jsonFlag := fs.Bool("json", false, "output JSON verification report")
	fs.Usage = func() { fmt.Fprintln(stdout, verifyUsage) }

	target, code, ok := parseAcornSingleArg(fs, args, "bsq acorn verify: requires <name|path>", verifyUsage, stderr)
	if !ok {
		return code
	}

	var report acorn.VerifyReport
	var err error
	if isVerifyPathTarget(target) {
		report, err = acorn.VerifyPath(expandLeadingTilde(target))
	} else {
		report, err = acorn.VerifyInstalled(target, acornLoadOpts(*orgPackFlag, "."))
	}
	if err != nil {
		return errExit(stderr, "bsq acorn verify", err)
	}
	if *jsonFlag {
		if code := writeJSON(stdout, stderr, "bsq acorn verify", report); code != 0 {
			return code
		}
	} else {
		name := strings.TrimSpace(report.Name)
		if name == "" {
			name = "-"
		}
		fmt.Fprintf(stdout, "Name:      %s\n", name)
		if report.Version != "" {
			fmt.Fprintf(stdout, "Version:   %s\n", report.Version)
		}
		if report.Source != "" {
			fmt.Fprintf(stdout, "Source:    %s\n", formatSourceTier(report.Source))
		}
		status := "PASSED"
		if !report.Passed {
			status = "FAILED"
		}
		fmt.Fprintf(stdout, "Path:      %s\nStatus:    %s\nPersonas:  %d\nSkills:    %d\n",
			report.Path, status, report.PersonaCount, report.SkillCount)
		if len(report.Issues) > 0 {
			fmt.Fprintln(stdout, "Findings:")
			for _, iss := range report.Issues {
				if iss.Path != "" {
					fmt.Fprintf(stdout, "  - [%s] %s (%s): %s\n", iss.Severity, iss.Code, iss.Path, iss.Message)
				} else {
					fmt.Fprintf(stdout, "  - [%s] %s: %s\n", iss.Severity, iss.Code, iss.Message)
				}
			}
		}
	}
	if !report.Passed {
		return 1
	}
	return 0
}

func isVerifyPathTarget(arg string) bool {
	if strings.HasPrefix(arg, ".") || strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "~") || strings.ContainsAny(arg, `/\`) {
		return true
	}
	info, err := os.Stat(arg)
	return err == nil && info.IsDir()
}

func expandLeadingTilde(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p
	}
	home := strings.TrimSpace(os.Getenv("HOME"))
	if home == "" {
		var err error
		if home, err = os.UserHomeDir(); err != nil {
			return p
		}
	}
	if p == "~" {
		return home
	}
	return filepath.Join(home, p[2:])
}

func runAcornInitCmd(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("acorn init", stderr)
	dirFlag := fs.String("dir", "", "target directory for the new Acorn cartridge (defaults to ./<name>)")
	modeFlag := fs.String("mode", string(acorn.ArtifactModeCode), "artifact mode (code, document, or proof)")
	tierFlag := fs.Int("tier", acorn.TierCustom, "acorn tier (1..4, default 4)")
	jsonFlag := fs.Bool("json", false, "output JSON")

	name, code, ok := parseAcornSingleArg(fs, args, "bsq acorn init: requires <name> [--dir <path>] [--mode code|document|proof] [--tier 4] [--json]", "", stderr)
	if !ok {
		return code
	}
	if err := acorn.ValidateName(name); err != nil {
		fmt.Fprintf(stderr, "bsq acorn init: %v\n", err)
		return 2
	}

	mode := acorn.ArtifactMode(strings.TrimSpace(*modeFlag))
	switch mode {
	case acorn.ArtifactModeCode, acorn.ArtifactModeDocument, acorn.ArtifactModeProof:
	default:
		fmt.Fprintf(stderr, "bsq acorn init: invalid --mode %q (must be code, document, or proof)\n", *modeFlag)
		return 2
	}
	if *tierFlag < acorn.TierCore || *tierFlag > acorn.TierCustom {
		fmt.Fprintf(stderr, "bsq acorn init: invalid --tier %d (must be between 1 and 4)\n", *tierFlag)
		return 2
	}

	targetDir := strings.TrimSpace(*dirFlag)
	if targetDir == "" {
		targetDir = filepath.Join(".", name)
	}
	absTarget, err := filepath.Abs(expandLeadingTilde(targetDir))
	if err != nil {
		fmt.Fprintf(stderr, "bsq acorn init: resolve dir: %v\n", err)
		return 1
	}
	if _, err := os.Stat(filepath.Join(absTarget, "acorn.json")); err == nil {
		fmt.Fprintf(stderr, "bsq acorn init: %s already contains acorn.json\n", absTarget)
		return 1
	}
	if err := scaffoldAcornCartridge(absTarget, name, mode, *tierFlag); err != nil {
		fmt.Fprintf(stderr, "bsq acorn init: %v\n", err)
		return 1
	}

	report, err := acorn.VerifyPath(absTarget)
	if err != nil {
		fmt.Fprintf(stderr, "bsq acorn init: verify %s: %v\n", absTarget, err)
		return 1
	}
	if !report.Passed {
		fmt.Fprintf(stderr, "bsq acorn init: scaffolded cartridge failed verification: %+v\n", report.Issues)
		return 1
	}

	if *jsonFlag {
		return writeJSON(stdout, stderr, "bsq acorn init", acornInitResult{
			Name: name, Tier: *tierFlag, Mode: mode, Dir: absTarget, Report: report,
		})
	}
	fmt.Fprintf(stdout, "Initialised Tier %d Acorn %q (%s) at %s\nVerified: %d personas, %d skill(s)\nNext: bsq acorn install %s\n",
		*tierFlag, name, mode, absTarget, report.PersonaCount, report.SkillCount, absTarget)
	return 0
}

func scaffoldAcornCartridge(dir string, name string, mode acorn.ArtifactMode, tier int) error {
	for _, sub := range []string{dir, filepath.Join(dir, "personas"), filepath.Join(dir, "skills", name)} {
		if err := os.MkdirAll(sub, 0o755); err != nil {
			return fmt.Errorf("create dir %s: %w", sub, err)
		}
	}
	revertCheck := mode == acorn.ArtifactModeCode
	manifest := acorn.Manifest{
		Name: name, Version: "0.1.0", Tier: tier,
		Description:   fmt.Sprintf("Custom %s Acorn cartridge (%s mode).", name, mode),
		ArtifactMode:  mode,
		GrantDefaults: acorn.GrantDefaults{},
		Verify:        acorn.VerifyConfig{RevertCheck: &revertCheck},
	}
	rawManifest, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal acorn.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "acorn.json"), append(rawManifest, '\n'), 0o644); err != nil {
		return fmt.Errorf("write acorn.json: %w", err)
	}

	files := map[string]string{
		filepath.Join(dir, "personas", "cos.md"):       fmt.Sprintf("# %s Lead (`cos`)\n\nTranslate user goals into crisp requirements, constraints, and acceptance criteria for `--acorn %s`.\n", name, name),
		filepath.Join(dir, "personas", "cto.md"):       fmt.Sprintf("# %s Architect (`cto`)\n\nDecompose work into focused builder PRs, enforce domain standards, and delegate cold review to Critics.\n", name),
		filepath.Join(dir, "personas", "builder.md"):   fmt.Sprintf("# %s Builder (`builder`)\n\nImplement assigned tasks within owned file globs and run verification checks before opening a PR.\n", name),
		filepath.Join(dir, "personas", "critic.md"):    fmt.Sprintf("# %s Critic (`critic`)\n\nReview PRs cold against `critic-rubric.md`, classifying findings as `BLOCKING` or `ADVISORY`.\n", name),
		filepath.Join(dir, "critic-rubric.md"):         fmt.Sprintf("# Critic Rubric (`%s`)\n\n## BLOCKING\n1. Fails domain correctness, security, or verification checks.\n\n## ADVISORY\n1. Non-blocking clarity or style improvements.\n", name),
		filepath.Join(dir, "skills", name, "SKILL.md"): fmt.Sprintf("---\nname: %s\ndescription: Domain workflow and verification standards for the %s Acorn.\n---\n\n# %s Workflow\n\nDocument domain rules, verification commands, and output contracts here.\n", name, name, name),
	}
	for p, content := range files {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", p, err)
		}
	}
	return nil
}

type acornMatchDeps struct {
	diffFiles func(ctx context.Context, workdir, diffRange string) ([]string, error)
	issueText func(ctx context.Context, workdir string, issueNum int) (string, error)
}

func runAcornMatchCmd(args []string, stdout, stderr io.Writer) int {
	return runAcornMatchCmdWithDeps(args, stdout, stderr, acornMatchDeps{
		diffFiles: gitDiffChangedFiles,
		issueText: fetchIssueTitleAndBody,
	})
}

func runAcornMatchCmdWithDeps(args []string, stdout, stderr io.Writer, deps acornMatchDeps) int {
	const matchUsage = "Usage: bsq acorn match [--diff <range> | --files <paths> | --issue <N> | --signals <terms>] [--workdir <dir>] [--org-pack <dir>] [--json]"
	fs := newFlagSet("acorn match", stderr)
	diffFlag := fs.String("diff", "", "git diff range (e.g. main..HEAD, HEAD~1, staged)")
	filesFlag := fs.String("files", "", "comma-separated file paths")
	issueFlag := fs.Int("issue", 0, "GitHub issue number to match against title and body")
	signalsFlag := fs.String("signals", "", "comma-separated signal terms")
	workdirFlag := fs.String("workdir", ".", "repository working directory")
	orgPackFlag := fs.String("org-pack", "", "optional organisation pack directory (defaults to BSQ_ORG_PACK_DIR)")
	jsonFlag := fs.Bool("json", false, "output JSON array")
	fs.Usage = func() { fmt.Fprintln(stdout, matchUsage) }

	pos, err := parseFlagsMixed(fs, args)
	if err != nil {
		return flagExitCode(err)
	}

	diffRange := strings.TrimSpace(*diffFlag)
	files := splitCSVItems(*filesFlag)
	for _, p := range pos {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			files = append(files, trimmed)
		}
	}
	signals := splitCSVItems(*signalsFlag)
	issueNum := *issueFlag
	if issueNum < 0 {
		fmt.Fprintf(stderr, "bsq acorn match: invalid --issue %d (must be positive)\n", issueNum)
		return 2
	}
	if diffRange == "" && len(files) == 0 && issueNum == 0 && len(signals) == 0 {
		fmt.Fprintln(stderr, "bsq acorn match: specify at least one of --diff, --files, --issue, or --signals")
		fmt.Fprintln(stderr, matchUsage)
		return 2
	}

	workdir := strings.TrimSpace(*workdirFlag)
	if workdir == "" {
		workdir = "."
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if diffRange != "" {
		changed, err := deps.diffFiles(ctx, workdir, diffRange)
		if err != nil {
			return errExit(stderr, "bsq acorn match", err)
		}
		files = append(files, changed...)
	}

	var text string
	if issueNum > 0 {
		txt, err := deps.issueText(ctx, workdir, issueNum)
		if err != nil {
			return errExit(stderr, "bsq acorn match", err)
		}
		text = txt
	}

	acorns, err := acorn.LoadAll(acornLoadOpts(*orgPackFlag, workdir))
	if err != nil {
		return errExit(stderr, "bsq acorn match", err)
	}
	results := acorn.MatchAcorns(acorns, acorn.MatchInput{
		Files:   files,
		Signals: signals,
		Text:    text,
	})
	if *jsonFlag {
		if results == nil {
			results = []acorn.MatchResult{}
		}
		return writeJSON(stdout, stderr, "bsq acorn match", results)
	}
	if len(results) == 0 {
		fmt.Fprintln(stdout, "No matching Acorn cartridges.")
		return 0
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tTIER\tSCORE\tMATCHED\tWHEN TO USE")
	for _, r := range results {
		var matched []string
		if len(r.MatchedFiles) > 0 {
			matched = append(matched, fmt.Sprintf("files=%s", strings.Join(r.MatchedFiles, ",")))
		}
		if len(r.MatchedSignals) > 0 {
			matched = append(matched, fmt.Sprintf("signals=%s", strings.Join(r.MatchedSignals, ",")))
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", r.Name, acorn.FormatTierLabel(r.Tier), r.Score, strings.Join(matched, " "), r.WhenToUse)
	}
	_ = tw.Flush()
	return 0
}

func splitCSVItems(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func gitDiffChangedFiles(ctx context.Context, workdir, diffRange string) ([]string, error) {
	if strings.ContainsAny(diffRange, "\x00\r\n") {
		return nil, errors.New("invalid --diff range")
	}
	if strings.HasPrefix(diffRange, "-") && diffRange != "--staged" && diffRange != "--cached" {
		return nil, fmt.Errorf("invalid --diff range %q", diffRange)
	}
	args := []string{"-C", workdir, "diff", "--name-only"}
	if diffRange == "staged" {
		args = append(args, "--staged")
	} else {
		args = append(args, diffRange)
	}
	out, err := exec.CommandContext(ctx, "git", args...).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("git diff %q: %w (%s)", diffRange, err, strings.TrimSpace(string(out)))
	}
	var files []string
	for _, line := range strings.Split(string(out), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			files = append(files, trimmed)
		}
	}
	return files, nil
}

func fetchIssueTitleAndBody(ctx context.Context, workdir string, issueNum int) (string, error) {
	args := []string{"issue", "view", strconv.Itoa(issueNum), "--json", "title,body"}
	bin := "gh"
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		bin = exe
		args = append([]string{"gh"}, args...)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = workdir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("fetch issue #%d: %w (%s)", issueNum, err, strings.TrimSpace(string(out)))
	}
	var parsed struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return "", fmt.Errorf("parse issue #%d JSON: %w", issueNum, err)
	}
	return strings.TrimSpace(parsed.Title + "\n" + parsed.Body), nil
}
