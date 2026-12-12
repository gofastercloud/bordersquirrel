package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gofastercloud/bordersquirrel/internal/bsq"
)

// ActionKind classifies a normalised tool invocation across agy and claude backends.
type ActionKind string

const (
	ActionFileRead   ActionKind = "file_read"
	ActionFileWrite  ActionKind = "file_write"
	ActionShellExec  ActionKind = "shell_exec"
	ActionSwarmSpawn ActionKind = "swarm_spawn"
	ActionOther      ActionKind = "other"
)

// ToolAction is the backend-agnostic representation of a tool call.
type ToolAction struct {
	Kind        ActionKind
	ToolName    string
	Path        string
	Paths       []string
	Command     string
	SwarmAction string
	SpawnName   string
}

// PolicyRequest holds all inputs required for strictly in-process PreToolUse evaluation.
type PolicyRequest struct {
	Role                   string
	Grant                  *WorktreeGrant
	FailClosed             bool
	DenyReason             string
	Cwd                    string
	ToolName               string
	Args                   map[string]any
	MergePolicy            string
	AllowWildcardBind      bool
	ScratchDir             string
	ArtifactDir            string
	GrantKeyPath           string
	HomeDir                string
	XDGStateHome           string
	XDGConfigHome          string
	OrgForbiddenGlobs      []string
	AcornReadOnlyRepo      bool
	AcornAllowedWriteGlobs []string
	AcornLockedGlobs       []string
	AcornAllowWebResearch  bool
	SemVerProber           SemVerProber
	SemVerOverrideReason   string
	RequireBuilderGrant    bool
	ActiveBuilders         int
	MaxParallelBuilders    int
	CriticStatus           string
	RequireCriticStatus    bool
	CriticHeadSHA          string
	PRHeadSHA              string
	PRLines                int
	MaxPRLines             int
	AllowLargePR           bool
	TargetRepo             string
	TargetRepoPrivate      bool
	PrivateRepos           []string
	PersonalHostnames      []string
	Project                string
	PDPConfig              *PDPConfig
}

// PolicyDecision is the deterministic outcome of EvaluatePolicy.
type PolicyDecision struct {
	Allowed         bool
	Reason          string
	RequireApproval bool
}

// AllowDecision returns an allowed PolicyDecision.
func AllowDecision() PolicyDecision { return allowDecision() }

func allowDecision() PolicyDecision { return PolicyDecision{Allowed: true} }
func denyDecision(reason string) PolicyDecision {
	return PolicyDecision{Allowed: false, Reason: reason}
}

var (
	fileReadTools  = []string{"read_file", "Read", "Grep", "Glob"}
	fileWriteTools = []string{"edit_file", "write_file", "Edit", "Write", "MultiEdit", "NotebookEdit"}
	shellExecTools = []string{"run_command", "Bash"}
)

// NormaliseToolCall maps both Antigravity (agy) and Claude Code tool names and
// arguments into a canonical ToolAction.
func NormaliseToolCall(toolName string, args map[string]any) ToolAction {
	name := strings.TrimSpace(toolName)
	act := ToolAction{Kind: ActionOther, ToolName: name}
	setPath := func(keys ...string) {
		if act.Path = firstStringArg(args, keys...); act.Path != "" {
			act.Paths = []string{act.Path}
		}
	}
	switch {
	case slices.Contains(fileReadTools, name):
		act.Kind = ActionFileRead
		setPath("Path", "file_path", "path", "target_file")
	case slices.Contains(fileWriteTools, name):
		act.Kind = ActionFileWrite
		setPath("Path", "file_path", "notebook_path", "path", "target_file")
	case slices.Contains(shellExecTools, name):
		act.Kind = ActionShellExec
		act.Command = firstStringArg(args, "CommandLine", "command", "cmd")
	case name == "swarm":
		act.SwarmAction = strings.ToLower(firstStringArg(args, "action"))
		act.SpawnName = firstStringArg(args, "name")
		if act.SwarmAction == "add" || act.SwarmAction == "" {
			act.Kind = ActionSwarmSpawn
		}
	case name == "Agent" || name == "TeamCreate":
		act.Kind, act.SwarmAction = ActionSwarmSpawn, "add"
		act.SpawnName = firstStringArg(args, "name", "subagent_type", "team_name")
	}
	return act
}

func firstStringArg(args map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := args[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// EvaluatePolicy enforces RFC-001 Section 3.2 and 3.6 role, path, credential,
// and loopback-only rules strictly in-process with zero child processes.
// When BSQ_POLICY_ENDPOINT (or req.PDPConfig.Endpoint) is configured and the
// built-in evaluator allows the action, it queries the external PDP monotonically:
// the external PDP can only tighten (deny or require step-up approval), never
// override a built-in deny.
func EvaluatePolicy(req PolicyRequest) PolicyDecision {
	dec := evaluateBuiltInPolicy(req)
	if !dec.Allowed {
		return dec
	}
	cfg := LoadPDPConfigFromEnv(nil)
	if req.PDPConfig != nil {
		cfg = *req.PDPConfig
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return dec
	}
	act := NormaliseToolCall(req.ToolName, req.Args)
	verdict, err := EvaluateExternalPDP(context.Background(), cfg, buildPDPRequest(req, act))
	if err != nil || verdict.Decision == PDPDecisionDeny {
		reason := verdict.Reason
		if reason == "" && err != nil {
			reason = err.Error()
		}
		return denyDecision(bsq.FirstNonEmpty(reason, "external PDP denied request"))
	}
	if verdict.Decision == PDPDecisionAuthRequired {
		return PolicyDecision{
			Allowed:         false,
			RequireApproval: true,
			Reason:          bsq.FirstNonEmpty(verdict.Reason, "external PDP requires step-up approval (AUTH_REQUIRED)"),
		}
	}
	if verdict.Decision != PDPDecisionAllow {
		return denyDecision("external PDP returned unrecognised decision")
	}
	return dec
}

func evaluateBuiltInPolicy(req PolicyRequest) PolicyDecision {
	if req.FailClosed {
		return denyDecision(bsq.FirstNonEmpty(req.DenyReason, "worktree grant verification failed (fail closed)"))
	}
	if err := checkGrantToolAllowlist(req); err != nil {
		return denyDecision(err.Error())
	}
	if strings.TrimSpace(req.Role) == "" {
		if req.RequireBuilderGrant && req.Grant == nil {
			act := NormaliseToolCall(req.ToolName, req.Args)
			if act.Kind == ActionFileWrite {
				return denyDecision("BSQ_REQUIRE_BUILDER_GRANT=1: builder write requires a valid signed worktree grant")
			}
			if act.Kind == ActionShellExec {
				return denyDecision("BSQ_REQUIRE_BUILDER_GRANT=1: builder shell execution requires a valid signed worktree grant")
			}
		}
		return allowDecision()
	}
	act := NormaliseToolCall(req.ToolName, req.Args)
	home := resolveHomeDir(req.HomeDir)
	switch act.Kind {
	case ActionFileRead:
		return evalFileRead(req, act, home)
	case ActionFileWrite:
		return evalFileWrite(req, act, home)
	case ActionShellExec:
		return evalShellExec(req, act, home)
	case ActionSwarmSpawn:
		return evalSwarmSpawn(req, act)
	default:
		return allowDecision()
	}
}

func resolveHomeDir(explicit string) string {
	if h := strings.TrimSpace(explicit); h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return h
}

func evalFileRead(req PolicyRequest, act ToolAction, home string) PolicyDecision {
	for _, p := range act.Paths {
		if isDeniedCredentialPath(p, req, home, true) {
			return denyDecision(fmt.Sprintf("credential path %q is denied for all roles", p))
		}
	}
	return allowDecision()
}

func evalFileWrite(req PolicyRequest, act ToolAction, home string) PolicyDecision {
	for _, p := range act.Paths {
		if isDeniedCredentialPath(p, req, home, false) {
			return denyDecision(fmt.Sprintf("credential path %q is denied for all roles", p))
		}
	}
	switch req.Role {
	case RolePM, RoleCritic, RoleCTO, RoleCoS:
		msg := "repo writes are denied"
		if req.Role == RoleCoS {
			msg = "CoS is read-only on repo"
		}
		for _, p := range act.Paths {
			if !isWithinWritableTempArea(p, req, home) {
				return denyDecision(fmt.Sprintf("role %q cannot write %q (%s)", req.Role, p, msg))
			}
		}
		return allowDecision()
	case RoleBuilder:
		if req.Grant == nil {
			return denyDecision("builder write requires a valid worktree grant")
		}
		for _, p := range act.Paths {
			if !isWithinScratchDir(p, req, home) {
				if err := checkBuilderWritePath(p, req, home); err != nil {
					return denyDecision(err.Error())
				}
			}
		}
		return allowDecision()
	default:
		return denyDecision(fmt.Sprintf("unknown role %q cannot write", req.Role))
	}
}

func evalSwarmSpawn(req PolicyRequest, act ToolAction) PolicyDecision {
	name := strings.TrimSpace(act.SpawnName)
	switch req.Role {
	case RolePM, RoleCritic, RoleBuilder:
		return denyDecision(fmt.Sprintf("role %q is not permitted to spawn swarm workers", req.Role))
	case RoleCoS:
		if bsq.IsCTOName(name) {
			return allowDecision()
		}
		return denyDecision(fmt.Sprintf("role %q may only spawn cto or cto-<n> (got %q)", req.Role, name))
	case RoleCTO:
		if strings.HasPrefix(name, "builder-") || strings.HasSuffix(name, "-builder") ||
			strings.HasPrefix(name, "critic-") || name == "qa-builder" {
			return evaluateEnforcementGuards(req, act, nil)
		}
		return denyDecision(fmt.Sprintf("role %q may only spawn builder-*, *-builder, critic-*, or qa-builder (got %q)", req.Role, name))
	default:
		return denyDecision(fmt.Sprintf("unknown role %q cannot spawn swarm workers", req.Role))
	}
}

func evalShellExec(req PolicyRequest, act ToolAction, home string) PolicyDecision {
	prog, err := LexShell(act.Command)
	if err != nil {
		return denyDecision(fmt.Sprintf("shell command parse failed: %v", err))
	}
	if opaque, reason := prog.HasOpaque(); opaque {
		return denyDecision(fmt.Sprintf("opaque shell construct denied: %s", reason))
	}

	roleCheckers := map[string]func(ShellCommand) error{
		RolePM:     func(c ShellCommand) error { return checkPMOrCoSShell(c, true) },
		RoleCoS:    func(c ShellCommand) error { return checkPMOrCoSShell(c, false) },
		RoleCritic: checkCriticShell,
		RoleCTO:    func(c ShellCommand) error { return checkCTOShell(c, req.MergePolicy) },
		RoleBuilder: func(c ShellCommand) error {
			return checkBuilderShell(c, req, home)
		},
	}
	checkRole, ok := roleCheckers[req.Role]
	if !ok {
		return denyDecision(fmt.Sprintf("unknown role %q cannot execute shell commands", req.Role))
	}
	if req.Role == RoleBuilder && req.Grant == nil {
		return denyDecision("builder shell execution requires a valid worktree grant")
	}

	for _, cmd := range prog.AllCommands() {
		if err := checkGrantBinaryAllowlist(cmd, req.Grant); err != nil {
			return denyDecision(err.Error())
		}
		if err := checkCommandCredentials(cmd, req, home); err != nil {
			return denyDecision(err.Error())
		}
		if !req.AllowWildcardBind {
			if err := checkWildcardBind(cmd); err != nil {
				return denyDecision(err.Error())
			}
		}
		if err := checkRole(cmd); err != nil {
			return denyDecision(err.Error())
		}
		if err := CheckSemVerShellCommand(cmd, req.Cwd, req.SemVerOverrideReason, req.SemVerProber); err != nil {
			return denyDecision(err.Error())
		}
	}
	if dec := evaluateEnforcementGuards(req, act, &prog); !dec.Allowed {
		return dec
	}
	return allowDecision()
}

func checkCommandCredentials(cmd ShellCommand, req PolicyRequest, home string) error {
	isSource := len(cmd.Args) > 0 && (cmd.Args[0] == "." || cmd.Args[0] == "source")
	for _, arg := range cmd.Args {
		if !strings.HasPrefix(arg, "-") && isDeniedCredentialPath(arg, req, home, isSource || !isMutatorCommand(cmd.Args)) {
			return fmt.Errorf("shell command references denied credential path %q", arg)
		}
	}
	for _, redir := range cmd.Redirections {
		if redir.IsDup || redir.Op == "<<" || redir.Op == "<<-" {
			continue
		}
		if isDeniedCredentialPath(redir.Target, req, home, redir.Op == "<") {
			return fmt.Errorf("shell redirection targets denied credential path %q", redir.Target)
		}
	}
	return nil
}

var (
	wildcardBindFlags  = []string{"--host=0.0.0.0", "--bind=0.0.0.0", "-h=0.0.0.0", "--host=::", "--bind=::", "--host=[::]", "--bind=[::]"}
	wildcardBindValues = []string{"0.0.0.0", "::", "[::]"}
)

func checkWildcardBind(cmd ShellCommand) error {
	for i, arg := range cmd.Args {
		lower := strings.ToLower(arg)
		if slices.Contains(wildcardBindFlags, lower) || strings.HasPrefix(lower, "0.0.0.0:") || strings.HasPrefix(lower, "[::]:") {
			return fmt.Errorf("wildcard bind %q is denied (loopback-only policy)", arg)
		}
		if (arg == "--host" || arg == "--bind" || arg == "-H") && i+1 < len(cmd.Args) && slices.Contains(wildcardBindValues, cmd.Args[i+1]) {
			return fmt.Errorf("wildcard bind %s %s is denied (loopback-only policy)", arg, cmd.Args[i+1])
		}
	}
	return nil
}

func ghArgsFromCommand(args []string) ([]string, bool) {
	if len(args) == 0 {
		return nil, false
	}
	bin := filepath.Base(args[0])
	if bin == "gh" {
		return args, true
	}
	if (bin == "bsq" || bin == "flightdeck") && len(args) >= 2 && args[1] == "gh" {
		return args[1:], true
	}
	return nil, false
}

func isGHPRMerge(args []string) bool {
	ghArgs, ok := ghArgsFromCommand(args)
	return ok && len(ghArgs) >= 3 && ghArgs[1] == "pr" && ghArgs[2] == "merge"
}

func checkNoOutputRedirections(cmd ShellCommand, roleLabel string) error {
	for _, r := range cmd.Redirections {
		if !r.IsDup && r.Op != "<" && r.Op != "<<" && r.Op != "<<-" && r.Target != "/dev/null" {
			return fmt.Errorf("%s cannot redirect output to %q", roleLabel, r.Target)
		}
	}
	return nil
}

var (
	pmGHIssueActions = []string{"list", "view", "status", "create", "edit", "comment", "close", "reopen", "lock", "unlock", "pin", "unpin", "develop"}
	pmGHLabelActions = []string{"list", "create", "edit", "clone", "delete"}
	pmGHAPIFlagsNext = []string{"-X", "--method", "-f", "--field", "-F", "--raw-field", "-H", "--header", "-q", "--jq", "-t", "--template", "--cache", "--hostname", "--input", "-p", "--preview"}
)

func checkPMOrCoSShell(cmd ShellCommand, allowGHIssue bool) error {
	if len(cmd.Args) == 0 {
		return nil
	}
	if err := checkNoOutputRedirections(cmd, "read-only role"); err != nil {
		return err
	}
	if ghArgs, ok := ghArgsFromCommand(cmd.Args); ok {
		if len(ghArgs) >= 3 {
			sub, act := ghArgs[1], ghArgs[2]
			if sub == "pr" && (act == "list" || act == "view" || act == "status") {
				return nil
			}
			if allowGHIssue && ((sub == "issue" && slices.Contains(pmGHIssueActions, act)) ||
				(sub == "label" && slices.Contains(pmGHLabelActions, act)) ||
				(sub == "api" && isAllowedPMGHAPICall(ghArgs[2:]))) {
				return nil
			}
		}
		return fmt.Errorf("gh subcommand %v is not permitted for this role", ghArgs[1:])
	}
	switch bin := filepath.Base(cmd.Args[0]); bin {
	case "bsq", "flightdeck", "rex":
		return nil
	case "git":
		sub := gitSubcommand(cmd.Args)
		if sub == "status" || sub == "log" || sub == "diff" {
			return nil
		}
		return fmt.Errorf("git %q is not permitted for this role", sub)
	default:
		return fmt.Errorf("command %q is not permitted for this role", bin)
	}
}

func isAllowedPMGHAPICall(args []string) bool {
	var endpoints []string
	skipNext := false
	for _, a := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--" {
			continue
		}
		if strings.HasPrefix(a, "-") {
			skipNext = slices.Contains(pmGHAPIFlagsNext, a)
			continue
		}
		endpoints = append(endpoints, a)
	}
	return len(endpoints) == 1 && isAllowedPMGHAPIEndpoint(endpoints[0])
}

func isAllowedPMGHAPIEndpoint(raw string) bool {
	ep, _, _ := strings.Cut(strings.TrimSpace(raw), "?")
	ep = strings.Trim(ep, "/")
	parts := strings.Split(ep, "/")
	if len(parts) < 4 || parts[0] != "repos" || slices.Contains(parts, "") || slices.Contains(parts, ".") || slices.Contains(parts, "..") {
		return false
	}
	return parts[3] == "milestones" || parts[3] == "issues" || parts[3] == "labels"
}

func checkCriticShell(cmd ShellCommand) error {
	if len(cmd.Args) == 0 {
		return nil
	}
	if err := checkNoOutputRedirections(cmd, "critic"); err != nil {
		return err
	}
	if isMutatorCommand(cmd.Args) {
		return fmt.Errorf("critic cannot run mutator command %q", cmd.Args[0])
	}
	if isGHPRMerge(cmd.Args) {
		return fmt.Errorf("critic cannot run gh pr merge")
	}
	if filepath.Base(cmd.Args[0]) == "git" {
		sub := gitSubcommand(cmd.Args)
		if !slices.Contains([]string{"status", "log", "diff", "show", "rev-parse", "branch", "ls-files"}, sub) {
			return fmt.Errorf("critic cannot run git %q", sub)
		}
	}
	return nil
}

func checkCTOShell(cmd ShellCommand, mergePolicy string) error {
	if len(cmd.Args) == 0 {
		return nil
	}
	if filepath.Base(cmd.Args[0]) == "git" {
		switch gitSubcommand(cmd.Args) {
		case "push":
			if hasForceFlag(cmd.Args) {
				return fmt.Errorf("cto cannot run git push --force")
			}
		case "reset":
			if slices.Contains(cmd.Args, "--hard") {
				return fmt.Errorf("cto cannot run git reset --hard")
			}
		}
	}
	if isGHPRMerge(cmd.Args) && mergePolicy == string(bsq.MergePolicyHumanApproval) {
		return fmt.Errorf("cto cannot run gh pr merge when BSQ_MERGE_POLICY=human-approval")
	}
	return nil
}

func checkBuilderShell(cmd ShellCommand, req PolicyRequest, home string) error {
	for _, r := range cmd.Redirections {
		if r.IsDup || r.Op == "<" || r.Op == "<<" || r.Op == "<<-" || r.Target == "/dev/null" || isWithinScratchDir(r.Target, req, home) {
			continue
		}
		if err := checkBuilderWritePath(r.Target, req, home); err != nil {
			return fmt.Errorf("redirection to %q denied: %w", r.Target, err)
		}
	}
	if len(cmd.Args) == 0 {
		return nil
	}
	if isGHPRMerge(cmd.Args) {
		return fmt.Errorf("builder cannot run gh pr merge")
	}
	bin := filepath.Base(cmd.Args[0])
	if bin == "git" {
		switch gitSubcommand(cmd.Args) {
		case "reset":
			if slices.Contains(cmd.Args, "--hard") {
				return fmt.Errorf("builder cannot run git reset --hard")
			}
		case "push":
			if hasForceFlag(cmd.Args) {
				return fmt.Errorf("builder cannot run git push --force")
			}
			if pushesToProtectedBranch(cmd.Args) {
				return fmt.Errorf("builder cannot push directly to main/master")
			}
		}
	}
	if isMutatorCommand(cmd.Args) {
		for _, target := range mutatorTargetPaths(cmd.Args) {
			if isWithinScratchDir(target, req, home) {
				continue
			}
			if err := checkBuilderWritePath(target, req, home); err != nil {
				return fmt.Errorf("mutator %q target %q denied: %w", bin, target, err)
			}
		}
	}
	return nil
}

var simpleMutators = []string{"tee", "mv", "cp", "rm", "chmod", "ln", "dd", "truncate", "touch", "mkdir"}

func isMutatorCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	bin := filepath.Base(args[0])
	if slices.Contains(simpleMutators, bin) {
		return true
	}
	if bin == "sed" {
		return slices.ContainsFunc(args[1:], func(a string) bool {
			return a == "-i" || strings.HasPrefix(a, "-i") || a == "--in-place" || strings.HasPrefix(a, "--in-place=")
		})
	}
	return false
}

func mutatorTargetPaths(args []string) []string {
	if len(args) <= 1 {
		return nil
	}
	bin := filepath.Base(args[0])
	var paths []string
	var skipNext, seenScript, seenChmodMode, seenChmodRef bool
	for _, a := range args[1:] {
		if skipNext {
			skipNext = false
			continue
		}
		if bin == "dd" {
			if after, ok := strings.CutPrefix(a, "of="); ok {
				paths = append(paths, after)
			}
			continue
		}
		if (bin == "cp" || bin == "mv" || bin == "ln") && strings.HasPrefix(a, "--target-directory=") {
			if dir := strings.TrimPrefix(a, "--target-directory="); dir != "" {
				paths = append(paths, dir)
			}
			continue
		}
		if (bin == "cp" || bin == "mv" || bin == "ln") && strings.HasPrefix(a, "-t") && len(a) > 2 {
			paths = append(paths, a[2:])
			continue
		}
		if bin == "chmod" && strings.HasPrefix(a, "--reference=") {
			seenChmodRef = true
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			if bin == "sed" && (a == "-e" || a == "-f") {
				skipNext, seenScript = true, true
			} else if bin == "chmod" && a == "--reference" {
				skipNext, seenChmodRef = true, true
			} else if bin == "truncate" && slices.Contains([]string{"-s", "--size", "-r", "--reference"}, a) {
				skipNext = true
			}
			continue
		}
		if bin == "sed" && !seenScript {
			seenScript = true
			continue
		}
		if bin == "chmod" && !seenChmodRef && !seenChmodMode && isChmodMode(a) {
			seenChmodMode = true
			continue
		}
		paths = append(paths, a)
	}
	return paths
}

func isChmodMode(s string) bool {
	if s == "" {
		return false
	}
	if len(s) >= 3 && len(s) <= 4 && !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '7' }) {
		return true
	}
	for _, clause := range strings.Split(s, ",") {
		opIdx := strings.IndexAny(clause, "+-=")
		if clause == "" || opIdx < 0 || opIdx+1 >= len(clause) {
			return false
		}
		for _, r := range clause[:opIdx] {
			if !strings.ContainsRune("ugoa", r) {
				return false
			}
		}
		for _, r := range clause[opIdx+1:] {
			if !strings.ContainsRune("rwxXstugo", r) {
				return false
			}
		}
	}
	return true
}

func gitSubcommand(args []string) string {
	skipNext := false
	for _, a := range args[1:] {
		if skipNext {
			skipNext = false
			continue
		}
		if a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree" {
			skipNext = true
			continue
		}
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

func hasForceFlag(args []string) bool {
	return slices.ContainsFunc(args, func(a string) bool {
		return a == "-f" || a == "--force" || a == "--force-with-lease" ||
			strings.HasPrefix(a, "--force=") || strings.HasPrefix(a, "--force-with-lease=")
	})
}

func pushesToProtectedBranch(args []string) bool {
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		target := a
		if _, after, ok := strings.Cut(a, ":"); ok {
			target = after
		}
		target = strings.TrimPrefix(target, "refs/heads/")
		if target == "main" || target == "master" {
			return true
		}
	}
	return false
}

func resolveTargetPath(raw, cwd, home string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if p == "~" && home != "" {
		p = home
	} else if strings.HasPrefix(p, "~/") && home != "" {
		p = filepath.Join(home, p[2:])
	}
	if !filepath.IsAbs(p) {
		base := strings.TrimSpace(cwd)
		if base == "" {
			base, _ = os.Getwd()
		}
		if base != "" {
			p = filepath.Join(base, p)
		}
	}
	if canonical, err := canonicalisePathOrAncestor(p); err == nil {
		return canonical
	}
	return filepath.Clean(p)
}

func isWithinScratchDir(raw string, req PolicyRequest, home string) bool {
	return strings.TrimSpace(req.ScratchDir) != "" &&
		pathWithinRoot(resolveTargetPath(raw, req.Cwd, home), resolveTargetPath(req.ScratchDir, req.Cwd, home))
}

func isWithinWritableTempArea(raw string, req PolicyRequest, home string) bool {
	target := resolveTargetPath(raw, req.Cwd, home)
	for _, dir := range []string{req.ScratchDir, req.ArtifactDir} {
		if dir != "" && pathWithinRoot(target, resolveTargetPath(dir, req.Cwd, home)) {
			return true
		}
	}
	return false
}

var protectedControlPlaneGlobs = []string{".github/workflows/**", ".githooks/**", ".agents/**", ".claude/**", ".bsq/**"}

func anyGlobMatches(globs []string, relSlash string) (string, bool) {
	for _, g := range globs {
		if matchGlob(g, relSlash) {
			return g, true
		}
	}
	return "", false
}

func checkBuilderWritePath(raw string, req PolicyRequest, home string) error {
	target := resolveTargetPath(raw, req.Cwd, home)
	root, err := canonicalisePathOrAncestor(req.Grant.WorktreeRoot)
	if err != nil {
		root = filepath.Clean(req.Grant.WorktreeRoot)
	}
	if !pathWithinRoot(target, root) {
		return fmt.Errorf("path %q (%s) is outside worktree_root %s", raw, target, root)
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return err
	}
	relSlash := filepath.ToSlash(rel)

	for _, rule := range []struct {
		globs []string
		label string
	}{
		{protectedControlPlaneGlobs, "protected control-plane pattern"},
		{req.OrgForbiddenGlobs, "org-pack forbidden_globs"},
		{req.Grant.DeniedGlobs, "denied_globs"},
		{req.AcornLockedGlobs, "acorn locked_globs"},
	} {
		if g, ok := anyGlobMatches(rule.globs, relSlash); ok {
			return fmt.Errorf("path %q matches %s %q", relSlash, rule.label, g)
		}
	}
	if len(req.Grant.AllowedGlobs) == 0 {
		return fmt.Errorf("path %q not permitted: allowed_globs is empty", relSlash)
	}
	if _, ok := anyGlobMatches(req.Grant.AllowedGlobs, relSlash); !ok {
		return fmt.Errorf("path %q does not match any allowed_globs", relSlash)
	}
	if req.AcornReadOnlyRepo && len(req.AcornAllowedWriteGlobs) == 0 {
		return fmt.Errorf("path %q denied: acorn read_only_repo is enabled with no allowed_write_globs", relSlash)
	}
	if len(req.AcornAllowedWriteGlobs) > 0 {
		if _, ok := anyGlobMatches(req.AcornAllowedWriteGlobs, relSlash); !ok {
			if req.AcornReadOnlyRepo {
				return fmt.Errorf("path %q denied: acorn read_only_repo restricts writes to allowed_write_globs", relSlash)
			}
			return fmt.Errorf("path %q does not match any acorn allowed_write_globs", relSlash)
		}
	}
	return nil
}

func isDeniedCredentialPath(raw string, req PolicyRequest, home string, allowEnvBSQ bool) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	target := resolveTargetPath(raw, req.Cwd, home)
	slash := filepath.ToSlash(target)
	base := path.Base(slash)
	if allowEnvBSQ && base == ".env.bsq" {
		return false
	}
	if home != "" {
		canonHome := filepath.ToSlash(resolveTargetPath(home, "", home))
		if pathWithinRoot(slash, canonHome+"/.ssh") || pathWithinRoot(slash, canonHome+"/.aws") ||
			slash == canonHome+"/.config/gh/hosts.yml" || slash == canonHome+"/.netrc" {
			return true
		}
	}
	for _, prefix := range []string{"~/.ssh/", "~/.aws/"} {
		if strings.HasPrefix(raw, prefix) || raw == strings.TrimSuffix(prefix, "/") {
			return true
		}
	}
	if raw == "~/.config/gh/hosts.yml" || raw == "~/.netrc" ||
		(req.GrantKeyPath != "" && target == resolveTargetPath(req.GrantKeyPath, req.Cwd, home)) {
		return true
	}
	stateBase := req.XDGStateHome
	if stateBase == "" && home != "" {
		stateBase = filepath.Join(home, ".local", "state")
	}
	if stateBase != "" {
		for _, app := range []string{"bsq", "flightdeck"} {
			if target == resolveTargetPath(filepath.Join(stateBase, app, "grant.key"), req.Cwd, home) {
				return true
			}
		}
	}
	return strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") || strings.HasPrefix(base, ".env")
}

// MatchGlob matches a slash-separated path against a glob pattern supporting '**'.
func MatchGlob(pattern, relPath string) bool { return matchGlob(pattern, relPath) }

// matchGlob matches a slash-separated path against a glob pattern supporting '**'.
func matchGlob(pattern, relPath string) bool {
	p := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(pattern)), "./")
	s := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(relPath)), "./")
	if p == "" {
		return false
	}
	return matchSegments(strings.Split(p, "/"), strings.Split(s, "/"))
}

func matchSegments(pSegs, sSegs []string) bool {
	if len(pSegs) == 0 {
		return len(sSegs) == 0
	}
	if pSegs[0] == "**" {
		for len(pSegs) > 1 && pSegs[1] == "**" {
			pSegs = pSegs[1:]
		}
		if len(pSegs) == 1 {
			return true
		}
		for i := 0; i <= len(sSegs); i++ {
			if matchSegments(pSegs[1:], sSegs[i:]) {
				return true
			}
		}
		return false
	}
	if len(sSegs) == 0 {
		return false
	}
	matched, err := path.Match(pSegs[0], sSegs[0])
	return err == nil && matched && matchSegments(pSegs[1:], sSegs[1:])
}

func formatReasonWithPrefix(reason string) string {
	r := strings.TrimSpace(reason)
	if r == "" {
		return "[bsq] action denied by policy"
	}
	if strings.HasPrefix(r, "[bsq]") {
		return r
	}
	return "[bsq] " + r
}

func marshalPreToolJSON(v any, fallback string) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		if fallback == "" {
			return nil
		}
		return []byte(fallback)
	}
	return append(b, '\n')
}

// FormatAgyPreToolUseOutput formats a PolicyDecision for Antigravity's PreToolUse hook.
func FormatAgyPreToolUseOutput(d PolicyDecision) []byte {
	if d.Allowed {
		return []byte("{}\n")
	}
	return marshalPreToolJSON(struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}{"deny", formatReasonWithPrefix(d.Reason)},
		"{\"decision\":\"deny\",\"reason\":\"[bsq] internal serialisation error\"}\n")
}

// FormatClaudePreToolUseOutput formats a PolicyDecision for Claude Code's PreToolUse hook.
func FormatClaudePreToolUseOutput(d PolicyDecision, updatedCommand string) []byte {
	if d.Allowed {
		if strings.TrimSpace(updatedCommand) == "" {
			return nil
		}
		return marshalPreToolJSON(map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":      "PreToolUse",
				"permissionDecision": "allow",
				"updatedInput":       map[string]any{"command": updatedCommand},
			},
		}, "")
	}
	return marshalPreToolJSON(map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       "deny",
			"permissionDecisionReason": formatReasonWithPrefix(d.Reason),
		},
	}, "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"[bsq] internal serialisation error\"}}\n")
}
