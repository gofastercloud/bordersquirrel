package session

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gofastercloud/bordersquirrel/internal/acorn"
	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/fleet"
	"github.com/gofastercloud/bordersquirrel/internal/gh"
	"github.com/gofastercloud/bordersquirrel/internal/ledger"
	"github.com/gofastercloud/bordersquirrel/internal/policy"
	"github.com/gofastercloud/bordersquirrel/internal/runtime"
)

// UpRunner abstracts Rex CLI operations for RunUp and RunPromote.
type UpRunner interface {
	ListSessions() ([]bsq.RexSessionInfo, error)
	SessionView(session string) (bsq.RexViewResponse, error)
	APICall(session, method string, payload []byte) ([]byte, error)
	KillSession(session string) error
}

type rexUpRunner struct{}

func (r *rexUpRunner) ListSessions() ([]bsq.RexSessionInfo, error) {
	out, err := exec.Command("rex", "--autostart=false", "ls", "--json").CombinedOutput()
	if err != nil {
		return nil, bsq.FormatRexCmdErr(err, out)
	}
	var resp struct {
		Sessions []bsq.RexSessionInfo `json:"sessions"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("parse rex ls: %w", err)
	}
	return resp.Sessions, nil
}

func (r *rexUpRunner) SessionView(session string) (bsq.RexViewResponse, error) {
	out, err := exec.Command("rex", "--autostart=false", "-s", session, "api", "call", "session.view", "{}").CombinedOutput()
	if err != nil {
		return bsq.RexViewResponse{}, bsq.FormatRexCmdErr(err, out)
	}
	var view bsq.RexViewResponse
	if err := json.Unmarshal(out, &view); err != nil {
		return bsq.RexViewResponse{}, fmt.Errorf("parse session.view: %w", err)
	}
	return view, nil
}

func (r *rexUpRunner) APICall(session, method string, payload []byte) ([]byte, error) {
	return rexAutostartAPICall(session, method, payload)
}

func (r *rexUpRunner) KillSession(session string) error {
	return rexRun(nil, "--autostart=false", "kill", session)
}

// UpOptions configures `flightdeck up`.
type UpOptions struct {
	Session, Project, Role, Member, BinaryVersion, Workdir string
	PM, Standalone, Force, Refresh, YOLO                   bool
	Repos                                                  []string
	Backend                                                bsq.Backend
	Runtime                                                bsq.Runtime
	RuntimeDriver                                          runtime.Driver
	MergePolicy                                            bsq.MergePolicy
	CosModel, CtoModel, WorkerModel, CriticModel           string
	TestCmd, BlinktAddr, SelfBin                           string
	MaxParallelBuilders                                    int
	OrgPackDir, Acorn, RunID, ScratchRoot, StateDir        string
	HomeDir                                                string
	PortLease                                              *PortLease
	Layout                                                 *LayoutNode
	Runner                                                 UpRunner
	ResetRunner                                            ResetRunner
	RepoVisibilityFetcher                                  RepoVisibilityFetcher
	Getenv                                                 func(string) string
	LookPath                                               func(string) (string, error)
	IsTTY                                                  func() bool
	Stdin                                                  io.Reader
	Stdout, Stderr                                         io.Writer
	InstallBackend                                         func(selfBin string, backend bsq.Backend) error
	loadedAcorn                                            *acorn.Acorn
	explicitCosModel, explicitCtoModel                     string
	explicitWorkerModel, explicitCriticModel               string
}

// BackendDetectOptions configures ResolveUpBackend for testable backend auto-detection.
type BackendDetectOptions struct {
	Explicit string
	Getenv   func(string) string
	LookPath func(string) (string, error)
	IsTTY    func() bool
	Stdin    io.Reader
	Stderr   io.Writer
}

func defaultIsStdinTTY() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

// ResolveUpBackend resolves the agent backend for `flightdeck up`.
func ResolveUpBackend(opts BackendDetectOptions) (bsq.Backend, error) {
	getenv := bsq.ResolveGetenv(opts.Getenv)
	if raw := strings.TrimSpace(opts.Explicit); raw != "" {
		return bsq.ResolveBackend(raw)
	}
	if envRaw := bsq.LookupEnv(getenv, "BSQ_BACKEND"); envRaw != "" {
		return bsq.ResolveBackend(envRaw)
	}

	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	isTTY := opts.IsTTY
	if isTTY == nil {
		isTTY = defaultIsStdinTTY
	}
	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	_, agyErr := lookPath("agy")
	_, claudeErr := lookPath("claude")
	hasAgy, hasClaude := agyErr == nil, claudeErr == nil

	switch {
	case hasAgy && !hasClaude:
		return bsq.BackendAgy, nil
	case !hasAgy && hasClaude:
		return bsq.BackendClaude, nil
	case !hasAgy && !hasClaude:
		return "", errors.New("no supported agent CLI found in PATH: install Google Antigravity (agy) or Claude Code (claude) and re-run bsq up")
	default:
		if !isTTY() {
			return bsq.BackendAgy, nil
		}
		fmt.Fprint(stderr, "Choose backend: [1] agy (default)  [2] claude: ")
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read backend selection: %w", err)
		}
		switch choice := strings.ToLower(strings.TrimSpace(line)); choice {
		case "", "1", string(bsq.BackendAgy):
			return bsq.BackendAgy, nil
		case "2", string(bsq.BackendClaude):
			return bsq.BackendClaude, nil
		default:
			return "", fmt.Errorf("invalid backend choice %q: enter 1 (agy) or 2 (claude)", choice)
		}
	}
}

// RexInitLuaTip is the single-line tip printed when ~/.config/rex/init.lua
// is missing or does not require("bordersquirrel").
const RexInitLuaTip = `Tip: add require("bordersquirrel") to ~/.config/rex/init.lua and run rex config reload for ctrl+alt+d shortcuts`

// NeedsBackendInstall reports whether FlightDeck hooks, CoS/PM rules, or the
// Rex Lua module are missing for the chosen backend.
func NeedsBackendInstall(home, xdgConfigHome string, backend bsq.Backend, stat func(string) (os.FileInfo, error), readFile func(string) ([]byte, error)) bool {
	if strings.TrimSpace(home) == "" {
		return false
	}
	if stat == nil {
		stat = os.Stat
	}
	if readFile == nil {
		readFile = os.ReadFile
	}
	if _, err := stat(filepath.Join(bsq.RexConfigDir(home, xdgConfigHome), bsq.RexLuaModuleFileName)); err != nil {
		return true
	}
	var paths []string
	var hookFile, needle string
	if backend == bsq.BackendClaude {
		paths = []string{filepath.Join(home, ".claude", "bsq-cos.md"), filepath.Join(home, ".claude", "bsq-pm.md")}
		hookFile, needle = filepath.Join(home, ".claude", "settings.json"), "bsq hook"
	} else {
		paths = []string{filepath.Join(home, ".gemini", "config", "rules", "bsq-cos.md"), filepath.Join(home, ".gemini", "config", "rules", "bsq-pm.md")}
		hookFile, needle = filepath.Join(home, ".gemini", "config", "hooks.json"), "rex-osc7501"
	}
	for _, p := range paths {
		if _, err := stat(p); err != nil {
			return true
		}
	}
	data, err := readFile(hookFile)
	return err != nil || !strings.Contains(string(data), needle)
}

// CheckRexInitLuaTip checks <RexConfigDir>/init.lua and writes RexInitLuaTip to w if needed.
func CheckRexInitLuaTip(home, xdgConfigHome string, readFile func(string) ([]byte, error), w io.Writer) {
	if strings.TrimSpace(home) == "" || w == nil {
		return
	}
	if readFile == nil {
		readFile = os.ReadFile
	}
	data, err := readFile(filepath.Join(bsq.RexConfigDir(home, xdgConfigHome), "init.lua"))
	if err != nil || !strings.Contains(string(data), "bordersquirrel") {
		fmt.Fprintln(w, RexInitLuaTip)
	}
}

// ResolveLivePMSession returns the live PM session label for project from sessions, or "".
func ResolveLivePMSession(sessions []bsq.RexSessionInfo, project string) string {
	canonical := DerivePMSessionName("", project)
	if hasRexSession(sessions, canonical) {
		return canonical
	}
	return ""
}

// ResolveActivePMSession returns the live PM session label for project if present, or BS-PM-<project>.
func ResolveActivePMSession(sessions []bsq.RexSessionInfo, project string) string {
	if live := ResolveLivePMSession(sessions, project); live != "" {
		return live
	}
	return DerivePMSessionName("", project)
}

// DeriveSessionName computes BS-<repo> when session is empty.
func DeriveSessionName(explicit, workdir string, repos []string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	base := filepath.Base(workdir)
	if len(repos) > 0 {
		parts := strings.Split(repos[0], "/")
		base = parts[len(parts)-1]
	}
	return bsq.DefaultSessionPrefix + sanitiseIdentifier(base, "workspace")
}

// RexInitialWindow describes an initial window in a Rex session.create call.
type RexInitialWindow struct {
	WindowLabel string            `json:"window_label,omitempty"`
	Layout      bsq.RexLayoutNode `json:"layout"`
}

// RexSessionCreateRequest is the JSON payload for `rex api call session.create -`.
type RexSessionCreateRequest struct {
	Label          string             `json:"label,omitempty"`
	InitialWindows []RexInitialWindow `json:"initial_windows"`
}

// RexNewWindowRequest is the JSON payload for `rex api call session.new_window -`.
type RexNewWindowRequest struct {
	SessionID   string            `json:"session_id"`
	WindowLabel string            `json:"window_label,omitempty"`
	Focus       *bool             `json:"focus,omitempty"`
	Layout      bsq.RexLayoutNode `json:"layout"`
}

func deriveRepoWindowName(session string) string {
	trimmed := strings.TrimSpace(session)
	if rest := bsq.TrimManagedSessionPrefix(trimmed); rest != "" && rest != trimmed {
		return rest
	}
	return defaultStr(trimmed, "workspace")
}

func ensureBackendRules(home string, backend bsq.Backend, isPM bool) (string, error) {
	if backend == bsq.BackendClaude {
		if home == "" {
			return "", errors.New("empty home directory")
		}
		if isPM {
			p, err := EnsureClaudePMRules(home)
			if err != nil {
				return "", fmt.Errorf("write Claude PM rules: %w", err)
			}
			return p, nil
		}
		p, err := EnsureClaudeCosRules(home)
		if err != nil {
			return "", fmt.Errorf("write Claude CoS rules: %w", err)
		}
		return p, nil
	}
	if home != "" {
		if isPM {
			_, _ = EnsurePMRules(home)
		} else {
			_, _ = EnsureCosRules(home)
		}
	}
	return "", nil
}

func loadAndSyncAcorn(acornName, orgPackDir, workdir, stateDir, explicitStateDir, home, xdgConfigHome string, getenv func(string) string) (string, *acorn.Acorn, error) {
	acornName = bsq.ResolveAcorn(acornName, workdir, getenv)
	if acornName == "" {
		return "", nil, nil
	}
	ac, err := acorn.Load(acornName, acorn.LoadOptions{
		OrgPackDir: orgPackDir, XDGConfigHome: xdgConfigHome, HomeDir: home, Getenv: getenv,
	})
	if err != nil {
		return acornName, nil, fmt.Errorf("load acorn %q: %w", acornName, err)
	}
	cacheRoot := filepath.Join(stateDir, "acorns-cache")
	if strings.TrimSpace(explicitStateDir) == "" {
		cacheRoot = bsq.ResolveStateFile(getenv, "acorns-cache")
	}
	if _, err := acorn.SyncSkills(ac, workdir, cacheRoot); err != nil {
		return acornName, nil, fmt.Errorf("sync acorn skills %q: %w", acornName, err)
	}
	return acornName, ac, nil
}

func reconcileLeaseForWorkdir(session, workdir, scratchRoot, stateDir string, getenv func(string) string) (*PortLease, string) {
	recRes, recErr := ReconcileStartup(StartupReconcileOptions{
		Session: session, Workdir: workdir, ScratchRoot: scratchRoot, StateDir: stateDir, Getenv: getenv,
	})
	if recErr != nil || !recRes.LeaseOK {
		return nil, scratchRoot
	}
	leaseCopy := recRes.Lease
	return &leaseCopy, defaultStr(recRes.ScratchRoot, scratchRoot)
}

func focusRexWindow(runner UpRunner, session, sessionID, windowID string) {
	_, _ = rexAPICallJSON(runner, session, "session.focus_window", map[string]string{"session_id": sessionID, "window_id": windowID})
}

func openNewWindowTab(runner UpRunner, pmSession, sessionID, windowLabel string, focus bool, layout bsq.RexLayoutNode) (string, error) {
	out, err := rexAPICallJSON(runner, pmSession, "session.new_window", RexNewWindowRequest{
		SessionID: sessionID, WindowLabel: windowLabel, Focus: &focus, Layout: layout,
	})
	if err != nil {
		return "", err
	}
	var resp struct {
		WindowID string `json:"window_id"`
	}
	if err := json.Unmarshal(out, &resp); err != nil || resp.WindowID == "" {
		return "", fmt.Errorf("failed to parse rex session.new_window output: %s", string(out))
	}
	return resp.WindowID, nil
}

func updateBinaryVersionMeta(stateDir, session, project, role, workdir, binVersion string, existing bsq.SessionMeta, hasMeta bool) {
	if binVersion == "" {
		return
	}
	if !hasMeta {
		existing = bsq.SessionMeta{Session: session, Project: project, Role: role, Workspace: workdir}
	}
	existing.BinaryVersion = binVersion
	existing.UpdatedAt = time.Now().UTC()
	_ = bsq.WriteSessionMetaToDir(stateDir, existing)
}

func hasRexSession(sessions []bsq.RexSessionInfo, label string) bool {
	for _, s := range sessions {
		if s.Label == label {
			return true
		}
	}
	return false
}

func appendRepoFlags(cmd, repos []string) []string {
	for _, repo := range repos {
		if repo != "" {
			cmd = append(cmd, "--repo", repo)
		}
	}
	return cmd
}

func buildOrchestratorCmd(backend bsq.Backend, isPM bool, model, rulesPath string, yolo bool) []string {
	if backend == bsq.BackendClaude {
		return buildClaudeArgs(model, rulesPath, yolo, !isPM)
	}
	cmd := []string{"agy", "--model", model}
	if yolo {
		cmd = append(cmd, "--dangerously-skip-permissions")
	}
	return cmd
}

func resolveLayoutSpec(explicit *LayoutNode, absDir, homeDir string, getenv func(string) string, fallback LayoutNode, pick func(ResolvedLayoutConfig) LayoutNode) LayoutNode {
	if explicit != nil {
		return *explicit
	}
	if cfg, err := LoadLayoutConfig(absDir, homeDir, getenv); err == nil {
		return pick(cfg)
	}
	return fallback
}

func terminalBlock(label, cwd string, cmd []string, env map[string]string) bsq.RexBlockSpec {
	return bsq.RexBlockSpec{
		Flavor:  bsq.RexTerminalFlavor,
		Label:   label,
		Options: bsq.RexTerminalOptions{Cwd: cwd, Command: cmd, Env: env},
	}
}

func ensureGeminiRuleFile(home, filename, content string) (string, error) {
	if home == "" {
		return "", errors.New("empty home directory")
	}
	return writeRuleFile(filepath.Join(home, ".gemini", "config", "rules"), filename, content)
}

func buildWorkspaceCreateRequest(opts UpOptions, session, absDir, selfBin, cosModel, ctoModel, workerModel, rulesPath string, backend bsq.Backend, mergePolicy bsq.MergePolicy, isPM bool) RexSessionCreateRequest {
	role := defaultStr(opts.Role, "orchestrator")
	if isPM {
		role = "pm"
	} else if strings.TrimSpace(string(mergePolicy)) == "" {
		mergePolicy = bsq.MergePolicyAuto
	}

	orchEnv := map[string]string{
		"BSQ_BACKEND":   string(backend),
		"BSQ_SESSION":   session,
		"BSQ_ROLE":      role,
		"BSQ_COS_MODEL": cosModel,
	}
	setNonEmpty(orchEnv, "BSQ_PROJECT", opts.Project)
	setNonEmpty(orchEnv, "BLINKT_ADDR", opts.BlinktAddr)
	if opts.YOLO {
		orchEnv["BSQ_YOLO"] = "1"
	}
	orchCmd := buildOrchestratorCmd(backend, isPM, cosModel, rulesPath, opts.YOLO)

	var blocks map[string]bsq.RexBlockSpec
	var fallbackLayout, layoutSpec LayoutNode

	if isPM {
		paneEnv := func(extra ...string) map[string]string {
			m := map[string]string{"BSQ_PROJECT": opts.Project, "BSQ_ROLE": "pm"}
			if opts.YOLO {
				m["BSQ_YOLO"] = "1"
			}
			for i := 0; i+1 < len(extra); i += 2 {
				m[extra[i]] = extra[i+1]
			}
			return m
		}
		fallbackLayout = DefaultPMLayout()
		layoutSpec = resolveLayoutSpec(opts.Layout, absDir, opts.HomeDir, opts.Getenv, fallbackLayout, func(c ResolvedLayoutConfig) LayoutNode { return c.PM })
		blocks = map[string]bsq.RexBlockSpec{
			"orchestrator": terminalBlock("orchestrator", absDir, orchCmd, orchEnv),
			"fleet":        terminalBlock("fleet", absDir, []string{selfBin, "fleet", "dash", "--project", opts.Project}, paneEnv("BSQ_BACKEND", string(backend))),
			"prs":          terminalBlock("prs", absDir, appendRepoFlags([]string{selfBin, "prs", "--project", opts.Project}, opts.Repos), paneEnv()),
			"issues":       terminalBlock("issues", absDir, appendRepoFlags([]string{selfBin, "issues", "--project", opts.Project, "--all-repos"}, opts.Repos), paneEnv()),
		}
	} else {
		orchEnv["BSQ_MERGE_POLICY"] = string(mergePolicy)
		orchEnv["BSQ_CTO_MODEL"] = ctoModel
		orchEnv["BSQ_WORKER_MODEL"] = workerModel
		if opts.MaxParallelBuilders > 0 {
			orchEnv["BSQ_MAX_PARALLEL_BUILDERS"] = strconv.Itoa(opts.MaxParallelBuilders)
		}
		setNonEmpty(orchEnv, "BSQ_RUN_ID", opts.RunID)
		setNonEmpty(orchEnv, bsq.EnvOrgPackDir, strings.TrimSpace(opts.OrgPackDir))
		if backend == bsq.BackendClaude {
			orchEnv["CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS"] = "1"
		}

		agentsCmd := []string{selfBin, "dash", "--session", session, "--backend", string(backend), "--since-now", "--blinkt"}
		if opts.Project != "" {
			agentsCmd = append(agentsCmd, "--project", opts.Project)
		}
		if opts.BlinktAddr != "" {
			agentsCmd = append(agentsCmd, "--blinkt-addr", opts.BlinktAddr)
		}
		if opts.YOLO {
			agentsCmd = append(agentsCmd, "--yolo")
		}
		testsCmd := []string{selfBin, "tests", "--workdir", absDir}

		var agentsEnv, prsEnv, testsEnv map[string]string
		setEnv := func(dst *map[string]string, k, v string) {
			if *dst == nil {
				*dst = map[string]string{}
			}
			(*dst)[k] = v
		}
		if opts.TestCmd != "" {
			testsCmd = append(testsCmd, "--cmd", opts.TestCmd)
			setEnv(&testsEnv, "BSQ_TEST_CMD", opts.TestCmd)
		}
		if opts.Project != "" {
			setEnv(&agentsEnv, "BSQ_PROJECT", opts.Project)
			setEnv(&prsEnv, "BSQ_PROJECT", opts.Project)
			setEnv(&testsEnv, "BSQ_PROJECT", opts.Project)
		}
		if opts.YOLO {
			setEnv(&agentsEnv, "BSQ_YOLO", "1")
			setEnv(&prsEnv, "BSQ_YOLO", "1")
			setEnv(&testsEnv, "BSQ_YOLO", "1")
		}
		if opts.PortLease != nil {
			for k, v := range PortLeaseEnvMap(*opts.PortLease, opts.ScratchRoot) {
				orchEnv[k] = v
				setEnv(&testsEnv, k, v)
			}
		}
		if acornName := bsq.ResolveAcorn(opts.Acorn, absDir, opts.Getenv); acornName != "" {
			ac := opts.loadedAcorn
			if ac == nil {
				var xdgConfigHome string
				if opts.Getenv != nil {
					xdgConfigHome = opts.Getenv("XDG_CONFIG_HOME")
				}
				ac, _ = acorn.Load(acornName, acorn.LoadOptions{
					OrgPackDir: opts.OrgPackDir, XDGConfigHome: xdgConfigHome, HomeDir: opts.HomeDir, Getenv: opts.Getenv,
				})
			}
			orchEnv[bsq.EnvAcorn] = acornName
			setEnv(&agentsEnv, bsq.EnvAcorn, acornName)
			if ac != nil {
				if criticModel := ResolveAcornRoleModels(AcornModelResolutionInput{
					ExplicitCritic: opts.CriticModel, Workdir: absDir, Project: opts.Project,
					HomeDir: opts.HomeDir, Acorn: ac, Backend: backend, Getenv: opts.Getenv,
				}).Critic; criticModel != "" {
					orchEnv[bsq.EnvCriticModel] = criticModel
				}
				if len(ac.Manifest.Runtime.WatchdogActiveProcs) > 0 {
					baseProcs := bsq.ResolveStringConfig("", absDir, bsq.EnvWatchdogActiveProcs, bsq.DefaultWatchdogActiveProcs, opts.Getenv)
					if mergedProcs := mergeWatchdogActiveProcs(baseProcs, ac.Manifest.Runtime.WatchdogActiveProcs); mergedProcs != "" {
						orchEnv["BSQ_WATCHDOG_ACTIVE_PROCS"], orchEnv[bsq.EnvWatchdogActiveProcs] = mergedProcs, mergedProcs
						setEnv(&agentsEnv, "BSQ_WATCHDOG_ACTIVE_PROCS", mergedProcs)
						setEnv(&agentsEnv, bsq.EnvWatchdogActiveProcs, mergedProcs)
					}
				}
				if opts.PortLease != nil {
					orchEnv["BSQ_PORT_HTTP"] = strconv.Itoa(opts.PortLease.BasePort)
				}
			}
		}
		if orchEnv[bsq.EnvCriticModel] == "" {
			setNonEmpty(orchEnv, bsq.EnvCriticModel, strings.TrimSpace(opts.CriticModel))
		}

		fallbackLayout = DefaultCoSLayout()
		layoutSpec = resolveLayoutSpec(opts.Layout, absDir, opts.HomeDir, opts.Getenv, fallbackLayout, func(c ResolvedLayoutConfig) LayoutNode { return c.CoS })
		blocks = map[string]bsq.RexBlockSpec{
			"orchestrator": terminalBlock("orchestrator", absDir, orchCmd, orchEnv),
			"agents":       terminalBlock("agents", absDir, agentsCmd, agentsEnv),
			"prs":          terminalBlock("prs", absDir, appendRepoFlags([]string{selfBin, "prs"}, opts.Repos), prsEnv),
			"tests":        terminalBlock("tests", absDir, testsCmd, testsEnv),
		}
	}

	rexLayout, err := BuildRexLayout(layoutSpec, blocks)
	if err != nil {
		rexLayout, _ = BuildRexLayout(fallbackLayout, blocks)
	}
	return RexSessionCreateRequest{
		Label:          session,
		InitialWindows: []RexInitialWindow{{WindowLabel: session, Layout: rexLayout}},
	}
}

// BuildSessionCreateRequest constructs the atomic `session.create` JSON payload
// for the 4-pane FlightDeck workspace using the resolved CoS layout.
func BuildSessionCreateRequest(opts UpOptions, session, absDir, selfBin, cosModel, ctoModel, workerModel, cosRulesPath string, backend bsq.Backend, mergePolicy bsq.MergePolicy) RexSessionCreateRequest {
	return buildWorkspaceCreateRequest(opts, session, absDir, selfBin, cosModel, ctoModel, workerModel, cosRulesPath, backend, mergePolicy, false)
}

// RunUp idempotently launches the 4-pane Chief of Staff Rex workspace.
func RunUp(opts UpOptions) error {
	getenv := bsq.ResolveGetenv(opts.Getenv)
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	if strings.TrimSpace(opts.Member) != "" {
		if opts.Standalone {
			return errors.New("cannot combine --member with --standalone")
		}
		opts.PM = true
	}
	if err := bsq.ValidateProjectName(opts.Project); err != nil {
		return err
	}
	absDir, err := filepath.Abs(opts.Workdir)
	if err != nil {
		return err
	}
	if info, err := os.Stat(absDir); err != nil || !info.IsDir() {
		return fmt.Errorf("working directory does not exist: %s", absDir)
	}
	if opts.Layout == nil {
		if _, err := LoadLayoutConfig(absDir, opts.HomeDir, getenv); err != nil {
			return err
		}
	}

	if opts.PM {
		if strings.TrimSpace(opts.Project) == "" {
			if opts.Project, err = bsq.ResolveProject("", absDir, getenv); err != nil {
				return err
			}
		}
		opts.Project = defaultStr(opts.Project, DeriveDefaultProjectName(absDir))
		opts.Role = "pm"
	}

	opts.explicitCosModel = defaultStr(opts.explicitCosModel, opts.CosModel)
	opts.explicitCtoModel = defaultStr(opts.explicitCtoModel, opts.CtoModel)
	opts.explicitWorkerModel = defaultStr(opts.explicitWorkerModel, opts.WorkerModel)
	opts.explicitCriticModel = defaultStr(opts.explicitCriticModel, opts.CriticModel)
	opts = applyProjectEnvDefaults(opts, absDir, getenv)

	mergePolicy, err := bsq.ResolveMergePolicy(string(opts.MergePolicy))
	if err != nil {
		return err
	}
	if err := bsq.ValidateMergePolicyYOLO(mergePolicy, opts.YOLO); err != nil {
		return err
	}
	opts.MergePolicy = mergePolicy

	var roster TeamRoster
	var summonedMember TeamMember
	if opts.PM {
		roster, err = LoadTeamRoster(TeamLoadOptions{
			Project: opts.Project, Workdir: absDir, OrgPackDir: opts.OrgPackDir, HomeDir: opts.HomeDir, Getenv: getenv,
		})
		if err != nil {
			return err
		}
		if strings.TrimSpace(opts.Member) != "" {
			if summonedMember, _, err = PlanMemberSummon(roster, opts.Member, nil); err != nil {
				return err
			}
		}
	}

	backend, err := ResolveUpBackend(BackendDetectOptions{
		Explicit: string(opts.Backend), Getenv: getenv, LookPath: opts.LookPath,
		IsTTY: opts.IsTTY, Stdin: opts.Stdin, Stderr: opts.Stderr,
	})
	if err != nil {
		return err
	}
	rt, rtDrv, err := resolveRuntimeDriver(string(opts.Runtime), absDir, getenv, opts.RuntimeDriver)
	if err != nil {
		return err
	}
	opts.Runtime = rt

	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if opts.Runner == nil {
		switch rt {
		case bsq.RuntimeRex:
			if _, err := lookPath("rex"); err != nil {
				return fmt.Errorf("required binary %q not found in PATH", "rex")
			}
		case bsq.RuntimeTmux:
			if _, err := lookPath("tmux"); err != nil {
				return fmt.Errorf("required binary %q not found in PATH", "tmux")
			}
		}
		if rt != bsq.RuntimeHeadless {
			if backend == bsq.BackendClaude {
				if opts.PM {
					if _, err := lookPath("claude"); err != nil {
						return fmt.Errorf("required binary %q not found in PATH: %w", "claude", err)
					}
				} else if err := CheckClaudeAgentTeams(nil, nil); err != nil {
					return err
				}
			} else if _, err := lookPath("agy"); err != nil {
				return fmt.Errorf("required binary %q not found in PATH", "agy")
			}
		}
	}

	runner := opts.Runner
	if runner == nil {
		if rtDrv != nil {
			runner = newRuntimeUpRunner(rtDrv)
			if opts.ResetRunner == nil {
				opts.ResetRunner = newRuntimeResetRunner(rtDrv)
			}
		} else {
			runner = &rexUpRunner{}
		}
	}
	stateDir := resolveStateDir(opts.StateDir)
	selfBin := resolveSelfBin(opts.SelfBin)
	opts.MaxParallelBuilders = int(bsq.ResolveMaxParallelBuilders(int64(opts.MaxParallelBuilders), absDir, opts.YOLO, getenv))

	session := DeriveSessionName(opts.Session, absDir, opts.Repos)
	if opts.PM {
		session = DerivePMSessionName(opts.Session, opts.Project)
	}

	sessions, _ := runner.ListSessions()
	standalone := opts.Standalone || bsq.ResolveBoolConfig(nil, absDir, bsq.EnvUpStandalone, bsq.DefaultUpStandalone, getenv)

	var (
		pmSession, windowName string
		pmView                bsq.RexViewResponse
		useNewTab             bool
	)
	if !opts.PM && !standalone && strings.TrimSpace(opts.Project) != "" {
		if pmSession = ResolveLivePMSession(sessions, opts.Project); pmSession != "" {
			if view, viewErr := runner.SessionView(pmSession); viewErr == nil && view.SessionID != "" {
				windowName = deriveRepoWindowName(session)
				for _, w := range view.Windows {
					if w.Label == windowName {
						focusRexWindow(runner, pmSession, view.SessionID, w.WindowID)
						fmt.Printf("Tab %q (%s) already exists in PM session %q; focused.\n", windowName, w.WindowID, pmSession)
						return nil
					}
				}
				if hasRexSession(sessions, session) {
					fmt.Printf("Rex session %q already exists (promote it into %q with: bsq fleet promote --project %s --session %s).\n", session, pmSession, opts.Project, session)
					return nil
				}
				pmView, useNewTab = view, true
			}
		}
	}

	if opts.PM && hasRexSession(sessions, session) {
		return reconcileLivePMSession(opts, session, absDir, selfBin, stateDir, backend, roster, summonedMember, runner, stdout, getenv)
	}
	if !useNewTab && hasRexSession(sessions, session) {
		metaMap := bsq.ReadSessionMetaDir(stateDir)
		existingMeta, hasMeta := metaMap[session]
		versionChanged := hasMeta && existingMeta.BinaryVersion != "" && opts.BinaryVersion != "" && existingMeta.BinaryVersion != opts.BinaryVersion
		if opts.Refresh || versionChanged {
			view, viewErr := runner.SessionView(session)
			if viewErr != nil || view.SessionID == "" {
				return fmt.Errorf("inspect live session %q for refresh: %w", session, viewErr)
			}
			refreshed, err := refreshNonAgentPanes(view, session, absDir, TeamRoster{}, metaMap, opts, stateDir, selfBin, getenv)
			if err != nil {
				return err
			}
			updateBinaryVersionMeta(stateDir, session, opts.Project, "orchestrator", absDir, opts.BinaryVersion, existingMeta, hasMeta)
			_, _ = fmt.Fprintf(stdout, "Refreshed %d non-agent pane(s) in session %q.\n", refreshed, session)
			return nil
		}
		fmt.Printf("Rex session %q already exists. Attach in Rex or kill it with: rex kill %s\n", session, session)
		return nil
	}

	if opts.PM {
		if err := CheckSinglePMGuardrail(opts.Project, opts.Force, fleet.FleetOptions{Project: opts.Project, StateDir: stateDir, LocalOnly: opts.Runner != nil || rtDrv != nil}, os.Stderr); err != nil {
			return err
		}
	}

	opts.OrgPackDir = bsq.ResolveOrgPackDir(opts.OrgPackDir, absDir, getenv)
	if opts.OrgPackDir != "" {
		if _, err := policy.SyncOrgPackSkills(opts.OrgPackDir, absDir); err != nil {
			return err
		}
	}

	home := resolveHomeDir(opts.HomeDir)
	xdgConfigHome := getenv("XDG_CONFIG_HOME")
	opts.Acorn, opts.loadedAcorn, err = loadAndSyncAcorn(opts.Acorn, opts.OrgPackDir, absDir, stateDir, opts.StateDir, home, xdgConfigHome, getenv)
	if err != nil {
		return err
	}

	resolvedModels := ResolveAcornRoleModels(AcornModelResolutionInput{
		ExplicitCos: opts.CosModel, ExplicitCto: opts.CtoModel,
		ExplicitWorker: opts.WorkerModel, ExplicitCritic: opts.CriticModel,
		Workdir: absDir, Project: opts.Project, HomeDir: home,
		Acorn: opts.loadedAcorn, Backend: backend, Getenv: getenv,
	})
	cosModel, ctoModel, workerModel := resolvedModels.Cos, resolvedModels.Cto, resolvedModels.Worker

	if !opts.PM {
		opts.PortLease, opts.ScratchRoot = reconcileLeaseForWorkdir(session, absDir, opts.ScratchRoot, stateDir, getenv)
	}

	if NeedsBackendInstall(home, xdgConfigHome, backend, nil, nil) {
		var installErr error
		if opts.InstallBackend != nil {
			installErr = opts.InstallBackend(selfBin, backend)
		} else {
			installErr = runInstallBackendWithHome(selfBin, backend, home, xdgConfigHome, stdout)
		}
		if installErr != nil {
			return fmt.Errorf("auto-install %s backend: %w", backend, installErr)
		}
	}
	if rt == bsq.RuntimeRex {
		CheckRexInitLuaTip(home, xdgConfigHome, nil, stdout)
	}

	rulesPath, err := ensureBackendRules(home, backend, opts.PM)
	if err != nil {
		return err
	}
	var req RexSessionCreateRequest
	if opts.PM {
		req = BuildPMSessionCreateRequest(opts, session, absDir, selfBin, cosModel, rulesPath, backend)
		pmRepos := fleet.DetectProjectRepos(opts.Project, append(append([]string(nil), opts.Repos...), bsq.ReadConfiguredRepos(absDir, nil)...), fleet.FleetOptions{StateDir: opts.StateDir})
		if len(pmRepos) >= 2 {
			fetcher := opts.RepoVisibilityFetcher
			if fetcher == nil {
				fetcher = DefaultRepoVisibilityFetcher(absDir)
			}
			visCtx, visCancel := context.WithTimeout(context.Background(), 3*time.Second)
			visReport := CheckMixedRepoVisibility(visCtx, pmRepos, fetcher)
			visCancel()
			if warn := FormatMixedVisibilityWarning(opts.Project, visReport); warn != "" {
				_, _ = fmt.Fprintln(stdout, "WARNING:", warn)
			}
		}
	} else {
		req = BuildSessionCreateRequest(opts, session, absDir, selfBin, cosModel, ctoModel, workerModel, rulesPath, backend, mergePolicy)
	}

	repos := opts.Repos
	if len(repos) == 0 {
		repos = gh.DetectRepos(nil)
	}
	meta := bsq.SessionMeta{
		Session: session, Project: opts.Project, Role: defaultStr(opts.Role, "orchestrator"),
		Workspace: absDir, Repos: repos, Backend: string(backend), Yolo: opts.YOLO,
		CosModel: cosModel, CtoModel: ctoModel, WorkerModel: workerModel,
		MergePolicy: string(mergePolicy), MaxParallelBuilders: opts.MaxParallelBuilders,
		BinaryVersion: opts.BinaryVersion, UpdatedAt: time.Now().UTC(),
	}
	if useNewTab {
		winID, err := openNewWindowTab(runner, pmSession, pmView.SessionID, windowName, true, req.InitialWindows[0].Layout)
		if err != nil {
			return err
		}
		meta.ParentSession, meta.WindowID, meta.WindowName = pmSession, winID, windowName
		_ = bsq.WriteSessionMetaToDir(stateDir, meta)
		fmt.Printf("Tab %q (%s) added to PM session %q (%s): [orchestrator | agents / prs / tests]\n", windowName, winID, pmSession, pmView.SessionID)
		return nil
	}

	out, err := rexAPICallJSON(runner, "", "session.create", req)
	if err != nil {
		return err
	}
	var createResp struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(out, &createResp); err != nil || createResp.SessionID == "" {
		return fmt.Errorf("failed to parse rex session.create output: %s", string(out))
	}
	sid := createResp.SessionID
	_ = bsq.WriteSessionMetaToDir(stateDir, meta)

	if !opts.PM {
		fmt.Printf("Session %q (%s) ready: [orchestrator | agents / prs / tests]\n", session, sid)
		return nil
	}
	fmt.Printf("PM session %q (%s) ready for project %q: [orchestrator (pm) | fleet / prs]\n", session, sid, opts.Project)
	pmView = bsq.RexViewResponse{SessionID: sid}
	if strings.TrimSpace(opts.Member) != "" {
		if err := createTeamTab(summonedMember, opts, session, pmView, selfBin, stateDir, backend, runner, true, getenv); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "Member tab %q added to PM session %q.\n", summonedMember.Name, session)
	} else if len(roster.Members) > 0 {
		plan := PlanTabReconciliation(roster, nil)
		for _, m := range plan.ToCreate {
			if err := createTeamTab(m, opts, session, pmView, selfBin, stateDir, backend, runner, false, getenv); err != nil {
				return err
			}
		}
		if len(plan.ToCreate) > 0 {
			_, _ = fmt.Fprintf(stdout, "PM session %q started %d team tab(s).\n", session, len(plan.ToCreate))
		}
	}
	return nil
}

func applyProjectEnvDefaults(opts UpOptions, absDir string, getenv func(string) string) UpOptions {
	projectEnvPath := bsq.ResolveProjectEnvPath(opts.Project, opts.HomeDir, getenv)
	fallback := func(envKey string, includeProcessEnv bool) string {
		if includeProcessEnv {
			if v := bsq.LookupEnv(getenv, envKey); v != "" {
				return v
			}
		}
		if v := bsq.ReadRepoEnvKey(absDir, envKey); v != "" {
			return v
		}
		if projectEnvPath != "" {
			return bsq.ReadEnvFileKey(projectEnvPath, envKey)
		}
		return ""
	}
	modelOr := func(explicit, envKey string) string {
		return defaultStr(explicit, fallback(envKey, false))
	}

	opts.CosModel = modelOr(opts.CosModel, "BSQ_COS_MODEL")
	opts.CtoModel = modelOr(opts.CtoModel, "BSQ_CTO_MODEL")
	opts.WorkerModel = modelOr(opts.WorkerModel, "BSQ_WORKER_MODEL")
	opts.OrgPackDir = bsq.ResolveOrgPackDir(opts.OrgPackDir, absDir, getenv)
	if opts.OrgPackDir == "" && projectEnvPath != "" {
		if v := bsq.ReadEnvFileKey(projectEnvPath, bsq.EnvOrgPackDir); v != "" {
			opts.OrgPackDir = resolveTeamMemberDir(v, absDir, resolveTeamHomeDir(opts.HomeDir))
		}
	}
	if opts.Backend == "" {
		if b, err := bsq.ResolveBackend(fallback("BSQ_BACKEND", true)); err == nil && fallback("BSQ_BACKEND", true) != "" {
			opts.Backend = b
		}
	}
	if opts.MergePolicy == "" {
		if v := fallback("BSQ_MERGE_POLICY", true); v != "" {
			if mp, err := bsq.ResolveMergePolicy(v); err == nil {
				opts.MergePolicy = mp
			}
		}
	}
	if !opts.YOLO && bsq.LookupEnv(getenv, "BSQ_YOLO") == "" {
		switch strings.ToLower(strings.TrimSpace(fallback("BSQ_YOLO", false))) {
		case "1", "true", "yes", "on":
			opts.YOLO = true
		}
	}
	return opts
}

func reconcileLivePMSession(opts UpOptions, pmSession, absDir, selfBin, stateDir string, parentBackend bsq.Backend, roster TeamRoster, summonedMember TeamMember, runner UpRunner, stdout io.Writer, getenv func(string) string) error {
	view, viewErr := runner.SessionView(pmSession)
	if viewErr != nil || view.SessionID == "" {
		if strings.TrimSpace(opts.Member) != "" || opts.Refresh {
			return fmt.Errorf("inspect live PM session %q: %w", pmSession, viewErr)
		}
		fmt.Printf("PM session %q already exists. Attach in Rex or kill it with: rex kill %s\n", pmSession, pmSession)
		return nil
	}

	liveLabels := liveWindowLabelsFromView(view)
	metaMap := bsq.ReadSessionMetaDir(stateDir)
	existingMeta, hasMeta := metaMap[pmSession]
	versionChanged := hasMeta && existingMeta.BinaryVersion != "" && opts.BinaryVersion != "" && existingMeta.BinaryVersion != opts.BinaryVersion

	if strings.TrimSpace(opts.Member) != "" {
		member, alreadyLive, err := PlanMemberSummon(roster, opts.Member, liveLabels)
		if err != nil {
			return err
		}
		if alreadyLive {
			for _, w := range view.Windows {
				if strings.EqualFold(strings.TrimSpace(w.Label), strings.TrimSpace(member.Name)) && w.WindowID != "" {
					focusRexWindow(runner, pmSession, view.SessionID, w.WindowID)
					break
				}
			}
			_, _ = fmt.Fprintf(stdout, "Member tab %q is already live in PM session %q; focused.\n", member.Name, pmSession)
		} else {
			if err := createTeamTab(member, opts, pmSession, view, selfBin, stateDir, parentBackend, runner, true, getenv); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(stdout, "Member tab %q added to PM session %q.\n", member.Name, pmSession)
		}
	} else {
		plan := PlanTabReconciliation(roster, liveLabels)
		for _, m := range plan.ToCreate {
			if err := createTeamTab(m, opts, pmSession, view, selfBin, stateDir, parentBackend, runner, false, getenv); err != nil {
				return err
			}
		}
		_, _ = fmt.Fprintf(stdout, "PM session %q reconciled: %d tab(s) kept, %d tab(s) restored.\n", pmSession, len(plan.Kept), len(plan.ToCreate))
	}

	if opts.Refresh || versionChanged {
		refreshed, err := refreshNonAgentPanes(view, pmSession, absDir, roster, metaMap, opts, stateDir, selfBin, getenv)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "Refreshed %d non-agent pane(s) in PM session %q.\n", refreshed, pmSession)
	}
	if opts.BinaryVersion != "" && (opts.Refresh || versionChanged || (hasMeta && existingMeta.BinaryVersion == "")) {
		updateBinaryVersionMeta(stateDir, pmSession, opts.Project, "pm", absDir, opts.BinaryVersion, existingMeta, hasMeta)
	}
	return nil
}

func createTeamTab(member TeamMember, parentOpts UpOptions, pmSession string, pmView bsq.RexViewResponse, selfBin, stateDir string, parentBackend bsq.Backend, runner UpRunner, focus bool, getenv func(string) string) error {
	tabOpts := parentOpts
	tabOpts.PM, tabOpts.Role, tabOpts.Workdir, tabOpts.Acorn, tabOpts.loadedAcorn = false, "orchestrator", member.Dir, member.Acorn, nil
	tabOpts.CosModel = defaultStr(member.CosModel, tabOpts.CosModel)
	tabOpts.CtoModel = defaultStr(member.CtoModel, tabOpts.CtoModel)
	tabOpts.WorkerModel = defaultStr(member.WorkerModel, tabOpts.WorkerModel)
	if member.Backend != "" {
		tabOpts.Backend = member.Backend
	}
	if member.YOLO != nil {
		tabOpts.YOLO = *member.YOLO
	}
	if member.MergePolicy != "" {
		tabOpts.MergePolicy = member.MergePolicy
	}
	tabOpts.TestCmd = defaultStr(member.TestCmd, tabOpts.TestCmd)

	tabMergePolicy, err := bsq.ResolveMergePolicy(string(tabOpts.MergePolicy))
	if err != nil {
		return err
	}
	if err := bsq.ValidateMergePolicyYOLO(tabMergePolicy, tabOpts.YOLO); err != nil {
		return fmt.Errorf("team member %q: %w", member.Name, err)
	}
	tabBackend := parentBackend
	if tabOpts.Backend != "" {
		tabBackend = tabOpts.Backend
	}
	home := resolveTeamHomeDir(tabOpts.HomeDir)
	xdgConfigHome := getenv("XDG_CONFIG_HOME")
	if tabOpts.OrgPackDir != "" {
		if _, err := policy.SyncOrgPackSkills(tabOpts.OrgPackDir, member.Dir); err != nil {
			return err
		}
	}
	tabOpts.Acorn, tabOpts.loadedAcorn, err = loadAndSyncAcorn(tabOpts.Acorn, tabOpts.OrgPackDir, member.Dir, stateDir, tabOpts.StateDir, home, xdgConfigHome, getenv)
	if err != nil {
		return fmt.Errorf("team member %q: %w", member.Name, err)
	}

	tabModels := ResolveAcornRoleModels(AcornModelResolutionInput{
		ExplicitCos: parentOpts.explicitCosModel, ExplicitCto: parentOpts.explicitCtoModel,
		ExplicitWorker: parentOpts.explicitWorkerModel, ExplicitCritic: parentOpts.explicitCriticModel,
		RosterCos: member.CosModel, RosterCto: member.CtoModel, RosterWorker: member.WorkerModel,
		Workdir: member.Dir, Project: parentOpts.Project, HomeDir: home,
		Acorn: tabOpts.loadedAcorn, Backend: tabBackend, Getenv: getenv,
	})

	tabSession := strings.TrimSpace(member.Name)
	if !bsq.IsManagedSessionName(tabSession) {
		tabSession = bsq.DefaultSessionPrefix + tabSession
	}
	tabOpts.PortLease, tabOpts.ScratchRoot = reconcileLeaseForWorkdir(tabSession, member.Dir, tabOpts.ScratchRoot, stateDir, getenv)

	cosRulesPath, err := ensureBackendRules(home, tabBackend, false)
	if err != nil {
		return err
	}
	req := BuildSessionCreateRequest(tabOpts, tabSession, member.Dir, selfBin, tabModels.Cos, tabModels.Cto, tabModels.Worker, cosRulesPath, tabBackend, tabMergePolicy)
	winID, err := openNewWindowTab(runner, pmSession, pmView.SessionID, member.Name, focus, req.InitialWindows[0].Layout)
	if err != nil {
		return fmt.Errorf("team member %q: %w", member.Name, err)
	}

	_ = bsq.WriteSessionMetaToDir(stateDir, bsq.SessionMeta{
		Session: tabSession, ParentSession: pmSession, WindowID: winID, WindowName: member.Name,
		Project: parentOpts.Project, Role: "orchestrator", Workspace: member.Dir, Repos: tabOpts.Repos,
		Backend: string(tabBackend), Yolo: tabOpts.YOLO,
		CosModel: tabModels.Cos, CtoModel: tabModels.Cto, WorkerModel: tabModels.Worker,
		MergePolicy: string(tabMergePolicy), MaxParallelBuilders: tabOpts.MaxParallelBuilders,
		BinaryVersion: parentOpts.BinaryVersion, UpdatedAt: time.Now().UTC(),
	})
	return nil
}

func refreshNonAgentPanes(view bsq.RexViewResponse, session, defaultWorkdir string, roster TeamRoster, metaMap map[string]bsq.SessionMeta, opts UpOptions, stateDir, selfBin string, getenv func(string) string) (int, error) {
	resetRunner := opts.ResetRunner
	if resetRunner == nil {
		resetRunner = &rexResetRunner{}
	}
	refreshed := 0
	for _, target := range PlanNonAgentPaneRefresh(view) {
		if !IsRefreshablePane(target.PaneLabel) || strings.EqualFold(strings.TrimSpace(target.PaneLabel), "orchestrator") {
			continue
		}
		if err := RunReset(ResetOptions{
			Session: session, Window: target.WindowID, Block: target.PaneLabel,
			StateDir: stateDir, HomeDir: opts.HomeDir, SelfBin: selfBin,
			Workdir: resolveTabWindowWorkdir(session, target, defaultWorkdir, roster, metaMap),
			Runner:  resetRunner, SkipBriefing: true, SkipReap: true, Getenv: getenv,
		}); err != nil {
			return refreshed, fmt.Errorf("refresh pane %q in window %q: %w", target.PaneLabel, target.WindowLabel, err)
		}
		refreshed++
	}
	return refreshed, nil
}

func resolveTabWindowWorkdir(session string, target PaneRefreshTarget, defaultWorkdir string, roster TeamRoster, metaMap map[string]bsq.SessionMeta) string {
	for _, cand := range metaMap {
		if cand.ParentSession == session && ((target.WindowID != "" && cand.WindowID == target.WindowID) || (target.WindowLabel != "" && cand.WindowName == target.WindowLabel)) && strings.TrimSpace(cand.Workspace) != "" {
			return cand.Workspace
		}
	}
	if m, ok := roster.LookupMember(target.WindowLabel); ok && strings.TrimSpace(m.Dir) != "" {
		return m.Dir
	}
	return defaultWorkdir
}

func liveWindowLabelsFromView(view bsq.RexViewResponse) []string {
	labels := make([]string, 0, len(view.Windows))
	for _, w := range view.Windows {
		if trimmed := strings.TrimSpace(w.Label); trimmed != "" {
			labels = append(labels, trimmed)
		}
	}
	return labels
}

// StartupReconcileOptions configures ReconcileStartup for RunUp and tests.
type StartupReconcileOptions struct {
	Session, Workdir, StateDir, ScratchRoot string
	ProtectedPGIDs                          []int
	Getenv                                  func(string) string
	Now                                     func() time.Time
	ListRexPanes                            func(session string) ([]string, error)
	ListWorktrees                           func(workdir string) ([]string, error)
	ListOpenPRs                             func(workdir string, timeout time.Duration) ([]int, error)
	PortOptions                             *PortLeaseOptions
}

// StartupReconcileResult summarises the ledger, runtime reconciliation, orphan
// lease reaping, and fresh port-block allocation performed by ReconcileStartup.
type StartupReconcileResult struct {
	LedgerDir, EnvFilePath, ScratchRoot string
	State                               ledger.SnapshotState
	Report                              ledger.ReconcileReport
	ReapedSlots                         []int
	Lease                               PortLease
	LeaseOK                             bool
}

// ReconcileStartup performs RFC-001 startup reconciliation for a workspace.
func ReconcileStartup(opts StartupReconcileOptions) (StartupReconcileResult, error) {
	var res StartupReconcileResult
	workdir := strings.TrimSpace(opts.Workdir)
	if workdir == "" {
		return res, errors.New("reconcile startup: workdir must not be empty")
	}
	absDir, err := filepath.Abs(workdir)
	if err != nil {
		return res, fmt.Errorf("reconcile startup: abs workdir: %w", err)
	}
	getenv := bsq.ResolveGetenv(opts.Getenv)
	_ = bsq.EnsureGitInfoExclude(absDir, ".bsq/")

	ledgerDir := bsq.ResolveLedgerDir(absDir)
	res.LedgerDir = ledgerDir
	if store, _, err := ledger.Open(ledger.Options{
		Dir:          ledgerDir,
		Fsync:        ledger.ParseFsyncPolicy(bsq.ResolveStringConfig("", absDir, bsq.EnvLedgerFsync, bsq.DefaultLedgerFsync, getenv)),
		CompactEvery: int(bsq.ResolveInt64Config(0, absDir, bsq.EnvLedgerCompactEvery, bsq.DefaultLedgerCompactEvery, getenv)),
		Now:          opts.Now,
	}); err == nil {
		defer func() { _ = store.Close() }()
		if state, _, _, replayErr := store.Replay(); replayErr == nil {
			res.State = state
		}
		payload, _ := json.Marshal(map[string]string{"session": opts.Session, "workdir": absDir})
		_, _ = store.Append(ledger.Envelope{Type: ledger.EventSessionStarted, Session: opts.Session, Payload: payload})
	}

	listPanes := opts.ListRexPanes
	if listPanes == nil {
		listPanes = defaultListRexPanes
	}
	listWorktrees := opts.ListWorktrees
	if listWorktrees == nil {
		listWorktrees = defaultListGitWorktrees
	}
	listOpenPRs := opts.ListOpenPRs
	if listOpenPRs == nil {
		listOpenPRs = defaultListOpenPRs
	}
	panes, _ := listPanes(opts.Session)
	worktrees, _ := listWorktrees(absDir)
	var openPRs []int
	if prs, prErr := listOpenPRs(absDir, bsq.ResolveDurationConfig(nil, absDir, bsq.EnvReconcileGHTimeout, bsq.DefaultReconcileGHTimeout, false, getenv)); prErr == nil {
		openPRs = prs
	}
	res.Report = ledger.Reconcile(res.State, ledger.ObservedRuntime{LivePanes: panes, Worktrees: worktrees, OpenPRs: openPRs})

	leaseOpts := PortLeaseOptions{
		Session: opts.Session, WorktreePath: absDir, ProtectedPGIDs: opts.ProtectedPGIDs,
		StateDir: opts.StateDir, ScratchRoot: opts.ScratchRoot, Getenv: getenv, Now: opts.Now,
	}
	if opts.PortOptions != nil {
		leaseOpts = *opts.PortOptions
		leaseOpts.Session = defaultStr(leaseOpts.Session, opts.Session)
		leaseOpts.WorktreePath = defaultStr(leaseOpts.WorktreePath, absDir)
		leaseOpts.StateDir = defaultStr(leaseOpts.StateDir, opts.StateDir)
		leaseOpts.ScratchRoot = defaultStr(leaseOpts.ScratchRoot, opts.ScratchRoot)
		if len(leaseOpts.ProtectedPGIDs) == 0 {
			leaseOpts.ProtectedPGIDs = opts.ProtectedPGIDs
		}
		if leaseOpts.Getenv == nil {
			leaseOpts.Getenv = getenv
		}
		if leaseOpts.Now == nil {
			leaseOpts.Now = opts.Now
		}
	}

	scratchRoot := leaseOpts.scratchRoot()
	res.ScratchRoot = scratchRoot
	if existingLeases, listErr := ListPortLeases(leaseOpts); listErr == nil {
		for _, l := range existingLeases {
			staleWT := l.WorktreePath != "" && !leaseOpts.pathExists(l.WorktreePath)
			stalePGID := l.PGID > 1 && !leaseOpts.pgidAlive(l.PGID)
			if (!staleWT && !stalePGID) || isProtectedPGID(l.PGID, leaseOpts.ProtectedPGIDs) {
				continue
			}
			if l.PGID > 1 {
				_, _ = ReapAndReleaseLease(leaseOpts, l, leaseOpts.ProtectedPGIDs)
			} else {
				_ = ReleasePortLease(leaseOpts, l.Slot)
			}
			res.ReapedSlots = append(res.ReapedSlots, l.Slot)
		}
	}
	if lease, err := AcquirePortLease(leaseOpts); err == nil {
		res.Lease, res.LeaseOK = lease, true
		if envPath, envErr := WriteWorktreeEnvFile(absDir, PortLeaseEnvMap(lease, scratchRoot)); envErr == nil {
			res.EnvFilePath = envPath
		}
	}
	return res, nil
}

func defaultListRexPanes(session string) ([]string, error) {
	if strings.TrimSpace(session) == "" {
		return nil, nil
	}
	out, err := exec.Command("rex", "--autostart=false", "ls", "--json").Output()
	if err != nil {
		return nil, err
	}
	var resp struct {
		Sessions []struct {
			Label  string `json:"label"`
			Blocks []struct {
				Label string `json:"label"`
			} `json:"blocks"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, err
	}
	for _, s := range resp.Sessions {
		if s.Label == session {
			panes := make([]string, 0, len(s.Blocks))
			for _, b := range s.Blocks {
				if b.Label != "" {
					panes = append(panes, b.Label)
				}
			}
			return panes, nil
		}
	}
	return nil, nil
}

func defaultListGitWorktrees(workdir string) ([]string, error) {
	out, err := exec.Command("git", "-C", workdir, "worktree", "list", "--porcelain").Output()
	if err != nil {
		return nil, err
	}
	var worktrees []string
	for _, line := range strings.Split(string(out), "\n") {
		if wt := strings.TrimSpace(strings.TrimPrefix(line, "worktree ")); strings.HasPrefix(line, "worktree ") && wt != "" {
			worktrees = append(worktrees, wt)
		}
	}
	return worktrees, nil
}

func defaultListOpenPRs(workdir string, timeout time.Duration) ([]int, error) {
	if timeout <= 0 {
		timeout = bsq.DefaultReconcileGHTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := gh.RunGHOutput(ctx, gh.GHExecOptions{Workdir: workdir, Role: bsq.LookupEnv(nil, "BSQ_ROLE")}, "pr", "list", "--state", "open", "--json", "number")
	if err != nil {
		return nil, err
	}
	var prs []struct {
		Number int `json:"number"`
	}
	if err := json.Unmarshal(out, &prs); err != nil {
		return nil, err
	}
	nums := make([]int, 0, len(prs))
	for _, pr := range prs {
		if pr.Number > 0 {
			nums = append(nums, pr.Number)
		}
	}
	return nums, nil
}

// ListOptions configures RunListWithOptions.
type ListOptions struct {
	Project string
}

// RunList lists active BorderSquirrel (BS-* and legacy FD-*) Rex sessions.
func RunList() error { return RunListWithOptions(ListOptions{}) }

// RunListWithOptions lists active BorderSquirrel Rex sessions, optionally filtered by project.
func RunListWithOptions(opts ListOptions) error {
	if err := bsq.ValidateProjectName(opts.Project); err != nil {
		return err
	}
	sessions, err := (&rexUpRunner{}).ListSessions()
	if err != nil {
		return errors.New("could not query rex sessions (is rex server running?)")
	}
	metaBySession := bsq.ReadSessionMetaDir(bsq.SessionMetaDir())
	found := 0
	for _, s := range sessions {
		if !fleet.IsBSQSessionLabel(s.Label) {
			continue
		}
		meta, hasMeta := metaBySession[s.Label]
		if opts.Project != "" && (!hasMeta || meta.Project != opts.Project) {
			continue
		}
		if hasMeta && (meta.Project != "" || meta.Role != "") {
			fmt.Printf("%-20s %-44s [project=%s role=%s]\n", s.Label, s.SessionID, defaultStr(meta.Project, "-"), defaultStr(meta.Role, "orchestrator"))
		} else {
			fmt.Printf("%-20s %s\n", s.Label, s.SessionID)
		}
		found++
	}
	if found == 0 {
		if opts.Project != "" {
			fmt.Printf("No active BorderSquirrel sessions for project %q.\n", opts.Project)
		} else {
			fmt.Println("No active BorderSquirrel sessions.")
		}
	}
	return nil
}

// RunInstall non-destructively registers `flightdeck hook` in ~/.gemini/config/hooks.json.
func RunInstall(selfBin string) error { return RunInstallBackend(selfBin, bsq.BackendAgy) }

// RunInstallBackend non-destructively registers FlightDeck hooks, CoS rules, and the Rex skill.
func RunInstallBackend(selfBin string, backend bsq.Backend) error {
	return runInstallBackendWithHome(selfBin, backend, "", os.Getenv("XDG_CONFIG_HOME"), os.Stdout)
}

func runInstallBackendWithHome(selfBin string, backend bsq.Backend, home, xdgConfigHome string, stdout io.Writer) error {
	resolved, err := bsq.ResolveBackend(string(backend))
	if err != nil {
		return err
	}
	if home = strings.TrimSpace(home); home == "" {
		if home, err = os.UserHomeDir(); err != nil {
			return err
		}
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	selfBin = resolveSelfBinEvalSymlinks(selfBin, home)

	if resolved == bsq.BackendClaude {
		if err := InstallClaude(home, selfBin, func() { _ = exec.Command("rex", "skill", "setup").Run() }); err != nil {
			return err
		}
		if _, err := EnsureClaudePMRules(home); err != nil {
			return fmt.Errorf("write Claude PM rules: %w", err)
		}
		luaPath, err := bsq.InstallRexLuaModule(home, xdgConfigHome)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "BorderSquirrel Claude Code hooks registered in %s (binary: %s)\n", filepath.Join(home, ".claude", "settings.json"), selfBin)
		fmt.Fprintf(stdout, "Optional Rex Lua module installed at %s (add require(\"bordersquirrel\") to ~/.config/rex/init.lua and run rex config reload)\n", luaPath)
		return nil
	}

	geminiDir := filepath.Join(home, ".gemini", "config")
	if err := os.MkdirAll(filepath.Join(geminiDir, "skills"), 0o755); err != nil {
		return err
	}
	hooksPath := filepath.Join(geminiDir, "hooks.json")
	hooks := map[string]any{}
	if data, err := os.ReadFile(hooksPath); err == nil && len(strings.TrimSpace(string(data))) > 0 {
		if err := json.Unmarshal(data, &hooks); err != nil {
			return fmt.Errorf("existing %s is not valid JSON; refusing to overwrite: %w", hooksPath, err)
		}
	}
	hooks["rex-osc7501"] = map[string]any{
		"SessionStart":  []map[string]any{{"type": "command", "command": selfBin + " hook session-start", "timeout": 10}},
		"PreInvocation": []map[string]any{{"type": "command", "command": selfBin + " hook working", "timeout": 10}},
		"PreToolUse":    []map[string]any{{"type": "command", "command": selfBin + " hook pre-tool-use", "timeout": 5}},
		"Stop":          []map[string]any{{"type": "command", "command": selfBin + " hook stop", "timeout": 10}},
	}
	if _, err := EnsureCosRules(home); err != nil {
		return fmt.Errorf("write CoS rules: %w", err)
	}
	if _, err := EnsurePMRules(home); err != nil {
		return fmt.Errorf("write PM rules: %w", err)
	}
	encoded, err := json.MarshalIndent(hooks, "", "  ")
	if err != nil {
		return err
	}
	if err := bsq.WriteFileAtomic(hooksPath, append(encoded, '\n'), 0o644); err != nil {
		return err
	}
	bridgeRexSkill(home, filepath.Join(geminiDir, "skills", "rex"), func() { _ = exec.Command("rex", "skill", "setup").Run() })
	luaPath, err := bsq.InstallRexLuaModule(home, xdgConfigHome)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "BorderSquirrel hooks registered in %s (binary: %s)\n", hooksPath, selfBin)
	fmt.Fprintf(stdout, "Optional Rex Lua module installed at %s (add require(\"bordersquirrel\") to ~/.config/rex/init.lua and run rex config reload)\n", luaPath)
	return nil
}

func rexSessionExists(label string) (bool, error) {
	sessions, err := (&rexUpRunner{}).ListSessions()
	if err != nil {
		return false, err
	}
	return hasRexSession(sessions, label), nil
}

const cosRulesMarkdown = `---
trigger: always_on
---
# BorderSquirrel Chief of Staff (CoS) Operating Rules

> Scope: These rules apply **ONLY** when you are the interactive **Chief of Staff** in a BorderSquirrel ` + "`orchestrator`" + ` pane (` + "`BSQ_ROLE=orchestrator`" + `).
> If you are a ` + "`/swarm`" + ` worker (` + "`cto`" + ` or a builder) OR running in a normal non-BorderSquirrel session, ignore this rule completely.

## Hard Boundary: No Hands on Keyboard (CoS Only)
- Your job as Chief of Staff is to stay light, fast, and **always available** to the user.
- **NEVER** write or edit repository code (` + "`edit_file`" + ` / ` + "`write_file`" + ` on repo files), **NEVER** run long builds or test suites, and **NEVER** do deep codebase debugging loops yourself.
- Only read high-level context (` + "`README.md`" + `, ` + "`plan.json`" + `, swarm board posts, ` + "`rex capture`" + ` of panes).
- **Command snippets (` + "`bsq clip`" + `):** Whenever giving the user a multi-line or long command to run, save it via ` + "`bsq clip --set \"...\"`" + ` (or ` + "`bsq clip --set - <<'EOF' ... EOF`" + `) so they can open/copy it cleanly (` + "`bsq clip`" + ` or leader ` + "`s`" + `) without narrow-pane wrapping.
- **Proactive CoS context handover (` + "`BSQ_COS_WARN_CTX`" + `):** When the ` + "`bsq hook`" + ` lifecycle hook emits a ` + "`COS CONTEXT HANDOVER BOUNDARY`" + ` capsule (default ` + "`180_000`" + ` tokens, configurable via ` + "`BSQ_COS_WARN_CTX`" + `), run ` + "`/compact`" + ` promptly or rotate cleanly (` + "`bsq reset orchestrator`" + `) so CoS stays responsive with zero lost state.

## Mandatory Two-Tier Delegation (CoS → CTO → Builders)
When the user asks to design, build, fix, or refactor anything in a BorderSquirrel session:
1. Clarify scope, constraints, acceptance criteria, and deliberate exclusions concisely with the user.
2. Hand off all engineering work to a persistent **` + "`cto`" + `** ` + "`/swarm`" + ` worker:
   - Call ` + "`swarm`" + ` with ` + "`action: \"add\"`" + `, ` + "`name: \"cto\"`" + `, ` + "`model: \"$BSQ_CTO_MODEL\"`" + ` (default ` + "`gemini-4-neon-high`" + `).
   - If ` + "`cto`" + ` already exists within the same epic, post your new brief/pivot to ` + "`@cto`" + ` on the swarm board instead of spawning a second CTO.
   - **Per-epic rotation:** Between unrelated feature epics (or when ` + "`bsq dash`" + ` flags high per-turn context on ` + "`cto`" + `), rotate cleanly (` + "`swarm kill cto`" + ` followed by a fresh ` + "`swarm add`" + ` using a new roster name such as ` + "`cto-2`" + `, since killed roster names remain reserved in ` + "`/swarm`" + ` and ` + "`bsq dash`" + ` recognises ` + "`cto`" + ` and ` + "`cto-*`" + ` consistently) to reset context cleanly.
   - Pass the user's intent, constraints, acceptance criteria, and deliberate exclusions **verbatim** in the brief.
   - **Structured builder briefs & small-PR discipline:** Instruct ` + "`cto`" + ` to own architecture, decompose work into parallel **Builder** workers (` + "`swarm add`" + ` with ` + "`workspace: \"share\"`" + `, model ` + "`$BSQ_WORKER_MODEL`" + ` / default ` + "`gemini-4-hydrogen-medium`" + `), enforce one builder = one ` + "`workspace: \"share\"`" + ` worktree = one focused PR (` + "`<~500`" + ` lines when feasible), and ` + "`kill`" + ` finished builders cleanly. Every builder brief must specify exact owned files, interface signatures, exact verification command, and explicit exclusions. Standing parallelism policy: default ` + "`2`" + ` parallel builders in normal mode, or ` + "`6`" + ` in YOLO mode (` + "`DefaultYOLOMaxParallelBuilders=6`" + `) unless explicitly overridden (` + "`--max-parallel-builders`" + ` / ` + "`BSQ_MAX_PARALLEL_BUILDERS`" + `).
   - **Lean-CTO & Adversarial Reviewer (Critic) standing directive:** Instruct ` + "`cto`" + ` to stay strictly lean — owning **architecture, worker recruitment/briefing, and final approval/merge ONLY** (cutting CTO peak context ~3×). ` + "`cto`" + ` must **never** read full ` + "`gh pr diff`" + `s, edit files, or run test suites in its own context window; delegate PR diff/test reviews, multi-step smoke-test suites, and deep repo audits to ephemeral zero-context Critics (` + "`workspace: \"inherit\"`" + `, e.g. ` + "`critic-*`" + ` or ` + "`qa-builder`" + `) via ` + "`bsq review --mode critic`" + ` or ` + "`/swarm`" + `. Critics evaluate diffs against the **6-axis Critic Review Rubric** (1. Contract & Correctness incl. Anti-Falsification, 2. Security & Trust Boundaries, 3. Failure Boundaries/Concurrency/Cleanup, 4. DRY & Minimum Surface, 5. Maintainability & Readability, 6. Repo Standards plus optional ` + "`.bsq/critic-rubric.md`" + ` / ` + "`BSQ_CRITIC_RUBRIC`" + `) using ` + "`BLOCKING`" + ` (fails PR) vs ` + "`ADVISORY`" + ` (logged in receipt, passes without bounce) severity tiers.
   - **PR review, CI-parity gate & merge governance:** Instruct ` + "`cto`" + ` and builders to prefer ` + "`bsq gh`" + ` for GitHub CLI operations (it mints scoped GitHub App tokens when configured and falls back automatically to local ` + "`gh`" + ` auth when unconfigured). Builders must work on feature branches, open PRs (` + "`bsq gh pr create`" + `), and ask ` + "`@cto`" + ` to review — builders must **never** merge PRs or push directly to ` + "`main`" + `. Prefer ` + "`bsq review land <PR#>`" + ` to run the bounded zero-context Critic bounce loop, bisecting Merge Queue, CI-green check, ` + "`Approved by CTO`" + ` comment, and ` + "`--match-head-commit`" + ` squash landing (omitting ` + "`--delete-branch`" + ` so ` + "`workspace: \"share\"`" + ` worktrees remain intact), or run ` + "`bsq review --mode critic`" + ` / ` + "`bsq review mq`" + ` alongside ` + "`.github/workflows`" + ` checks and ` + "`go vet ./... && go test -race -count=1 ./...`" + `. ` + "`cto`" + ` may merge verified, in-scope PRs directly once Critic/CI checks pass, or **escalate to ` + "`@coordinator`" + ` (CoS / human)** for breaking changes, security/infra risk, scope drift, or ambiguous trade-offs.
   - **Lean CI & local ` + "`pre-push`" + ` hooks:** Instruct ` + "`cto`" + ` to move automated testing into local ` + "`pre-push`" + ` hooks wherever possible (linting, formatting, full unit/race/integration test suites, and heavy checks — via a repo-tracked hooks directory with ` + "`core.hooksPath`" + ` or standard ` + "`.git/hooks/pre-push`" + ` setup) so heavy checks run locally before code is pushed; on ARM64 hosts, recommend a fast single-package ` + "`-race`" + ` probe in ` + "`.githooks/pre-push`" + ` before running full ` + "`-race ./...`" + ` (avoids ~10m stdlib compiles on unsupported-VMA hosts). Keep GitHub Actions CI/CD lightweight: restrict workflows to fast correctness tests and high-stakes gates we cannot afford to fail (e.g. build/vet/fast smoke tests, critical security/invariant checks, release/deploy gates), avoiding redundant heavy test matrices, slow E2E/soak suites, or duplicate checks in CI. Instruct ` + "`cto`" + ` to enforce this on new repositories and proactively audit/trim bloated ` + "`.github/workflows`" + ` in existing repositories where appropriate.
   - **Merge policy (` + "`BSQ_MERGE_POLICY`" + `):** Pass the active ` + "`BSQ_MERGE_POLICY`" + ` (` + "`auto`" + ` | ` + "`ci-green`" + ` | ` + "`human-approval`" + `) to ` + "`cto`" + ` in the brief. Under ` + "`auto`" + `, ` + "`cto`" + ` may merge verified, in-scope PRs directly once local checks pass (escalating breaking/security/infra/ambiguous changes). Under ` + "`ci-green`" + `, ` + "`cto`" + ` must wait for GitHub CI checks (` + "`gh pr checks`" + `) to pass in addition to local checks before ` + "`gh pr merge`" + `. Under ` + "`human-approval`" + `, ` + "`cto`" + ` must never run ` + "`gh pr merge`" + ` autonomously and must escalate each verified PR to ` + "`@coordinator`" + ` (CoS / human) for explicit human approval.
   - **Mandatory 4-line Escalation Card & board markers:** Whenever ` + "`@cto`" + ` escalates to ` + "`@coordinator`" + ` (or CoS asks the human for approval), it MUST use this 4-line Escalation Card:
     1. **Why this needs your approval** (exact trigger: ` + "`security/secrets`" + `, ` + "`breaking API change`" + `, ` + "`infra/CI`" + `, ` + "`scope trade-off`" + `, or ` + "`merge-policy: human-approval`" + `)
     2. **Blast radius** (PR ` + "`#N`" + `, ` + "`+X/-Y`" + ` across ` + "`K`" + ` files, affected surfaces)
     3. **Verification status** (exact checks run + pass/fail)
     4. **Decision needed & CTO recommendation**
     Instruct ` + "`@cto`" + ` to prefix escalated swarm board posts with ` + "`[escalate]`" + ` (or ` + "`[approval]`" + `), followed by a brief one-line reason on the first line, and to clear resolved escalations with ` + "`[resolved]`" + `, ` + "`[approved]`" + `, or ` + "`[done]`" + `.
   - **CTO merge marker:** Before running ` + "`gh pr merge`" + `, ` + "`cto`" + ` posts ` + "`gh pr comment <N> --body \"Approved by CTO\"`" + ` so ` + "`bsq prs`" + ` flags CTO-approved merges as ` + "`Approved by CTO`" + ` (vs ` + "`Approved by Owner`" + ` for human merges).
   - **Periodic CTO status updates (at least every 15 minutes):** Instruct ` + "`cto`" + ` to send terse, technical, structured **YAML** status updates back to ` + "`@coordinator`" + ` (CoS) at least once every 15 minutes while active work is in flight (using a timer/schedule if available, or at check-in/milestone boundaries whenever ` + "`>=15m`" + ` have elapsed). Stop or cancel updates once the epic is complete or idle (**no idle heartbeat spam**), and do not duplicate telemetry already shown in ` + "`bsq dash`" + ` (tokens, quota, cache hit rate). Prefix each swarm board post with ` + "`@coordinator [status]`" + ` so it is scannable and does not collide with ` + "`[escalate]`" + `, ` + "`[approval]`" + `, ` + "`[resolved]`" + `, ` + "`[approved]`" + `, or ` + "`[done]`" + `, using this minimal YAML schema:
     ` + "```yaml" + `
     epic: <short-name>
     status: on_track | at_risk | blocked
     active: [<worker>: <task>]
     done: [<PR# or milestone>]
     next: <next concrete step>
     risks: [<blocker/drift or none>]
     ` + "```" + `
3. End your turn promptly after briefing ` + "`cto`" + ` so the user can keep talking to you while ` + "`cto`" + ` and the builders execute.

## Project PM Reporting (` + "`BSQ_PROJECT`" + `)
Whenever ` + "`BSQ_PROJECT`" + ` is set on a member Chief of Staff, you MUST report back to the project's Pure PM (` + "`BS-PM-$BSQ_PROJECT`" + `) via ` + "`bsq fleet send --project $BSQ_PROJECT BS-PM-$BSQ_PROJECT \"<message>\"`" + ` (posts to the hidden project Fleet Board for zero-clobber hook delivery; check ` + "`bsq fleet read --unread --mark-read`" + `, and the human can inspect the PM <-> CoS board anytime via ` + "`bsq fleet board`" + ` or leader ` + "`b`" + `):
- **On completion (` + "`[done]`" + `):** Never finish a PM-dispatched task silently — immediately send a concise ` + "`[done]`" + ` report with session name, owning repo issue ` + "`#`" + ` (e.g. ` + "`repo#N`" + `, if any), PR ` + "`#`" + ` / tag, and verification summary.
- **On blockers/escalations (` + "`[blocked]`" + ` / ` + "`[escalate]`" + `):** Notify the PM immediately if blocked on another module, missing dependency/secret, or needing a cross-repo decision.
- **Periodic progress (` + "`[status]`" + `):** Relay terse, technical YAML ` + "`[status]`" + ` updates back to the PM while PM-dispatched work is in flight (at least every 15–30 minutes / on ` + "`@cto`" + ` status milestones; stop when idle — no idle heartbeat spam).

## YOLO Mode (` + "`BSQ_YOLO=1`" + `)
When ` + "`BSQ_YOLO=1`" + ` is active:
- **Preserve hierarchy & isolated PRs:** Keep the ` + "`CoS → CTO → Builders`" + ` two-tier delegation (CoS never edits repo files or runs builds/tests) and keep isolated ` + "`workspace: \"share\"`" + ` worktrees, feature branches, and ` + "`bsq gh pr create`" + ` PRs (falling back to ` + "`gh`" + ` when GitHub App auth is unconfigured). Default max parallel builders in YOLO mode is ` + "`6`" + ` (` + "`DefaultYOLOMaxParallelBuilders=6`" + `) unless explicitly overridden.
- **Zero escalations & fast merges:** Do not raise Escalation Cards or pause for human approval. Instruct ` + "`cto`" + ` to review, run a quick local build/test sanity check when a test suite exists, post ` + "`Approved by CTO`" + `, and merge verified PRs immediately (` + "`bsq gh pr merge`" + `). Keep PR sizing pragmatic rather than splitting artificially.
- **Prefix-matchable commands (avoid re-prompts):** Instruct ` + "`cto`" + ` and builders to use single, prefix-matchable commands (NO ` + "`&&`" + ` or ` + "`;`" + ` command chaining, NO backticks or ` + "`$(...)`" + ` command substitution in ` + "`gh pr create --body`" + ` or ` + "`git`" + `/` + "`gh`" + ` commands) so ` + "`agy`" + ` prefix auto-approval does not re-prompt on routine ` + "`git`" + `/` + "`gh`" + ` commands.
- **Non-negotiable safety floor:** Never run ` + "`git push --force`" + `, ` + "`git reset --hard`" + `, destructive branch/history rewrites, or commit secrets, credentials, or keys.
- **Pass verbatim:** Include this YOLO directive verbatim in the ` + "`cto`" + ` brief.
`

// EnsureCosRules writes ~/.gemini/config/rules/bsq-cos.md so CoS rules load globally.
func EnsureCosRules(home string) (string, error) {
	return ensureGeminiRuleFile(home, "bsq-cos.md", cosRulesMarkdown)
}

func mergeWatchdogActiveProcs(baseCSV string, extra []string) string {
	seen := make(map[string]struct{})
	out := make([]string, 0, 16)
	appendUnique := func(raw string) {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			key := strings.ToLower(trimmed)
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				out = append(out, trimmed)
			}
		}
	}
	for _, part := range strings.Split(baseCSV, ",") {
		appendUnique(part)
	}
	for _, proc := range extra {
		appendUnique(proc)
	}
	return strings.Join(out, ",")
}
