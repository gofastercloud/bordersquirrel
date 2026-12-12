package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/fleet"
	"github.com/gofastercloud/bordersquirrel/internal/runtime"
)

// DownTargetKind describes how a targeted BorderSquirrel Rex session or tab is shut down.
type DownTargetKind string

const (
	DownTargetKillSession DownTargetKind = "kill_session"
	DownTargetCloseWindow DownTargetKind = "close_window"
)

// DownTarget describes a single Rex session or tab targeted by `bsq down`.
type DownTarget struct {
	Session       string         `json:"session"`
	ParentSession string         `json:"parent_session,omitempty"`
	WindowID      string         `json:"window_id,omitempty"`
	WindowName    string         `json:"window_name,omitempty"`
	Project       string         `json:"project,omitempty"`
	Role          string         `json:"role,omitempty"`
	Kind          DownTargetKind `json:"kind"`
	State         string         `json:"state,omitempty"`
	ActiveWorkers int            `json:"active_workers,omitempty"`
}

// DownOptions configures RunDown.
type DownOptions struct {
	Project, Session, Workdir, StateDir, PortStateDir, ScratchRoot, BrainDir, ClaudeDir string
	Runtime                                                                             bsq.Runtime
	RuntimeDriver                                                                       runtime.Driver
	DryRun, Force                                                                       bool
	ProtectedPGIDs                                                                      []int
	Getenv                                                                              func(string) string
	Runner                                                                              fleet.FleetRunner
	RexKill                                                                             func(session string) error
	RexCloseWindow                                                                      func(hostSession, windowID string) error
	ReapLease                                                                           func(leaseOpts PortLeaseOptions, lease PortLease, protectedPGIDs []int) (ReapResult, error)
	RunGC                                                                               func(ctx context.Context, opts GCOptions) (GCResult, error)
}

// DownResult summarises the planned or executed shutdown actions.
type DownResult struct {
	Mode              string       `json:"mode"`
	Project           string       `json:"project,omitempty"`
	Session           string       `json:"session,omitempty"`
	DryRun            bool         `json:"dry_run"`
	Force             bool         `json:"force,omitempty"`
	Targets           []DownTarget `json:"targets,omitempty"`
	StoppedSessions   []string     `json:"stopped_sessions,omitempty"`
	Leases            []PortLease  `json:"leases,omitempty"`
	ReapedLeases      []PortLease  `json:"reaped_leases,omitempty"`
	RemovedStateFiles []string     `json:"removed_state_files,omitempty"`
	ActiveWarnings    []string     `json:"active_warnings,omitempty"`
	GC                *GCResult    `json:"gc,omitempty"`
	GCWarnings        []string     `json:"gc_warnings,omitempty"`
}

// RunDown resolves the target project or session, checks the active-worker guard,
// terminates targeted Rex sessions/tabs, reaps matching port leases, and removes transient state.
func RunDown(opts DownOptions) (DownResult, error) {
	getenv := bsq.ResolveGetenv(opts.Getenv)
	project, session := strings.TrimSpace(opts.Project), strings.TrimSpace(opts.Session)
	if project != "" && session != "" {
		return DownResult{}, errors.New("--project and --session are mutually exclusive")
	}

	res := DownResult{DryRun: opts.DryRun, Force: opts.Force}
	if project != "" {
		if err := bsq.ValidateProjectName(project); err != nil {
			return res, err
		}
		res.Mode, res.Project = "project", project
	} else {
		res.Mode = "session"
		if session = defaultStr(session, bsq.ResolveSessionEnv(getenv)); session == "" {
			session = DeriveSessionName("", resolveWorkdir(opts.Workdir), nil)
		}
		if err := validateDownSessionName(session); err != nil {
			return res, err
		}
		res.Session = session
	}

	stateDir := resolveStateDir(opts.StateDir)
	baseStateDir := bsq.ResolveStateFile(getenv)
	if strings.TrimSpace(opts.StateDir) != "" {
		baseStateDir = filepath.Dir(stateDir)
	}
	portStateDir := defaultStr(opts.PortStateDir, baseStateDir)
	scratchRoot := defaultStr(opts.ScratchRoot, bsq.DefaultScratchRoot(getenv))

	if _, err := os.ReadDir(stateDir); err != nil && !os.IsNotExist(err) && bsq.IsPermissionError(err) {
		return res, fmt.Errorf("read session state dir %q: %w", stateDir, err)
	}
	metaMap := bsq.ReadSessionMetaDir(stateDir)

	rt, rtDrv, err := resolveRuntimeDriver(string(opts.Runtime), opts.Workdir, getenv, opts.RuntimeDriver)
	if err != nil {
		return res, err
	}
	opts.Runtime = rt

	var discoveredSessions []fleet.FleetSession
	if rtDrv != nil && opts.Runner == nil {
		rtSessions, err := rtDrv.ListSessions(context.Background())
		if err != nil {
			return res, fmt.Errorf("discover local %s sessions: %w", rtDrv.Name(), err)
		}
		for _, s := range rtSessions {
			fs := fleet.FleetSession{Session: s.Label}
			if m, ok := metaMap[s.Label]; ok {
				fs.Project = m.Project
				fs.Role = m.Role
				fs.ParentSession = m.ParentSession
				fs.WindowID = m.WindowID
				fs.WindowName = m.WindowName
			}
			discoveredSessions = append(discoveredSessions, fs)
		}
		// Include member tabs stored in metaMap whose parent session is live.
		liveSet := make(map[string]bool, len(rtSessions))
		for _, s := range rtSessions {
			liveSet[s.Label] = true
		}
		for _, m := range metaMap {
			if m.ParentSession != "" && liveSet[m.ParentSession] && !liveSet[m.Session] {
				discoveredSessions = append(discoveredSessions, fleet.FleetSession{
					Session:       m.Session,
					ParentSession: m.ParentSession,
					WindowID:      m.WindowID,
					WindowName:    m.WindowName,
					Project:       m.Project,
					Role:          m.Role,
				})
			}
		}
	} else {
		report := fleet.DiscoverFleet(fleet.FleetOptions{
			LocalOnly: true, Runner: opts.Runner, StateDir: stateDir, BrainDir: opts.BrainDir, ClaudeDir: opts.ClaudeDir,
		})
		if err := report.LocalError(); err != nil {
			return res, fmt.Errorf("discover local rex sessions: %w", err)
		}
		for _, u := range report.UnreachableHosts {
			if u.Host == "local" && bsq.IsPermissionError(errors.New(u.Error)) {
				return res, fmt.Errorf("discover local rex sessions: %s", u.Error)
			}
		}
		discoveredSessions = report.Sessions
	}

	associated := make(map[string]bool)
	var targets []DownTarget
	var activeWarnings []string

	if res.Mode == "project" {
		pmSession := bsq.PMSessionName(project)
		associated[pmSession] = true
		for _, m := range metaMap {
			if (m.Project == project || m.Session == pmSession || m.ParentSession == pmSession) && m.Session != "" {
				associated[m.Session] = true
			}
		}
		seenTargets := make(map[string]bool)
		hasPMTab := false
		for _, s := range discoveredSessions {
			if s.Project != project && s.Session != pmSession && s.ParentSession != pmSession {
				continue
			}
			associated[s.Session] = true
			if w := formatActiveWorkerWarning(s); w != "" {
				activeWarnings = append(activeWarnings, w)
			}
			if s.ParentSession == pmSession {
				hasPMTab = true
				continue
			}
			if !seenTargets[s.Session] {
				seenTargets[s.Session] = true
				targets = append(targets, DownTarget{
					Session: s.Session, Project: s.Project, Role: s.Role,
					Kind: DownTargetKillSession, State: s.State, ActiveWorkers: s.ActiveWorkers,
				})
			}
		}
		if hasPMTab && !seenTargets[pmSession] {
			targets = append(targets, DownTarget{Session: pmSession, Project: project, Role: "pm", Kind: DownTargetKillSession})
		}
	} else {
		associated[session] = true
		for _, m := range metaMap {
			if m.ParentSession == session && m.Session != "" {
				associated[m.Session] = true
			}
		}
		for _, s := range discoveredSessions {
			if s.Session == session {
				if w := formatActiveWorkerWarning(s); w != "" {
					activeWarnings = append(activeWarnings, w)
				}
				kind := DownTargetKillSession
				if strings.TrimSpace(s.ParentSession) != "" {
					kind = DownTargetCloseWindow
				}
				targets = append(targets, DownTarget{
					Session: s.Session, ParentSession: s.ParentSession, WindowID: s.WindowID, WindowName: s.WindowName,
					Project: s.Project, Role: s.Role, Kind: kind, State: s.State, ActiveWorkers: s.ActiveWorkers,
				})
			} else if s.ParentSession == session {
				associated[s.Session] = true
				if w := formatActiveWorkerWarning(s); w != "" {
					activeWarnings = append(activeWarnings, w)
				}
			}
		}
	}

	sort.Slice(targets, func(i, j int) bool { return targets[i].Session < targets[j].Session })
	sort.Strings(activeWarnings)
	res.Targets, res.ActiveWarnings = targets, activeWarnings

	if len(activeWarnings) > 0 && !opts.Force && !opts.DryRun {
		return res, fmt.Errorf("refusing to shut down active session(s): %s; pass --force to override", strings.Join(activeWarnings, "; "))
	}

	leaseOpts := PortLeaseOptions{StateDir: portStateDir, ScratchRoot: scratchRoot, Getenv: getenv}
	leasesPath := filepath.Join(portStateDir, portLeasesFileName)
	if _, statErr := os.Stat(leasesPath); statErr != nil {
		if !os.IsNotExist(statErr) {
			return res, fmt.Errorf("stat port leases %q: %w", leasesPath, statErr)
		}
	} else {
		leases, err := ListPortLeases(leaseOpts)
		if err != nil {
			return res, fmt.Errorf("list port leases: %w", err)
		}
		for _, l := range leases {
			if associated[strings.TrimSpace(l.Session)] {
				res.Leases = append(res.Leases, l)
			}
		}
	}

	if opts.DryRun {
		return res, nil
	}
	killSession := opts.RexKill
	if killSession == nil {
		if rtDrv != nil {
			killSession = func(s string) error {
				return rtDrv.KillSession(context.Background(), s)
			}
		} else {
			killSession = defaultRexKillSession
		}
	}
	closeWindow := opts.RexCloseWindow
	if closeWindow == nil {
		if rtDrv != nil {
			closeWindow = func(host, win string) error {
				return rtDrv.CloseWindow(context.Background(), host, win)
			}
		} else {
			closeWindow = defaultRexCloseWindow
		}
	}

	for _, t := range targets {
		if t.Kind == DownTargetCloseWindow {
			if strings.TrimSpace(t.WindowID) == "" {
				return res, fmt.Errorf("cannot close member tab %q in %q: missing window ID", t.Session, t.ParentSession)
			}
			if err := closeWindow(t.ParentSession, t.WindowID); err != nil {
				return res, fmt.Errorf("close window %s in %s: %w", t.WindowID, t.ParentSession, err)
			}
		} else if err := killSession(t.Session); err != nil {
			return res, fmt.Errorf("kill session %s: %w", t.Session, err)
		}
		res.StoppedSessions = append(res.StoppedSessions, t.Session)
	}

	reaper := opts.ReapLease
	if reaper == nil {
		reaper = ReapAndReleaseLease
	}
	protectedPGIDs := append([]int{syscall.Getpgrp()}, opts.ProtectedPGIDs...)
	for _, lease := range res.Leases {
		if _, err := reaper(leaseOpts, lease, protectedPGIDs); err != nil {
			return res, fmt.Errorf("reap lease slot %d (%s): %w", lease.Slot, lease.Session, err)
		}
		res.ReapedLeases = append(res.ReapedLeases, lease)
	}

	sessionList := make([]string, 0, len(associated))
	for s := range associated {
		sessionList = append(sessionList, s)
	}
	sort.Strings(sessionList)
	for _, s := range sessionList {
		for _, p := range transientSessionStatePaths(stateDir, baseStateDir, s) {
			if err := os.Remove(p); err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return res, fmt.Errorf("remove transient state %q: %w", p, err)
			}
			res.RemovedStateFiles = append(res.RemovedStateFiles, p)
		}
	}

	gcFn := opts.RunGC
	if gcFn == nil {
		gcFn = RunGC
	}
	var gcWorkdirs []string
	seenGC := make(map[string]bool)
	addGCWorkdir := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" || seenGC[dir] {
			return
		}
		if _, statErr := os.Stat(filepath.Join(dir, ".git")); statErr == nil {
			seenGC[dir] = true
			gcWorkdirs = append(gcWorkdirs, dir)
		}
	}
	addGCWorkdir(opts.Workdir)
	for _, s := range discoveredSessions {
		if associated[s.Session] && s.Host == "local" {
			addGCWorkdir(s.Workspace)
		}
	}
	for _, wd := range gcWorkdirs {
		gcRes, gcErr := gcFn(context.Background(), GCOptions{
			Workdir:      wd,
			PortStateDir: portStateDir,
			Getenv:       getenv,
		})
		if gcErr != nil {
			res.GCWarnings = append(res.GCWarnings, fmt.Sprintf("gc %s: %v", wd, gcErr))
			continue
		}
		res.GC = &gcRes
		res.GCWarnings = append(res.GCWarnings, gcRes.Warnings...)
	}
	return res, nil
}

// RenderDownSummary formats a concise human-readable summary of a RunDown result.
func RenderDownSummary(res DownResult) string {
	var b strings.Builder
	prefix := ""
	if res.DryRun {
		prefix = "[dry-run] "
	}
	label := fmt.Sprintf("session %q", res.Session)
	if res.Mode == "project" {
		label = fmt.Sprintf("project %q", res.Project)
	}
	if len(res.Targets) == 0 && len(res.Leases) == 0 && len(res.RemovedStateFiles) == 0 {
		fmt.Fprintf(&b, "%sNo running sessions, leases, or transient state found for %s.\n", prefix, label)
		return b.String()
	}
	fmt.Fprintf(&b, "%sShutting down %s:\n", prefix, label)
	for _, t := range res.Targets {
		if t.Kind == DownTargetCloseWindow {
			fmt.Fprintf(&b, "  - close tab %s (window %s in %s)\n", t.Session, t.WindowID, t.ParentSession)
		} else {
			fmt.Fprintf(&b, "  - kill session %s\n", t.Session)
		}
	}
	for _, l := range res.Leases {
		fmt.Fprintf(&b, "  - reap lease slot %d (session=%s, ports=%d-%d, pgid=%d)\n",
			l.Slot, l.Session, l.BasePort, l.BasePort+l.Stride-1, l.PGID)
	}
	if !res.DryRun && len(res.RemovedStateFiles) > 0 {
		fmt.Fprintf(&b, "  - removed %d transient state file(s)\n", len(res.RemovedStateFiles))
	}
	if res.DryRun && len(res.ActiveWarnings) > 0 {
		fmt.Fprintf(&b, "  warning: active workers detected (%s); pass --force to shut down\n", strings.Join(res.ActiveWarnings, "; "))
	}
	return b.String()
}

func formatActiveWorkerWarning(s fleet.FleetSession) string {
	if s.State != "working" && s.ActiveWorkers <= 0 {
		return ""
	}
	if s.ActiveWorkers > 0 {
		return fmt.Sprintf("%s (%d active worker(s), state=%s)", s.Session, s.ActiveWorkers, s.State)
	}
	return fmt.Sprintf("%s (state=%s)", s.Session, s.State)
}

func validateDownSessionName(session string) error {
	if err := validateSessionPathSafe(session); err != nil {
		if strings.TrimSpace(session) == "" {
			return err
		}
		return fmt.Errorf("invalid session name %q: must not contain path separators or traversal segments", session)
	}
	return nil
}

func transientSessionStatePaths(stateDir, baseStateDir, session string) []string {
	if validateDownSessionName(session) != nil {
		return nil
	}
	safe := bsq.SanitiseSessionName(session)
	var paths []string
	if stateDir != "" {
		paths = append(paths, filepath.Join(stateDir, session+".json"), filepath.Join(stateDir, session+".json.tmp"))
	}
	if baseStateDir != "" {
		paths = append(paths,
			ClipSnippetPath(filepath.Join(baseStateDir, "snippets"), session),
			filepath.Join(baseStateDir, "hooks", safe+"-pm-report.json"),
			filepath.Join(baseStateDir, "hooks", safe+"-cto-ctx.json"),
			filepath.Join(baseStateDir, "hooks", safe+"-cos-ctx.json"),
		)
	}
	return paths
}

func defaultRexKillSession(session string) error {
	return rexRun(nil, "--autostart=false", "kill", session)
}
func defaultRexCloseWindow(hostSession, windowID string) error {
	return rexRun(nil, "--autostart=false", "window", "close", "-s", hostSession, windowID)
}
