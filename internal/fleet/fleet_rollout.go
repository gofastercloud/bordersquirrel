package fleet

import (
	"context"
	"errors"
	"fmt"
	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// DefaultRolloutTimeout is the default straight-edge wait timeout per rollout.
	DefaultRolloutTimeout = 15 * time.Minute
	// DefaultRolloutPollInterval is the default polling interval while waiting
	// for active builders to reach zero.
	DefaultRolloutPollInterval = 5 * time.Second
)

// Rollout project lifecycle states.
const (
	RolloutStatePlanned        = "planned"
	RolloutStateWarned         = "warned"
	RolloutStateIdle           = "idle"
	RolloutStateSkippedTimeout = "skipped_timeout"
	RolloutStateCycled         = "cycled"
	RolloutStateDone           = "done"
	RolloutStateFailed         = "failed"
)

// FleetRolloutOptions configures RunFleetRollout.
type FleetRolloutOptions struct {
	Target                  string
	Projects                []string
	Remotes                 []string
	Timeout                 time.Duration
	PollInterval            time.Duration
	PromptReadyTimeout      time.Duration
	PromptReadyPollInterval time.Duration
	DryRun                  bool
	Yes                     bool
	JSON                    bool
	CurrentVersion          string
	Workdir                 string
	Out                     io.Writer
	ErrOut                  io.Writer
	Deps                    *FleetRolloutDeps
}

// FleetRolloutDeps injects all external interactions for deterministic testing.
type FleetRolloutDeps struct {
	DiscoverFleet          func(FleetOptions) FleetReport
	PostBoard              func(host, project, targetSession, message string) error
	PollActiveWorkers      func(host, project string) (int, error)
	UpgradeLocal           func(target string) error
	UpgradeRemote          func(host, target string) error
	DownProject            func(host, project string) error
	UpProject              func(host, project, workspace string, repos []string) error
	UpProjectWithMode      func(host, project, workspace string, repos []string, pmMode bool) error
	LocalDownProject       func(project string) error
	LocalUpProject         func(project, workspace string, repos []string) error
	LocalUpProjectWithMode func(project, workspace string, repos []string, pmMode bool) error
	InstallBackend         func(selfBin string, backend bsq.Backend) error
	RunDoctorLocal         func() []bsq.CheckResult
	RunDoctorRemote        func(host string) []bsq.CheckResult
	LocalVersion           func() (string, error)
	RemoteVersion          func(host string) (string, error)
	HasProjectEnv          func(host, project string) bool
	ListDispatchedIssues   func(host, project, workspace string, repos []string) ([]string, string, error)
	ReadUnreadBoard        func(host, project, targetSession string) ([]bsq.FleetBoardMessage, error)
	BuildSessionBriefing   func(host, project, targetSession, role, workspace string) (string, error)
	ProbePromptReady       func(host, project, targetSession string) (bool, string, error)
	InjectResume           func(host, project, targetSession, capsule string) error
	Now                    func() time.Time
	Sleep                  func(context.Context, time.Duration) error
}

// FleetRolloutProject captures the rollout state of a single project on a host.
type FleetRolloutProject struct {
	Host                 string   `json:"host"`
	Project              string   `json:"project"`
	TargetSession        string   `json:"target_session,omitempty"`
	Sessions             []string `json:"sessions,omitempty"`
	Workspace            string   `json:"workspace,omitempty"`
	Repos                []string `json:"repos,omitempty"`
	PMMode               bool     `json:"pm_mode,omitempty"`
	PreviousMode         string   `json:"previous_mode,omitempty"`
	InitialActiveWorkers int      `json:"initial_active_workers"`
	FinalActiveWorkers   int      `json:"final_active_workers"`
	State                string   `json:"state"`
	Warned               bool     `json:"warned,omitempty"`
	Cycled               bool     `json:"cycled,omitempty"`
	DonePosted           bool     `json:"done_posted,omitempty"`
	Resumed              bool     `json:"resumed,omitempty"`
	ResumeSkippedReason  string   `json:"resume_skipped_reason,omitempty"`
	Error                string   `json:"error,omitempty"`
	Rollback             string   `json:"rollback,omitempty"`
}

// FleetRolloutHostResult captures binary upgrade, doctor, and parity outcomes per host.
type FleetRolloutHostResult struct {
	Host         string            `json:"host"`
	Target       string            `json:"target"`
	Upgraded     bool              `json:"upgraded"`
	Version      string            `json:"version,omitempty"`
	DoctorPassed bool              `json:"doctor_passed"`
	DoctorChecks []bsq.CheckResult `json:"doctor_checks,omitempty"`
	ParityOK     bool              `json:"parity_ok"`
	Error        string            `json:"error,omitempty"`
	Rollback     string            `json:"rollback,omitempty"`
}

// FleetRolloutResult summarises all phases of a fleet rollout run.
type FleetRolloutResult struct {
	Target        string                   `json:"target"`
	DryRun        bool                     `json:"dry_run"`
	Timeout       time.Duration            `json:"timeout"`
	LocalVersion  string                   `json:"local_version,omitempty"`
	Projects      []FleetRolloutProject    `json:"projects,omitempty"`
	Hosts         []FleetRolloutHostResult `json:"hosts,omitempty"`
	Plan          string                   `json:"plan,omitempty"`
	Warnings      []string                 `json:"warnings,omitempty"`
	Errors        []string                 `json:"errors,omitempty"`
	RollbackSteps []string                 `json:"rollback_steps,omitempty"`
}

// HasFailures reports whether any project timed out/failed or any host check failed.
func (r FleetRolloutResult) HasFailures() bool {
	if len(r.Errors) > 0 {
		return true
	}
	for _, p := range r.Projects {
		if p.State == RolloutStateSkippedTimeout || p.State == RolloutStateFailed || p.Error != "" {
			return true
		}
	}
	for _, h := range r.Hosts {
		if h.Error != "" || !h.DoctorPassed || !h.ParityOK {
			return true
		}
	}
	return false
}

// ParseCSVList splits a comma-separated list into trimmed, deduplicated non-empty items.
func ParseCSVList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

// RunFleetRollout executes the 7-phase warn-first coordinated rolling upgrade:
//  1. Enumerate active local and remote projects/sessions
//  2. If --dry-run, emit deterministic plan and exit with zero mutations
//  3. Warn-first broadcast to each selected project's Fleet Board
//  4. Straight-edge gate: poll until ActiveWorkers == 0 (never force-kill builders)
//  5. Upgrade local & remote binaries and cycle idle projects (down + up)
//  6. Doctor & local/remote version parity checks
//  7. Post [done] on success, or report structured error + rollback guidance
func RunFleetRollout(ctx context.Context, opts FleetRolloutOptions) (FleetRolloutResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	target := strings.TrimSpace(opts.Target)
	if target == "" {
		target = "latest"
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultRolloutTimeout
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultRolloutPollInterval
	}
	remotes := normaliseRemotes(opts.Remotes)
	deps := resolveFleetRolloutDeps(opts)

	res := FleetRolloutResult{
		Target:  target,
		DryRun:  opts.DryRun,
		Timeout: timeout,
	}

	// Phase 1: Enumerate active projects & sessions.
	projects, sessionsByKey, discoverErr := enumerateRolloutProjects(deps, opts.Projects, remotes)
	if discoverErr != nil {
		res.Errors = append(res.Errors, discoverErr.Error())
		return res, discoverErr
	}
	res.Projects = projects
	res.Plan = RenderFleetRolloutPlan(res, remotes)

	// Phase 2: --dry-run prints exact plan and exits with ZERO mutations.
	if opts.DryRun {
		if !opts.JSON && opts.Out != nil {
			fmt.Fprint(opts.Out, res.Plan)
		}
		return res, nil
	}

	// Phase 3: Warn-first broadcast before waiting or upgrading.
	warnMsg := fmt.Sprintf("[status] Planned bsq rollout to %s; please pause new dispatches and let active builders finish (straight-edge gate).", target)
	for i := range res.Projects {
		p := &res.Projects[i]
		if p.TargetSession == "" {
			continue
		}
		if err := deps.PostBoard(p.Host, p.Project, p.TargetSession, warnMsg); err != nil {
			msg := fmt.Sprintf("warn broadcast failed for %s/%s (%s): %v", p.Host, p.Project, p.TargetSession, err)
			p.State = RolloutStateFailed
			p.Error = msg
			res.Errors = append(res.Errors, msg)
			return res, errors.New(msg)
		}
		p.Warned = true
		p.State = RolloutStateWarned
	}

	// Phase 4: Straight-edge gate (NON-NEGOTIABLE SAFETY FLOOR).
	// Wait/poll up to --timeout until each project reaches ActiveWorkers == 0.
	// NEVER force-kill active builders.
	waitErr := waitForStraightEdge(ctx, deps, res.Projects, timeout, pollInterval)
	if waitErr != nil {
		res.Errors = append(res.Errors, waitErr.Error())
		return res, waitErr
	}
	for i := range res.Projects {
		if res.Projects[i].State == RolloutStateSkippedTimeout {
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped %s/%s: timed out after %s with %d active worker(s) untouched",
				res.Projects[i].Host, res.Projects[i].Project, timeout, res.Projects[i].FinalActiveWorkers))
		}
	}

	// Phase 5: Upgrade binaries (only when host has no active-worker-only block)
	// and cycle idle projects cleanly (down + up).
	hostList := append([]string{"local"}, remotes...)
	hostResults := make(map[string]*FleetRolloutHostResult, len(hostList))
	for _, h := range hostList {
		hr := FleetRolloutHostResult{
			Host:   h,
			Target: target,
		}
		hostResults[h] = &hr
	}

	upgradeFailed := false
	for _, h := range hostList {
		hr := hostResults[h]
		if hasOnlyBusySkippedProjects(res.Projects, h) {
			hr.Error = fmt.Sprintf("skipped binary upgrade on %s: active builders still running past %s timeout", h, timeout)
			hr.Rollback = rollbackGuidanceForHost(h, target)
			res.Warnings = append(res.Warnings, hr.Error)
			continue
		}

		var upErr error
		if h == "local" {
			upErr = deps.UpgradeLocal(target)
		} else {
			upErr = deps.UpgradeRemote(h, target)
		}
		if upErr != nil {
			hr.Error = fmt.Sprintf("upgrade %s to %s failed: %v", h, target, upErr)
			hr.Rollback = rollbackGuidanceForHost(h, target)
			res.Errors = append(res.Errors, hr.Error)
			res.RollbackSteps = append(res.RollbackSteps, hr.Rollback)
			upgradeFailed = true
			continue
		}
		hr.Upgraded = true
	}

	capsules := make(map[string]RolloutResumeCapsule)
	if !upgradeFailed {
		for i := range res.Projects {
			p := &res.Projects[i]
			if p.State != RolloutStateIdle {
				continue
			}
			if hr := hostResults[p.Host]; hr != nil && !hr.Upgraded {
				continue
			}
			key := rolloutProjectKey(p.Host, p.Project)
			capsules[key] = captureProjectResumeCapsule(deps, *p, sessionsByKey[key])
			if err := deps.DownProject(p.Host, p.Project); err != nil {
				p.State = RolloutStateFailed
				p.Error = fmt.Sprintf("down %s/%s: %v", p.Host, p.Project, err)
				p.Rollback = rollbackGuidanceForProject(p.Host, p.Project, target)
				res.Errors = append(res.Errors, p.Error)
				res.RollbackSteps = append(res.RollbackSteps, p.Rollback)
				continue
			}
			if err := deps.UpProjectWithMode(p.Host, p.Project, p.Workspace, p.Repos, p.PMMode); err != nil {
				p.State = RolloutStateFailed
				p.Error = fmt.Sprintf("up %s/%s: %v", p.Host, p.Project, err)
				p.Rollback = rollbackGuidanceForProject(p.Host, p.Project, target)
				res.Errors = append(res.Errors, p.Error)
				res.RollbackSteps = append(res.RollbackSteps, p.Rollback)
				continue
			}
			p.Cycled = true
			p.State = RolloutStateCycled
		}
	}

	// Phase 6: Doctor & local/remote version parity check.
	localVer, localVerErr := deps.LocalVersion()
	if localVerErr != nil {
		msg := fmt.Sprintf("local version check failed: %v", localVerErr)
		hostResults["local"].Error = appendErrText(hostResults["local"].Error, msg)
		res.Errors = append(res.Errors, msg)
	} else {
		res.LocalVersion = normaliseVersion(localVer)
		hostResults["local"].Version = res.LocalVersion
		hostResults["local"].ParityOK = true
	}

	for _, h := range hostList {
		hr := hostResults[h]
		var checks []bsq.CheckResult
		if h == "local" {
			checks = deps.RunDoctorLocal()
		} else {
			checks = deps.RunDoctorRemote(h)
		}
		hr.DoctorChecks = checks
		hr.DoctorPassed = doctorChecksPassed(checks)
		if !hr.DoctorPassed {
			msg := fmt.Sprintf("doctor failed on %s: %s", h, summariseDoctorFailures(checks))
			hr.Error = appendErrText(hr.Error, msg)
			hr.Rollback = rollbackGuidanceForHost(h, target)
			res.Errors = append(res.Errors, msg)
			res.RollbackSteps = append(res.RollbackSteps, hr.Rollback)
		}

		if h != "local" {
			remVer, remErr := deps.RemoteVersion(h)
			if remErr != nil {
				msg := fmt.Sprintf("remote version check on %s failed: %v", h, remErr)
				hr.Error = appendErrText(hr.Error, msg)
				hr.Rollback = rollbackGuidanceForHost(h, target)
				res.Errors = append(res.Errors, msg)
				res.RollbackSteps = append(res.RollbackSteps, hr.Rollback)
			} else {
				hr.Version = normaliseVersion(remVer)
				if res.LocalVersion != "" && hr.Version == res.LocalVersion {
					hr.ParityOK = true
				} else {
					hr.ParityOK = false
					msg := fmt.Sprintf("version parity mismatch on %s: local=%q remote=%q", h, res.LocalVersion, hr.Version)
					hr.Error = appendErrText(hr.Error, msg)
					hr.Rollback = rollbackGuidanceForHost(h, target)
					res.Errors = append(res.Errors, msg)
					res.RollbackSteps = append(res.RollbackSteps, hr.Rollback)
				}
			}
		}
	}

	for _, h := range hostList {
		res.Hosts = append(res.Hosts, *hostResults[h])
	}

	// Phase 7: Post [done] only to projects that cycled cleanly and only when
	// all hosts in the rollout passed upgrade, doctor, and version parity checks.
	allHostsOK := true
	for _, h := range res.Hosts {
		if h.Error != "" || !h.DoctorPassed || !h.ParityOK {
			allHostsOK = false
			break
		}
	}
	for i := range res.Projects {
		p := &res.Projects[i]
		if p.State != RolloutStateCycled {
			continue
		}
		hr := hostResults[p.Host]
		if !allHostsOK || hr == nil || hr.Error != "" || !hr.DoctorPassed || !hr.ParityOK {
			p.State = RolloutStateFailed
			if p.Error == "" {
				p.Error = "rollout verification failed; skipping [done]"
			}
			continue
		}
		if p.TargetSession == "" {
			p.State = RolloutStateDone
			continue
		}
		doneMsg := fmt.Sprintf("[done] bsq rollout to %s complete (version %s); doctor and parity checks passed.", target, hr.Version)
		if err := deps.PostBoard(p.Host, p.Project, p.TargetSession, doneMsg); err != nil {
			p.State = RolloutStateFailed
			p.Error = fmt.Sprintf("post [done] for %s/%s: %v", p.Host, p.Project, err)
			res.Errors = append(res.Errors, p.Error)
			continue
		}
		p.DonePosted = true
		p.State = RolloutStateDone
	}

	// Phase 7b: Wait for prompt-ready and inject post-rollout resume capsule
	// only for cleanly cycled projects that have active/in-flight work.
	for i := range res.Projects {
		p := &res.Projects[i]
		if p.State != RolloutStateDone {
			continue
		}
		capKey := rolloutProjectKey(p.Host, p.Project)
		if err := resumeProjectAfterUp(ctx, deps, p, capsules[capKey], opts.PromptReadyTimeout, opts.PromptReadyPollInterval); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("auto-resume skipped for %s/%s: %v", p.Host, p.Project, err))
		}
	}

	if res.HasFailures() {
		return res, summariseRolloutFailure(res)
	}
	return res, nil
}

// RenderFleetRolloutPlan returns a deterministic human-readable rollout plan.
func RenderFleetRolloutPlan(res FleetRolloutResult, remotes []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "bsq fleet rollout plan (target=%s, timeout=%s, dry_run=%v)\n",
		res.Target, res.Timeout, res.DryRun)
	hosts := append([]string{"local"}, normaliseRemotes(remotes)...)
	fmt.Fprintf(&b, "Hosts: %s\n", strings.Join(hosts, ", "))
	if len(res.Projects) == 0 {
		b.WriteString("Projects: (none matched)\n")
	} else {
		fmt.Fprintf(&b, "Projects (%d):\n", len(res.Projects))
		for _, p := range res.Projects {
			fmt.Fprintf(&b, "  - %s/%s: active_workers=%d, mode=%s, warn_target=%s, workspace=%s\n",
				p.Host, p.Project, p.InitialActiveWorkers, emptyDash(p.PreviousMode), emptyDash(p.TargetSession), emptyDash(p.Workspace))
		}
	}
	b.WriteString("Phases: enumerate -> warn-first [status] -> straight-edge wait -> upgrade binaries -> down/up idle projects -> doctor & version parity -> [done] -> auto-resume\n")
	return b.String()
}

// RenderFleetRolloutSummary returns a concise human-readable summary of a completed rollout.
func RenderFleetRolloutSummary(res FleetRolloutResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "bsq fleet rollout summary (target=%s, local_version=%s)\n",
		res.Target, emptyDash(res.LocalVersion))
	for _, h := range res.Hosts {
		fmt.Fprintf(&b, "  host %-14s upgraded=%v doctor=%v parity=%v version=%s\n",
			h.Host, h.Upgraded, h.DoctorPassed, h.ParityOK, emptyDash(h.Version))
	}
	for _, p := range res.Projects {
		fmt.Fprintf(&b, "  project %-18s host=%-12s mode=%-10s state=%-15s active=%d->%d cycled=%v done_posted=%v resumed=%v\n",
			p.Project, p.Host, emptyDash(p.PreviousMode), p.State, p.InitialActiveWorkers, p.FinalActiveWorkers, p.Cycled, p.DonePosted, p.Resumed)
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(&b, "WARN: %s\n", w)
	}
	for _, e := range res.Errors {
		fmt.Fprintf(&b, "ERROR: %s\n", e)
	}
	for _, r := range res.RollbackSteps {
		fmt.Fprintf(&b, "ROLLBACK: %s\n", r)
	}
	return b.String()
}

func rolloutProjectKey(host, project string) string {
	return host + "/" + project
}

func enumerateRolloutProjects(deps FleetRolloutDeps, filterProjects, remotes []string) ([]FleetRolloutProject, map[string][]FleetSession, error) {
	report := deps.DiscoverFleet(FleetOptions{
		LocalOnly: len(remotes) == 0,
	})
	if err := report.LocalError(); err != nil {
		return nil, nil, fmt.Errorf("discover fleet: %w", err)
	}

	allowedHosts := map[string]bool{"local": true}
	for _, h := range remotes {
		allowedHosts[h] = true
	}
	filterAll := len(filterProjects) == 0
	filterSet := make(map[string]bool, len(filterProjects))
	for _, p := range filterProjects {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.EqualFold(p, "all") {
			filterAll = true
			break
		}
		filterSet[p] = true
	}

	type key struct {
		host    string
		project string
	}
	grouped := make(map[key]*FleetRolloutProject)
	sessionsByKey := make(map[string][]FleetSession)
	for _, s := range report.Sessions {
		host := strings.TrimSpace(s.Host)
		if host == "" {
			host = "local"
		}
		if !allowedHosts[host] {
			continue
		}
		proj := strings.TrimSpace(s.Project)
		if proj == "" {
			continue
		}
		if !filterAll && !filterSet[proj] {
			continue
		}
		k := key{host: host, project: proj}
		grp, ok := grouped[k]
		if !ok {
			grp = &FleetRolloutProject{
				Host:    host,
				Project: proj,
				State:   RolloutStatePlanned,
			}
			grouped[k] = grp
		}
		grp.Sessions = append(grp.Sessions, s.Session)
		sk := rolloutProjectKey(host, proj)
		sessionsByKey[sk] = append(sessionsByKey[sk], s)
		grp.InitialActiveWorkers += s.ActiveWorkers
		grp.FinalActiveWorkers = grp.InitialActiveWorkers
		if s.Role == "pm" || grp.TargetSession == "" {
			grp.TargetSession = s.Session
		}
		if (s.Role == "pm" || grp.Workspace == "") && strings.TrimSpace(s.Workspace) != "" {
			grp.Workspace = strings.TrimSpace(s.Workspace)
		}
		if len(s.Repos) > 0 && (s.Role == "pm" || len(grp.Repos) == 0) {
			grp.Repos = append([]string(nil), s.Repos...)
		}
	}

	out := make([]FleetRolloutProject, 0, len(grouped))
	for _, grp := range grouped {
		sort.Strings(grp.Sessions)
		sk := rolloutProjectKey(grp.Host, grp.Project)
		grp.PMMode, grp.PreviousMode = detectProjectPMMode(deps, grp.Host, grp.Project, sessionsByKey[sk])
		out = append(out, *grp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			if out[i].Host == "local" {
				return true
			}
			if out[j].Host == "local" {
				return false
			}
			return out[i].Host < out[j].Host
		}
		return out[i].Project < out[j].Project
	})
	return out, sessionsByKey, nil
}

func waitForStraightEdge(
	ctx context.Context,
	deps FleetRolloutDeps,
	projects []FleetRolloutProject,
	timeout time.Duration,
	pollInterval time.Duration,
) error {
	deadline := deps.Now().Add(timeout)
	for {
		allIdle := true
		for i := range projects {
			p := &projects[i]
			if p.State == RolloutStateIdle || p.State == RolloutStateSkippedTimeout || p.State == RolloutStateFailed {
				continue
			}
			active, err := deps.PollActiveWorkers(p.Host, p.Project)
			if err != nil {
				return fmt.Errorf("poll active workers for %s/%s: %w", p.Host, p.Project, err)
			}
			p.FinalActiveWorkers = active
			if active <= 0 {
				p.State = RolloutStateIdle
			} else {
				allIdle = false
			}
		}
		if allIdle {
			return nil
		}
		if !deps.Now().Before(deadline) {
			for i := range projects {
				if projects[i].State != RolloutStateIdle && projects[i].FinalActiveWorkers > 0 {
					projects[i].State = RolloutStateSkippedTimeout
				}
			}
			return nil
		}
		if err := deps.Sleep(ctx, pollInterval); err != nil {
			return err
		}
	}
}

func hasOnlyBusySkippedProjects(projects []FleetRolloutProject, host string) bool {
	var total, skipped int
	for _, p := range projects {
		if p.Host != host {
			continue
		}
		total++
		if p.State == RolloutStateSkippedTimeout {
			skipped++
		}
	}
	return total > 0 && skipped == total
}

func resolveFleetRolloutDeps(opts FleetRolloutOptions) FleetRolloutDeps {
	var deps FleetRolloutDeps
	if opts.Deps != nil {
		deps = *opts.Deps
	}
	if deps.DiscoverFleet == nil {
		deps.DiscoverFleet = DiscoverFleet
	}
	if deps.PostBoard == nil {
		deps.PostBoard = func(host, project, targetSession, message string) error {
			return FleetSend(FleetSendOptions{
				Project: project,
				Host:    host,
				Session: targetSession,
				Message: message,
			})
		}
	}
	if deps.PollActiveWorkers == nil {
		deps.PollActiveWorkers = func(host, project string) (int, error) {
			report := deps.DiscoverFleet(FleetOptions{
				Project:   project,
				LocalOnly: host == "local",
			})
			if err := report.LocalError(); err != nil {
				return 0, err
			}
			total := 0
			for _, s := range report.Sessions {
				sHost := strings.TrimSpace(s.Host)
				if sHost == "" {
					sHost = "local"
				}
				if sHost == host && s.Project == project {
					total += s.ActiveWorkers
				}
			}
			return total, nil
		}
	}
	if deps.UpgradeLocal == nil {
		deps.UpgradeLocal = func(target string) error {
			return defaultUpgradeLocal(target, opts.CurrentVersion, opts.Out, opts.ErrOut, deps.InstallBackend)
		}
	}
	if deps.UpgradeRemote == nil {
		deps.UpgradeRemote = defaultUpgradeRemote
	}
	if deps.DownProject == nil {
		deps.DownProject = func(host, project string) error {
			if host == "local" || host == "" {
				if deps.LocalDownProject != nil {
					return deps.LocalDownProject(project)
				}
				return errors.New("local down handler is not configured")
			}
			return defaultDownProject(host, project)
		}
	}
	callerUpProject := deps.UpProject
	if deps.UpProjectWithMode == nil {
		deps.UpProjectWithMode = func(host, project, workspace string, repos []string, pmMode bool) error {
			if callerUpProject != nil {
				return callerUpProject(host, project, workspace, repos)
			}
			if host == "local" || host == "" {
				if deps.LocalUpProjectWithMode != nil {
					return deps.LocalUpProjectWithMode(project, workspace, repos, pmMode)
				}
				if deps.LocalUpProject != nil {
					return deps.LocalUpProject(project, workspace, repos)
				}
				return errors.New("local up handler is not configured")
			}
			return defaultUpProjectWithMode(host, project, workspace, repos, pmMode)
		}
	}
	if deps.UpProject == nil {
		upProjectWithMode := deps.UpProjectWithMode
		deps.UpProject = func(host, project, workspace string, repos []string) error {
			return upProjectWithMode(host, project, workspace, repos, true)
		}
	}
	if deps.HasProjectEnv == nil {
		deps.HasProjectEnv = defaultHasProjectEnv
	}
	if deps.ListDispatchedIssues == nil {
		deps.ListDispatchedIssues = defaultListDispatchedIssues
	}
	if deps.ReadUnreadBoard == nil {
		deps.ReadUnreadBoard = defaultReadUnreadBoard
	}
	if deps.ProbePromptReady == nil {
		deps.ProbePromptReady = defaultProbePromptReady
	}
	if deps.InjectResume == nil {
		deps.InjectResume = defaultInjectResume
	}
	if deps.RunDoctorLocal == nil {
		deps.RunDoctorLocal = func() []bsq.CheckResult {
			return []bsq.CheckResult{{Name: "doctor", Status: bsq.CheckFail, Detail: "local doctor handler is not configured"}}
		}
	}
	if deps.RunDoctorRemote == nil {
		deps.RunDoctorRemote = func(host string) []bsq.CheckResult {
			return []bsq.CheckResult{{Name: "doctor-remote", Status: bsq.CheckFail, Detail: "remote doctor handler is not configured"}}
		}
	}
	if deps.LocalVersion == nil {
		deps.LocalVersion = func() (string, error) {
			if strings.TrimSpace(opts.CurrentVersion) != "" {
				return opts.CurrentVersion, nil
			}
			out, err := exec.Command("bsq", "version").CombinedOutput()
			if err != nil {
				return "", bsq.FormatRexCmdErr(err, out)
			}
			return strings.TrimSpace(string(out)), nil
		}
	}
	if deps.RemoteVersion == nil {
		deps.RemoteVersion = defaultRemoteVersion
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Sleep == nil {
		deps.Sleep = sleepWithContext
	}
	return deps
}

func defaultUpgradeLocal(target, currentVersion string, stdout, stderr io.Writer, installBackend func(selfBin string, backend bsq.Backend) error) error {
	if strings.EqualFold(strings.TrimSpace(target), "local") {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("resolve local executable: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
			exe = resolved
		}
		if info, err := os.Stat(exe); err != nil {
			return fmt.Errorf("verify local binary %s: %w", exe, err)
		} else if info.Mode()&0o111 == 0 {
			return fmt.Errorf("local binary %s is not executable", exe)
		}
		if filepath.Base(exe) == "bsq" {
			linkPath := filepath.Join(filepath.Dir(exe), "flightdeck")
			if _, err := os.Lstat(linkPath); err == nil {
				if err := bsq.EnsureSiblingSymlink(filepath.Dir(exe), "flightdeck", "bsq"); err != nil {
					return fmt.Errorf("verify flightdeck compatibility symlink: %w", err)
				}
			}
		}
		return nil
	}

	apiURL := ""
	t := strings.TrimSpace(target)
	if t != "" && !strings.EqualFold(t, "latest") {
		apiURL = "https://api.github.com/repos/gofastercloud/bordersquirrel/releases/tags/" + t
	}
	return bsq.RunUpgrade(bsq.UpgradeOptions{
		CurrentVersion: currentVersion,
		ReleaseAPIURL:  apiURL,
		Stdout:         stdout,
		Stderr:         stderr,
		InstallBackend: installBackend,
	})
}

func runRemoteRolloutCommand(ctx context.Context, client *RexRemoteClient, host, action, command string) (RemoteRunResult, error) {
	if client == nil {
		client = NewRexRemoteClient(RexRemoteOptions{})
	}
	if ctx == nil {
		ctx = context.Background()
	}
	session, err := client.ResolveLiveSession(ctx, host)
	if err != nil {
		return RemoteRunResult{}, fmt.Errorf("remote %s on %s: %w", action, host, err)
	}
	res, err := client.Run(ctx, host, RemoteRunRequest{
		Session: session,
		Command: command,
	})
	if err != nil {
		return RemoteRunResult{}, err
	}
	if res.ExitCode != 0 {
		return res, fmt.Errorf("remote %s exited %d: %s", action, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return res, nil
}

func defaultUpgradeRemote(host, target string) error {
	return upgradeRemoteWithClient(context.Background(), nil, host, target)
}

func upgradeRemoteWithClient(ctx context.Context, client *RexRemoteClient, host, target string) error {
	cmd := "bsq upgrade"
	if strings.EqualFold(strings.TrimSpace(target), "local") {
		cmd = "command -v bsq >/dev/null 2>&1"
	}
	_, err := runRemoteRolloutCommand(ctx, client, host, "upgrade", cmd)
	return err
}

func defaultDownProject(host, project string) error {
	return downProjectWithClient(context.Background(), nil, host, project)
}

func downProjectWithClient(ctx context.Context, client *RexRemoteClient, host, project string) error {
	_, err := runRemoteRolloutCommand(ctx, client, host, "down", fmt.Sprintf("bsq down --project %s", shellQuote(project)))
	return err
}

func defaultUpProject(host, project, workspace string, repos []string) error {
	return upProjectWithClient(context.Background(), nil, host, project, workspace, repos)
}

func defaultUpProjectWithMode(host, project, workspace string, repos []string, pmMode bool) error {
	return upProjectWithClientMode(context.Background(), nil, host, project, workspace, repos, pmMode)
}

func upProjectWithClient(ctx context.Context, client *RexRemoteClient, host, project, workspace string, repos []string) error {
	return upProjectWithClientMode(ctx, client, host, project, workspace, repos, true)
}

func upProjectWithClientMode(ctx context.Context, client *RexRemoteClient, host, project, workspace string, repos []string, pmMode bool) error {
	modeFlag := "--standalone"
	if pmMode {
		modeFlag = "--pm"
	}
	cmd := fmt.Sprintf("bsq up --project %s %s", shellQuote(project), modeFlag)
	if workspace != "" {
		cmd = fmt.Sprintf("cd %s && %s", shellQuote(workspace), cmd)
	}
	_, err := runRemoteRolloutCommand(ctx, client, host, "up", cmd)
	return err
}

func defaultRemoteVersion(host string) (string, error) {
	return remoteVersionWithClient(context.Background(), nil, host)
}

func remoteVersionWithClient(ctx context.Context, client *RexRemoteClient, host string) (string, error) {
	res, err := runRemoteRolloutCommand(ctx, client, host, "version", "bsq version")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(res.Stdout)), nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func normaliseRemotes(remotes []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, r := range remotes {
		h := strings.TrimSpace(r)
		if h == "" || h == "local" {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func normaliseVersion(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "bsq ")
	s = strings.TrimSpace(s)
	return s
}

func doctorChecksPassed(checks []bsq.CheckResult) bool {
	if len(checks) == 0 {
		return false
	}
	for _, c := range checks {
		if c.Status == bsq.CheckFail {
			return false
		}
	}
	return true
}

func summariseDoctorFailures(checks []bsq.CheckResult) string {
	var parts []string
	for _, c := range checks {
		if c.Status == bsq.CheckFail {
			parts = append(parts, fmt.Sprintf("%s (%s)", c.Name, c.Detail))
		}
	}
	if len(parts) == 0 {
		return "no checks returned"
	}
	return strings.Join(parts, "; ")
}

func rollbackGuidanceForHost(host, target string) string {
	if host == "local" {
		return fmt.Sprintf("Re-install previous bsq release binary (replacing target %s), verify flightdeck -> bsq symlink, and re-run bsq doctor.", target)
	}
	return fmt.Sprintf("On %s, re-install previous bsq release binary (replacing target %s), verify flightdeck -> bsq symlink, and re-run bsq doctor --remote %s.", host, target, host)
}

func rollbackGuidanceForProject(host, project, target string) string {
	return fmt.Sprintf("Inspect %s/%s session state, restore previous bsq binary if needed (target %s), run bsq doctor, and restart with bsq up --project %s.", host, project, target, project)
}

func appendErrText(existing, next string) string {
	if existing == "" {
		return next
	}
	return existing + "; " + next
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func summariseRolloutFailure(res FleetRolloutResult) error {
	if len(res.Errors) > 0 {
		return errors.New(strings.Join(res.Errors, "; "))
	}
	if len(res.Warnings) > 0 {
		return errors.New(strings.Join(res.Warnings, "; "))
	}
	return errors.New("fleet rollout completed with failures")
}
