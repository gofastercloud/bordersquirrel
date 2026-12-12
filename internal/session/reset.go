package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/ledger"
	"github.com/gofastercloud/bordersquirrel/internal/runtime"
)

// RexBlockInfo represents a single block entry from `rex block ls --json`.
type RexBlockInfo struct {
	BlockID  string `json:"block_id"`
	Label    string `json:"label"`
	WindowID string `json:"window_id,omitempty"`
	PID      int    `json:"pid,omitempty"`
	PGID     int    `json:"pgid,omitempty"`
}

// WindowAwareResetRunner is an optional interface for window-scoped block listing.
type WindowAwareResetRunner interface {
	ListWindowBlocks(session, window string) ([]RexBlockInfo, error)
}

// ResetRunner abstracts the Rex CLI operations used by RunReset.
type ResetRunner interface {
	ListBlocks(session string) ([]RexBlockInfo, error)
	SpawnBlock(args []string) error
	CloseBlock(session, blockID string) error
}

type rexResetRunner struct{}

func (r *rexResetRunner) ListBlocks(session string) ([]RexBlockInfo, error) {
	return r.ListWindowBlocks(session, "")
}

func (r *rexResetRunner) ListWindowBlocks(session, window string) ([]RexBlockInfo, error) {
	args := []string{"block", "ls", "-s", session}
	if strings.TrimSpace(window) != "" {
		args = append(args, "-w", window)
	}
	out, err := exec.Command("rex", append(args, "--json")...).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("rex block ls failed for session %q: %w: %s", session, err, strings.TrimSpace(string(out)))
	}
	var resp struct {
		Blocks []RexBlockInfo `json:"blocks"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("parse rex block ls output: %w", err)
	}
	return resp.Blocks, nil
}

func (r *rexResetRunner) SpawnBlock(args []string) error { return rexRun(nil, args...) }
func (r *rexResetRunner) CloseBlock(session, blockID string) error {
	return rexRun(nil, "block", "close", "-s", session, blockID)
}

// OrchestratorResetEvent describes an ORCHESTRATOR_RESET event.
type OrchestratorResetEvent struct {
	Session      string `json:"session"`
	Project      string `json:"project,omitempty"`
	Pane         string `json:"pane"`
	WaveID       string `json:"wave_id,omitempty"`
	Attempt      int    `json:"attempt"`
	Reason       string `json:"reason,omitempty"`
	BriefingPath string `json:"briefing_path,omitempty"`
	BriefingHash string `json:"briefing_hash,omitempty"`
}

// ResetOptions configures RunReset.
type ResetOptions struct {
	Session, Window, Block, Project, StateDir, HomeDir, SelfBin, Workdir string
	Reason, WaveID, Goal, PortStateDir, ScratchRoot                      string
	ProtectedPGIDs                                                       []int
	MaxBriefingBytes                                                     int
	SkipBriefing, SkipReap, YOLO                                         bool
	Runtime                                                              bsq.Runtime
	RuntimeDriver                                                        runtime.Driver
	Runner                                                               ResetRunner
	Getenv                                                               func(string) string
	Reaper                                                               func(leaseOpts PortLeaseOptions, lease PortLease, protectedPGIDs []int) (ReapResult, error)
	GitOutput                                                            func(workdir string, args ...string) (string, error)
	OnResetEvent                                                         func(OrchestratorResetEvent)
	NotifyPMFn                                                           func(project, from, to, text string) error
	WakePaneFn                                                           func(rexSession, window, block, briefingPath string) error
	ReapOrphansFn                                                        func(ctx context.Context, workdir string, snap ledger.SnapshotState) error
}

var validResetBlocks = map[string]bool{
	"orchestrator": true, "agents": true, "fleet": true, "prs": true, "issues": true, "tests": true,
}

// RunReset cleanly replaces a single bsq pane in-place via Rex.
func RunReset(opts ResetOptions) error {
	block := defaultStr(opts.Block, "orchestrator")
	if !validResetBlocks[block] {
		return fmt.Errorf("invalid block %q: must be one of orchestrator, agents, fleet, prs, issues, tests", block)
	}
	getenv := bsq.ResolveGetenv(opts.Getenv)
	session := defaultStr(opts.Session, bsq.ResolveSessionEnv(getenv))
	if session == "" {
		return errors.New("session name is required (pass --session or set BSQ_SESSION)")
	}
	stateDir := resolveStateDir(opts.StateDir)
	meta, err := loadSessionMetaForReset(stateDir, session)
	if err != nil {
		return err
	}
	rexSession, targetWindow, session, metaMap := resolveSessionAndWindowTarget(stateDir, session, opts.Window)
	if m, ok := metaMap[session]; ok {
		meta = m
	}
	backend, err := bsq.ResolveBackend(meta.Backend)
	if err != nil {
		return err
	}
	mergePolicy, err := bsq.ResolveMergePolicy(meta.MergePolicy)
	if err != nil {
		return err
	}
	role := strings.TrimSpace(meta.Role)
	if role == "" {
		if bsq.IsPMSessionName(session) {
			role = "pm"
		} else {
			role = "orchestrator"
		}
	}
	project := defaultStr(opts.Project, meta.Project)
	if project == "" && role == "pm" {
		if p, ok := bsq.TrimPMSessionPrefix(session); ok {
			project = p
		}
	}
	project = defaultStr(project, getenv("BSQ_PROJECT"))

	workdir := defaultStr(meta.Workspace, resolveWorkdir(opts.Workdir))
	selfBin := resolveSelfBin(opts.SelfBin)
	home := resolveHomeDir(opts.HomeDir)

	defCos, defCto, defWorker := bsq.DefaultModelsForBackend(backend)
	cosModel := defaultStr(meta.CosModel, defCos)
	ctoModel := defaultStr(meta.CtoModel, defCto)
	workerModel := defaultStr(meta.WorkerModel, defWorker)
	yolo := meta.Yolo || opts.YOLO || bsq.ResolveYOLOEnv(getenv)

	upOpts := UpOptions{
		Session: session, Project: project, Role: role, PM: role == "pm",
		Workdir: workdir, Repos: meta.Repos, Backend: backend, MergePolicy: mergePolicy,
		CosModel: cosModel, CtoModel: ctoModel, WorkerModel: workerModel, YOLO: yolo, SelfBin: selfBin,
	}
	var rulesPath string
	if home != "" {
		if rulesPath, err = ensureBackendRules(home, backend, role == "pm"); err != nil {
			return err
		}
	}
	var req RexSessionCreateRequest
	if role == "pm" {
		req = BuildPMSessionCreateRequest(upOpts, session, workdir, selfBin, cosModel, rulesPath, backend)
	} else {
		req = BuildSessionCreateRequest(upOpts, session, workdir, selfBin, cosModel, ctoModel, workerModel, rulesPath, backend, mergePolicy)
	}
	var spec *bsq.RexBlockSpec
	if len(req.InitialWindows) > 0 {
		spec = findBlockSpec(&req.InitialWindows[0].Layout, block)
	}
	if spec == nil {
		return fmt.Errorf("block %q is not part of %s session %q", block, role, session)
	}

	rt, rtDrv, err := resolveRuntimeDriver(string(opts.Runtime), workdir, getenv, opts.RuntimeDriver)
	if err != nil {
		return err
	}
	opts.Runtime = rt

	runner := opts.Runner
	if runner == nil {
		if rtDrv != nil {
			runner = newRuntimeResetRunner(rtDrv)
			if opts.WakePaneFn == nil {
				opts.WakePaneFn = newRuntimeWakePaneFn(rtDrv)
			}
		} else {
			runner = &rexResetRunner{}
		}
	}
	blocks, err := listResetBlocks(runner, rexSession, targetWindow)
	if err != nil {
		return err
	}
	var oldBlockID string
	for _, blk := range blocks {
		if blk.Label == block && blk.BlockID != "" {
			oldBlockID = blk.BlockID
			break
		}
	}
	if oldBlockID == "" {
		return fmt.Errorf("block %q not found in Rex session %q", block, session)
	}

	portStateDir := resolveResetPortStateDir(opts.PortStateDir, opts.StateDir, getenv)
	leaseOpts := PortLeaseOptions{StateDir: portStateDir, ScratchRoot: opts.ScratchRoot, Getenv: getenv}
	var leases []PortLease
	if !opts.SkipReap || (block == "orchestrator" && !opts.SkipBriefing) {
		leases, _ = ListPortLeases(leaseOpts)
	}

	var ledgerStore *ledger.Store
	var snap ledger.SnapshotState
	if workdir != "" {
		if st, _, openErr := ledger.Open(ledger.Options{
			Dir:          bsq.ResolveLedgerDir(workdir),
			Fsync:        ledger.ParseFsyncPolicy(bsq.ResolveStringConfig("", workdir, bsq.EnvLedgerFsync, bsq.DefaultLedgerFsync, getenv)),
			CompactEvery: int(bsq.ResolveInt64Config(0, workdir, bsq.EnvLedgerCompactEvery, bsq.DefaultLedgerCompactEvery, getenv)),
		}); openErr == nil {
			ledgerStore = st
			defer func() { _ = ledgerStore.Close() }()
			if replayed, _, _, replayErr := ledgerStore.Replay(); replayErr == nil {
				snap = replayed
			}
		}
	}

	attempt := snap.PaneResets[block] + 1
	waveID := defaultStr(opts.WaveID, snap.ActiveWave)

	var briefingPath, briefingHash string
	if block == "orchestrator" && !opts.SkipBriefing && workdir != "" {
		briefing := BuildRecoveryBriefing(RecoveryBriefingOptions{
			Session: session, Role: role, Pane: block, ResetAttempt: attempt,
			MergePolicy: string(mergePolicy), YOLO: yolo, WaveID: waveID, Goal: opts.Goal,
			Reason: opts.Reason, Workdir: workdir, MaxBytes: opts.MaxBriefingBytes,
			Snapshot: &snap, PortLeases: leases, Getenv: getenv, GitOutput: opts.GitOutput,
		})
		if briefingPath, err = WriteRecoveryBriefing(workdir, block, briefing); err != nil {
			return fmt.Errorf("write recovery briefing: %w", err)
		}
		briefingHash = briefing.Hash
		if spec.Options.Env == nil {
			spec.Options.Env = make(map[string]string)
		}
		spec.Options.Env["BSQ_RESET_BRIEFING"] = briefingPath
	}

	if err := runner.SpawnBlock(buildResetSpawnArgs(rexSession, oldBlockID, block, spec)); err != nil {
		return err
	}
	if err := runner.CloseBlock(rexSession, oldBlockID); err != nil {
		return err
	}

	var reapedSlots []int
	if !opts.SkipReap && len(leases) > 0 {
		protectedPGIDs := collectProtectedPGIDs(blocks, opts.ProtectedPGIDs)
		reaper := opts.Reaper
		if reaper == nil {
			reaper = ReapAndReleaseLease
		}
		for _, lease := range leases {
			if !leaseMatchesResetTarget(lease, session, workdir) || lease.PGID <= 1 || isProtectedPGID(lease.PGID, protectedPGIDs) {
				continue
			}
			res, reapErr := reaper(leaseOpts, lease, protectedPGIDs)
			if reapErr != nil {
				if res.SkippedProtected {
					continue
				}
				return fmt.Errorf("reap port lease slot %d (pgid %d): %w", lease.Slot, lease.PGID, reapErr)
			}
			reapedSlots = append(reapedSlots, lease.Slot)
		}
	}

	appendResetLedger(ledgerStore, ledger.EventPaneReset, session, block, waveID, struct {
		Pane         string `json:"pane"`
		OldBlockID   string `json:"old_block_id"`
		Attempt      int    `json:"attempt"`
		Reason       string `json:"reason,omitempty"`
		BriefingPath string `json:"briefing_path,omitempty"`
		BriefingHash string `json:"briefing_hash,omitempty"`
		ReapedSlots  []int  `json:"reaped_slots,omitempty"`
	}{block, oldBlockID, attempt, strings.TrimSpace(opts.Reason), briefingPath, briefingHash, reapedSlots})

	if block == "orchestrator" && hasInFlightWork(snap) {
		resetEv := OrchestratorResetEvent{
			Session: session, Project: project, Pane: block, WaveID: waveID,
			Attempt: attempt, Reason: strings.TrimSpace(opts.Reason), BriefingPath: briefingPath, BriefingHash: briefingHash,
		}
		appendResetLedger(ledgerStore, ledger.EventOrchestratorReset, session, block, waveID, resetEv)
		if opts.OnResetEvent != nil {
			opts.OnResetEvent(resetEv)
		}
		reapOrphans := opts.ReapOrphansFn
		if reapOrphans == nil {
			reapOrphans = func(ctx context.Context, wd string, s ledger.SnapshotState) error {
				return defaultResetReapOrphans(ctx, wd, s, getenv)
			}
		}
		if err := reapOrphans(context.Background(), workdir, snap); err != nil {
			fmt.Fprintf(os.Stderr, "bsq reset warning: reap orphan worktrees: %v\n", err)
		}
		if project != "" {
			notifyPM := opts.NotifyPMFn
			if notifyPM == nil {
				notifyPM = defaultResetNotifyPM
			}
			if err := notifyPM(project, session, "BS-PM-"+project, formatOrchestratorResetPMStatus(session, waveID, attempt, opts.Reason)); err != nil {
				fmt.Fprintf(os.Stderr, "bsq reset warning: notify project PM: %v\n", err)
			}
		}
		wakePane := opts.WakePaneFn
		if wakePane == nil {
			wakePane = defaultResetWakePane
		}
		if err := wakePane(rexSession, targetWindow, block, briefingPath); err != nil {
			fmt.Fprintf(os.Stderr, "bsq reset warning: wake orchestrator pane: %v\n", err)
		}
	}
	return nil
}

func listResetBlocks(runner ResetRunner, rexSession, targetWindow string) ([]RexBlockInfo, error) {
	if targetWindow == "" {
		return runner.ListBlocks(rexSession)
	}
	if wa, ok := runner.(WindowAwareResetRunner); ok {
		return wa.ListWindowBlocks(rexSession, targetWindow)
	}
	allBlocks, err := runner.ListBlocks(rexSession)
	if err != nil {
		return nil, err
	}
	var blocks []RexBlockInfo
	for _, blk := range allBlocks {
		if blk.WindowID == "" || blk.WindowID == targetWindow {
			blocks = append(blocks, blk)
		}
	}
	return blocks, nil
}

func appendResetLedger(store *ledger.Store, evType ledger.EventType, session, block, waveID string, payload any) {
	if store == nil {
		return
	}
	if rawPayload, err := json.Marshal(payload); err == nil {
		_, _ = store.Append(ledger.Envelope{Type: evType, Session: session, Pane: block, TaskID: waveID, Payload: rawPayload})
	}
}

func hasInFlightWork(snap ledger.SnapshotState) bool {
	if strings.TrimSpace(snap.ActiveWave) != "" || len(snap.Worktrees) > 0 || len(snap.MQEnqueued) > 0 ||
		len(snap.OpenEscalations) > 0 || len(snap.OpenApprovals) > 0 {
		return true
	}
	for pane, expected := range snap.ExpectedPanes {
		if expected && pane != "" && pane != "orchestrator" {
			return true
		}
	}
	return false
}

func formatOrchestratorResetPMStatus(session, waveID string, attempt int, reason string) string {
	parts := []string{fmt.Sprintf("[status] orchestrator reset (attempt #%d) on session %s", attempt, session)}
	if w := strings.TrimSpace(waveID); w != "" {
		parts = append(parts, "wave="+w)
	}
	if r := strings.TrimSpace(reason); r != "" {
		parts = append(parts, "reason="+r)
	}
	return strings.Join(append(parts, "auto-resuming from recovery briefing"), "; ")
}

func defaultResetNotifyPM(project, from, to, text string) error {
	_, err := bsq.AppendFleetMessage(project, from, to, text)
	return err
}

func defaultResetWakePane(rexSession, window, block, briefingPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	msg := "Execute your Recovery Briefing immediately and resume in-flight work."
	if strings.TrimSpace(briefingPath) != "" {
		msg = fmt.Sprintf("Execute your Recovery Briefing at %s immediately and resume in-flight work.", briefingPath)
	}
	winArgs := []string{"-s", rexSession}
	if strings.TrimSpace(window) != "" {
		winArgs = append(winArgs, "-w", window)
	}
	winArgs = append(winArgs, "-b", block)
	if err := rexRun(ctx, append(append([]string{"send"}, winArgs...), "--", msg)...); err != nil {
		return err
	}
	return rexRun(ctx, append(append([]string{"send-key"}, winArgs...), "enter")...)
}

func defaultResetReapOrphans(ctx context.Context, workdir string, _ ledger.SnapshotState, getenv func(string) string) error {
	if strings.TrimSpace(workdir) == "" {
		return nil
	}
	canonMain := canonicalPath(workdir)
	leaseOpts := WorktreeLeaseOptions{Workdir: workdir, Getenv: getenv}
	if leases, err := ListActiveWorktreeLeases(leaseOpts, time.Now()); err == nil {
		for _, lease := range leases {
			canonWT := canonicalPath(lease.WorktreePath)
			if canonWT == "" || canonWT == canonMain {
				continue
			}
			if dirty, dirtyErr := isGitWorktreeDirty(ctx, lease.WorktreePath); dirtyErr == nil && !dirty {
				_ = ReleaseWorktreeLease(leaseOpts, lease.WorktreePath)
			}
		}
	}
	_, err := SweepDeferredCleanups(ctx, PostMergeCleanupOptions{Workdir: workdir, Getenv: getenv})
	return err
}

func resolveResetPortStateDir(explicitPortStateDir, stateDir string, getenv func(string) string) string {
	if trimmed := strings.TrimSpace(explicitPortStateDir); trimmed != "" {
		return trimmed
	}
	if trimmed := strings.TrimSpace(stateDir); trimmed != "" {
		return filepath.Dir(trimmed)
	}
	return bsq.ResolveStateFile(getenv)
}

func collectProtectedPGIDs(blocks []RexBlockInfo, extra []int) []int {
	seen := make(map[int]bool)
	var out []int
	add := func(pgid int) {
		if pgid > 1 && !seen[pgid] {
			seen[pgid] = true
			out = append(out, pgid)
		}
	}
	add(syscall.Getpgrp())
	for _, pgid := range extra {
		add(pgid)
	}
	for _, blk := range blocks {
		if !isProtectedRexBlockLabel(blk.Label) {
			continue
		}
		if blk.PGID > 1 {
			add(blk.PGID)
		} else if blk.PID > 1 {
			if pgid, err := syscall.Getpgid(blk.PID); err == nil {
				add(pgid)
			}
		}
	}
	return out
}

func isProtectedRexBlockLabel(label string) bool {
	switch strings.TrimSpace(label) {
	case "orchestrator", "agents", "dash", "prs", "issues", "tests", "fleet":
		return true
	}
	return false
}

func leaseMatchesResetTarget(lease PortLease, session, workdir string) bool {
	if strings.TrimSpace(lease.Session) != "" && lease.Session == session {
		return true
	}
	return workdir != "" && strings.TrimSpace(lease.WorktreePath) != "" && filepath.Clean(lease.WorktreePath) == filepath.Clean(workdir)
}

func loadSessionMetaForReset(stateDir, session string) (bsq.SessionMeta, error) {
	if validateSessionPathSafe(session) != nil {
		return bsq.SessionMeta{}, fmt.Errorf("invalid session name %q", session)
	}
	path := filepath.Join(stateDir, session+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return bsq.SessionMeta{Session: session}, nil
		}
		return bsq.SessionMeta{}, fmt.Errorf("read session metadata %s: %w", path, err)
	}
	var meta bsq.SessionMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return bsq.SessionMeta{}, fmt.Errorf("parse session metadata %s: %w", path, err)
	}
	meta.Session = defaultStr(meta.Session, session)
	return meta, nil
}

func findBlockSpec(node *bsq.RexLayoutNode, label string) *bsq.RexBlockSpec {
	if node == nil {
		return nil
	}
	if node.Block != nil && node.Block.Label == label {
		return node.Block
	}
	if node.Split != nil {
		if found := findBlockSpec(node.Split.Before, label); found != nil {
			return found
		}
		return findBlockSpec(node.Split.After, label)
	}
	return nil
}

func resolveSessionAndWindowTarget(stateDir, session, window string) (rexSession, targetWindow, resolvedSession string, metaMap map[string]bsq.SessionMeta) {
	rexSession, targetWindow, resolvedSession = session, strings.TrimSpace(window), session
	metaMap = bsq.ReadSessionMetaDir(stateDir)
	if meta, ok := metaMap[session]; ok && strings.TrimSpace(meta.ParentSession) != "" {
		rexSession = meta.ParentSession
		if targetWindow == "" {
			targetWindow = defaultStr(meta.WindowID, strings.TrimSpace(meta.WindowName))
		}
		return rexSession, targetWindow, resolvedSession, metaMap
	}
	if targetWindow != "" {
		for _, cand := range metaMap {
			if cand.ParentSession == session && ((cand.WindowID != "" && cand.WindowID == targetWindow) || (cand.WindowName != "" && cand.WindowName == targetWindow)) {
				return rexSession, targetWindow, cand.Session, metaMap
			}
		}
	}
	return rexSession, targetWindow, resolvedSession, metaMap
}

func buildResetSpawnArgs(session, oldBlockID, label string, spec *bsq.RexBlockSpec) []string {
	args := []string{
		"run", "-s", session, "-b", oldBlockID, "--split=left", "--ratio", "50",
		fmt.Sprintf("--focus=%t", label == "orchestrator"), "--shell=none", "--label", label,
	}
	if spec.Options.Cwd != "" {
		args = append(args, "-c", spec.Options.Cwd)
	}
	if len(spec.Options.Env) > 0 {
		keys := make([]string, 0, len(spec.Options.Env))
		for k := range spec.Options.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			args = append(args, "--env", k+"="+spec.Options.Env[k])
		}
	}
	return append(append(args, "--"), spec.Options.Command...)
}
