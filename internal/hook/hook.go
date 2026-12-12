package hook

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gofastercloud/bordersquirrel/internal/acorn"
	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/dash"
	"github.com/gofastercloud/bordersquirrel/internal/fleet"
	"github.com/gofastercloud/bordersquirrel/internal/gate"
	"github.com/gofastercloud/bordersquirrel/internal/ledger"
	"github.com/gofastercloud/bordersquirrel/internal/policy"
	"github.com/gofastercloud/bordersquirrel/internal/session"
)

type hookPayload struct {
	TerminationReason      string         `json:"terminationReason"`
	Error                  string         `json:"error"`
	ConversationID         string         `json:"conversationId"`
	ConversationIDSnake    string         `json:"conversation_id"`
	SessionID              string         `json:"session_id"`
	HookEventName          string         `json:"hook_event_name"`
	ToolName               string         `json:"tool_name"`
	ToolInput              map[string]any `json:"tool_input"`
	ToolUseID              string         `json:"tool_use_id"`
	AgentID                string         `json:"agent_id"`
	AgentType              string         `json:"agent_type"`
	Name                   string         `json:"name"`
	WorktreePath           string         `json:"worktree_path"`
	ArtifactDirectoryPath  string         `json:"artifactDirectoryPath"`
	ArtifactDirectorySnake string         `json:"artifact_directory_path"`
	TranscriptPath         string         `json:"transcriptPath"`
	TranscriptPathSnake    string         `json:"transcript_path"`
	NotificationType       string         `json:"notification_type"`
	NotificationTypeCamel  string         `json:"notificationType"`
	Type                   string         `json:"type"`
	Cwd                    string         `json:"cwd"`
	WorkspacePaths         []string       `json:"workspacePaths"`
	ContinuationActive     bool           `json:"continuationActive"` // Antigravity Stop hook loop guard
	StopHookActive         bool           `json:"stop_hook_active"`   // Claude Code Stop hook loop guard
	ToolCall               struct {
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
	} `json:"toolCall"`
}

type hookDeps struct {
	scanBrain             func(dash.ScanOptions) dash.Snapshot
	scanClaude            func(dash.ClaudeScanOptions) dash.Snapshot
	brainDir              string
	claudeDir             string
	workdir               string
	boardsDir             string
	hooksDir              string
	now                   func() time.Time
	approvalIPC           *policy.ApprovalIPCStore
	approvalTimeout       time.Duration
	detectProjectRepos    func(project string, explicit []string, opts fleet.FleetOptions) []string
	repoVisibilityFetcher session.RepoVisibilityFetcher
	semverProber          policy.SemVerProber
}

type pmReportHookState struct {
	LastDispatchSeq int64     `json:"last_dispatch_seq"`
	LastRemindedAt  time.Time `json:"last_reminded_at"`
}

type ctoCtxHookState struct {
	Fired map[string]bool `json:"fired"`
}

func (d hookDeps) clock() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}

func (d hookDeps) resolveHooksDir(env func(string) string) string {
	if d.hooksDir != "" {
		return d.hooksDir
	}
	dir, _ := HookStateDir(env)
	return dir
}

func (d hookDeps) resolveBoardsDir(env func(string) string) string {
	if d.boardsDir != "" {
		return d.boardsDir
	}
	dir, _ := bsq.FleetBoardDir(env)
	return dir
}

func readHookJSON[T any](path string) (T, bool) {
	var v T
	raw, err := os.ReadFile(path)
	return v, err == nil && json.Unmarshal(raw, &v) == nil
}

func readHookSeqFile(path string) int64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

func writeHookJSON(out io.Writer, v any) {
	if enc, err := json.Marshal(v); err == nil {
		_, _ = fmt.Fprintln(out, string(enc))
		return
	}
	_, _ = fmt.Fprintln(out, "{}")
}

func writeSessionStartInject(out io.Writer, msg string) {
	if msg == "" {
		_, _ = fmt.Fprintln(out, "{}")
		return
	}
	writeHookJSON(out, map[string]any{
		"injectSteps": []map[string]any{{"systemMessage": map[string]string{"systemMessage": msg}}},
	})
}

// HookStateDir returns the directory where hook state files are stored
// ($XDG_STATE_HOME/bsq/hooks or ~/.local/state/bsq/hooks).
func HookStateDir(getenv func(string) string) (string, error) {
	getenv = bsq.ResolveGetenv(getenv)
	if xdg := strings.TrimSpace(getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "bsq", "hooks"), nil
	}
	home := strings.TrimSpace(getenv("HOME"))
	if home == "" {
		var err error
		if home, err = os.UserHomeDir(); err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
	}
	return filepath.Join(home, ".local", "state", "bsq", "hooks"), nil
}

func resolveHookWorkdir(p hookPayload, fallback string) string {
	if wd := bsq.FirstNonEmpty(fallback, p.Cwd); wd != "" {
		return wd
	}
	for _, wp := range p.WorkspacePaths {
		if wd := strings.TrimSpace(wp); wd != "" {
			return wd
		}
	}
	wd, _ := os.Getwd()
	return wd
}

// RunHook handles Antigravity and Claude Code lifecycle and policy hooks.
func RunHook(event string, stdin io.Reader, out io.Writer, ttyPath string, env func(string) string) {
	if event == "prepare-commit-msg" && len(os.Args) >= 4 && os.Args[1] == "hook" && os.Args[2] == "prepare-commit-msg" {
		RunHookWithArgs(event, os.Args[3:], stdin, out, ttyPath, env)
		return
	}
	runHookWithDeps(event, stdin, out, ttyPath, env, hookDeps{})
}

// RunHookWithArgs handles hook invocations that receive positional CLI arguments
// (such as `prepare-commit-msg <commit-msg-file> [commit-source] [sha]`).
func RunHookWithArgs(event string, args []string, stdin io.Reader, out io.Writer, ttyPath string, env func(string) string) {
	if event == "prepare-commit-msg" {
		arg := func(i int) string {
			if i < len(args) {
				return args[i]
			}
			return ""
		}
		_ = RunPrepareCommitMsgHook(arg(0), arg(1), arg(2), "", env)
		return
	}
	runHookWithDeps(event, stdin, out, ttyPath, env, hookDeps{})
}

func runHookWithDeps(event string, stdin io.Reader, out io.Writer, ttyPath string, env func(string) string, deps hookDeps) {
	event = cmp.Or(event, "working")
	if env == nil {
		env = os.Getenv
	}
	ttyPath = cmp.Or(ttyPath, "/dev/tty")

	var p hookPayload
	if raw, _ := io.ReadAll(io.LimitReader(stdin, 1<<20)); len(strings.TrimSpace(string(raw))) > 0 {
		_ = json.Unmarshal(raw, &p)
	}
	switch event {
	case "guard", "pre-tool-use":
		runPreToolUseHookWithDeps(p, out, env, deps)
		return
	case "session-start":
		runSessionStartHookWithDeps(p, out, env, deps)
		return
	case "env-sync":
		runEnvSyncHookWithDeps(p, out, env, deps)
		return
	case "subagent-start":
		runSubagentStartHookWithDeps(p, out, env, deps)
		return
	case "worktree-create":
		runWorktreeCreateHookWithDeps(p, out, env, deps)
		return
	case "worktree-remove":
		runWorktreeRemoveHookWithDeps(p, out, env, deps)
		return
	case "stop-failure":
		runStopFailureHookWithDeps(p, out, ttyPath, env, deps)
		return
	case "teammate-idle":
		runTeammateIdleHookWithDeps(p, out, ttyPath, env, deps)
		return
	}
	if isIdlePromptPayload(event, p) {
		_, _ = fmt.Fprintln(out, "{}")
		return
	}
	state := deriveHookStateFromPayload(event, p)
	emitOSC7501Status(ttyPath, state, env)
	mirrorBlinktOrchestratorState(state, env)

	if event == "working" {
		workdir := resolveHookWorkdir(p, deps.workdir)
		if _, isWorker := detectSwarmWorkerRole(p, workdir, env, deps.clock()); !isWorker {
			msgs, unread := readUnreadFleetHookMessagesWithDeps(env, deps)
			ctoNotice, cosNotice := checkContextNoticesWithDeps(p, env, deps, latestIncomingDispatchSeq(msgs, bsq.ResolveSessionEnv(env)))
			if joined := joinNonEmpty("\n\n", unread, ctoNotice, cosNotice); joined != "" {
				writeHookJSON(out, map[string]string{"systemMessage": joined})
				return
			}
		}
	}
	if event == "stop" {
		if reason := pmReportReminder(p, state, env, deps); reason != "" {
			decision := "continue"
			if strings.EqualFold(bsq.LookupEnv(env, "BSQ_BACKEND"), string(bsq.BackendClaude)) {
				decision = "block"
			}
			writeHookJSON(out, map[string]string{"decision": decision, "reason": reason})
			return
		}
	}
	_, _ = fmt.Fprintln(out, "{}")
}

func pmReportReminder(p hookPayload, state string, env func(string) string, deps hookDeps) string {
	if state != "done" || bsq.LookupEnv(env, "BSQ_ROLE") != "orchestrator" || p.ContinuationActive || p.StopHookActive {
		return ""
	}
	project, session := bsq.LookupEnv(env, "BSQ_PROJECT"), bsq.ResolveSessionEnv(env)
	workdir := resolveHookWorkdir(p, deps.workdir)
	if project == "" || session == "" || !bsq.ResolveBoolConfig(nil, workdir, bsq.EnvPMReportReminder, bsq.DefaultPMReportReminder, env) {
		return ""
	}
	boardsDir, hooksDir := deps.resolveBoardsDir(env), deps.resolveHooksDir(env)
	if boardsDir == "" || hooksDir == "" {
		return ""
	}
	cursor := readHookSeqFile(bsq.FleetBoardCursorPath(boardsDir, project, session))
	if cursor <= 0 {
		return ""
	}
	msgs, err := bsq.ReadFleetMessagesInDir(boardsDir, project, 0, "")
	if err != nil || len(msgs) == 0 {
		return ""
	}
	dispatch, found := latestReadPMDispatch(msgs, cursor, session)
	if !found {
		return ""
	}
	closed, lastStatusTime := inspectDispatchReplies(msgs, dispatch.Seq, session)
	if closed {
		return ""
	}

	now := deps.clock()
	cooldown := bsq.ResolveDurationConfig(nil, workdir, bsq.EnvPMReportCooldown, bsq.DefaultPMReportCooldown, true, env)
	statePath := filepath.Join(hooksDir, bsq.SanitiseSessionName(session)+"-pm-report.json")
	if prev, ok := readHookJSON[pmReportHookState](statePath); ok && prev.LastDispatchSeq == dispatch.Seq &&
		!prev.LastRemindedAt.IsZero() && cooldown > 0 && now.Sub(prev.LastRemindedAt) < cooldown {
		return ""
	}

	activeWorkers := scanHookSnapshot(workdir, session, now, env, deps).ActiveWorkers
	lastProgress, _ := time.Parse(time.RFC3339Nano, dispatch.TS)
	if lastStatusTime.After(lastProgress) {
		lastProgress = lastStatusTime
	}
	if activeWorkers > 0 && !lastProgress.IsZero() && cooldown > 0 && now.Sub(lastProgress) < cooldown {
		return ""
	}

	_ = bsq.WriteJSONAtomic(statePath, pmReportHookState{LastDispatchSeq: dispatch.Seq, LastRemindedAt: now}, 0o644)
	pmTarget := bsq.PMSessionName(project)
	return fmt.Sprintf(
		"[BorderSquirrel PM Reminder] You read PM dispatch #%d without posting a [done] or [blocked] reply to %s. "+
			"Before going idle, report completion or current status via: bsq fleet send --project %s %s \"[done] <summary>\" (or \"[status] ...\" if work is still in progress).",
		dispatch.Seq, pmTarget, project, pmTarget,
	)
}

func latestReadPMDispatch(msgs []bsq.FleetBoardMessage, cursor int64, session string) (bsq.FleetBoardMessage, bool) {
	var latest bsq.FleetBoardMessage
	var found bool
	for _, m := range msgs {
		if m.Seq <= cursor && (m.To == session || m.To == "@all") && !strings.EqualFold(m.From, session) &&
			fleet.IsDispatchMessage(m.Text) && (!found || m.Seq > latest.Seq) {
			latest, found = m, true
		}
	}
	return latest, found
}

func inspectDispatchReplies(msgs []bsq.FleetBoardMessage, dispatchSeq int64, session string) (closed bool, lastStatusTime time.Time) {
	for _, m := range msgs {
		if m.Seq <= dispatchSeq || !strings.EqualFold(m.From, session) {
			continue
		}
		lower := strings.ToLower(m.Text)
		if strings.Contains(lower, "[done]") || strings.Contains(lower, "[blocked]") {
			return true, time.Time{}
		}
		if strings.Contains(lower, "[status]") {
			if ts, err := time.Parse(time.RFC3339Nano, m.TS); err == nil && ts.After(lastStatusTime) {
				lastStatusTime = ts
			}
		}
	}
	return false, lastStatusTime
}

func scanHookSnapshot(workdir, session string, now time.Time, env func(string) string, deps hookDeps) dash.Snapshot {
	if strings.EqualFold(bsq.LookupEnv(env, "BSQ_BACKEND"), string(bsq.BackendClaude)) {
		dir := bsq.FirstNonEmpty(deps.claudeDir, dash.DefaultClaudeDir())
		opts := dash.ClaudeScanOptions{ClaudeDir: dir, Workdir: workdir, Now: now}
		if deps.scanClaude != nil {
			return deps.scanClaude(opts)
		}
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return dash.ScanClaude(opts)
		}
		return dash.Snapshot{}
	}
	dir := bsq.FirstNonEmpty(deps.brainDir, dash.DefaultBrainDir())
	opts := dash.ScanOptions{BrainDir: dir, Session: session, Workdir: workdir, Role: "orchestrator", StrictSession: true, Now: now}
	if deps.scanBrain != nil {
		return deps.scanBrain(opts)
	}
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		return dash.ScanBrain(opts)
	}
	return dash.Snapshot{}
}

func readUnreadFleetHookMessagesWithDeps(env func(string) string, deps hookDeps) ([]bsq.FleetBoardMessage, string) {
	role := bsq.LookupEnv(env, "BSQ_ROLE")
	project, session, dir := bsq.LookupEnv(env, "BSQ_PROJECT"), bsq.ResolveSessionEnv(env), deps.resolveBoardsDir(env)
	if (role != "orchestrator" && role != "pm") || project == "" || session == "" || dir == "" {
		return nil, ""
	}
	// Never advance the Fleet Board read cursor from hook delivery; track hook-injected seqs under hooksDir.
	msgs, err := bsq.ReadUnreadFleetMessagesInDir(dir, project, session, false)
	if err != nil || len(msgs) == 0 {
		return nil, ""
	}
	if hooksDir := deps.resolveHooksDir(env); hooksDir != "" {
		hookCursorPath := filepath.Join(hooksDir, bsq.SanitiseSessionName(project)+"-"+bsq.SanitiseSessionName(session)+"-fleet-hook.seq")
		hookCursor := readHookSeqFile(hookCursorPath)
		var fresh []bsq.FleetBoardMessage
		var maxSeq int64
		for _, m := range msgs {
			if m.Seq > hookCursor {
				fresh = append(fresh, m)
				maxSeq = max(maxSeq, m.Seq)
			}
		}
		if len(fresh) == 0 {
			return nil, ""
		}
		_ = bsq.WriteFleetCursor(hookCursorPath, maxSeq)
		msgs = fresh
	}
	return msgs, fleet.FormatFleetUnreadHookMessage(project, msgs)
}

// NextCTORosterName returns the next sequential CTO roster name (e.g. "cto" -> "cto-2",
// "cto-2" -> "cto-3"). Empty or unrecognised names fall back to "cto-2".
func NextCTORosterName(current string) string {
	lower := strings.ToLower(strings.TrimSpace(current))
	if lower == "cto" {
		return "cto-2"
	}
	if strings.HasPrefix(lower, "cto-") {
		if n, err := strconv.Atoi(strings.TrimPrefix(lower, "cto-")); err == nil && n >= 1 {
			return fmt.Sprintf("cto-%d", n+1)
		}
	}
	return "cto-2"
}

func effectiveAgentContextTokens(a dash.AgentSummary) int64 {
	if a.LastContextTokens > 0 {
		return a.LastContextTokens
	}
	return a.MaxContextTokens
}

func latestIncomingDispatchSeq(msgs []bsq.FleetBoardMessage, session string) int64 {
	var maxSeq int64
	for _, m := range msgs {
		if strings.EqualFold(m.From, session) || !fleet.IsDispatchMessage(m.Text) {
			continue
		}
		if m.Seq > maxSeq {
			maxSeq = m.Seq
		}
	}
	return maxSeq
}

func checkContextNoticesWithDeps(p hookPayload, env func(string) string, deps hookDeps, dispatchSeq int64) (string, string) {
	if bsq.LookupEnv(env, "BSQ_ROLE") != "orchestrator" {
		return "", ""
	}
	session := bsq.ResolveSessionEnv(env)
	if session == "" {
		return "", ""
	}
	workdir := resolveHookWorkdir(p, deps.workdir)
	now := deps.clock()
	var cachedSnap *dash.Snapshot
	getSnap := func() dash.Snapshot {
		if cachedSnap == nil {
			s := scanHookSnapshot(workdir, session, now, env, deps)
			cachedSnap = &s
		}
		return *cachedSnap
	}
	return checkCTORotationHookMessageWithSnapshot(p, env, deps, dispatchSeq, getSnap),
		checkCoSHandoverHookMessageWithSnapshot(p, env, deps, getSnap)
}

func checkCTORotationHookMessageWithSnapshot(p hookPayload, env func(string) string, deps hookDeps, dispatchSeq int64, getSnap func() dash.Snapshot) string {
	session := bsq.ResolveSessionEnv(env)
	if bsq.LookupEnv(env, "BSQ_ROLE") != "orchestrator" || session == "" {
		return ""
	}
	workdir := resolveHookWorkdir(p, deps.workdir)
	warnThreshold := bsq.ResolveInt64Config(0, workdir, bsq.EnvCTOWarnCtx, bsq.DefaultCTOWarnCtx, env)
	rotateThreshold := bsq.ResolveInt64Config(0, workdir, bsq.EnvCTORotateCtx, bsq.DefaultCTORotateCtx, env)
	snap := getSnap()

	var ctos []dash.AgentSummary
	for _, a := range snap.Agents {
		if a.State != dash.StateKilled && !strings.EqualFold(a.Role, "chief") && !strings.EqualFold(a.Role, "pm") &&
			(strings.EqualFold(a.Role, "cto") || bsq.IsCTOName(a.Name)) {
			ctos = append(ctos, a)
		}
	}
	hooksDir := deps.resolveHooksDir(env)
	if len(ctos) == 0 || hooksDir == "" {
		return ""
	}
	sort.SliceStable(ctos, func(i, j int) bool {
		if ci, cj := effectiveAgentContextTokens(ctos[i]), effectiveAgentContextTokens(ctos[j]); ci != cj {
			return ci > cj
		}
		return ctos[i].LastActivity.After(ctos[j].LastActivity)
	})

	statePath := filepath.Join(hooksDir, bsq.SanitiseSessionName(session)+"-cto-ctx.json")
	state, _ := readHookJSON[ctoCtxHookState](statePath)
	if state.Fired == nil {
		state.Fired = make(map[string]bool)
	}
	for _, a := range ctos {
		ctxTokens := effectiveAgentContextTokens(a)
		key, msg := formatCTORotationNotice(a.Name, strings.ToLower(strings.TrimSpace(a.Name)), NextCTORosterName(a.Name), ctxTokens, warnThreshold, rotateThreshold, dispatchSeq)
		if key != "" && !state.Fired[key] {
			state.Fired[key] = true
			_ = bsq.WriteJSONAtomic(statePath, state, 0o644)
			return msg
		}
	}
	return ""
}

func formatCTORotationNotice(name, nameLower, nextCTO string, ctxTokens, warnThreshold, rotateThreshold, dispatchSeq int64) (string, string) {
	if dispatchSeq > 0 {
		if ctxTokens >= rotateThreshold {
			return fmt.Sprintf("%s:dispatch:%d", nameLower, dispatchSeq), fmt.Sprintf(
				"EPIC BOUNDARY — MANDATORY CTO ROTATION: New PM [dispatch] (#%d) received while %s is at %dk context tokens (>=%dk limit). Rotate BEFORE starting the new epic: run swarm kill %s and swarm add %s with a fresh brief for this dispatch.",
				dispatchSeq, name, ctxTokens/1000, rotateThreshold/1000, name, nextCTO)
		}
		if ctxTokens >= warnThreshold {
			return fmt.Sprintf("%s:dispatch:%d", nameLower, dispatchSeq), fmt.Sprintf(
				"EPIC BOUNDARY — PROACTIVE CTO ROTATION RECOMMENDED: New PM [dispatch] (#%d) received while %s is at %dk context tokens (>=%dk warning threshold). Rotate BEFORE starting this new epic: run swarm kill %s and swarm add %s so the new epic starts with clean context.",
				dispatchSeq, name, ctxTokens/1000, warnThreshold/1000, name, nextCTO)
		}
		return "", ""
	}
	if ctxTokens >= rotateThreshold {
		return nameLower + ":mandatory", fmt.Sprintf(
			"MANDATORY CTO ROTATION: %s has reached %dk context tokens (>=%dk limit). Do NOT assign new work to %s. Once any in-flight builder/PR completes (or immediately if waiting), run swarm kill %s and swarm add %s with a concise handover brief.",
			name, ctxTokens/1000, rotateThreshold/1000, name, name, nextCTO)
	}
	if ctxTokens >= warnThreshold {
		return nameLower + ":warn", fmt.Sprintf(
			"CTO CONTEXT WARNING: %s is at %dk tokens (>=%dk threshold) — plan rotation to %s at the next milestone/epic boundary.",
			name, ctxTokens/1000, warnThreshold/1000, nextCTO)
	}
	return "", ""
}

const cosHandoverMaxChars = 6000

type cosCtxHookState struct {
	LastFiredAt   time.Time `json:"last_fired_at"`
	LastThreshold int64     `json:"last_threshold"`
}

func checkCoSHandoverHookMessageWithSnapshot(p hookPayload, env func(string) string, deps hookDeps, getSnap func() dash.Snapshot) string {
	session := bsq.ResolveSessionEnv(env)
	if bsq.LookupEnv(env, "BSQ_ROLE") != "orchestrator" || session == "" {
		return ""
	}
	workdir := resolveHookWorkdir(p, deps.workdir)
	warnThreshold := bsq.ResolveCoSWarnCtx(0, workdir, env)
	hooksDir := deps.resolveHooksDir(env)
	if warnThreshold <= 0 || hooksDir == "" {
		return ""
	}

	now := deps.clock()
	snap := getSnap()
	var bestTokens int64
	var found bool
	for _, a := range snap.Agents {
		if a.State != dash.StateKilled && isCoSAgent(a) {
			if toks := effectiveAgentContextTokens(a); !found || toks > bestTokens {
				bestTokens, found = toks, true
			}
		}
	}
	if !found || bestTokens < warnThreshold {
		return ""
	}

	statePath := filepath.Join(hooksDir, bsq.SanitiseSessionName(session)+"-cos-ctx.json")
	state, _ := readHookJSON[cosCtxHookState](statePath)
	if !state.LastFiredAt.IsZero() && now.Sub(state.LastFiredAt) < bsq.DefaultPMReportCooldown && state.LastThreshold == warnThreshold {
		return ""
	}
	state.LastFiredAt, state.LastThreshold = now, warnThreshold
	_ = bsq.WriteJSONAtomic(statePath, state, 0o644)
	return formatCoSHandoverCapsule(session, bestTokens, warnThreshold, workdir, snap)
}

func isCoSAgent(a dash.AgentSummary) bool {
	return strings.EqualFold(a.Role, "chief") || strings.EqualFold(a.Role, "orchestrator") || strings.EqualFold(a.Name, "coordinator")
}

func formatCoSHandoverCapsule(session string, cosTokens, threshold int64, workdir string, snap dash.Snapshot) string {
	var b strings.Builder
	fmt.Fprintf(&b, "COS CONTEXT HANDOVER BOUNDARY: Session %s CoS is at %dk context tokens (>=%dk threshold).\n", session, cosTokens/1000, threshold/1000)
	var activeWorkers, parkedItems []string
	for _, a := range snap.Agents {
		if a.State == dash.StateKilled || isCoSAgent(a) {
			continue
		}
		activeWorkers = append(activeWorkers, fmt.Sprintf("%s (%s, %s, %dk)", a.Name, a.Role, a.State, effectiveAgentContextTokens(a)/1000))
		if a.State == dash.StateBlocked {
			parkedItems = append(parkedItems, fmt.Sprintf("agent:%s (%s)", a.Name, a.State))
		}
	}
	fmt.Fprintf(&b, "Active workers/CTOs: %s\n", cmp.Or(strings.Join(activeWorkers, "; "), "none"))

	if store, err := gate.LoadMQStore(workdir); err == nil && len(store.Items) > 0 {
		sum := gate.SummariseMQStore(store)
		var openPRs []string
		for _, item := range store.Items {
			if item.State != gate.MQStateMerged {
				openPRs = append(openPRs, fmt.Sprintf("#%d(%s)", item.PRNumber, item.State))
			}
			if item.State == gate.MQStateEjected || item.NeedsHumanAppr {
				parkedItems = append(parkedItems, fmt.Sprintf("PR #%d (%s)", item.PRNumber, item.State))
			}
		}
		fmt.Fprintf(&b, "Merge Queue: queued=%d verifying=%d merged=%d ejected=%d", sum.Queued, sum.Precheck+sum.BatchVerify+sum.Bisecting+sum.Landing, sum.Merged, sum.Ejected)
		if len(openPRs) > 0 {
			fmt.Fprintf(&b, " [open: %s]", strings.Join(openPRs, ", "))
		}
		b.WriteByte('\n')
	} else {
		b.WriteString("Merge Queue: empty\n")
	}

	fmt.Fprintf(&b, "Parked/escalated items: %s\n", cmp.Or(strings.Join(parkedItems, "; "), "none"))
	b.WriteString("Next step: run /compact now or rotate CoS cleanly (bsq reset orchestrator) — active workers, MQ state, and Fleet Board cursors persist on disk with zero lost state.")

	out := b.String()
	if len(out) > cosHandoverMaxChars {
		const suffix = "\n... [truncated]"
		return out[:cosHandoverMaxChars-len(suffix)] + suffix
	}
	return out
}

func joinNonEmpty(sep string, parts ...string) string {
	var out []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, sep)
}

func deriveHookStateFromPayload(event string, p hookPayload) string {
	if event != "stop" {
		return "working"
	}

	if p.TerminationReason == "USER_CANCELED" {
		return "idle"
	}
	if strings.TrimSpace(p.Error) != "" {
		return "error"
	}
	switch p.TerminationReason {
	case "", "null", "NO_TOOL_CALL", "INJECTED_RESPONSE", "TERMINAL_STEP_TYPE", "model_stop":
		return "done"
	default:
		return "error"
	}
}

func emitOSC7501Status(ttyPath, state string, env func(string) string) {
	if bsq.LookupEnv(env, "BSQ_NATIVE_OSC7501") == "1" {
		return
	}
	if ttyPath == "" {
		ttyPath = "/dev/tty"
	}
	app := "agy"
	if strings.EqualFold(bsq.LookupEnv(env, "BSQ_BACKEND"), string(bsq.BackendClaude)) {
		app = "claude"
	}
	if f, err := os.OpenFile(ttyPath, os.O_WRONLY|os.O_APPEND, 0); err == nil {
		_, _ = fmt.Fprintf(f, "\033]7501;state=%s:app=%s\033\\", state, app)
		_ = f.Close()
	}
}

var blinktStatePresets = map[string]struct {
	mode, color   string
	speed, period float64
	bright        int
	label         string
}{
	"working": {"pulse", "blue", 2.0, 300, 20, "working"},
	"done":    {"flash", "red", 0.6, 300, 50, "needs-response"},
	"error":   {"flash", "red", 0.35, 300, 60, "error"},
}

func mirrorBlinktOrchestratorState(state string, env func(string) string) {
	role, session := bsq.LookupEnv(env, "BSQ_ROLE"), bsq.ResolveSessionEnv(env)
	if (role != "orchestrator" && role != "pm") || session == "" {
		return
	}
	c := dash.NewBlinktClient(env("BLINKT_ADDR"), session)
	c.Reachable = true
	if state == "idle" {
		c.ClearOrchestrator()
	} else if p, ok := blinktStatePresets[state]; ok {
		c.SetOrchestrator(p.mode, p.color, p.speed, p.bright, p.period, p.label)
	}
}

func detectHookAdapter(p hookPayload, env func(string) string) string {
	if strings.TrimSpace(p.ToolName) != "" || p.HookEventName == "PreToolUse" {
		return string(bsq.BackendClaude)
	}
	if strings.EqualFold(bsq.LookupEnv(env, "BSQ_BACKEND"), string(bsq.BackendClaude)) && strings.TrimSpace(p.ToolCall.Name) == "" {
		return string(bsq.BackendClaude)
	}
	return string(bsq.BackendAgy)
}

func runPreToolUseHookWithDeps(p hookPayload, out io.Writer, env func(string) string, deps hookDeps) {
	adapter := detectHookAdapter(p, env)
	workdir := resolveHookWorkdir(p, deps.workdir)
	toolName, args := strings.TrimSpace(p.ToolCall.Name), p.ToolCall.Args
	if tn := strings.TrimSpace(p.ToolName); tn != "" {
		toolName, args = tn, p.ToolInput
	}

	var res policy.RoleResolution
	dec := policy.AllowDecision()
	if bsq.ResolveBoolConfig(nil, workdir, bsq.EnvStrictPolicy, bsq.DefaultStrictPolicy, env) {
		keyPath := policy.ResolveGrantKeyPath("", workdir, env)
		key, _ := os.ReadFile(keyPath)
		res = policy.ResolveEffectiveRole(p.Cwd, p.WorkspacePaths, env, key, deps.clock())
		var orgForbiddenGlobs []string
		if pack, orgErr := policy.LoadOrgPack(bsq.ResolveOrgPackDir("", workdir, env)); orgErr != nil {
			res.FailClosed, res.DenyReason = true, fmt.Sprintf("org-pack load failed: %v", orgErr)
		} else if pack != nil {
			orgForbiddenGlobs = pack.Policy.ForbiddenGlobs
		}
		var activeAcorn *acorn.Acorn
		if acornName := bsq.ResolveAcorn("", workdir, env); acornName != "" {
			var acornErr error
			if activeAcorn, acornErr = session.LoadActiveAcorn(acornName, workdir, "", env); acornErr != nil {
				res.FailClosed = true
				res.DenyReason = cmp.Or(res.DenyReason, fmt.Sprintf("acorn load failed: %v", acornErr))
			}
		}
		req := policy.PolicyRequest{
			Role: res.Role, Grant: res.Grant, FailClosed: res.FailClosed, DenyReason: res.DenyReason,
			Cwd: workdir, ToolName: toolName, Args: args,
			MergePolicy:          string(bsq.MergePolicy(strings.ToLower(bsq.LookupEnv(env, "BSQ_MERGE_POLICY")))),
			AllowWildcardBind:    bsq.ResolveBoolConfig(nil, workdir, bsq.EnvAllowWildcardBind, bsq.DefaultAllowWildcardBind, env),
			ScratchDir:           bsq.LookupEnv(env, "BSQ_SCRATCH_DIR"),
			ArtifactDir:          bsq.FirstNonEmpty(p.ArtifactDirectoryPath, p.ArtifactDirectorySnake),
			GrantKeyPath:         keyPath,
			HomeDir:              strings.TrimSpace(env("HOME")),
			XDGStateHome:         strings.TrimSpace(env("XDG_STATE_HOME")),
			XDGConfigHome:        strings.TrimSpace(env("XDG_CONFIG_HOME")),
			OrgForbiddenGlobs:    orgForbiddenGlobs,
			SemVerProber:         deps.semverProber,
			SemVerOverrideReason: bsq.LookupEnv(env, "BSQ_SEMVER_OVERRIDE_REASON"),
			ActiveBuilders:       parseEnvInt(bsq.LookupEnv(env, policy.EnvActiveBuilders)),
			MaxParallelBuilders:  int(bsq.ResolveMaxParallelBuilders(0, workdir, bsq.ResolveYOLOEnv(env), env)),
			CriticStatus:         bsq.LookupEnv(env, policy.EnvCriticStatus),
			RequireCriticStatus:  bsq.ResolveBoolConfig(nil, workdir, policy.EnvRequireCriticStatus, false, env),
			CriticHeadSHA:        bsq.LookupEnv(env, policy.EnvCriticHeadSHA),
			PRHeadSHA:            bsq.LookupEnv(env, policy.EnvPRHeadSHA),
			PRLines:              parseEnvInt(bsq.LookupEnv(env, policy.EnvPRLines)),
			MaxPRLines:           int(bsq.ResolveInt64Config(0, workdir, policy.EnvMaxPRLines, policy.DefaultMaxPRLines, env)),
			AllowLargePR:         bsq.ResolveBoolConfig(nil, workdir, policy.EnvAllowLargePR, false, env),
			TargetRepo:           bsq.LookupEnv(env, "BSQ_TARGET_REPO"),
			TargetRepoPrivate:    bsq.ResolveBoolConfig(nil, workdir, "BSQ_TARGET_REPO_PRIVATE", false, env),
			PrivateRepos:         splitEnvTokens(bsq.LookupEnv(env, policy.EnvPrivateRepos)),
			PersonalHostnames:    collectPersonalHostnames(env),
		}
		session.ApplyAcornGrantDefaults(&req, activeAcorn)
		dec = policy.EvaluatePolicy(req)
	}
	if dec.Allowed {
		dec = policy.EvaluateSemVerGuard(toolName, args, workdir, bsq.LookupEnv(env, "BSQ_SEMVER_OVERRIDE_REASON"), deps.semverProber)
	}

	if !dec.Allowed && !maybeAwaitPreToolUseApprovalIPC(p, workdir, toolName, &dec, env, deps) {
		if adapter == string(bsq.BackendClaude) {
			_, _ = out.Write(policy.FormatClaudePreToolUseOutput(dec, ""))
		} else {
			_, _ = out.Write(policy.FormatAgyPreToolUseOutput(dec))
		}
		return
	}
	if adapter == string(bsq.BackendClaude) {
		if updated := maybeInjectWorktreeEnvCommand(toolName, p.ToolInput, res.Grant, workdir, env); updated != "" {
			_, _ = out.Write(formatClaudePreToolUseUpdatedInput(p.ToolInput, updated))
		}
		return
	}
	_, _ = out.Write(policy.FormatAgyPreToolUseOutput(dec))
}

// DefaultMaxHookOutputBytes is the default cap for bounded hook stdout payloads.
const DefaultMaxHookOutputBytes = 16 * 1024

// TruncateHookOutput caps oversized hook stdout payloads at maxBytes (defaulting to
// DefaultMaxHookOutputBytes when maxBytes <= 0) on a valid UTF-8 boundary.
func TruncateHookOutput(raw string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxHookOutputBytes
	}
	if len(raw) <= maxBytes {
		return raw
	}
	suffix := fmt.Sprintf("\n... [truncated %d bytes]", len(raw)-maxBytes)
	cut := maxBytes
	if cut > len(raw) {
		cut = len(raw)
	}
	for cut > 0 && !utf8.RuneStart(raw[cut]) {
		cut--
	}
	return raw[:cut] + suffix
}

func parseEnvInt(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func splitEnvTokens(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
}

func collectPersonalHostnames(env func(string) string) []string {
	var hosts []string
	seen := make(map[string]struct{})
	add := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" || strings.EqualFold(h, "localhost") {
			return
		}
		lower := strings.ToLower(h)
		if _, ok := seen[lower]; !ok {
			seen[lower] = struct{}{}
			hosts = append(hosts, h)
		}
	}
	if hn, err := os.Hostname(); err == nil {
		add(hn)
		if short, _, ok := strings.Cut(hn, "."); ok {
			add(short)
		}
	}
	add(bsq.LookupEnv(env, "BSQ_HOST"))
	for _, h := range splitEnvTokens(bsq.LookupEnv(env, policy.EnvPersonalHostnames)) {
		add(h)
	}
	return hosts
}

func maybeAwaitPreToolUseApprovalIPC(p hookPayload, workdir, toolName string, dec *policy.PolicyDecision, env func(string) string, deps hookDeps) bool {
	if dec == nil || dec.Allowed || (deps.approvalIPC == nil && !bsq.ResolveBoolConfig(nil, workdir, "BSQ_APPROVAL_IPC", false, env)) {
		return dec != nil && dec.Allowed
	}
	store := deps.approvalIPC
	if store == nil {
		var ledgerStore *ledger.Store
		if ledgerDir := bsq.ResolveLedgerDir(workdir); ledgerDir != "" {
			if ls, _, err := ledger.Open(ledger.Options{Dir: ledgerDir, Fsync: ledger.FsyncCritical}); err == nil {
				ledgerStore = ls
				defer func() { _ = ls.Close() }()
			}
		}
		var err error
		if store, err = policy.NewApprovalIPCStore(policy.ResolveApprovalsDir(workdir, env), ledgerStore); err != nil {
			return false
		}
		defer func() { _ = store.Close() }()
	}

	host := bsq.LookupEnv(env, "BSQ_HOST")
	if host == "" {
		host, _ = os.Hostname()
	}
	rec, _, err := store.OpenApproval(policy.ApprovalIPCRequest{
		Source:    "hook",
		Host:      host,
		Session:   bsq.FirstNonEmpty(bsq.LookupEnv(env, "BSQ_SESSION"), p.SessionID, p.ConversationID, p.ConversationIDSnake),
		Pane:      bsq.LookupEnv(env, "BSQ_BLOCK"),
		Kind:      "permission",
		RequestID: bsq.FirstNonEmpty(p.ToolUseID, fmt.Sprintf("%s:%s", toolName, dec.Reason)),
		Title:     fmt.Sprintf("PreToolUse %s", toolName),
		Summary:   dec.Reason,
	})
	if err != nil {
		return false
	}

	timeout := deps.approvalTimeout
	if timeout <= 0 {
		if parsed, parseErr := time.ParseDuration(strings.TrimSpace(bsq.LookupEnv(env, "BSQ_APPROVAL_TIMEOUT"))); parseErr == nil && parsed > 0 {
			timeout = parsed
		}
	}
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	res, err := store.WaitResolution(context.Background(), rec.ID, timeout)
	if err != nil || !res.Approved {
		if err != nil {
			dec.Reason = fmt.Sprintf("%s (approval wait: %v)", dec.Reason, err)
		} else if res.Note != "" {
			dec.Reason = fmt.Sprintf("%s (denied: %s)", dec.Reason, res.Note)
		}
		return false
	}
	*dec = policy.AllowDecision()
	return true
}

func maybeInjectWorktreeEnvCommand(toolName string, toolInput map[string]any, grant *policy.WorktreeGrant, workdir string, env func(string) string) string {
	if toolName != "Bash" || toolInput == nil {
		return ""
	}
	if bsq.LookupEnv(env, "BSQ_PORT_BASE") != "" {
		return ""
	}
	cmd, _ := toolInput["command"].(string)
	if strings.TrimSpace(cmd) == "" || strings.Contains(cmd, bsq.EnvBSQFile) {
		return ""
	}
	envPath := findWorktreeEnvFile(grant, workdir)
	if envPath == "" {
		return ""
	}
	return fmt.Sprintf(". %q && %s", envPath, cmd)
}

func formatClaudePreToolUseUpdatedInput(toolInput map[string]any, updatedCommand string) []byte {
	if len(toolInput) <= 1 {
		return policy.FormatClaudePreToolUseOutput(policy.AllowDecision(), updatedCommand)
	}
	cloned := make(map[string]any, len(toolInput))
	for k, v := range toolInput {
		cloned[k] = v
	}
	cloned["command"] = updatedCommand
	out := map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":      "PreToolUse",
			"permissionDecision": "allow",
			"updatedInput":       cloned,
		},
	}
	b, err := json.Marshal(out)
	if err != nil {
		return policy.FormatClaudePreToolUseOutput(policy.AllowDecision(), updatedCommand)
	}
	return append(b, '\n')
}

func findWorktreeEnvFile(grant *policy.WorktreeGrant, workdir string) string {
	if grant != nil && strings.TrimSpace(grant.WorktreeRoot) != "" {
		candidate := filepath.Join(grant.WorktreeRoot, bsq.EnvBSQFile)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	dir := strings.TrimSpace(workdir)
	if dir == "" {
		return ""
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	for {
		candidate := filepath.Join(dir, bsq.EnvBSQFile)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

func readWorktreeEnvFile(path string) map[string]string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	vars := make(map[string]string)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '\'' && v[len(v)-1] == '\'') || (v[0] == '"' && v[len(v)-1] == '"')) {
			v = strings.ReplaceAll(v[1:len(v)-1], `'\''`, `'`)
		}
		if k != "" && v != "" {
			vars[k] = v
		}
	}
	return vars
}

var bsqEnvKeys = []string{
	"BSQ_PORT_BASE", "BSQ_PORT_STRIDE", "BSQ_PORT_SLOT", "BSQ_WORKTREE_SLOT",
	"BSQ_PORT_HTTP", "BSQ_PORT_MCP", "BSQ_PORT_METRICS", "BSQ_SCRATCH_DIR",
	"BSQ_RUN_ID", "BSQ_WORKTREE_ROOT",
}

func collectBSQEnvVars(workdir string, env func(string) string) map[string]string {
	vars := make(map[string]string)
	if envPath := findWorktreeEnvFile(nil, workdir); envPath != "" {
		for k, v := range readWorktreeEnvFile(envPath) {
			vars[k] = v
		}
	}
	for _, k := range bsqEnvKeys {
		if v := strings.TrimSpace(env(k)); v != "" {
			vars[k] = v
		}
	}
	return vars
}

func writeClaudeEnvFile(envFilePath string, vars map[string]string) error {
	if strings.TrimSpace(envFilePath) == "" || len(vars) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(envFilePath), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(envFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, werr := io.WriteString(f, session.FormatClaudeEnvExports(vars))
	return cmp.Or(werr, f.Close())
}

func readAndConsumeResetBriefing(env func(string) string, workdir string) string {
	path := bsq.LookupEnv(env, "BSQ_RESET_BRIEFING")
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if maxBytes := bsq.ResolveInt64Config(0, workdir, bsq.EnvResetBriefingMaxBytes, bsq.DefaultResetBriefingMaxBytes, env); maxBytes > 0 && int64(len(data)) > maxBytes {
		data = data[:maxBytes]
	}
	_ = os.Rename(path, path+".injected")
	return strings.TrimSpace(string(data))
}

func formatPortAdvertisement(vars map[string]string) string {
	base, scratch := vars["BSQ_PORT_BASE"], vars["BSQ_SCRATCH_DIR"]
	if base == "" && scratch == "" {
		return ""
	}
	var parts []string
	if base != "" {
		if stride := vars["BSQ_PORT_STRIDE"]; stride != "" {
			parts = append(parts, fmt.Sprintf("BSQ_PORT_BASE=%s (stride %s)", base, stride))
		} else {
			parts = append(parts, fmt.Sprintf("BSQ_PORT_BASE=%s", base))
		}
	}
	if scratch != "" {
		parts = append(parts, fmt.Sprintf("BSQ_SCRATCH_DIR=%s", scratch))
	}
	return "Worktree runtime isolation: " + strings.Join(parts, ", ") + "."
}

func isIdlePromptPayload(event string, p hookPayload) bool {
	return strings.EqualFold(strings.TrimSpace(event), "idle_prompt") ||
		slices.ContainsFunc([]string{p.NotificationType, p.NotificationTypeCamel, p.Type}, func(s string) bool {
			return strings.EqualFold(strings.TrimSpace(s), "idle_prompt")
		})
}

func isOrchestratorLikeRole(role string) bool {
	return slices.Contains([]string{"orchestrator", policy.RoleCoS, "chief", policy.RolePM}, strings.ToLower(strings.TrimSpace(role)))
}

func detectSwarmWorkerRole(p hookPayload, workdir string, env func(string) string, now time.Time) (string, bool) {
	if agentRole := strings.ToLower(bsq.LookupEnv(env, "BSQ_AGENT_ROLE")); agentRole != "" {
		if isOrchestratorLikeRole(agentRole) {
			return "", false
		}
		return agentRole, true
	}

	key, _ := os.ReadFile(policy.ResolveGrantKeyPath("", workdir, env))
	if res := policy.ResolveEffectiveRole(p.Cwd, p.WorkspacePaths, env, key, now); res.Grant != nil {
		if gr := strings.ToLower(strings.TrimSpace(res.Grant.Role)); gr != "" && !isOrchestratorLikeRole(gr) {
			return gr, true
		}
	} else if grantPath, ok := policy.FindWorktreeGrant(workdir); ok {
		if g, ok := readHookJSON[policy.WorktreeGrant](grantPath); ok {
			if gr := strings.ToLower(strings.TrimSpace(g.Role)); gr != "" && !isOrchestratorLikeRole(gr) {
				return gr, true
			}
		}
	}

	if strings.TrimSpace(p.AgentID) != "" || strings.TrimSpace(p.WorktreePath) != "" {
		if at := strings.ToLower(strings.TrimSpace(p.AgentType)); at != "" && !isOrchestratorLikeRole(at) {
			return at, true
		}
		return policy.RoleBuilder, true
	}

	if trPath := bsq.FirstNonEmpty(p.TranscriptPath, p.TranscriptPathSnake); trPath != "" {
		slashed := filepath.ToSlash(trPath)
		if strings.Contains(slashed, "/subagents/") || strings.Contains(slashed, "/swarm-") {
			return policy.RoleBuilder, true
		}
		if f, err := os.Open(trPath); err == nil {
			buf := make([]byte, 8192)
			n, _ := f.Read(buf)
			_ = f.Close()
			if head := string(buf[:n]); strings.Contains(head, "<swarm_worker>") || strings.Contains(head, "You are a /swarm worker") {
				return policy.RoleBuilder, true
			}
		}
	}

	explicitCwd := strings.TrimSpace(p.Cwd)
	if explicitCwd == "" && len(p.WorkspacePaths) > 0 {
		explicitCwd = strings.TrimSpace(p.WorkspacePaths[0])
	}
	if slashed := filepath.ToSlash(explicitCwd); explicitCwd != "" &&
		(strings.Contains(slashed, "/.claude/worktrees/") || strings.Contains(slashed, "/swarm-")) {
		return policy.RoleBuilder, true
	}
	return "", false
}

func formatSessionStartMessage(staticParts, dynamicParts []string, includeDynamicSep bool) string {
	staticText := joinNonEmpty("\n\n", staticParts...)
	dynamicText := joinNonEmpty("\n\n", dynamicParts...)
	if dynamicText == "" {
		return staticText
	}
	if !includeDynamicSep {
		return joinNonEmpty("\n\n", staticText, dynamicText)
	}
	if staticText == "" {
		return "--- dynamic session state ---\n\n" + dynamicText
	}
	return staticText + "\n\n--- dynamic session state ---\n\n" + dynamicText
}

func runSessionStartHookWithDeps(p hookPayload, out io.Writer, env func(string) string, deps hookDeps) {
	workdir := resolveHookWorkdir(p, deps.workdir)
	envVars := collectBSQEnvVars(workdir, env)
	if claudeEnvFile := strings.TrimSpace(env("CLAUDE_ENV_FILE")); claudeEnvFile != "" && len(envVars) > 0 {
		_ = writeClaudeEnvFile(claudeEnvFile, envVars)
	}
	resetBriefing, portAd := readAndConsumeResetBriefing(env, workdir), formatPortAdvertisement(envVars)

	role := bsq.LookupEnv(env, "BSQ_ROLE")
	workerRole, isWorker := detectSwarmWorkerRole(p, workdir, env, deps.clock())
	effectiveRole := role
	if isWorker {
		effectiveRole = workerRole
	}

	var acornOverlay string
	if acornName := bsq.ResolveAcorn("", workdir, env); acornName != "" {
		if ac, acErr := session.LoadActiveAcorn(acornName, workdir, "", env); acErr != nil {
			acornOverlay = fmt.Sprintf("Warning: Acorn cartridge %q load failed: %v", acornName, acErr)
		} else {
			acornOverlay = session.FormatAcornPersonaOverlay(ac, effectiveRole)
		}
	}
	var decisionTable string
	if (!isWorker && (role == "pm" || role == "orchestrator")) || (effectiveRole == "cto" && (isWorker || bsq.LookupEnv(env, "BSQ_SESSION") != "")) {
		decisionTable = buildSessionStartDecisionTable(workdir, env)
	}
	lspHint := ""
	if bsq.LookupEnv(env, "BSQ_SESSION") != "" && effectiveRole != "" {
		lspHint = bsq.FormatLSPAvailabilityHint("")
	}
	if isWorker || (role != "orchestrator" && role != "pm") {
		var repomapPrefix string
		if effectiveRole != "" {
			repomapPrefix = buildSessionStartRepomapPrefix(workdir, env)
		}
		if repomapPrefix != "" {
			lspHint = ""
		}
		writeSessionStartInject(out, formatSessionStartMessage([]string{repomapPrefix, acornOverlay, decisionTable, lspHint}, []string{portAd, resetBriefing}, acornOverlay != "" || decisionTable != ""))
		return
	}
	sessionName := bsq.FirstNonEmpty(bsq.ResolveSessionEnv(env), "BorderSquirrel")
	if role == "pm" {
		project := bsq.FirstNonEmpty(bsq.LookupEnv(env, "BSQ_PROJECT"), "default")
		stewardship := "Event-driven auto-wake + mechanical safety-net sweep (`bsq fleet dash` / `bsq watch`) wake idle/waiting sessions on high-signal Fleet Board posts (`[done]`, `[escalate]`, `[approval]`, `[blocked]`, `[dispatch]`) with zero-clobber on active turns and no wake on routine `[status]` — do NOT start a 10–15m `schedule` polling loop. Use `bsq fleet send --direct` only for manual emergency overrides, and ask the human before dispatching the next Milestone/wave (distinct from GitHub issue tracking, which is always autonomous)."
		if bsq.ResolveYOLOEnv(env) {
			stewardship = "YOLO MODE ACTIVE (BSQ_YOLO=1): Event-driven auto-wake + mechanical safety-net sweep (`bsq fleet dash` / `bsq watch`) wake idle/waiting sessions on high-signal Fleet Board posts (`[done]`, `[escalate]`, `[approval]`, `[blocked]`, `[dispatch]`) — do NOT start a 10–15m `schedule` polling loop. Use `bsq fleet send --direct` only for manual emergency overrides, and auto-chain unblocked dependency waves within the approved roadmap (respecting any explicitly parked issues/milestones)."
		}
		msg := fmt.Sprintf(
			"BSQ_ROLE=pm is ACTIVE (session: %s, project: %s). "+
				"You are the Pure Project Manager (PM) — obey ~/.gemini/config/rules/bsq-pm.md strictly: "+
				"NEVER write or edit repository files, NEVER run builds or test suites, and NEVER spawn `cto`, builders, `qa-builder`, or any `/swarm` workers (`swarm add` is strictly forbidden). "+
				"Per-Repo Issue Sovereignty: every repository owns its own GitHub Issues and Milestones — ALWAYS create, update, label (`gh label`), milestone (`gh api` on `repos/<owner>/<repo>/milestones`), comment on, and close issues inside the repository they belong to (`gh issue ... -R <owner>/<repo>`, labels `roadmap`, `P0`/`P1`/`P2`, `mod:<repo>`, `ready`/`dispatched`/`blocked`) without asking the human. "+
				"HARD PRIVACY GUARDRAIL: NEVER store private-repo roadmap items, private architecture details, or personal hostnames/paths in a public repository's issues or milestones. "+
				"Coordinate horizontally across project sessions via `bsq fleet status`, `bsq fleet dash`, `bsq fleet send <session> <message>`, `bsq fleet read --unread --mark-read`, and `bsq fleet retro --project $BSQ_PROJECT`. %s",
			sessionName, project, stewardship,
		)
		_, unread := readUnreadFleetHookMessagesWithDeps(env, deps)
		writeSessionStartInject(out, formatSessionStartMessage([]string{msg, acornOverlay, decisionTable}, []string{pmMixedVisibilityHookWarning(project, env, deps), unread, portAd, resetBriefing}, true))
		return
	}
	ctoModel := bsq.FirstNonEmpty(bsq.LookupEnv(env, "BSQ_CTO_MODEL"), "gemini-4-neon-high")
	workerModel := bsq.FirstNonEmpty(bsq.LookupEnv(env, "BSQ_WORKER_MODEL"), "gemini-4-hydrogen-medium")
	mergePolicy := bsq.FirstNonEmpty(strings.ToLower(bsq.LookupEnv(env, "BSQ_MERGE_POLICY")), string(bsq.MergePolicyAuto))
	yolo := bsq.ResolveYOLOEnv(env)
	var policyGuidance string
	if yolo {
		mergePolicy = "yolo"
		policyGuidance = "YOLO MODE ACTIVE (BSQ_YOLO=1): Keep the CoS → CTO → Builders hierarchy (never edit repo files or run builds/tests as CoS) and keep isolated workspace: \"share\" worktrees, feature branches, and `gh pr create` PRs. " +
			"Relax ceremony: zero escalations, no Escalation Cards, pragmatic PR sizing; instruct `cto` to run a quick local build/test sanity check when a test suite exists, post `Approved by CTO`, and merge verified PRs immediately. " +
			"Non-negotiable safety floor: NEVER run `git push --force`, `git reset --hard`, destructive branch/history rewrites, or commit secrets, credentials, or keys. Pass this YOLO directive verbatim in the `cto` brief."
	} else {
		switch bsq.MergePolicy(mergePolicy) {
		case bsq.MergePolicyCIGreen:
			policyGuidance = "CTO must wait for GitHub CI checks (`gh pr checks`) to pass in addition to local checks before `gh pr merge`."
		case bsq.MergePolicyHumanApproval:
			policyGuidance = "CTO must never run `gh pr merge` autonomously; after verifying each PR, CTO must escalate to `@coordinator` (CoS / human) for explicit human approval."
		default:
			mergePolicy = string(bsq.MergePolicyAuto)
			policyGuidance = "CTO may merge verified, in-scope PRs directly once checks pass (escalating breaking/security/infra/ambiguous changes)."
		}
	}

	project := bsq.LookupEnv(env, "BSQ_PROJECT")
	projectHeader, projectDirective := "", ""
	if project != "" {
		projectHeader = fmt.Sprintf(", project: %s", project)
		pmTarget := bsq.PMSessionName(project)
		projectDirective = fmt.Sprintf(
			" Project PM reporting is ACTIVE: report `[done]`, `[blocked]`/`[escalate]`, and periodic `[status]` updates back to `%s` via `bsq fleet send --project %s %s \"<message>\"` (posts to the shared Fleet Board without clobbering prompts; never finish PM-dispatched tasks silently).",
			pmTarget, project, pmTarget)
	}
	msg := fmt.Sprintf(
		"BSQ_ROLE=orchestrator is ACTIVE (session: %s%s, CTO model: %s, Builder model: %s). "+
			"Merge policy: %s — %s If you are a /swarm worker (cto or builder), ignore this message. "+
			"Otherwise, you ARE the interactive BorderSquirrel Chief of Staff (CoS): obey ~/.gemini/config/rules/bsq-cos.md strictly — "+
			"NEVER edit repository files or run builds/tests yourself; delegate ALL engineering work to a persistent `cto` /swarm worker via `swarm` (action: \"add\", name: \"cto\", model: %q). Max parallel builders (%s): %d.%s",
		sessionName, projectHeader, ctoModel, workerModel, mergePolicy, policyGuidance, ctoModel, bsq.EnvMaxParallelBuilders, bsq.ResolveMaxParallelBuilders(0, workdir, yolo, env), projectDirective,
	)
	msgs, unread := readUnreadFleetHookMessagesWithDeps(env, deps)
	ctoNotice, cosNotice := checkContextNoticesWithDeps(p, env, deps, latestIncomingDispatchSeq(msgs, bsq.ResolveSessionEnv(env)))
	writeSessionStartInject(out, formatSessionStartMessage(
		[]string{buildSessionStartRepomapPrefix(workdir, env), msg, acornOverlay, decisionTable},
		[]string{portAd, unread, ctoNotice, cosNotice, resetBriefing},
		true,
	))
}

func buildSessionStartDecisionTable(workdir string, env func(string) string) string {
	opts := acorn.LoadOptions{
		OrgPackDir: bsq.ResolveOrgPackDir("", workdir, env),
		Getenv:     env,
	}
	summaries, err := acorn.List(opts)
	if err != nil {
		return ""
	}
	filtered := make([]acorn.Summary, 0, len(summaries))
	for _, s := range summaries {
		if s.Tier == acorn.TierCore || s.Tier == acorn.TierBusiness || s.Tier == acorn.TierCustom || s.Source == acorn.SourceOrg || s.Source == acorn.SourceUser {
			filtered = append(filtered, s)
		}
	}
	return acorn.RenderSummaryDecisionTable(filtered)
}

func runEnvSyncHookWithDeps(p hookPayload, out io.Writer, env func(string) string, deps hookDeps) {
	if claudeEnvFile := strings.TrimSpace(env("CLAUDE_ENV_FILE")); claudeEnvFile != "" {
		_ = writeClaudeEnvFile(claudeEnvFile, collectBSQEnvVars(resolveHookWorkdir(p, deps.workdir), env))
	}
	_, _ = fmt.Fprintln(out, "{}")
}

func runSubagentStartHookWithDeps(p hookPayload, out io.Writer, env func(string) string, deps hookDeps) {
	// Per Amendment 1.1: SubagentStart must NEVER write $CLAUDE_ENV_FILE.
	workdir := resolveHookWorkdir(p, deps.workdir)
	var parts []string
	if ad := formatPortAdvertisement(collectBSQEnvVars(workdir, env)); ad != "" {
		parts = append(parts, ad)
	}
	key, _ := os.ReadFile(policy.ResolveGrantKeyPath("", workdir, env))
	if res := policy.ResolveEffectiveRole(p.Cwd, p.WorkspacePaths, env, key, deps.clock()); res.Grant != nil {
		grantCtx := fmt.Sprintf("Active worktree grant: role=%s task=%s root=%s", res.Grant.Role, res.Grant.TaskID, res.Grant.WorktreeRoot)
		if len(res.Grant.AllowedGlobs) > 0 {
			grantCtx += fmt.Sprintf(" allowed_globs=[%s]", strings.Join(res.Grant.AllowedGlobs, ", "))
		}
		parts = append(parts, grantCtx)
	}
	subagentRole := bsq.LookupEnv(env, "BSQ_ROLE")
	if len(parts) > 0 || subagentRole != "" || bsq.LookupEnv(env, "BSQ_SESSION") != "" {
		if subagentRole != "pm" {
			if repomapPrefix := buildSessionStartRepomapPrefix(workdir, env); repomapPrefix != "" {
				parts = append([]string{repomapPrefix}, parts...)
			}
		}
		if lspHint := bsq.FormatLSPAvailabilityHint(""); lspHint != "" {
			parts = append(parts, lspHint)
		}
	}
	if len(parts) == 0 {
		return
	}
	writeHookJSON(out, map[string]any{
		"hookSpecificOutput": map[string]any{"hookEventName": "SubagentStart", "additionalContext": strings.Join(parts, "\n")},
	})
}

func appendHookLedgerEventBestEffort(workdir string, evType ledger.EventType, session, taskID string, payload any) {
	if strings.TrimSpace(workdir) == "" {
		return
	}
	ledgerDir := bsq.ResolveLedgerDir(workdir)
	if info, err := os.Stat(ledgerDir); err != nil || !info.IsDir() {
		if session == "" || os.MkdirAll(ledgerDir, 0o755) != nil {
			return
		}
	}
	store, _, err := ledger.Open(ledger.Options{Dir: ledgerDir})
	if err != nil {
		return
	}
	defer func() { _ = store.Close() }()
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		rawPayload = []byte("{}")
	}
	_, _ = store.Append(ledger.Envelope{Type: evType, Session: session, TaskID: taskID, Payload: rawPayload})
}

func runWorktreeCreateHookWithDeps(p hookPayload, out io.Writer, env func(string) string, deps hookDeps) {
	// Per Amendment 1.1: WorktreeCreate must NEVER write $CLAUDE_ENV_FILE and must print ONLY the raw absolute worktree path.
	workdir := resolveHookWorkdir(p, deps.workdir)
	if workdir == "" {
		return
	}
	wtName := bsq.FirstNonEmpty(p.Name, p.ToolUseID, fmt.Sprintf("wt-%d", time.Now().Unix()))
	wtPath := bsq.FirstNonEmpty(p.WorktreePath, filepath.Join(workdir, ".claude", "worktrees", wtName))
	if _, err := os.Stat(wtPath); os.IsNotExist(err) {
		_ = os.MkdirAll(filepath.Dir(wtPath), 0o755)
		branch := "worktree/" + wtName
		if _, err := exec.Command("git", "-C", workdir, "worktree", "add", wtPath, "-b", branch).CombinedOutput(); err != nil {
			if _, err2 := exec.Command("git", "-C", workdir, "worktree", "add", wtPath, branch).CombinedOutput(); err2 != nil {
				return
			}
		}
	}

	canonicalWt := wtPath
	if resolved, err := filepath.EvalSymlinks(wtPath); err == nil {
		canonicalWt = resolved
	} else if abs, err := filepath.Abs(wtPath); err == nil {
		canonicalWt = abs
	}

	sessName := bsq.ResolveSessionEnv(env)
	leaseOpts := session.PortLeaseOptions{Session: sessName, WorktreePath: canonicalWt, PID: os.Getpid(), Getenv: env}
	envMap := map[string]string{"BSQ_WORKTREE_ROOT": canonicalWt}
	if runID := bsq.LookupEnv(env, "BSQ_RUN_ID"); runID != "" {
		envMap["BSQ_RUN_ID"] = runID
	}
	if lease, err := session.AcquirePortLease(leaseOpts); err == nil {
		for k, v := range session.PortLeaseEnvMap(lease, leaseOpts.ResolvedScratchRoot()) {
			envMap[k] = v
		}
	}
	_, _ = session.WriteWorktreeEnvFile(canonicalWt, envMap)

	if key, err := os.ReadFile(policy.ResolveGrantKeyPath("", workdir, env)); err == nil && len(key) > 0 {
		now := deps.clock().UTC()
		_, _ = policy.WriteWorktreeGrant(canonicalWt, policy.WorktreeGrant{
			Version: policy.WorktreeGrantVersion, RunID: bsq.FirstNonEmpty(envMap["BSQ_RUN_ID"], wtName),
			Session: bsq.FirstNonEmpty(sessName, "bsq"), Role: policy.RoleBuilder, TaskID: wtName,
			AgentID: bsq.FirstNonEmpty(p.AgentID, wtName), WorktreeRoot: canonicalWt, AllowedGlobs: []string{"**"},
			IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
		}, key)
	}
	appendHookLedgerEventBestEffort(workdir, ledger.EventWorktreeCreated, sessName, wtName, map[string]string{
		"worktree_path": canonicalWt, "name": wtName,
	})
	_, _ = fmt.Fprintln(out, canonicalWt)
}

func runWorktreeRemoveHookWithDeps(p hookPayload, out io.Writer, env func(string) string, deps hookDeps) {
	wtPath := bsq.FirstNonEmpty(p.WorktreePath, p.Cwd)
	if wtPath == "" && strings.TrimSpace(p.Name) != "" {
		if wd := resolveHookWorkdir(p, deps.workdir); wd != "" {
			wtPath = filepath.Join(wd, ".claude", "worktrees", strings.TrimSpace(p.Name))
		}
	}
	if wtPath != "" {
		if resolved, err := filepath.EvalSymlinks(wtPath); err == nil {
			wtPath = resolved
		}
		wtPath = filepath.Clean(wtPath)
		opts := session.PortLeaseOptions{Getenv: env}
		if leases, err := session.ListPortLeases(opts); err == nil {
			for _, l := range leases {
				lp := l.WorktreePath
				if resolved, err := filepath.EvalSymlinks(lp); err == nil {
					lp = resolved
				}
				if filepath.Clean(lp) == wtPath {
					_, _ = session.ReapAndReleaseLease(opts, l, nil)
					break
				}
			}
		}
	}
	_, _ = fmt.Fprintln(out, "{}")
}

func runStopFailureHookWithDeps(p hookPayload, out io.Writer, ttyPath string, env func(string) string, deps hookDeps) {
	emitOSC7501Status(ttyPath, "error", env)
	mirrorBlinktOrchestratorState("error", env)
	workdir, session := resolveHookWorkdir(p, deps.workdir), bsq.ResolveSessionEnv(env)
	if workdir != "" {
		info, err := os.Stat(filepath.Join(workdir, ".bsq"))
		if session != "" || (err == nil && info.IsDir()) {
			appendHookLedgerEventBestEffort(workdir, ledger.EventEscalationOpened, session, "", map[string]string{
				"source": "stop-failure", "error": strings.TrimSpace(p.Error), "termination_reason": strings.TrimSpace(p.TerminationReason),
			})
		}
	}
	_, _ = fmt.Fprintln(out, "{}")
}

func runTeammateIdleHookWithDeps(p hookPayload, out io.Writer, ttyPath string, env func(string) string, deps hookDeps) {
	emitOSC7501Status(ttyPath, "idle", env)
	if hooksDir := deps.resolveHooksDir(env); hooksDir != "" {
		name := strings.ReplaceAll(bsq.FirstNonEmpty(p.Name, p.AgentID, "teammate"), string(filepath.Separator), "_")
		_ = bsq.WriteJSONAtomic(filepath.Join(hooksDir, "teammate-"+name+".json"), map[string]any{
			"name": name, "state": "idle", "idle_at": deps.clock().UTC().Format(time.RFC3339),
		}, 0o644)
	}
	_, _ = fmt.Fprintln(out, "{}")
}

// RunPrepareCommitMsgHook injects deterministic BorderSquirrel trailers into commitMsgFile
// from the active signed WorktreeGrant, skipping merge and squash commits.
func RunPrepareCommitMsgHook(commitMsgFile, commitSource, sha, cwd string, env func(string) string) error {
	if env == nil {
		env = os.Getenv
	}
	if strings.TrimSpace(commitMsgFile) == "" {
		return errors.New("empty commit message file path")
	}
	if commitSource == "merge" || commitSource == "squash" {
		return nil
	}
	workdir := strings.TrimSpace(cwd)
	if workdir == "" {
		if abs, err := filepath.Abs(commitMsgFile); err == nil {
			workdir = filepath.Dir(abs)
			if filepath.Base(workdir) == ".git" {
				workdir = filepath.Dir(workdir)
			} else if idx := strings.Index(workdir, string(filepath.Separator)+".git"+string(filepath.Separator)); idx > 0 {
				workdir = workdir[:idx]
			}
		}
		if workdir == "" {
			workdir, _ = os.Getwd()
		}
	}

	key, err := os.ReadFile(policy.ResolveGrantKeyPath("", workdir, env))
	if err != nil || len(key) == 0 {
		return nil
	}
	res := policy.ResolveEffectiveRole(workdir, nil, env, key, time.Now())
	if res.Grant == nil {
		return nil
	}

	existingMsg, _ := os.ReadFile(commitMsgFile)
	existingStr := string(existingMsg)
	var trailerArgs []string
	for _, tr := range []struct{ key, val string }{
		{"BSQ-Run", bsq.SanitiseTrailerValue(res.Grant.RunID)},
		{"BSQ-Role", bsq.SanitiseTrailerValue(res.Grant.Role)},
		{"BSQ-Task", bsq.SanitiseTrailerValue(res.Grant.TaskID)},
		{"BSQ-Critic", bsq.SanitiseTrailerValue(res.Grant.CriticID)},
	} {
		suffix := strings.TrimPrefix(tr.key, "BSQ-")
		if tr.val != "" && !strings.Contains(existingStr, "BSQ-"+suffix+":") && !strings.Contains(existingStr, "FlightDeck-"+suffix+":") {
			trailerArgs = append(trailerArgs, "--trailer", tr.key+": "+tr.val)
		}
	}
	if len(trailerArgs) == 0 {
		return nil
	}
	gitArgs := append(append([]string{"-C", workdir, "interpret-trailers", "--in-place"}, trailerArgs...), commitMsgFile)
	if out, err := exec.Command("git", gitArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("git interpret-trailers: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// InstallPrepareCommitMsgHook installs FlightDeck's prepare-commit-msg wrapper
// in repoRoot without clobbering existing core.hooksPath or .git/hooks hooks.
func InstallPrepareCommitMsgHook(repoRoot, selfBin string) error {
	if strings.TrimSpace(repoRoot) == "" {
		return errors.New("empty repoRoot")
	}
	hooksDir := filepath.Join(repoRoot, ".githooks")
	if out, err := exec.Command("git", "-C", repoRoot, "config", "--get", "core.hooksPath").Output(); err == nil {
		if configured := strings.TrimSpace(string(out)); configured != "" {
			if filepath.IsAbs(configured) {
				hooksDir = configured
			} else {
				hooksDir = filepath.Join(repoRoot, configured)
			}
		}
	}
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return err
	}
	target := filepath.Join(hooksDir, "prepare-commit-msg")
	if existing, err := os.ReadFile(target); err == nil && !strings.Contains(string(existing), "hook prepare-commit-msg") {
		if err := os.Rename(target, filepath.Join(hooksDir, "prepare-commit-msg.local")); err != nil {
			return fmt.Errorf("preserve existing prepare-commit-msg hook: %w", err)
		}
	}
	binCmd := cmp.Or(strings.TrimSpace(selfBin), "bsq")
	script := fmt.Sprintf(`#!/bin/sh
# BorderSquirrel prepare-commit-msg hook: injects signed policy.WorktreeGrant trailers
# and chains to any pre-existing prepare-commit-msg hook without clobbering.

case "$2" in
  merge|squash)
    exit 0
    ;;
esac

BSQ_BIN="${BSQ_BIN:-%s}"
if command -v "$BSQ_BIN" >/dev/null 2>&1; then
  "$BSQ_BIN" hook prepare-commit-msg "$1" "$2" "$3" || exit $?
fi

if [ -n "$BSQ_CHAINED_PREPARE_COMMIT_MSG" ] && [ -x "$BSQ_CHAINED_PREPARE_COMMIT_MSG" ]; then
  exec "$BSQ_CHAINED_PREPARE_COMMIT_MSG" "$1" "$2" "$3"
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -x "$SCRIPT_DIR/prepare-commit-msg.local" ]; then
  exec "$SCRIPT_DIR/prepare-commit-msg.local" "$1" "$2" "$3"
fi

LOCAL_HOOK="$(git rev-parse --git-path hooks/prepare-commit-msg.local 2>/dev/null || true)"
if [ -n "$LOCAL_HOOK" ] && [ -x "$LOCAL_HOOK" ]; then
  exec "$LOCAL_HOOK" "$1" "$2" "$3"
fi

exit 0
`, binCmd)
	return os.WriteFile(target, []byte(script), 0o755)
}

func pmMixedVisibilityHookWarning(project string, env func(string) string, deps hookDeps) string {
	project = strings.TrimSpace(project)
	if project == "" || strings.EqualFold(project, "default") {
		return ""
	}
	workdir := strings.TrimSpace(deps.workdir)
	if workdir == "" {
		workdir = "."
	}
	configured := bsq.ReadConfiguredRepos(workdir, env)
	detect := deps.detectProjectRepos
	if detect == nil {
		detect = fleet.DetectProjectRepos
	}
	repos := detect(project, configured, fleet.FleetOptions{})
	if len(repos) < 2 {
		return ""
	}
	fetcher := deps.repoVisibilityFetcher
	if fetcher == nil {
		fetcher = session.DefaultRepoVisibilityFetcher(workdir)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	report := session.CheckMixedRepoVisibility(ctx, repos, fetcher)
	return session.FormatMixedVisibilityWarning(project, report)
}
