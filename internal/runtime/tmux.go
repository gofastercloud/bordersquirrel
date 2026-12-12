package runtime

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// TmuxDriver implements Driver using the ubiquitous ISC-licensed `tmux` CLI.
type TmuxDriver struct {
	bin    string
	socket string
	runner CommandRunner
	events *eventBroker
}

func newTmuxDriver(cfg driverConfig) *TmuxDriver {
	bin := strings.TrimSpace(cfg.tmuxBin)
	if bin == "" {
		bin = "tmux"
	}
	runner := cfg.runner
	if runner == nil {
		runner = DefaultCommandRunner
	}
	return &TmuxDriver{
		bin:    bin,
		socket: strings.TrimSpace(cfg.tmuxSocket),
		runner: runner,
		events: newEventBroker(),
	}
}

func (d *TmuxDriver) Name() RuntimeKind { return KindTmux }

func (d *TmuxDriver) Capabilities() Capabilities {
	return Capabilities{
		Runtime:           KindTmux,
		MultiTab:          true,
		FloatingLayers:    false,
		LuaCommandPalette: false,
		PopupFallback:     true,
		WebPWAFallback:    true,
		NativePTY:         true,
		EventStreaming:    true,
	}
}

func (d *TmuxDriver) SubscribeEvents(ctx context.Context) (EventStream, error) {
	return d.events.subscribe(ctx), nil
}

func (d *TmuxDriver) tmux(ctx context.Context, args ...string) ([]byte, error) {
	full := make([]string, 0, len(args)+2)
	if d.socket != "" {
		full = append(full, "-L", d.socket)
	}
	full = append(full, args...)
	return d.runner(ctx, d.bin, full, nil)
}

func (d *TmuxDriver) CreateSession(ctx context.Context, spec SessionSpec) (SessionInfo, error) {
	label := strings.TrimSpace(spec.Label)
	if label == "" {
		return SessionInfo{}, errors.New("session label is required")
	}
	if len(spec.InitialWindows) == 0 {
		return SessionInfo{}, errors.New("at least one initial window is required")
	}

	first := spec.InitialWindows[0]
	winName := strings.TrimSpace(first.Label)
	if winName == "" {
		winName = "main"
	}
	args := []string{
		"new-session", "-d",
		"-s", label,
		"-n", winName,
		"-P", "-F", "#{session_id}\t#{window_id}\t#{pane_id}",
	}
	if cwd := firstLeafCwd(first.Layout, first.Panes); cwd != "" {
		args = append(args, "-c", cwd)
	}
	out, err := d.tmux(ctx, args...)
	if err != nil {
		return SessionInfo{}, err
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "\t")
	sessionID := label
	windowID := ""
	rootPaneID := ""
	if len(parts) >= 3 {
		sessionID = strings.TrimSpace(parts[0])
		windowID = strings.TrimSpace(parts[1])
		rootPaneID = strings.TrimSpace(parts[2])
	}

	panes, err := d.applyLayout(ctx, rootPaneID, windowID, first.Layout, first.Panes)
	if err != nil {
		return SessionInfo{}, err
	}
	d.focusPreferredPane(ctx, panes, "orchestrator")

	windows := []WindowInfo{{
		ID:    windowID,
		Label: winName,
		Panes: panes,
	}}
	for _, extra := range spec.InitialWindows[1:] {
		wi, err := d.OpenWindow(ctx, label, extra)
		if err != nil {
			return SessionInfo{}, err
		}
		windows = append(windows, wi)
	}

	info := SessionInfo{
		ID:             sessionID,
		Label:          label,
		Runtime:        KindTmux,
		ActiveWindowID: windowID,
		Windows:        windows,
	}
	d.events.publish(Event{
		Kind:    EventSessionCreated,
		Session: label,
		Detail:  sessionID,
	})
	return info, nil
}

func (d *TmuxDriver) OpenWindow(ctx context.Context, session string, spec WindowSpec) (WindowInfo, error) {
	session = strings.TrimSpace(session)
	if session == "" {
		return WindowInfo{}, errors.New("session is required")
	}
	winName := strings.TrimSpace(spec.Label)
	if winName == "" {
		winName = "tab"
	}
	args := []string{"new-window"}
	if !spec.Focus {
		args = append(args, "-d")
	}
	args = append(args, "-t", session, "-n", winName, "-P", "-F", "#{window_id}\t#{pane_id}")
	if cwd := firstLeafCwd(spec.Layout, spec.Panes); cwd != "" {
		args = append(args, "-c", cwd)
	}
	out, err := d.tmux(ctx, args...)
	if err != nil {
		return WindowInfo{}, err
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "\t")
	windowID := ""
	rootPaneID := ""
	if len(parts) >= 2 {
		windowID = strings.TrimSpace(parts[0])
		rootPaneID = strings.TrimSpace(parts[1])
	}
	panes, err := d.applyLayout(ctx, rootPaneID, windowID, spec.Layout, spec.Panes)
	if err != nil {
		return WindowInfo{}, err
	}
	d.focusPreferredPane(ctx, panes, "orchestrator")

	d.events.publish(Event{
		Kind:    EventWindowOpened,
		Session: session,
		Window:  windowID,
		Detail:  winName,
	})
	return WindowInfo{
		ID:    windowID,
		Label: winName,
		Panes: panes,
	}, nil
}

func (d *TmuxDriver) applyLayout(ctx context.Context, paneID, windowID string, node LayoutNode, specs map[string]PaneSpec) ([]PaneInfo, error) {
	if pane := strings.TrimSpace(node.Pane); pane != "" {
		spec, ok := specs[pane]
		if !ok {
			spec = PaneSpec{Label: pane}
		}
		if strings.TrimSpace(spec.Label) == "" {
			spec.Label = pane
		}
		if err := d.configurePane(ctx, paneID, spec); err != nil {
			return nil, err
		}
		return []PaneInfo{{
			ID:       paneID,
			Label:    spec.Label,
			WindowID: windowID,
		}}, nil
	}
	if node.Before == nil || node.After == nil {
		return nil, errors.New("split layout node requires before and after children")
	}

	splitFlag := "-h"
	switch strings.ToLower(strings.TrimSpace(node.Direction)) {
	case "h", "horizontal":
		splitFlag = "-h"
	case "v", "vertical":
		splitFlag = "-v"
	default:
		return nil, fmt.Errorf("invalid split direction %q", node.Direction)
	}

	pct := node.Percent
	if pct <= 0 || pct >= 100 {
		pct = 50
	}
	afterPct := int(math.Round(100 - pct))
	if afterPct < 10 {
		afterPct = 10
	} else if afterPct > 90 {
		afterPct = 90
	}

	splitArgs := []string{
		"split-window", splitFlag,
		"-t", paneID,
		"-p", strconv.Itoa(afterPct),
		"-P", "-F", "#{pane_id}",
	}
	if cwd := firstLeafCwd(*node.After, specs); cwd != "" {
		splitArgs = append(splitArgs, "-c", cwd)
	}
	out, err := d.tmux(ctx, splitArgs...)
	if err != nil {
		return nil, err
	}
	afterPaneID := strings.TrimSpace(string(out))

	beforePanes, err := d.applyLayout(ctx, paneID, windowID, *node.Before, specs)
	if err != nil {
		return nil, err
	}
	afterPanes, err := d.applyLayout(ctx, afterPaneID, windowID, *node.After, specs)
	if err != nil {
		return nil, err
	}
	return append(beforePanes, afterPanes...), nil
}

func (d *TmuxDriver) configurePane(ctx context.Context, paneID string, spec PaneSpec) error {
	if paneID == "" {
		return nil
	}
	if spec.Label != "" {
		if _, err := d.tmux(ctx, "select-pane", "-t", paneID, "-T", spec.Label); err != nil {
			return err
		}
		_, _ = d.tmux(ctx, "set-option", "-p", "-t", paneID, "@bsq_pane", spec.Label)
	}
	if len(spec.Command) > 0 {
		args := []string{"respawn-pane", "-k", "-t", paneID}
		if cwd := strings.TrimSpace(spec.Cwd); cwd != "" {
			args = append(args, "-c", cwd)
		}
		args = append(args, formatTmuxShellCommand(spec.Env, spec.Command))
		if _, err := d.tmux(ctx, args...); err != nil {
			return err
		}
	}
	return nil
}

func (d *TmuxDriver) focusPreferredPane(ctx context.Context, panes []PaneInfo, preferred string) {
	for _, p := range panes {
		if strings.EqualFold(p.Label, preferred) && p.ID != "" {
			_, _ = d.tmux(ctx, "select-pane", "-t", p.ID)
			return
		}
	}
}

func firstLeafCwd(node LayoutNode, specs map[string]PaneSpec) string {
	if pane := strings.TrimSpace(node.Pane); pane != "" {
		if spec, ok := specs[pane]; ok {
			return strings.TrimSpace(spec.Cwd)
		}
		return ""
	}
	if node.Before != nil {
		if cwd := firstLeafCwd(*node.Before, specs); cwd != "" {
			return cwd
		}
	}
	if node.After != nil {
		return firstLeafCwd(*node.After, specs)
	}
	return ""
}

func formatTmuxShellCommand(env map[string]string, cmd []string) string {
	var parts []string
	if len(env) > 0 {
		parts = append(parts, "env")
		keys := make([]string, 0, len(env))
		for k := range env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			parts = append(parts, shellQuote(k+"="+env[k]))
		}
	}
	for _, arg := range cmd {
		parts = append(parts, shellQuote(arg))
	}
	return strings.Join(parts, " ")
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func (d *TmuxDriver) CloseWindow(ctx context.Context, session, windowID string) error {
	session = strings.TrimSpace(session)
	windowID = strings.TrimSpace(windowID)
	if session == "" || windowID == "" {
		return errors.New("session and windowID are required")
	}
	if _, err := d.tmux(ctx, "kill-window", "-t", session+":"+windowID); err != nil {
		return err
	}
	d.events.publish(Event{
		Kind:    EventWindowClosed,
		Session: session,
		Window:  windowID,
	})
	return nil
}

func (d *TmuxDriver) FocusWindow(ctx context.Context, session, windowID string) error {
	session = strings.TrimSpace(session)
	windowID = strings.TrimSpace(windowID)
	if session == "" || windowID == "" {
		return errors.New("session and windowID are required")
	}
	_, err := d.tmux(ctx, "select-window", "-t", session+":"+windowID)
	return err
}

func (d *TmuxDriver) ListSessions(ctx context.Context) ([]SessionInfo, error) {
	out, err := d.tmux(ctx, "list-sessions", "-F", "#{session_id}\t#{session_name}")
	if err != nil {
		if isTmuxNoServerErr(err) {
			return nil, nil
		}
		return nil, err
	}
	var sessions []SessionInfo
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		id := strings.TrimSpace(parts[0])
		label := id
		if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
			label = strings.TrimSpace(parts[1])
		}
		sessions = append(sessions, SessionInfo{
			ID:      id,
			Label:   label,
			Runtime: KindTmux,
		})
	}
	return sessions, nil
}

func isTmuxNoServerErr(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "no server running") ||
		strings.Contains(lower, "error connecting to") ||
		strings.Contains(lower, "no sessions")
}

func (d *TmuxDriver) InspectSession(ctx context.Context, session string) (SessionInfo, error) {
	session = strings.TrimSpace(session)
	if session == "" {
		return SessionInfo{}, errors.New("session is required")
	}
	winOut, err := d.tmux(ctx, "list-windows", "-t", session, "-F", "#{window_id}\t#{window_name}\t#{window_active}")
	if err != nil {
		return SessionInfo{}, err
	}
	panes, err := d.ListPanes(ctx, session, "")
	if err != nil {
		return SessionInfo{}, err
	}
	panesByWin := make(map[string][]PaneInfo)
	for _, p := range panes {
		panesByWin[p.WindowID] = append(panesByWin[p.WindowID], p)
	}

	info := SessionInfo{
		ID:      session,
		Label:   session,
		Runtime: KindTmux,
	}
	for _, line := range strings.Split(strings.TrimSpace(string(winOut)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		winID := strings.TrimSpace(parts[0])
		winLabel := strings.TrimSpace(parts[1])
		active := len(parts) >= 3 && strings.TrimSpace(parts[2]) == "1"
		if active {
			info.ActiveWindowID = winID
		}
		winPanes := panesByWin[winID]
		focusedPane := ""
		for _, p := range winPanes {
			if p.Active {
				focusedPane = p.ID
				break
			}
		}
		info.Windows = append(info.Windows, WindowInfo{
			ID:            winID,
			Label:         winLabel,
			FocusedPaneID: focusedPane,
			Panes:         winPanes,
		})
	}
	return info, nil
}

func (d *TmuxDriver) KillSession(ctx context.Context, session string) error {
	session = strings.TrimSpace(session)
	if session == "" {
		return errors.New("session is required")
	}
	if _, err := d.tmux(ctx, "kill-session", "-t", session); err != nil {
		return err
	}
	d.events.publish(Event{
		Kind:    EventSessionKilled,
		Session: session,
	})
	return nil
}

func (d *TmuxDriver) ListPanes(ctx context.Context, session, window string) ([]PaneInfo, error) {
	session = strings.TrimSpace(session)
	if session == "" {
		return nil, errors.New("session is required")
	}
	args := []string{"list-panes"}
	if w := strings.TrimSpace(window); w != "" {
		args = append(args, "-t", session+":"+w)
	} else {
		args = append(args, "-s", "-t", session)
	}
	args = append(args, "-F", "#{window_id}\t#{pane_id}\t#{@bsq_pane}\t#{pane_title}\t#{pane_pid}\t#{pane_active}")
	out, err := d.tmux(ctx, args...)
	if err != nil {
		return nil, err
	}
	var panes []PaneInfo
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 6 {
			continue
		}
		label := strings.TrimSpace(parts[2])
		if label == "" {
			label = strings.TrimSpace(parts[3])
		}
		pid, _ := strconv.Atoi(strings.TrimSpace(parts[4]))
		panes = append(panes, PaneInfo{
			WindowID: strings.TrimSpace(parts[0]),
			ID:       strings.TrimSpace(parts[1]),
			Label:    label,
			PID:      pid,
			Active:   strings.TrimSpace(parts[5]) == "1",
		})
	}
	return panes, nil
}

func (d *TmuxDriver) RespawnPane(ctx context.Context, session, window, paneLabel string, spec PaneSpec) (PaneInfo, error) {
	session = strings.TrimSpace(session)
	paneLabel = strings.TrimSpace(paneLabel)
	if session == "" || paneLabel == "" {
		return PaneInfo{}, errors.New("session and paneLabel are required")
	}
	label := strings.TrimSpace(spec.Label)
	if label == "" {
		label = paneLabel
	}
	spec.Label = label

	panes, err := d.ListPanes(ctx, session, window)
	if err != nil {
		return PaneInfo{}, err
	}
	var targetPane PaneInfo
	found := false
	for _, p := range panes {
		if strings.EqualFold(p.Label, paneLabel) || p.ID == paneLabel {
			targetPane = p
			found = true
			break
		}
	}

	if found {
		args := []string{"respawn-pane", "-k", "-t", targetPane.ID}
		if cwd := strings.TrimSpace(spec.Cwd); cwd != "" {
			args = append(args, "-c", cwd)
		}
		if len(spec.Command) > 0 {
			args = append(args, formatTmuxShellCommand(spec.Env, spec.Command))
		}
		if _, err := d.tmux(ctx, args...); err != nil {
			return PaneInfo{}, err
		}
		if spec.Label != "" {
			_, _ = d.tmux(ctx, "select-pane", "-t", targetPane.ID, "-T", spec.Label)
			_, _ = d.tmux(ctx, "set-option", "-p", "-t", targetPane.ID, "@bsq_pane", spec.Label)
		}
		targetPane.Label = spec.Label
		d.events.publish(Event{
			Kind:    EventPaneRespawned,
			Session: session,
			Window:  window,
			Pane:    spec.Label,
		})
		return targetPane, nil
	}

	// Fallback: split a new pane in the target session/window when not found.
	splitTarget := session
	if w := strings.TrimSpace(window); w != "" {
		splitTarget = session + ":" + w
	}
	splitArgs := []string{"split-window", "-t", splitTarget, "-P", "-F", "#{window_id}\t#{pane_id}"}
	if cwd := strings.TrimSpace(spec.Cwd); cwd != "" {
		splitArgs = append(splitArgs, "-c", cwd)
	}
	out, err := d.tmux(ctx, splitArgs...)
	if err != nil {
		return PaneInfo{}, err
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "\t")
	winID := window
	paneID := strings.TrimSpace(string(out))
	if len(parts) >= 2 {
		winID = strings.TrimSpace(parts[0])
		paneID = strings.TrimSpace(parts[1])
	}
	if err := d.configurePane(ctx, paneID, spec); err != nil {
		return PaneInfo{}, err
	}
	d.events.publish(Event{
		Kind:    EventPaneRespawned,
		Session: session,
		Window:  winID,
		Pane:    spec.Label,
	})
	return PaneInfo{
		ID:       paneID,
		Label:    spec.Label,
		WindowID: winID,
	}, nil
}

func (d *TmuxDriver) ClosePane(ctx context.Context, session, paneID string) error {
	session = strings.TrimSpace(session)
	paneID = strings.TrimSpace(paneID)
	if session == "" || paneID == "" {
		return errors.New("session and paneID are required")
	}
	target := paneID
	if !strings.HasPrefix(target, "%") {
		if resolved, err := d.resolvePaneTarget(ctx, session, target); err == nil && resolved != "" {
			target = resolved
		}
	}
	if _, err := d.tmux(ctx, "kill-pane", "-t", target); err != nil {
		return err
	}
	d.events.publish(Event{
		Kind:    EventPaneClosed,
		Session: session,
		Pane:    paneID,
	})
	return nil
}

func (d *TmuxDriver) resolvePaneTarget(ctx context.Context, session, target string) (string, error) {
	if strings.HasPrefix(target, "%") {
		return target, nil
	}
	panes, err := d.ListPanes(ctx, session, "")
	if err != nil {
		return "", err
	}
	for _, p := range panes {
		if strings.EqualFold(p.Label, target) || p.ID == target {
			if p.ID != "" {
				return p.ID, nil
			}
		}
	}
	return "", fmt.Errorf("pane %q not found in tmux session %q", target, session)
}

func (d *TmuxDriver) SendText(ctx context.Context, session, target, text string) error {
	session = strings.TrimSpace(session)
	target = strings.TrimSpace(target)
	if session == "" || target == "" {
		return errors.New("session and target are required")
	}
	resolved, err := d.resolvePaneTarget(ctx, session, target)
	if err != nil {
		return err
	}
	if _, err := d.tmux(ctx, "send-keys", "-t", resolved, "-l", "--", text); err != nil {
		return err
	}
	d.events.publish(Event{
		Kind:    EventPaneInput,
		Session: session,
		Pane:    target,
		Detail:  "text",
	})
	return nil
}

func (d *TmuxDriver) SendKey(ctx context.Context, session, target, key string) error {
	session = strings.TrimSpace(session)
	target = strings.TrimSpace(target)
	key = strings.TrimSpace(key)
	if session == "" || target == "" || key == "" {
		return errors.New("session, target, and key are required")
	}
	resolved, err := d.resolvePaneTarget(ctx, session, target)
	if err != nil {
		return err
	}
	if _, err := d.tmux(ctx, "send-keys", "-t", resolved, key); err != nil {
		return err
	}
	d.events.publish(Event{
		Kind:    EventPaneInput,
		Session: session,
		Pane:    target,
		Detail:  "key:" + key,
	})
	return nil
}

func (d *TmuxDriver) CapturePane(ctx context.Context, session, target string, opts CaptureOptions) (string, error) {
	session = strings.TrimSpace(session)
	target = strings.TrimSpace(target)
	if session == "" || target == "" {
		return "", errors.New("session and target are required")
	}
	resolved, err := d.resolvePaneTarget(ctx, session, target)
	if err != nil {
		return "", err
	}
	args := []string{"capture-pane", "-p", "-t", resolved}
	if opts.Lines > 0 {
		args = append(args, "-S", fmt.Sprintf("-%d", opts.Lines))
	}
	out, err := d.tmux(ctx, args...)
	if err != nil {
		return "", err
	}
	res := string(out)
	if opts.Trim {
		res = strings.TrimSpace(res)
	}
	return res, nil
}
