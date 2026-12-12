package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const rexTerminalFlavor = "com.superlogical.terminal.shell"

// RexDriver implements Driver by delegating to the `rex` CLI and RPC API.
type RexDriver struct {
	bin    string
	runner CommandRunner
	events *eventBroker
}

func newRexDriver(cfg driverConfig) *RexDriver {
	bin := strings.TrimSpace(cfg.rexBin)
	if bin == "" {
		bin = "rex"
	}
	runner := cfg.runner
	if runner == nil {
		runner = DefaultCommandRunner
	}
	return &RexDriver{
		bin:    bin,
		runner: runner,
		events: newEventBroker(),
	}
}

func (d *RexDriver) Name() RuntimeKind { return KindRex }

func (d *RexDriver) Capabilities() Capabilities {
	return Capabilities{
		Runtime:           KindRex,
		MultiTab:          true,
		FloatingLayers:    true,
		LuaCommandPalette: true,
		PopupFallback:     false,
		WebPWAFallback:    true,
		NativePTY:         true,
		EventStreaming:    true,
	}
}

func (d *RexDriver) SubscribeEvents(ctx context.Context) (EventStream, error) {
	return d.events.subscribe(ctx), nil
}

type rexLayoutNode struct {
	Block *rexBlockSpec `json:"block,omitempty"`
	Split *rexSplitSpec `json:"split,omitempty"`
}

type rexBlockSpec struct {
	Flavor  string             `json:"flavor"`
	Label   string             `json:"label,omitempty"`
	Options rexTerminalOptions `json:"options"`
}

type rexTerminalOptions struct {
	Cwd     string            `json:"cwd,omitempty"`
	Command []string          `json:"command,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	Exit    *rexExitOptions   `json:"exit,omitempty"`
}

type rexExitOptions struct {
	OnCompletion bool `json:"on_completion"`
}

type rexSplitSpec struct {
	Direction string         `json:"direction"`
	Ratio     float64        `json:"ratio"`
	Before    *rexLayoutNode `json:"before"`
	After     *rexLayoutNode `json:"after"`
}

func toRexLayout(node LayoutNode, panes map[string]PaneSpec) (rexLayoutNode, error) {
	if pane := strings.TrimSpace(node.Pane); pane != "" {
		spec, ok := panes[pane]
		if !ok {
			spec = PaneSpec{Label: pane}
		}
		if strings.TrimSpace(spec.Label) == "" {
			spec.Label = pane
		}
		var exitOpts *rexExitOptions
		if spec.ExitOnCompletion {
			exitOpts = &rexExitOptions{OnCompletion: true}
		}
		return rexLayoutNode{
			Block: &rexBlockSpec{
				Flavor: rexTerminalFlavor,
				Label:  spec.Label,
				Options: rexTerminalOptions{
					Cwd:     spec.Cwd,
					Command: append([]string(nil), spec.Command...),
					Env:     cloneEnvMap(spec.Env),
					Exit:    exitOpts,
				},
			},
		}, nil
	}
	if node.Before == nil || node.After == nil {
		return rexLayoutNode{}, errors.New("split layout node requires before and after children")
	}
	dir := strings.ToLower(strings.TrimSpace(node.Direction))
	if dir == "h" {
		dir = "horizontal"
	} else if dir == "v" {
		dir = "vertical"
	}
	if dir != "horizontal" && dir != "vertical" {
		return rexLayoutNode{}, fmt.Errorf("invalid split direction %q", node.Direction)
	}
	pct := node.Percent
	if pct <= 0 || pct >= 100 {
		pct = 50
	}
	before, err := toRexLayout(*node.Before, panes)
	if err != nil {
		return rexLayoutNode{}, err
	}
	after, err := toRexLayout(*node.After, panes)
	if err != nil {
		return rexLayoutNode{}, err
	}
	return rexLayoutNode{
		Split: &rexSplitSpec{
			Direction: dir,
			Ratio:     pct / 100.0,
			Before:    &before,
			After:     &after,
		},
	}, nil
}

func cloneEnvMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func (d *RexDriver) apiCall(ctx context.Context, session, method string, req any) ([]byte, error) {
	payload := []byte("{}")
	if req != nil {
		var err error
		payload, err = json.Marshal(req)
		if err != nil {
			return nil, fmt.Errorf("marshal %s: %w", method, err)
		}
	}
	args := []string{"api", "call"}
	if strings.TrimSpace(session) != "" {
		args = append(args, "-s", session)
	}
	args = append(args, method, "-")
	return d.runner(ctx, d.bin, args, payload)
}

func (d *RexDriver) CreateSession(ctx context.Context, spec SessionSpec) (SessionInfo, error) {
	label := strings.TrimSpace(spec.Label)
	if label == "" {
		return SessionInfo{}, errors.New("session label is required")
	}
	if len(spec.InitialWindows) == 0 {
		return SessionInfo{}, errors.New("at least one initial window is required")
	}
	type rexInitialWindow struct {
		WindowLabel string        `json:"window_label,omitempty"`
		Layout      rexLayoutNode `json:"layout"`
	}
	type rexCreateReq struct {
		Label          string             `json:"label,omitempty"`
		InitialWindows []rexInitialWindow `json:"initial_windows"`
	}
	req := rexCreateReq{
		Label:          label,
		InitialWindows: make([]rexInitialWindow, 0, len(spec.InitialWindows)),
	}
	for _, w := range spec.InitialWindows {
		layout, err := toRexLayout(w.Layout, w.Panes)
		if err != nil {
			return SessionInfo{}, err
		}
		req.InitialWindows = append(req.InitialWindows, rexInitialWindow{
			WindowLabel: w.Label,
			Layout:      layout,
		})
	}
	out, err := d.apiCall(ctx, "", "session.create", req)
	if err != nil {
		return SessionInfo{}, err
	}
	var resp struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(out, &resp); err != nil || resp.SessionID == "" {
		return SessionInfo{}, fmt.Errorf("parse rex session.create output: %s", strings.TrimSpace(string(out)))
	}
	info := SessionInfo{
		ID:      resp.SessionID,
		Label:   label,
		Runtime: KindRex,
	}
	d.events.publish(Event{
		Kind:    EventSessionCreated,
		Session: label,
		Detail:  resp.SessionID,
	})
	return info, nil
}

func (d *RexDriver) OpenWindow(ctx context.Context, session string, spec WindowSpec) (WindowInfo, error) {
	session = strings.TrimSpace(session)
	if session == "" {
		return WindowInfo{}, errors.New("session is required")
	}
	layout, err := toRexLayout(spec.Layout, spec.Panes)
	if err != nil {
		return WindowInfo{}, err
	}
	view, err := d.InspectSession(ctx, session)
	if err != nil {
		return WindowInfo{}, err
	}
	focus := spec.Focus
	req := struct {
		SessionID   string        `json:"session_id"`
		WindowLabel string        `json:"window_label,omitempty"`
		Focus       *bool         `json:"focus,omitempty"`
		Layout      rexLayoutNode `json:"layout"`
	}{
		SessionID:   view.ID,
		WindowLabel: spec.Label,
		Focus:       &focus,
		Layout:      layout,
	}
	out, err := d.apiCall(ctx, session, "session.new_window", req)
	if err != nil {
		return WindowInfo{}, err
	}
	var resp struct {
		WindowID string `json:"window_id"`
	}
	if err := json.Unmarshal(out, &resp); err != nil || resp.WindowID == "" {
		return WindowInfo{}, fmt.Errorf("parse rex session.new_window output: %s", strings.TrimSpace(string(out)))
	}
	d.events.publish(Event{
		Kind:    EventWindowOpened,
		Session: session,
		Window:  resp.WindowID,
		Detail:  spec.Label,
	})
	return WindowInfo{
		ID:    resp.WindowID,
		Label: spec.Label,
	}, nil
}

func (d *RexDriver) CloseWindow(ctx context.Context, session, windowID string) error {
	session = strings.TrimSpace(session)
	windowID = strings.TrimSpace(windowID)
	if session == "" || windowID == "" {
		return errors.New("session and windowID are required")
	}
	_, err := d.apiCall(ctx, session, "session.close_window", map[string]string{
		"session_id": session,
		"window_id":  windowID,
	})
	if err != nil {
		return err
	}
	d.events.publish(Event{
		Kind:    EventWindowClosed,
		Session: session,
		Window:  windowID,
	})
	return nil
}

func (d *RexDriver) FocusWindow(ctx context.Context, session, windowID string) error {
	session = strings.TrimSpace(session)
	windowID = strings.TrimSpace(windowID)
	if session == "" || windowID == "" {
		return errors.New("session and windowID are required")
	}
	_, err := d.apiCall(ctx, session, "session.focus_window", map[string]string{
		"session_id": session,
		"window_id":  windowID,
	})
	return err
}

func (d *RexDriver) ListSessions(ctx context.Context) ([]SessionInfo, error) {
	out, err := d.runner(ctx, d.bin, []string{"--autostart=false", "ls", "--json"}, nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Sessions []struct {
			SessionID string `json:"session_id"`
			Label     string `json:"label"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("parse rex ls output: %w", err)
	}
	sessions := make([]SessionInfo, 0, len(resp.Sessions))
	for _, s := range resp.Sessions {
		sessions = append(sessions, SessionInfo{
			ID:      s.SessionID,
			Label:   s.Label,
			Runtime: KindRex,
		})
	}
	return sessions, nil
}

func (d *RexDriver) InspectSession(ctx context.Context, session string) (SessionInfo, error) {
	session = strings.TrimSpace(session)
	if session == "" {
		return SessionInfo{}, errors.New("session is required")
	}
	out, err := d.runner(ctx, d.bin, []string{"--autostart=false", "-s", session, "api", "call", "session.view", "{}"}, nil)
	if err != nil {
		return SessionInfo{}, err
	}
	var view struct {
		SessionID      string `json:"session_id"`
		ActiveWindowID string `json:"active_window_id"`
		Windows        []struct {
			WindowID       string `json:"window_id"`
			Label          string `json:"label"`
			FocusedBlockID string `json:"focused_block_id"`
			Layers         []struct {
				LayerID string     `json:"layer_id"`
				Kind    string     `json:"kind"`
				State   string     `json:"state"`
				Bounds  [4]float64 `json:"bounds"`
				Blocks  []struct {
					BlockID string `json:"block_id"`
					Label   string `json:"label"`
				} `json:"blocks"`
			} `json:"layers"`
		} `json:"windows"`
	}
	if err := json.Unmarshal(out, &view); err != nil {
		return SessionInfo{}, fmt.Errorf("parse rex session.view: %w", err)
	}
	info := SessionInfo{
		ID:             view.SessionID,
		Label:          session,
		Runtime:        KindRex,
		ActiveWindowID: view.ActiveWindowID,
		Windows:        make([]WindowInfo, 0, len(view.Windows)),
	}
	for _, w := range view.Windows {
		wi := WindowInfo{
			ID:            w.WindowID,
			Label:         w.Label,
			FocusedPaneID: w.FocusedBlockID,
		}
		for _, l := range w.Layers {
			wi.Layers = append(wi.Layers, LayerInfo{
				ID:     l.LayerID,
				Kind:   l.Kind,
				State:  l.State,
				Bounds: l.Bounds,
			})
			for _, b := range l.Blocks {
				wi.Panes = append(wi.Panes, PaneInfo{
					ID:       b.BlockID,
					Label:    b.Label,
					WindowID: w.WindowID,
					Active:   b.BlockID == w.FocusedBlockID,
				})
			}
		}
		info.Windows = append(info.Windows, wi)
	}
	return info, nil
}

func (d *RexDriver) KillSession(ctx context.Context, session string) error {
	session = strings.TrimSpace(session)
	if session == "" {
		return errors.New("session is required")
	}
	if _, err := d.runner(ctx, d.bin, []string{"--autostart=false", "kill", session}, nil); err != nil {
		return err
	}
	d.events.publish(Event{
		Kind:    EventSessionKilled,
		Session: session,
	})
	return nil
}

func (d *RexDriver) ListPanes(ctx context.Context, session, window string) ([]PaneInfo, error) {
	session = strings.TrimSpace(session)
	if session == "" {
		return nil, errors.New("session is required")
	}
	args := []string{"block", "ls", "-s", session}
	if w := strings.TrimSpace(window); w != "" {
		args = append(args, "-w", w)
	}
	args = append(args, "--json")
	out, err := d.runner(ctx, d.bin, args, nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Blocks []struct {
			BlockID  string `json:"block_id"`
			Label    string `json:"label"`
			WindowID string `json:"window_id,omitempty"`
			PID      int    `json:"pid,omitempty"`
			PGID     int    `json:"pgid,omitempty"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("parse rex block ls: %w", err)
	}
	panes := make([]PaneInfo, 0, len(resp.Blocks))
	for _, b := range resp.Blocks {
		panes = append(panes, PaneInfo{
			ID:       b.BlockID,
			Label:    b.Label,
			WindowID: b.WindowID,
			PID:      b.PID,
			PGID:     b.PGID,
		})
	}
	return panes, nil
}

func (d *RexDriver) RespawnPane(ctx context.Context, session, window, paneLabel string, spec PaneSpec) (PaneInfo, error) {
	session = strings.TrimSpace(session)
	paneLabel = strings.TrimSpace(paneLabel)
	if session == "" || paneLabel == "" {
		return PaneInfo{}, errors.New("session and paneLabel are required")
	}
	panes, err := d.ListPanes(ctx, session, window)
	if err != nil {
		return PaneInfo{}, err
	}
	for _, p := range panes {
		if strings.EqualFold(strings.TrimSpace(p.Label), paneLabel) || p.ID == paneLabel {
			if err := d.ClosePane(ctx, session, p.ID); err != nil {
				return PaneInfo{}, err
			}
		}
	}

	label := strings.TrimSpace(spec.Label)
	if label == "" {
		label = paneLabel
	}
	args := []string{"block", "spawn", "-s", session}
	if w := strings.TrimSpace(window); w != "" {
		args = append(args, "-w", w)
	}
	args = append(args, "-l", label)
	if cwd := strings.TrimSpace(spec.Cwd); cwd != "" {
		args = append(args, "--cwd", cwd)
	}
	if len(spec.Env) > 0 {
		keys := make([]string, 0, len(spec.Env))
		for k := range spec.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			args = append(args, "--env", k+"="+spec.Env[k])
		}
	}
	if len(spec.Command) > 0 {
		args = append(args, "--")
		args = append(args, spec.Command...)
	}
	if _, err := d.runner(ctx, d.bin, args, nil); err != nil {
		return PaneInfo{}, err
	}
	d.events.publish(Event{
		Kind:    EventPaneRespawned,
		Session: session,
		Window:  window,
		Pane:    label,
	})
	return PaneInfo{
		Label:    label,
		WindowID: window,
	}, nil
}

func (d *RexDriver) ClosePane(ctx context.Context, session, paneID string) error {
	session = strings.TrimSpace(session)
	paneID = strings.TrimSpace(paneID)
	if session == "" || paneID == "" {
		return errors.New("session and paneID are required")
	}
	if _, err := d.runner(ctx, d.bin, []string{"block", "close", "-s", session, paneID}, nil); err != nil {
		return err
	}
	d.events.publish(Event{
		Kind:    EventPaneClosed,
		Session: session,
		Pane:    paneID,
	})
	return nil
}

func (d *RexDriver) SendText(ctx context.Context, session, target, text string) error {
	session = strings.TrimSpace(session)
	target = strings.TrimSpace(target)
	if session == "" || target == "" {
		return errors.New("session and target are required")
	}
	if _, err := d.runner(ctx, d.bin, []string{"send-text", "-s", session, "-b", target, text}, nil); err != nil {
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

func (d *RexDriver) SendKey(ctx context.Context, session, target, key string) error {
	session = strings.TrimSpace(session)
	target = strings.TrimSpace(target)
	key = strings.TrimSpace(key)
	if session == "" || target == "" || key == "" {
		return errors.New("session, target, and key are required")
	}
	if _, err := d.runner(ctx, d.bin, []string{"send-key", "-s", session, "-b", target, key}, nil); err != nil {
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

func (d *RexDriver) CapturePane(ctx context.Context, session, target string, opts CaptureOptions) (string, error) {
	session = strings.TrimSpace(session)
	target = strings.TrimSpace(target)
	if session == "" || target == "" {
		return "", errors.New("session and target are required")
	}
	args := []string{"capture", "-s", session, "-b", target}
	if opts.Lines > 0 {
		args = append(args, "--lines", strconv.Itoa(opts.Lines))
	}
	if opts.Trim {
		args = append(args, "--trim")
	}
	out, err := d.runner(ctx, d.bin, args, nil)
	if err != nil {
		return "", err
	}
	res := string(out)
	if opts.Trim {
		res = strings.TrimSpace(res)
	}
	return res, nil
}
