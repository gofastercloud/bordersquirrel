package session

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/runtime"
)

func resolveRuntimeDriver(explicit, workdir string, getenv func(string) string, override runtime.Driver) (bsq.Runtime, runtime.Driver, error) {
	rt, err := bsq.ResolveRuntimeConfig(explicit, workdir, getenv)
	if err != nil {
		return "", nil, err
	}
	if override != nil {
		return rt, override, nil
	}
	if rt == bsq.RuntimeRex {
		return rt, nil, nil
	}
	drv, err := runtime.NewDriver(string(rt))
	if err != nil {
		return "", nil, err
	}
	return rt, drv, nil
}

type runtimeUpRunner struct {
	drv runtime.Driver
}

func newRuntimeUpRunner(drv runtime.Driver) UpRunner {
	return &runtimeUpRunner{drv: drv}
}

func (r *runtimeUpRunner) ListSessions() ([]bsq.RexSessionInfo, error) {
	sessions, err := r.drv.ListSessions(context.Background())
	if err != nil {
		return nil, err
	}
	out := make([]bsq.RexSessionInfo, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, bsq.RexSessionInfo{
			SessionID: s.ID,
			Label:     s.Label,
		})
	}
	return out, nil
}

func (r *runtimeUpRunner) SessionView(session string) (bsq.RexViewResponse, error) {
	info, err := r.drv.InspectSession(context.Background(), session)
	if err != nil {
		return bsq.RexViewResponse{}, err
	}
	view := bsq.RexViewResponse{
		SessionID:      info.ID,
		ActiveWindowID: info.ActiveWindowID,
	}
	for _, w := range info.Windows {
		winEntry := struct {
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
		}{
			WindowID:       w.ID,
			Label:          w.Label,
			FocusedBlockID: w.FocusedPaneID,
		}
		var blocks []struct {
			BlockID string `json:"block_id"`
			Label   string `json:"label"`
		}
		for _, p := range w.Panes {
			blocks = append(blocks, struct {
				BlockID string `json:"block_id"`
				Label   string `json:"label"`
			}{
				BlockID: p.ID,
				Label:   p.Label,
			})
		}
		winEntry.Layers = append(winEntry.Layers, struct {
			LayerID string     `json:"layer_id"`
			Kind    string     `json:"kind"`
			State   string     `json:"state"`
			Bounds  [4]float64 `json:"bounds"`
			Blocks  []struct {
				BlockID string `json:"block_id"`
				Label   string `json:"label"`
			} `json:"blocks"`
		}{
			LayerID: "base",
			Kind:    "tiled",
			State:   "visible",
			Blocks:  blocks,
		})
		view.Windows = append(view.Windows, winEntry)
	}
	return view, nil
}

func (r *runtimeUpRunner) APICall(session, method string, payload []byte) ([]byte, error) {
	ctx := context.Background()
	switch method {
	case "session.create":
		var req RexSessionCreateRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			return nil, fmt.Errorf("unmarshal session.create: %w", err)
		}
		spec := runtime.SessionSpec{
			Label:          req.Label,
			InitialWindows: make([]runtime.WindowSpec, 0, len(req.InitialWindows)),
		}
		for _, w := range req.InitialWindows {
			layout, panes := rexLayoutToRuntime(w.Layout)
			spec.InitialWindows = append(spec.InitialWindows, runtime.WindowSpec{
				Label:  w.WindowLabel,
				Layout: layout,
				Panes:  panes,
			})
		}
		info, err := r.drv.CreateSession(ctx, spec)
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]string{"session_id": info.ID})

	case "session.new_window":
		var req RexNewWindowRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			return nil, fmt.Errorf("unmarshal session.new_window: %w", err)
		}
		layout, panes := rexLayoutToRuntime(req.Layout)
		focus := req.Focus != nil && *req.Focus
		targetSess := defaultStr(session, req.SessionID)
		win, err := r.drv.OpenWindow(ctx, targetSess, runtime.WindowSpec{
			Label:  req.WindowLabel,
			Focus:  focus,
			Layout: layout,
			Panes:  panes,
		})
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]string{"window_id": win.ID})

	case "session.focus_window":
		var req struct {
			SessionID string `json:"session_id"`
			WindowID  string `json:"window_id"`
		}
		if err := json.Unmarshal(payload, &req); err != nil {
			return nil, err
		}
		if err := r.drv.FocusWindow(ctx, defaultStr(session, req.SessionID), req.WindowID); err != nil {
			return nil, err
		}
		return []byte("{}"), nil

	case "session.close_window":
		var req struct {
			SessionID string `json:"session_id"`
			WindowID  string `json:"window_id"`
		}
		if err := json.Unmarshal(payload, &req); err != nil {
			return nil, err
		}
		if err := r.drv.CloseWindow(ctx, defaultStr(session, req.SessionID), req.WindowID); err != nil {
			return nil, err
		}
		return []byte("{}"), nil

	default:
		return nil, fmt.Errorf("runtime %s: %w: %s", r.drv.Name(), runtime.ErrUnsupported, method)
	}
}

func (r *runtimeUpRunner) KillSession(session string) error {
	return r.drv.KillSession(context.Background(), session)
}

func rexLayoutToRuntime(node bsq.RexLayoutNode) (runtime.LayoutNode, map[string]runtime.PaneSpec) {
	panes := make(map[string]runtime.PaneSpec)
	rtNode := convertRexNode(node, panes)
	return rtNode, panes
}

func convertRexNode(node bsq.RexLayoutNode, panes map[string]runtime.PaneSpec) runtime.LayoutNode {
	if node.Block != nil {
		label := strings.TrimSpace(node.Block.Label)
		if label == "" {
			label = "pane"
		}
		exitOnComp := node.Block.Options.Exit != nil && node.Block.Options.Exit.OnCompletion
		panes[label] = runtime.PaneSpec{
			Label:            label,
			Cwd:              node.Block.Options.Cwd,
			Command:          append([]string(nil), node.Block.Options.Command...),
			Env:              node.Block.Options.Env,
			ExitOnCompletion: exitOnComp,
		}
		return runtime.LayoutNode{Pane: label}
	}
	if node.Split != nil {
		var before, after *runtime.LayoutNode
		if node.Split.Before != nil {
			b := convertRexNode(*node.Split.Before, panes)
			before = &b
		}
		if node.Split.After != nil {
			a := convertRexNode(*node.Split.After, panes)
			after = &a
		}
		return runtime.LayoutNode{
			Direction: node.Split.Direction,
			Percent:   node.Split.Ratio * 100.0,
			Before:    before,
			After:     after,
		}
	}
	return runtime.LayoutNode{}
}

type runtimeResetRunner struct {
	drv runtime.Driver
}

func newRuntimeResetRunner(drv runtime.Driver) ResetRunner {
	return &runtimeResetRunner{drv: drv}
}

func (r *runtimeResetRunner) ListBlocks(session string) ([]RexBlockInfo, error) {
	return r.ListWindowBlocks(session, "")
}

func (r *runtimeResetRunner) ListWindowBlocks(session, window string) ([]RexBlockInfo, error) {
	panes, err := r.drv.ListPanes(context.Background(), session, window)
	if err != nil {
		return nil, err
	}
	out := make([]RexBlockInfo, 0, len(panes))
	for _, p := range panes {
		out = append(out, RexBlockInfo{
			BlockID:  p.ID,
			Label:    p.Label,
			WindowID: p.WindowID,
			PID:      p.PID,
			PGID:     p.PGID,
		})
	}
	return out, nil
}

func (r *runtimeResetRunner) SpawnBlock(args []string) error {
	var session, window, label, cwd string
	env := make(map[string]string)
	var cmd []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			cmd = append(cmd, args[i+1:]...)
			break
		}
		switch arg {
		case "-s":
			if i+1 < len(args) {
				session = args[i+1]
				i++
			}
		case "-w":
			if i+1 < len(args) {
				window = args[i+1]
				i++
			}
		case "-l", "--label":
			if i+1 < len(args) {
				label = args[i+1]
				i++
			}
		case "-c", "--cwd":
			if i+1 < len(args) {
				cwd = args[i+1]
				i++
			}
		case "--env":
			if i+1 < len(args) {
				if k, v, ok := strings.Cut(args[i+1], "="); ok {
					env[k] = v
				}
				i++
			}
		}
	}
	_, err := r.drv.RespawnPane(context.Background(), session, window, label, runtime.PaneSpec{
		Label:   label,
		Cwd:     cwd,
		Env:     env,
		Command: cmd,
	})
	return err
}

func (r *runtimeResetRunner) CloseBlock(_, _ string) error {
	// RespawnPane replaces the pane in-place on non-Rex drivers, so no separate close is needed.
	return nil
}

func newRuntimeWakePaneFn(drv runtime.Driver) func(session, window, block, briefingPath string) error {
	return func(session, _, block, briefingPath string) error {
		ctx := context.Background()
		msg := fmt.Sprintf("Read %s and continue.", briefingPath)
		if err := drv.SendText(ctx, session, block, msg); err != nil {
			return err
		}
		return drv.SendKey(ctx, session, block, "Enter")
	}
}
