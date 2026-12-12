package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

func cos4PaneLayout() LayoutNode {
	return LayoutNode{
		Direction: "horizontal",
		Percent:   30,
		Before:    &LayoutNode{Pane: "orchestrator"},
		After: &LayoutNode{
			Direction: "vertical",
			Percent:   68,
			Before:    &LayoutNode{Pane: "agents"},
			After: &LayoutNode{
				Direction: "horizontal",
				Percent:   50,
				Before:    &LayoutNode{Pane: "prs"},
				After:     &LayoutNode{Pane: "tests"},
			},
		},
	}
}

func cos4PaneSpecs(cmd []string) map[string]PaneSpec {
	return map[string]PaneSpec{
		"orchestrator": {Label: "orchestrator", Command: cmd},
		"agents":       {Label: "agents", Command: cmd},
		"prs":          {Label: "prs", Command: cmd},
		"tests":        {Label: "tests", Command: cmd},
	}
}

// RunDriverContractSuite verifies that any Driver implementation satisfies the
// core BorderSquirrel runtime contract: 4-pane CoS layout, multi-tab windows,
// input injection, pane capture, pane respawn/close, events, and teardown.
func RunDriverContractSuite(t *testing.T, factory func(t *testing.T) Driver) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	drv := factory(t)
	if drv.Name() == "" {
		t.Fatal("Driver.Name() must be non-empty")
	}
	caps := drv.Capabilities()
	if caps.Runtime != drv.Name() {
		t.Fatalf("Capabilities().Runtime = %q, want %q", caps.Runtime, drv.Name())
	}
	if !caps.MultiTab {
		t.Fatalf("expected MultiTab=true for %s", drv.Name())
	}

	stream, err := drv.SubscribeEvents(ctx)
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}
	defer func() { _ = stream.Close() }()

	sessLabel := fmt.Sprintf("BS-contract-%d", time.Now().UnixNano()%100000)
	cmd := []string{"sh", "-c", "sleep 30"}
	if drv.Name() == KindHeadless {
		cmd = []string{"echo", "ready"}
	}

	created, err := drv.CreateSession(ctx, SessionSpec{
		Label: sessLabel,
		InitialWindows: []WindowSpec{{
			Label:  "cos",
			Focus:  true,
			Layout: cos4PaneLayout(),
			Panes:  cos4PaneSpecs(cmd),
		}},
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if created.Label != sessLabel {
		t.Fatalf("created.Label = %q, want %q", created.Label, sessLabel)
	}
	t.Cleanup(func() {
		_ = drv.KillSession(context.Background(), sessLabel)
	})

	sessions, err := drv.ListSessions(ctx)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	found := false
	for _, s := range sessions {
		if s.Label == sessLabel || s.ID == created.ID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("created session %q not in ListSessions: %+v", sessLabel, sessions)
	}

	panes, err := drv.ListPanes(ctx, sessLabel, "")
	if err != nil {
		t.Fatalf("ListPanes: %v", err)
	}
	if len(panes) != 4 {
		t.Fatalf("ListPanes count = %d, want 4 (%+v)", len(panes), panes)
	}
	paneLabels := map[string]bool{}
	for _, p := range panes {
		paneLabels[p.Label] = true
	}
	for _, req := range []string{"orchestrator", "agents", "prs", "tests"} {
		if !paneLabels[req] {
			t.Fatalf("missing required pane %q in %+v", req, panes)
		}
	}

	// Multi-tab project session support.
	tab, err := drv.OpenWindow(ctx, sessLabel, WindowSpec{
		Label:  "member-api",
		Focus:  false,
		Layout: cos4PaneLayout(),
		Panes:  cos4PaneSpecs(cmd),
	})
	if err != nil {
		t.Fatalf("OpenWindow: %v", err)
	}
	if tab.ID == "" {
		t.Fatal("OpenWindow returned empty window ID")
	}
	if err := drv.FocusWindow(ctx, sessLabel, tab.ID); err != nil {
		t.Fatalf("FocusWindow: %v", err)
	}
	if err := drv.CloseWindow(ctx, sessLabel, tab.ID); err != nil {
		t.Fatalf("CloseWindow: %v", err)
	}

	// Input injection & capture.
	if err := drv.SendText(ctx, sessLabel, "orchestrator", "hello-bsq"); err != nil {
		t.Fatalf("SendText: %v", err)
	}
	if err := drv.SendKey(ctx, sessLabel, "orchestrator", "Enter"); err != nil {
		t.Fatalf("SendKey: %v", err)
	}
	if _, err := drv.CapturePane(ctx, sessLabel, "orchestrator", CaptureOptions{Lines: 20, Trim: true}); err != nil {
		t.Fatalf("CapturePane: %v", err)
	}

	// Respawn and close pane.
	if _, err := drv.RespawnPane(ctx, sessLabel, "", "tests", PaneSpec{
		Label:   "tests",
		Command: cmd,
	}); err != nil {
		t.Fatalf("RespawnPane: %v", err)
	}

	// Inspect session.
	inspected, err := drv.InspectSession(ctx, sessLabel)
	if err != nil {
		t.Fatalf("InspectSession: %v", err)
	}
	if inspected.Runtime != drv.Name() {
		t.Fatalf("InspectSession.Runtime = %q, want %q", inspected.Runtime, drv.Name())
	}

	// Kill session.
	if err := drv.KillSession(ctx, sessLabel); err != nil {
		t.Fatalf("KillSession: %v", err)
	}

	// Verify at least session.created and session.killed events arrived.
	var sawCreated, sawKilled bool
	drainDeadline := time.After(500 * time.Millisecond)
drainLoop:
	for {
		select {
		case ev, ok := <-stream.Events():
			if !ok {
				break drainLoop
			}
			if ev.Kind == EventSessionCreated {
				sawCreated = true
			}
			if ev.Kind == EventSessionKilled {
				sawKilled = true
			}
			if sawCreated && sawKilled {
				break drainLoop
			}
		case <-drainDeadline:
			break drainLoop
		}
	}
	if !sawCreated || !sawKilled {
		t.Fatalf("expected session.created (%v) and session.killed (%v) events", sawCreated, sawKilled)
	}
}

func TestHeadlessDriver_Contract(t *testing.T) {
	RunDriverContractSuite(t, func(t *testing.T) Driver {
		drv, err := NewDriver("headless")
		if err != nil {
			t.Fatalf("NewDriver(headless): %v", err)
		}
		return drv
	})
}

func TestRexDriver_Contract(t *testing.T) {
	RunDriverContractSuite(t, func(t *testing.T) Driver {
		runner := newMockRexRunner()
		drv, err := NewDriver("rex", WithCommandRunner(runner.run))
		if err != nil {
			t.Fatalf("NewDriver(rex): %v", err)
		}
		return drv
	})
}

func TestTmuxDriver_MockContract(t *testing.T) {
	RunDriverContractSuite(t, func(t *testing.T) Driver {
		runner := newMockTmuxRunner()
		drv, err := NewDriver("tmux", WithCommandRunner(runner.run))
		if err != nil {
			t.Fatalf("NewDriver(tmux): %v", err)
		}
		return drv
	})
}

func TestTmuxDriver_RealIntegration(t *testing.T) {
	tmuxPath, err := exec.LookPath("tmux")
	if err != nil {
		t.Skip("tmux not installed; skipping real tmux integration test (#228)")
	}
	sock := fmt.Sprintf("bsq-test-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_ = exec.Command(tmuxPath, "-L", sock, "kill-server").Run()
	})
	RunDriverContractSuite(t, func(t *testing.T) Driver {
		drv, err := NewDriver("tmux", WithTmuxBinary(tmuxPath), WithTmuxSocket(sock))
		if err != nil {
			t.Fatalf("NewDriver(tmux): %v", err)
		}
		return drv
	})
}

func TestNewDriver_FactoryAndCapabilities(t *testing.T) {
	dDefault, err := NewDriver("")
	if err != nil {
		t.Fatalf("NewDriver empty: %v", err)
	}
	if dDefault.Name() != KindRex {
		t.Fatalf("default runtime = %q, want %q", dDefault.Name(), KindRex)
	}
	if hint := dDefault.Capabilities().DegradeHint("floating_layers"); hint != "" {
		t.Fatalf("Rex should not degrade floating_layers, got %q", hint)
	}

	dTmux, err := NewDriver("TMUX")
	if err != nil {
		t.Fatalf("NewDriver tmux: %v", err)
	}
	if dTmux.Name() != KindTmux {
		t.Fatalf("tmux runtime = %q, want %q", dTmux.Name(), KindTmux)
	}
	if hint := dTmux.Capabilities().DegradeHint("floating_layers"); !strings.Contains(hint, "popup") {
		t.Fatalf("expected tmux popup fallback hint, got %q", hint)
	}
	if hint := dTmux.Capabilities().DegradeHint("lua_command_palette"); !strings.Contains(hint, "bsq web") {
		t.Fatalf("expected lua_command_palette fallback hint, got %q", hint)
	}

	if _, err := NewDriver("unknown-rt"); err == nil {
		t.Fatal("expected error for unknown runtime")
	}
}

// --- Stateful Mock Rex Runner ---

type mockRexRunner struct {
	mu       sync.Mutex
	nextID   int
	sessions map[string]*mockRexSession
}

type mockRexSession struct {
	id      string
	label   string
	activeW string
	windows []mockRexWindow
}

type mockRexWindow struct {
	id     string
	label  string
	blocks []mockRexBlock
}

type mockRexBlock struct {
	id    string
	label string
	buf   string
}

func newMockRexRunner() *mockRexRunner {
	return &mockRexRunner{sessions: make(map[string]*mockRexSession)}
}

func (m *mockRexRunner) alloc(prefix string) string {
	m.nextID++
	return fmt.Sprintf("%s-%d", prefix, m.nextID)
}

func (m *mockRexRunner) collectBlocks(node rexLayoutNode) []mockRexBlock {
	if node.Block != nil {
		return []mockRexBlock{{id: m.alloc("blk"), label: node.Block.Label}}
	}
	if node.Split != nil {
		var out []mockRexBlock
		if node.Split.Before != nil {
			out = append(out, m.collectBlocks(*node.Split.Before)...)
		}
		if node.Split.After != nil {
			out = append(out, m.collectBlocks(*node.Split.After)...)
		}
		return out
	}
	return nil
}

func (m *mockRexRunner) run(_ context.Context, _ string, args []string, stdin []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(args) >= 2 && args[0] == "--autostart=false" && args[1] == "ls" {
		type item struct {
			SessionID string `json:"session_id"`
			Label     string `json:"label"`
		}
		var list []item
		for _, s := range m.sessions {
			list = append(list, item{SessionID: s.id, Label: s.label})
		}
		return json.Marshal(map[string]any{"sessions": list})
	}
	if len(args) >= 3 && args[0] == "--autostart=false" && args[1] == "kill" {
		delete(m.sessions, args[2])
		return []byte("{}"), nil
	}
	if len(args) >= 6 && args[0] == "--autostart=false" && args[1] == "-s" && args[5] == "session.view" {
		s, ok := m.sessions[args[2]]
		if !ok {
			return nil, fmt.Errorf("session %q not found", args[2])
		}
		type blk struct {
			BlockID string `json:"block_id"`
			Label   string `json:"label"`
		}
		type lyr struct {
			LayerID string `json:"layer_id"`
			Kind    string `json:"kind"`
			State   string `json:"state"`
			Blocks  []blk  `json:"blocks"`
		}
		type win struct {
			WindowID string `json:"window_id"`
			Label    string `json:"label"`
			Layers   []lyr  `json:"layers"`
		}
		var wins []win
		for _, w := range s.windows {
			var bs []blk
			for _, b := range w.blocks {
				bs = append(bs, blk{BlockID: b.id, Label: b.label})
			}
			wins = append(wins, win{
				WindowID: w.id,
				Label:    w.label,
				Layers:   []lyr{{LayerID: "base", Kind: "tiled", State: "visible", Blocks: bs}},
			})
		}
		return json.Marshal(map[string]any{
			"session_id":       s.id,
			"active_window_id": s.activeW,
			"windows":          wins,
		})
	}
	if len(args) >= 3 && args[0] == "api" && args[1] == "call" && args[2] == "session.create" {
		var req struct {
			Label          string `json:"label"`
			InitialWindows []struct {
				WindowLabel string        `json:"window_label"`
				Layout      rexLayoutNode `json:"layout"`
			} `json:"initial_windows"`
		}
		if err := json.Unmarshal(stdin, &req); err != nil {
			return nil, err
		}
		s := &mockRexSession{id: m.alloc("rsess"), label: req.Label}
		for i, w := range req.InitialWindows {
			wid := m.alloc("rwin")
			if i == 0 {
				s.activeW = wid
			}
			s.windows = append(s.windows, mockRexWindow{
				id:     wid,
				label:  w.WindowLabel,
				blocks: m.collectBlocks(w.Layout),
			})
		}
		m.sessions[req.Label] = s
		return json.Marshal(map[string]string{"session_id": s.id})
	}
	if len(args) >= 5 && args[0] == "api" && args[1] == "call" && args[2] == "-s" {
		sessName := args[3]
		method := args[4]
		s, ok := m.sessions[sessName]
		if !ok {
			return nil, fmt.Errorf("session %q not found", sessName)
		}
		switch method {
		case "session.new_window":
			var req struct {
				WindowLabel string        `json:"window_label"`
				Layout      rexLayoutNode `json:"layout"`
			}
			_ = json.Unmarshal(stdin, &req)
			wid := m.alloc("rwin")
			s.windows = append(s.windows, mockRexWindow{
				id:     wid,
				label:  req.WindowLabel,
				blocks: m.collectBlocks(req.Layout),
			})
			return json.Marshal(map[string]string{"window_id": wid})
		case "session.focus_window":
			var req struct {
				WindowID string `json:"window_id"`
			}
			_ = json.Unmarshal(stdin, &req)
			s.activeW = req.WindowID
			return []byte("{}"), nil
		case "session.close_window":
			var req struct {
				WindowID string `json:"window_id"`
			}
			_ = json.Unmarshal(stdin, &req)
			filtered := s.windows[:0]
			for _, w := range s.windows {
				if w.id != req.WindowID {
					filtered = append(filtered, w)
				}
			}
			s.windows = filtered
			return []byte("{}"), nil
		}
	}
	if len(args) >= 4 && args[0] == "block" && args[1] == "ls" && args[2] == "-s" {
		s, ok := m.sessions[args[3]]
		if !ok {
			return nil, fmt.Errorf("session %q not found", args[3])
		}
		type blk struct {
			BlockID  string `json:"block_id"`
			Label    string `json:"label"`
			WindowID string `json:"window_id"`
		}
		var out []blk
		for _, w := range s.windows {
			for _, b := range w.blocks {
				out = append(out, blk{BlockID: b.id, Label: b.label, WindowID: w.id})
			}
		}
		return json.Marshal(map[string]any{"blocks": out})
	}
	if len(args) >= 4 && args[0] == "block" && args[1] == "close" && args[2] == "-s" {
		s, ok := m.sessions[args[3]]
		if !ok {
			return nil, fmt.Errorf("session %q not found", args[3])
		}
		target := args[4]
		for wi := range s.windows {
			filtered := s.windows[wi].blocks[:0]
			for _, b := range s.windows[wi].blocks {
				if b.id != target {
					filtered = append(filtered, b)
				}
			}
			s.windows[wi].blocks = filtered
		}
		return []byte("{}"), nil
	}
	if len(args) >= 4 && args[0] == "block" && args[1] == "spawn" && args[2] == "-s" {
		s, ok := m.sessions[args[3]]
		if !ok {
			return nil, fmt.Errorf("session %q not found", args[3])
		}
		label := ""
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-l" {
				label = args[i+1]
			}
		}
		if len(s.windows) > 0 {
			s.windows[0].blocks = append(s.windows[0].blocks, mockRexBlock{id: m.alloc("blk"), label: label})
		}
		return []byte("{}"), nil
	}
	if len(args) >= 5 && (args[0] == "send-text" || args[0] == "send-key") {
		return []byte(""), nil
	}
	if len(args) >= 5 && args[0] == "capture" {
		return []byte("captured-rex-output"), nil
	}
	return nil, fmt.Errorf("unhandled mock rex args: %v", args)
}

// --- Stateful Mock Tmux Runner ---

type mockTmuxRunner struct {
	mu       sync.Mutex
	nextID   int
	sessions map[string]*mockTmuxSession
}

type mockTmuxSession struct {
	id      string
	name    string
	windows []*mockTmuxWindow
}

type mockTmuxWindow struct {
	id     string
	name   string
	active bool
	panes  []*mockTmuxPane
}

type mockTmuxPane struct {
	id     string
	label  string
	winID  string
	active bool
	buf    string
}

func newMockTmuxRunner() *mockTmuxRunner {
	return &mockTmuxRunner{sessions: make(map[string]*mockTmuxSession)}
}

func (m *mockTmuxRunner) alloc(prefix string) string {
	m.nextID++
	return fmt.Sprintf("%s%d", prefix, m.nextID)
}

func (m *mockTmuxRunner) findPane(target string) (*mockTmuxWindow, *mockTmuxPane) {
	for _, s := range m.sessions {
		for _, w := range s.windows {
			for _, p := range w.panes {
				if p.id == target {
					return w, p
				}
			}
		}
	}
	return nil, nil
}

func (m *mockTmuxRunner) run(_ context.Context, _ string, args []string, _ []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(args) == 0 {
		return nil, fmt.Errorf("empty tmux args")
	}
	switch args[0] {
	case "new-session":
		name, winName := "", "main"
		for i := 0; i < len(args)-1; i++ {
			switch args[i] {
			case "-s":
				name = args[i+1]
			case "-n":
				winName = args[i+1]
			}
		}
		sid := m.alloc("$")
		wid := m.alloc("@")
		pid := m.alloc("%")
		m.sessions[name] = &mockTmuxSession{
			id:   sid,
			name: name,
			windows: []*mockTmuxWindow{{
				id: wid, name: winName, active: true,
				panes: []*mockTmuxPane{{id: pid, winID: wid, active: true}},
			}},
		}
		return []byte(fmt.Sprintf("%s\t%s\t%s\n", sid, wid, pid)), nil

	case "new-window":
		sessName, winName := "", "tab"
		for i := 0; i < len(args)-1; i++ {
			switch args[i] {
			case "-t":
				sessName = args[i+1]
			case "-n":
				winName = args[i+1]
			}
		}
		s := m.sessions[sessName]
		if s == nil {
			return nil, fmt.Errorf("session %q not found", sessName)
		}
		wid := m.alloc("@")
		pid := m.alloc("%")
		s.windows = append(s.windows, &mockTmuxWindow{
			id: wid, name: winName,
			panes: []*mockTmuxPane{{id: pid, winID: wid}},
		})
		return []byte(fmt.Sprintf("%s\t%s\n", wid, pid)), nil

	case "split-window":
		target := ""
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-t" {
				target = args[i+1]
			}
		}
		w, _ := m.findPane(target)
		if w == nil {
			return nil, fmt.Errorf("target pane %q not found", target)
		}
		pid := m.alloc("%")
		w.panes = append(w.panes, &mockTmuxPane{id: pid, winID: w.id})
		return []byte(pid + "\n"), nil

	case "select-pane":
		target, title := "", ""
		for i := 0; i < len(args)-1; i++ {
			switch args[i] {
			case "-t":
				target = args[i+1]
			case "-T":
				title = args[i+1]
			}
		}
		if _, p := m.findPane(target); p != nil && title != "" {
			p.label = title
		}
		return nil, nil

	case "set-option":
		return nil, nil

	case "respawn-pane":
		return nil, nil

	case "list-sessions":
		var lines []string
		for _, s := range m.sessions {
			lines = append(lines, fmt.Sprintf("%s\t%s", s.id, s.name))
		}
		return []byte(strings.Join(lines, "\n")), nil

	case "list-windows":
		sessName := ""
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-t" {
				sessName = args[i+1]
			}
		}
		s := m.sessions[sessName]
		if s == nil {
			return nil, fmt.Errorf("session %q not found", sessName)
		}
		var lines []string
		for _, w := range s.windows {
			act := "0"
			if w.active {
				act = "1"
			}
			lines = append(lines, fmt.Sprintf("%s\t%s\t%s", w.id, w.name, act))
		}
		return []byte(strings.Join(lines, "\n")), nil

	case "list-panes":
		sessName := ""
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-t" {
				sessName = args[i+1]
			}
		}
		sessName = strings.SplitN(sessName, ":", 2)[0]
		s := m.sessions[sessName]
		if s == nil {
			return nil, fmt.Errorf("session %q not found", sessName)
		}
		var lines []string
		for _, w := range s.windows {
			for _, p := range w.panes {
				act := "0"
				if p.active {
					act = "1"
				}
				lines = append(lines, fmt.Sprintf("%s\t%s\t%s\t%s\t1234\t%s", w.id, p.id, p.label, p.label, act))
			}
		}
		return []byte(strings.Join(lines, "\n")), nil

	case "select-window":
		return nil, nil

	case "kill-window":
		target := ""
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-t" {
				target = args[i+1]
			}
		}
		parts := strings.SplitN(target, ":", 2)
		if s := m.sessions[parts[0]]; s != nil && len(parts) == 2 {
			filtered := s.windows[:0]
			for _, w := range s.windows {
				if w.id != parts[1] {
					filtered = append(filtered, w)
				}
			}
			s.windows = filtered
		}
		return nil, nil

	case "kill-session":
		sessName := ""
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-t" {
				sessName = args[i+1]
			}
		}
		delete(m.sessions, sessName)
		return nil, nil

	case "kill-pane":
		return nil, nil

	case "send-keys":
		target := ""
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-t" {
				target = args[i+1]
			}
		}
		if _, p := m.findPane(target); p != nil {
			p.buf += args[len(args)-1]
		}
		return nil, nil

	case "capture-pane":
		target := ""
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-t" {
				target = args[i+1]
			}
		}
		if _, p := m.findPane(target); p != nil {
			return []byte(p.buf), nil
		}
		return []byte(""), nil
	}
	return nil, fmt.Errorf("unhandled mock tmux args: %v", args)
}
