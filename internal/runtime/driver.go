// Package runtime provides a pure-Go stdlib abstraction over terminal
// multiplexer backends (Rex, tmux, and an in-memory headless driver).
package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// RuntimeKind identifies a terminal multiplexer driver implementation.
type RuntimeKind string

const (
	KindRex      RuntimeKind = "rex"
	KindTmux     RuntimeKind = "tmux"
	KindHeadless RuntimeKind = "headless"
)

// ErrUnsupported indicates that a feature is not supported by the active runtime.
var ErrUnsupported = errors.New("unsupported by runtime")

// Capabilities describes runtime-specific features and clean degradation paths.
type Capabilities struct {
	Runtime           RuntimeKind `json:"runtime"`
	MultiTab          bool        `json:"multi_tab"`
	FloatingLayers    bool        `json:"floating_layers"`
	LuaCommandPalette bool        `json:"lua_command_palette"`
	PopupFallback     bool        `json:"popup_fallback"`
	WebPWAFallback    bool        `json:"web_pwa_fallback"`
	NativePTY         bool        `json:"native_pty"`
	EventStreaming    bool        `json:"event_streaming"`
}

// DegradeHint returns an actionable fallback description for Rex-only features
// when running on a non-Rex runtime.
func (c Capabilities) DegradeHint(feature string) string {
	switch strings.ToLower(strings.TrimSpace(feature)) {
	case "floating_layers", "review_layer":
		if c.FloatingLayers {
			return ""
		}
		if c.PopupFallback {
			return fmt.Sprintf("floating review layers are unavailable on %s: degrading to popup/split pane or `bsq web` PWA", c.Runtime)
		}
		return fmt.Sprintf("floating review layers are unavailable on %s: degrading to `bsq web` PWA", c.Runtime)
	case "lua_command_palette", "lua_palette":
		if c.LuaCommandPalette {
			return ""
		}
		if c.PopupFallback {
			return fmt.Sprintf("Lua command palette is unavailable on %s: degrading to tmux popup/keybinding or `bsq web` PWA", c.Runtime)
		}
		return fmt.Sprintf("Lua command palette is unavailable on %s: degrading to `bsq web` PWA", c.Runtime)
	default:
		return ""
	}
}

// LayoutNode represents either a leaf pane or a binary split in a workspace layout.
type LayoutNode struct {
	Pane      string      `json:"pane,omitempty"`
	Direction string      `json:"direction,omitempty"`
	Percent   float64     `json:"percent,omitempty"`
	Before    *LayoutNode `json:"before,omitempty"`
	After     *LayoutNode `json:"after,omitempty"`
}

// PaneSpec configures a single terminal pane within a window.
type PaneSpec struct {
	Label            string            `json:"label"`
	Cwd              string            `json:"cwd,omitempty"`
	Command          []string          `json:"command,omitempty"`
	Env              map[string]string `json:"env,omitempty"`
	ExitOnCompletion bool              `json:"exit_on_completion,omitempty"`
}

// WindowSpec configures a window (tab) and its pane layout.
type WindowSpec struct {
	Label  string              `json:"label,omitempty"`
	Focus  bool                `json:"focus,omitempty"`
	Layout LayoutNode          `json:"layout"`
	Panes  map[string]PaneSpec `json:"panes,omitempty"`
}

// SessionSpec configures a new runtime session.
type SessionSpec struct {
	Label          string       `json:"label"`
	InitialWindows []WindowSpec `json:"initial_windows"`
}

// PaneInfo describes a live pane in a runtime session.
type PaneInfo struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	WindowID string `json:"window_id,omitempty"`
	PID      int    `json:"pid,omitempty"`
	PGID     int    `json:"pgid,omitempty"`
	Active   bool   `json:"active,omitempty"`
}

// LayerInfo describes a floating layer (Rex-specific).
type LayerInfo struct {
	ID     string     `json:"id"`
	Kind   string     `json:"kind,omitempty"`
	State  string     `json:"state,omitempty"`
	Bounds [4]float64 `json:"bounds,omitempty"`
}

// WindowInfo describes a window (tab) within a session.
type WindowInfo struct {
	ID            string      `json:"id"`
	Label         string      `json:"label"`
	FocusedPaneID string      `json:"focused_pane_id,omitempty"`
	Panes         []PaneInfo  `json:"panes,omitempty"`
	Layers        []LayerInfo `json:"layers,omitempty"`
}

// SessionInfo describes a live runtime session.
type SessionInfo struct {
	ID             string       `json:"id"`
	Label          string       `json:"label"`
	Runtime        RuntimeKind  `json:"runtime"`
	ActiveWindowID string       `json:"active_window_id,omitempty"`
	Windows        []WindowInfo `json:"windows,omitempty"`
}

// CaptureOptions configures pane output capture.
type CaptureOptions struct {
	Lines int
	Trim  bool
}

// EventKind classifies runtime lifecycle and I/O events.
type EventKind string

const (
	EventSessionCreated EventKind = "session.created"
	EventSessionKilled  EventKind = "session.killed"
	EventWindowOpened   EventKind = "window.opened"
	EventWindowClosed   EventKind = "window.closed"
	EventPaneRespawned  EventKind = "pane.respawned"
	EventPaneClosed     EventKind = "pane.closed"
	EventPaneInput      EventKind = "pane.input"
)

// Event represents a runtime-agnostic lifecycle or input notification.
type Event struct {
	Kind      EventKind `json:"kind"`
	Session   string    `json:"session,omitempty"`
	Window    string    `json:"window,omitempty"`
	Pane      string    `json:"pane,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// EventStream delivers runtime events until closed or context cancellation.
type EventStream interface {
	Events() <-chan Event
	Close() error
}

// Driver abstracts terminal multiplexer operations across Rex, tmux, and headless runtimes.
type Driver interface {
	Name() RuntimeKind
	Capabilities() Capabilities

	CreateSession(ctx context.Context, spec SessionSpec) (SessionInfo, error)
	OpenWindow(ctx context.Context, session string, spec WindowSpec) (WindowInfo, error)
	CloseWindow(ctx context.Context, session, windowID string) error
	FocusWindow(ctx context.Context, session, windowID string) error
	ListSessions(ctx context.Context) ([]SessionInfo, error)
	InspectSession(ctx context.Context, session string) (SessionInfo, error)
	KillSession(ctx context.Context, session string) error

	ListPanes(ctx context.Context, session, window string) ([]PaneInfo, error)
	RespawnPane(ctx context.Context, session, window, paneLabel string, spec PaneSpec) (PaneInfo, error)
	ClosePane(ctx context.Context, session, paneID string) error

	SendText(ctx context.Context, session, target, text string) error
	SendKey(ctx context.Context, session, target, key string) error
	CapturePane(ctx context.Context, session, target string, opts CaptureOptions) (string, error)

	SubscribeEvents(ctx context.Context) (EventStream, error)
}

// CommandRunner executes external CLI commands with optional stdin.
type CommandRunner func(ctx context.Context, name string, args []string, stdin []byte) ([]byte, error)

// DefaultCommandRunner executes external commands via os/exec.
func DefaultCommandRunner(ctx context.Context, name string, args []string, stdin []byte) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
		}
		return out, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return out, nil
}

type driverConfig struct {
	runner     CommandRunner
	tmuxSocket string
	tmuxBin    string
	rexBin     string
}

// DriverOption configures a Driver created via NewDriver.
type DriverOption func(*driverConfig)

// WithCommandRunner overrides the external command runner used by RexDriver and TmuxDriver.
func WithCommandRunner(runner CommandRunner) DriverOption {
	return func(c *driverConfig) {
		if runner != nil {
			c.runner = runner
		}
	}
}

// WithTmuxSocket configures an isolated tmux server socket (`tmux -L <socket>`).
func WithTmuxSocket(socket string) DriverOption {
	return func(c *driverConfig) {
		c.tmuxSocket = strings.TrimSpace(socket)
	}
}

// WithTmuxBinary overrides the tmux executable name or path.
func WithTmuxBinary(bin string) DriverOption {
	return func(c *driverConfig) {
		if strings.TrimSpace(bin) != "" {
			c.tmuxBin = strings.TrimSpace(bin)
		}
	}
}

// WithRexBinary overrides the rex executable name or path.
func WithRexBinary(bin string) DriverOption {
	return func(c *driverConfig) {
		if strings.TrimSpace(bin) != "" {
			c.rexBin = strings.TrimSpace(bin)
		}
	}
}

// NewDriver constructs a Driver for kind ("rex", "tmux", or "headless").
// Empty kind defaults to "rex".
func NewDriver(kind string, opts ...DriverOption) (Driver, error) {
	cfg := driverConfig{
		runner:  DefaultCommandRunner,
		tmuxBin: "tmux",
		rexBin:  "rex",
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	normalized := strings.ToLower(strings.TrimSpace(kind))
	if normalized == "" {
		normalized = string(KindRex)
	}
	switch RuntimeKind(normalized) {
	case KindRex:
		return newRexDriver(cfg), nil
	case KindTmux:
		return newTmuxDriver(cfg), nil
	case KindHeadless:
		return newHeadlessDriver(), nil
	default:
		return nil, fmt.Errorf("unknown runtime %q: must be %q, %q, or %q", kind, KindRex, KindTmux, KindHeadless)
	}
}

type eventBroker struct {
	mu   sync.Mutex
	subs map[*chanEventStream]struct{}
}

func newEventBroker() *eventBroker {
	return &eventBroker{subs: make(map[*chanEventStream]struct{})}
}

func (b *eventBroker) subscribe(ctx context.Context) EventStream {
	if ctx == nil {
		ctx = context.Background()
	}
	s := &chanEventStream{
		ch:     make(chan Event, 32),
		broker: b,
	}
	b.mu.Lock()
	b.subs[s] = struct{}{}
	b.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	return s
}

func (b *eventBroker) publish(ev Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.subs {
		select {
		case s.ch <- ev:
		default:
			// Drop oldest buffered event to avoid blocking callers on slow consumers.
			select {
			case <-s.ch:
			default:
			}
			select {
			case s.ch <- ev:
			default:
			}
		}
	}
}

type chanEventStream struct {
	ch     chan Event
	broker *eventBroker
	once   sync.Once
}

func (s *chanEventStream) Events() <-chan Event { return s.ch }

func (s *chanEventStream) Close() error {
	s.once.Do(func() {
		s.broker.mu.Lock()
		delete(s.broker.subs, s)
		s.broker.mu.Unlock()
		close(s.ch)
	})
	return nil
}
