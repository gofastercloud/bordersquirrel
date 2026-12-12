package runtime

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// HeadlessPTYDriver is a pure-Go in-memory Driver implementation for headless
// CI and deterministic contract verification without requiring Rex or tmux.
type HeadlessPTYDriver struct {
	mu       sync.RWMutex
	nextID   int
	sessions map[string]*headlessSession
	events   *eventBroker
}

type headlessSession struct {
	id             string
	label          string
	activeWindowID string
	windowOrder    []string
	windows        map[string]*headlessWindow
}

type headlessWindow struct {
	id            string
	label         string
	focusedPaneID string
	paneOrder     []string
	panes         map[string]*headlessPane
}

type headlessPane struct {
	id       string
	label    string
	windowID string
	pid      int
	pgid     int
	spec     PaneSpec
	buffer   strings.Builder
}

func newHeadlessDriver() *HeadlessPTYDriver {
	return &HeadlessPTYDriver{
		sessions: make(map[string]*headlessSession),
		events:   newEventBroker(),
	}
}

func (d *HeadlessPTYDriver) Name() RuntimeKind { return KindHeadless }

func (d *HeadlessPTYDriver) Capabilities() Capabilities {
	return Capabilities{
		Runtime:           KindHeadless,
		MultiTab:          true,
		FloatingLayers:    false,
		LuaCommandPalette: false,
		PopupFallback:     false,
		WebPWAFallback:    true,
		NativePTY:         false,
		EventStreaming:    true,
	}
}

func (d *HeadlessPTYDriver) SubscribeEvents(ctx context.Context) (EventStream, error) {
	return d.events.subscribe(ctx), nil
}

func (d *HeadlessPTYDriver) allocID(prefix string) string {
	d.nextID++
	return fmt.Sprintf("%s-%d", prefix, d.nextID)
}

func collectLayoutLeaves(node LayoutNode, specs map[string]PaneSpec) ([]PaneSpec, error) {
	if pane := strings.TrimSpace(node.Pane); pane != "" {
		spec, ok := specs[pane]
		if !ok {
			spec = PaneSpec{Label: pane}
		}
		if strings.TrimSpace(spec.Label) == "" {
			spec.Label = pane
		}
		return []PaneSpec{spec}, nil
	}
	if node.Before == nil || node.After == nil {
		return nil, errors.New("split layout node requires before and after children")
	}
	dir := strings.ToLower(strings.TrimSpace(node.Direction))
	if dir != "h" && dir != "horizontal" && dir != "v" && dir != "vertical" {
		return nil, fmt.Errorf("invalid split direction %q", node.Direction)
	}
	left, err := collectLayoutLeaves(*node.Before, specs)
	if err != nil {
		return nil, err
	}
	right, err := collectLayoutLeaves(*node.After, specs)
	if err != nil {
		return nil, err
	}
	return append(left, right...), nil
}

func (d *HeadlessPTYDriver) CreateSession(ctx context.Context, spec SessionSpec) (SessionInfo, error) {
	label := strings.TrimSpace(spec.Label)
	if label == "" {
		return SessionInfo{}, errors.New("session label is required")
	}
	if len(spec.InitialWindows) == 0 {
		return SessionInfo{}, errors.New("at least one initial window is required")
	}

	d.mu.Lock()
	if _, exists := d.sessions[label]; exists {
		d.mu.Unlock()
		return SessionInfo{}, fmt.Errorf("session %q already exists", label)
	}
	sess := &headlessSession{
		id:      d.allocID("hsess"),
		label:   label,
		windows: make(map[string]*headlessWindow),
	}
	for i, w := range spec.InitialWindows {
		win, err := d.buildWindowLocked(w)
		if err != nil {
			d.mu.Unlock()
			return SessionInfo{}, err
		}
		sess.windows[win.id] = win
		sess.windowOrder = append(sess.windowOrder, win.id)
		if i == 0 || w.Focus {
			sess.activeWindowID = win.id
		}
	}
	d.sessions[label] = sess
	info := sess.toInfo()
	d.mu.Unlock()

	d.events.publish(Event{
		Kind:    EventSessionCreated,
		Session: label,
		Detail:  info.ID,
	})
	return info, nil
}

func (d *HeadlessPTYDriver) buildWindowLocked(spec WindowSpec) (*headlessWindow, error) {
	leaves, err := collectLayoutLeaves(spec.Layout, spec.Panes)
	if err != nil {
		return nil, err
	}
	winLabel := strings.TrimSpace(spec.Label)
	if winLabel == "" {
		winLabel = "main"
	}
	win := &headlessWindow{
		id:    d.allocID("hwin"),
		label: winLabel,
		panes: make(map[string]*headlessPane, len(leaves)),
	}
	for i, leaf := range leaves {
		pid := d.nextID + 1000
		p := &headlessPane{
			id:       d.allocID("hpane"),
			label:    leaf.Label,
			windowID: win.id,
			pid:      pid,
			pgid:     pid,
			spec:     leaf,
		}
		if len(leaf.Command) > 0 {
			p.buffer.WriteString("$ " + strings.Join(leaf.Command, " ") + "\n")
		}
		win.panes[p.id] = p
		win.paneOrder = append(win.paneOrder, p.id)
		if i == 0 || strings.EqualFold(leaf.Label, "orchestrator") {
			win.focusedPaneID = p.id
		}
	}
	return win, nil
}

func (d *HeadlessPTYDriver) findSessionLocked(session string) (*headlessSession, error) {
	session = strings.TrimSpace(session)
	if session == "" {
		return nil, errors.New("session is required")
	}
	if s, ok := d.sessions[session]; ok {
		return s, nil
	}
	for _, s := range d.sessions {
		if s.id == session {
			return s, nil
		}
	}
	return nil, fmt.Errorf("session %q not found", session)
}

func (d *HeadlessPTYDriver) OpenWindow(ctx context.Context, session string, spec WindowSpec) (WindowInfo, error) {
	d.mu.Lock()
	sess, err := d.findSessionLocked(session)
	if err != nil {
		d.mu.Unlock()
		return WindowInfo{}, err
	}
	win, err := d.buildWindowLocked(spec)
	if err != nil {
		d.mu.Unlock()
		return WindowInfo{}, err
	}
	sess.windows[win.id] = win
	sess.windowOrder = append(sess.windowOrder, win.id)
	if spec.Focus {
		sess.activeWindowID = win.id
	}
	info := win.toInfo()
	d.mu.Unlock()

	d.events.publish(Event{
		Kind:    EventWindowOpened,
		Session: sess.label,
		Window:  info.ID,
		Detail:  info.Label,
	})
	return info, nil
}

func (d *HeadlessPTYDriver) CloseWindow(ctx context.Context, session, windowID string) error {
	windowID = strings.TrimSpace(windowID)
	if windowID == "" {
		return errors.New("windowID is required")
	}
	d.mu.Lock()
	sess, err := d.findSessionLocked(session)
	if err != nil {
		d.mu.Unlock()
		return err
	}
	targetID := ""
	for _, wid := range sess.windowOrder {
		w := sess.windows[wid]
		if wid == windowID || strings.EqualFold(w.label, windowID) {
			targetID = wid
			break
		}
	}
	if targetID == "" {
		d.mu.Unlock()
		return fmt.Errorf("window %q not found in session %q", windowID, session)
	}
	delete(sess.windows, targetID)
	filtered := sess.windowOrder[:0]
	for _, wid := range sess.windowOrder {
		if wid != targetID {
			filtered = append(filtered, wid)
		}
	}
	sess.windowOrder = filtered
	if sess.activeWindowID == targetID {
		if len(sess.windowOrder) > 0 {
			sess.activeWindowID = sess.windowOrder[0]
		} else {
			sess.activeWindowID = ""
		}
	}
	sessLabel := sess.label
	d.mu.Unlock()

	d.events.publish(Event{
		Kind:    EventWindowClosed,
		Session: sessLabel,
		Window:  targetID,
	})
	return nil
}

func (d *HeadlessPTYDriver) FocusWindow(ctx context.Context, session, windowID string) error {
	windowID = strings.TrimSpace(windowID)
	if windowID == "" {
		return errors.New("windowID is required")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	sess, err := d.findSessionLocked(session)
	if err != nil {
		return err
	}
	for _, wid := range sess.windowOrder {
		w := sess.windows[wid]
		if wid == windowID || strings.EqualFold(w.label, windowID) {
			sess.activeWindowID = wid
			return nil
		}
	}
	return fmt.Errorf("window %q not found in session %q", windowID, session)
}

func (d *HeadlessPTYDriver) ListSessions(ctx context.Context) ([]SessionInfo, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	keys := make([]string, 0, len(d.sessions))
	for k := range d.sessions {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]SessionInfo, 0, len(keys))
	for _, k := range keys {
		out = append(out, d.sessions[k].toInfo())
	}
	return out, nil
}

func (d *HeadlessPTYDriver) InspectSession(ctx context.Context, session string) (SessionInfo, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	sess, err := d.findSessionLocked(session)
	if err != nil {
		return SessionInfo{}, err
	}
	return sess.toInfo(), nil
}

func (d *HeadlessPTYDriver) KillSession(ctx context.Context, session string) error {
	d.mu.Lock()
	sess, err := d.findSessionLocked(session)
	if err != nil {
		d.mu.Unlock()
		return err
	}
	label := sess.label
	delete(d.sessions, label)
	d.mu.Unlock()

	d.events.publish(Event{
		Kind:    EventSessionKilled,
		Session: label,
	})
	return nil
}

func (d *HeadlessPTYDriver) ListPanes(ctx context.Context, session, window string) ([]PaneInfo, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	sess, err := d.findSessionLocked(session)
	if err != nil {
		return nil, err
	}
	var panes []PaneInfo
	for _, wid := range sess.windowOrder {
		w := sess.windows[wid]
		if window != "" && wid != window && !strings.EqualFold(w.label, window) {
			continue
		}
		for _, pid := range w.paneOrder {
			p := w.panes[pid]
			panes = append(panes, p.toInfo(pid == w.focusedPaneID))
		}
	}
	return panes, nil
}

func (d *HeadlessPTYDriver) RespawnPane(ctx context.Context, session, window, paneLabel string, spec PaneSpec) (PaneInfo, error) {
	paneLabel = strings.TrimSpace(paneLabel)
	if paneLabel == "" {
		return PaneInfo{}, errors.New("paneLabel is required")
	}
	label := strings.TrimSpace(spec.Label)
	if label == "" {
		label = paneLabel
	}
	spec.Label = label

	d.mu.Lock()
	sess, err := d.findSessionLocked(session)
	if err != nil {
		d.mu.Unlock()
		return PaneInfo{}, err
	}
	var targetWin *headlessWindow
	for _, wid := range sess.windowOrder {
		w := sess.windows[wid]
		if window == "" || wid == window || strings.EqualFold(w.label, window) {
			for _, pid := range w.paneOrder {
				p := w.panes[pid]
				if p.id == paneLabel || strings.EqualFold(p.label, paneLabel) {
					p.label = label
					p.spec = spec
					p.pid = d.nextID + 1000
					d.nextID++
					p.pgid = p.pid
					p.buffer.Reset()
					if len(spec.Command) > 0 {
						p.buffer.WriteString("$ " + strings.Join(spec.Command, " ") + "\n")
					}
					info := p.toInfo(pid == w.focusedPaneID)
					sessLabel := sess.label
					winID := w.id
					d.mu.Unlock()

					d.events.publish(Event{
						Kind:    EventPaneRespawned,
						Session: sessLabel,
						Window:  winID,
						Pane:    label,
					})
					return info, nil
				}
			}
			if targetWin == nil {
				targetWin = w
			}
		}
	}
	if targetWin == nil && len(sess.windowOrder) > 0 {
		targetWin = sess.windows[sess.windowOrder[0]]
	}
	if targetWin == nil {
		d.mu.Unlock()
		return PaneInfo{}, fmt.Errorf("no window in session %q", session)
	}
	pid := d.nextID + 1000
	p := &headlessPane{
		id:       d.allocID("hpane"),
		label:    label,
		windowID: targetWin.id,
		pid:      pid,
		pgid:     pid,
		spec:     spec,
	}
	if len(spec.Command) > 0 {
		p.buffer.WriteString("$ " + strings.Join(spec.Command, " ") + "\n")
	}
	targetWin.panes[p.id] = p
	targetWin.paneOrder = append(targetWin.paneOrder, p.id)
	info := p.toInfo(false)
	sessLabel := sess.label
	winID := targetWin.id
	d.mu.Unlock()

	d.events.publish(Event{
		Kind:    EventPaneRespawned,
		Session: sessLabel,
		Window:  winID,
		Pane:    label,
	})
	return info, nil
}

func (d *HeadlessPTYDriver) ClosePane(ctx context.Context, session, paneID string) error {
	paneID = strings.TrimSpace(paneID)
	if paneID == "" {
		return errors.New("paneID is required")
	}
	d.mu.Lock()
	sess, err := d.findSessionLocked(session)
	if err != nil {
		d.mu.Unlock()
		return err
	}
	for _, wid := range sess.windowOrder {
		w := sess.windows[wid]
		for i, pid := range w.paneOrder {
			p := w.panes[pid]
			if pid == paneID || strings.EqualFold(p.label, paneID) {
				delete(w.panes, pid)
				w.paneOrder = append(w.paneOrder[:i], w.paneOrder[i+1:]...)
				if w.focusedPaneID == pid {
					if len(w.paneOrder) > 0 {
						w.focusedPaneID = w.paneOrder[0]
					} else {
						w.focusedPaneID = ""
					}
				}
				sessLabel := sess.label
				d.mu.Unlock()
				d.events.publish(Event{
					Kind:    EventPaneClosed,
					Session: sessLabel,
					Pane:    paneID,
				})
				return nil
			}
		}
	}
	d.mu.Unlock()
	return fmt.Errorf("pane %q not found in session %q", paneID, session)
}

func (d *HeadlessPTYDriver) findPaneLocked(session, target string) (*headlessSession, *headlessPane, error) {
	sess, err := d.findSessionLocked(session)
	if err != nil {
		return nil, nil, err
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, nil, errors.New("target pane is required")
	}
	for _, wid := range sess.windowOrder {
		w := sess.windows[wid]
		for _, pid := range w.paneOrder {
			p := w.panes[pid]
			if pid == target || strings.EqualFold(p.label, target) {
				return sess, p, nil
			}
		}
	}
	return nil, nil, fmt.Errorf("pane %q not found in session %q", target, session)
}

func (d *HeadlessPTYDriver) SendText(ctx context.Context, session, target, text string) error {
	d.mu.Lock()
	sess, p, err := d.findPaneLocked(session, target)
	if err != nil {
		d.mu.Unlock()
		return err
	}
	p.buffer.WriteString(text)
	sessLabel := sess.label
	d.mu.Unlock()

	d.events.publish(Event{
		Kind:    EventPaneInput,
		Session: sessLabel,
		Pane:    target,
		Detail:  "text",
	})
	return nil
}

func (d *HeadlessPTYDriver) SendKey(ctx context.Context, session, target, key string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return errors.New("key is required")
	}
	d.mu.Lock()
	sess, p, err := d.findPaneLocked(session, target)
	if err != nil {
		d.mu.Unlock()
		return err
	}
	if strings.EqualFold(key, "Enter") || strings.EqualFold(key, "Return") {
		p.buffer.WriteByte('\n')
	} else {
		p.buffer.WriteString(key)
	}
	sessLabel := sess.label
	d.mu.Unlock()

	d.events.publish(Event{
		Kind:    EventPaneInput,
		Session: sessLabel,
		Pane:    target,
		Detail:  "key:" + key,
	})
	return nil
}

func (d *HeadlessPTYDriver) CapturePane(ctx context.Context, session, target string, opts CaptureOptions) (string, error) {
	d.mu.RLock()
	_, p, err := d.findPaneLocked(session, target)
	if err != nil {
		d.mu.RUnlock()
		return "", err
	}
	content := p.buffer.String()
	d.mu.RUnlock()

	if opts.Lines > 0 {
		lines := strings.Split(content, "\n")
		if len(lines) > opts.Lines {
			lines = lines[len(lines)-opts.Lines:]
			content = strings.Join(lines, "\n")
		}
	}
	if opts.Trim {
		content = strings.TrimSpace(content)
	}
	return content, nil
}

func (s *headlessSession) toInfo() SessionInfo {
	info := SessionInfo{
		ID:             s.id,
		Label:          s.label,
		Runtime:        KindHeadless,
		ActiveWindowID: s.activeWindowID,
		Windows:        make([]WindowInfo, 0, len(s.windowOrder)),
	}
	for _, wid := range s.windowOrder {
		if w, ok := s.windows[wid]; ok {
			info.Windows = append(info.Windows, w.toInfo())
		}
	}
	return info
}

func (w *headlessWindow) toInfo() WindowInfo {
	wi := WindowInfo{
		ID:            w.id,
		Label:         w.label,
		FocusedPaneID: w.focusedPaneID,
		Panes:         make([]PaneInfo, 0, len(w.paneOrder)),
	}
	for _, pid := range w.paneOrder {
		if p, ok := w.panes[pid]; ok {
			wi.Panes = append(wi.Panes, p.toInfo(pid == w.focusedPaneID))
		}
	}
	return wi
}

func (p *headlessPane) toInfo(active bool) PaneInfo {
	return PaneInfo{
		ID:       p.id,
		Label:    p.label,
		WindowID: p.windowID,
		PID:      p.pid,
		PGID:     p.pgid,
		Active:   active,
	}
}
