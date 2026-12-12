package web

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"github.com/gofastercloud/bordersquirrel/internal/fleet"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type sseFrame struct {
	ID    string
	Event string
	Data  string
}

func readSSEFrames(ctx context.Context, body io.Reader, out chan<- sseFrame) {
	defer close(out)
	scanner := bufio.NewScanner(body)
	var cur sseFrame
	for scanner.Scan() {
		if ctx.Err() != nil {
			return
		}
		line := scanner.Text()
		if line == "" {
			if cur.Event != "" || cur.Data != "" {
				select {
				case out <- cur:
				case <-ctx.Done():
					return
				}
			}
			cur = sseFrame{}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "id:") {
			cur.ID = strings.TrimSpace(strings.TrimPrefix(line, "id:"))
		} else if strings.HasPrefix(line, "event:") {
			cur.Event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "data:") {
			cur.Data = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		}
	}
}

func TestSSERexEventsInstantDelivery(t *testing.T) {
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()

	client := fleet.NewRexEventClient(fleet.RexEventClientOptions{
		Host:              "local",
		All:               true,
		ReconcileInterval: 30 * time.Second,
		Opener: func(_ context.Context, _, _ string, _ bool) (io.ReadCloser, error) {
			return pr, nil
		},
	})
	eventsCh, unsub := client.Subscribe()
	defer unsub()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = client.Run(ctx)
	}()

	sseHub := NewSSEHub(5*time.Second, 64)
	defer sseHub.Close()

	srv := NewServer(Config{
		PollInterval:          30 * time.Second,
		ReconcilePollInterval: 30 * time.Second,
		EventDebounce:         5 * time.Millisecond,
	}, ServerDependencies{
		SSE:          sseHub,
		RexEvents:    eventsCh,
		Fleet:        stubFleetProvider{},
		AgentScanner: stubAgentScanner{},
		Kanban:       &DefaultKanbanProvider{Fleet: stubFleetProvider{}, Agents: stubAgentScanner{}},
	})

	ssePR, ssePW := io.Pipe()
	defer func() { _ = ssePR.Close() }()

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19501/api/v1/events", nil).WithContext(ctx)
	w := &pipeSSEWriter{header: make(http.Header), pw: ssePW}

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { _ = ssePW.Close() }()
		srv.Handler().ServeHTTP(w, req)
	}()

	// Wait for SSE client to subscribe before starting RunEventLoop.
	subDeadline := time.Now().Add(time.Second)
	for sseHub.ClientCount() == 0 && time.Now().Before(subDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if sseHub.ClientCount() != 1 {
		t.Fatalf("expected 1 connected SSE client, got %d", sseHub.ClientCount())
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		srv.RunEventLoop(ctx)
	}()

	frames := make(chan sseFrame, 32)
	go readSSEFrames(ctx, ssePR, frames)

	// Drain initial approvals.snapshot / fleet.tick from startup before measuring event latency.
	deadline := time.After(500 * time.Millisecond)
drainLoop:
	for {
		select {
		case <-frames:
		case <-deadline:
			break drainLoop
		}
	}

	start := time.Now()
	ndjson := strings.Join([]string{
		`{"type":"status_changed","session":"BS-Test","block_id":"b-1","status":"working"}`,
		`{"type":"block_created","session":"BS-Test","block_id":"b-2"}`,
		`{"type":"window_created","session":"BS-Test","window_id":"w-1"}`,
		`{"type":"session_created","session":"BS-New"}`,
	}, "\n") + "\n"
	if _, err := io.WriteString(pw, ndjson); err != nil {
		t.Fatalf("write NDJSON to pipe: %v", err)
	}

	gotKinds := make(map[fleet.RexEventKind]bool)
	gotFleetTick := false
	waitDeadline := time.After(1 * time.Second)
	for len(gotKinds) < 4 || !gotFleetTick {
		select {
		case f, ok := <-frames:
			if !ok {
				t.Fatal("SSE stream closed unexpectedly")
			}
			switch f.Event {
			case EventRexEvent:
				var ev fleet.RexEvent
				if err := json.Unmarshal([]byte(f.Data), &ev); err != nil {
					t.Fatalf("unmarshal rex_event: %v", err)
				}
				gotKinds[ev.Kind] = true
			case EventFleetTick:
				gotFleetTick = true
			}
		case <-waitDeadline:
			t.Fatalf("timed out waiting for instant SSE events (gotKinds=%v, gotFleetTick=%v)", gotKinds, gotFleetTick)
		}
	}
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("expected instant SSE delivery in ms, took %v", elapsed)
	}

	cancel()
	_ = pw.Close()
	wg.Wait()
}

func TestSSERexEventsFallbackAndReconnectRecovery(t *testing.T) {
	var attempts atomic.Int32
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()

	client := fleet.NewRexEventClient(fleet.RexEventClientOptions{
		Host:              "local",
		All:               true,
		InitialBackoff:    15 * time.Millisecond,
		MaxBackoff:        30 * time.Millisecond,
		ReconcileInterval: 30 * time.Second,
		Opener: func(_ context.Context, _, _ string, _ bool) (io.ReadCloser, error) {
			n := attempts.Add(1)
			if n <= 2 {
				return nil, errors.New("rex daemon unavailable")
			}
			return pr, nil
		},
	})
	eventsCh, unsub := client.Subscribe()
	defer unsub()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = client.Run(ctx)
	}()

	sseHub := NewSSEHub(5*time.Second, 64)
	defer sseHub.Close()

	srv := NewServer(Config{
		PollInterval:          20 * time.Millisecond,
		ReconcilePollInterval: 30 * time.Second,
		EventDebounce:         5 * time.Millisecond,
	}, ServerDependencies{
		SSE:          sseHub,
		RexEvents:    eventsCh,
		Fleet:        stubFleetProvider{},
		AgentScanner: stubAgentScanner{},
		Kanban:       &DefaultKanbanProvider{Fleet: stubFleetProvider{}, Agents: stubAgentScanner{}},
	})

	ssePR, ssePW := io.Pipe()
	defer func() { _ = ssePR.Close() }()

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19501/api/v1/events", nil).WithContext(ctx)
	w := &pipeSSEWriter{header: make(http.Header), pw: ssePW}

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { _ = ssePW.Close() }()
		srv.Handler().ServeHTTP(w, req)
	}()

	subDeadline := time.Now().Add(time.Second)
	for sseHub.ClientCount() == 0 && time.Now().Before(subDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if sseHub.ClientCount() != 1 {
		t.Fatalf("expected 1 connected SSE client, got %d", sseHub.ClientCount())
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		srv.RunEventLoop(ctx)
	}()

	frames := make(chan sseFrame, 64)
	go readSSEFrames(ctx, ssePR, frames)

	// 1. Verify fallback polling emits fleet.tick even while rex events fails to open.
	fallbackTicks := 0
	fallbackDeadline := time.After(1 * time.Second)
	for fallbackTicks < 2 {
		select {
		case f, ok := <-frames:
			if !ok {
				t.Fatal("SSE stream closed during fallback")
			}
			if f.Event == EventFleetTick {
				fallbackTicks++
			}
		case <-fallbackDeadline:
			t.Fatalf("expected fallback fleet.tick events while rex events down, got %d", fallbackTicks)
		}
	}

	// 2. Once Opener recovers (attempt 3), write an event and verify instant delivery.
	if _, err := io.WriteString(pw, `{"type":"status_changed","session":"BS-Recovered","status":"waiting"}`+"\n"); err != nil {
		t.Fatalf("write recovered event: %v", err)
	}

	recoverDeadline := time.After(1 * time.Second)
	gotRecovered := false
	for !gotRecovered {
		select {
		case f, ok := <-frames:
			if !ok {
				t.Fatal("SSE stream closed during recovery")
			}
			if f.Event == EventRexEvent {
				var ev fleet.RexEvent
				if err := json.Unmarshal([]byte(f.Data), &ev); err != nil {
					t.Fatalf("unmarshal recovered rex_event: %v", err)
				}
				if ev.Session == "BS-Recovered" && ev.Status == "waiting" {
					gotRecovered = true
				}
			}
		case <-recoverDeadline:
			t.Fatal("timed out waiting for recovered rex_event")
		}
	}

	cancel()
	_ = pw.Close()
	wg.Wait()
}
