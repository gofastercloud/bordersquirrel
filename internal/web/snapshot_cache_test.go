package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofastercloud/bordersquirrel/internal/fleet"
)

type slowBlockingFleetProvider struct {
	delay   time.Duration
	calls   atomic.Int64
	report  fleet.FleetReport
	release chan struct{}
}

func (p *slowBlockingFleetProvider) Discover(ctx context.Context, _ string) fleet.FleetReport {
	p.calls.Add(1)
	if p.release != nil {
		select {
		case <-p.release:
		case <-ctx.Done():
			return fleet.FleetReport{}
		}
		return p.report
	}
	timer := time.NewTimer(p.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return p.report
	case <-ctx.Done():
		return fleet.FleetReport{}
	}
}

type slowBlockingKanbanProvider struct {
	delay   time.Duration
	calls   atomic.Int64
	resp    KanbanResponse
	release chan struct{}
}

func (p *slowBlockingKanbanProvider) BuildBoard(ctx context.Context, project, sessionFilter string) KanbanResponse {
	p.calls.Add(1)
	if p.release != nil {
		select {
		case <-p.release:
		case <-ctx.Done():
			return emptyKanbanResponse(project, sessionFilter, false)
		}
		return p.resp
	}
	timer := time.NewTimer(p.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return p.resp
	case <-ctx.Done():
		return emptyKanbanResponse(project, sessionFilter, false)
	}
}

func TestFleetAndKanbanNeverBlockOnSlowFetcher(t *testing.T) {
	// Not parallel so CPU-heavy crypto tests cannot skew the <50ms latency budget.

	fleetProv := &slowBlockingFleetProvider{delay: 5 * time.Second}
	kanbanProv := &slowBlockingKanbanProvider{delay: 5 * time.Second}

	srv := NewServer(Config{Project: "bordersquirrel"}, ServerDependencies{
		Fleet:  fleetProv,
		Kanban: kanbanProv,
	})
	defer srv.Close()

	// Cold start: both endpoints must return valid loading JSON in <50ms even
	// when the underlying providers block for 5s.
	startFleet := time.Now()
	fleetRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(fleetRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/fleet", nil))
	fleetElapsed := time.Since(startFleet)
	if fleetRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/fleet status = %d, want 200", fleetRec.Code)
	}
	if fleetElapsed >= 50*time.Millisecond {
		t.Fatalf("GET /api/v1/fleet took %v, want <50ms", fleetElapsed)
	}
	var fleetBody FleetAPIResponse
	if err := json.Unmarshal(fleetRec.Body.Bytes(), &fleetBody); err != nil {
		t.Fatalf("unmarshal fleet: %v", err)
	}
	if !fleetBody.Loading || fleetBody.Sessions == nil || fleetBody.Projects == nil {
		t.Errorf("expected valid loading FleetAPIResponse, got %+v", fleetBody)
	}

	startKanban := time.Now()
	kanbanRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(kanbanRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/kanban", nil))
	kanbanElapsed := time.Since(startKanban)
	if kanbanRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/kanban status = %d, want 200", kanbanRec.Code)
	}
	if kanbanElapsed >= 50*time.Millisecond {
		t.Fatalf("GET /api/v1/kanban took %v, want <50ms", kanbanElapsed)
	}
	var kanbanBody KanbanResponse
	if err := json.Unmarshal(kanbanRec.Body.Bytes(), &kanbanBody); err != nil {
		t.Fatalf("unmarshal kanban: %v", err)
	}
	if !kanbanBody.Loading || len(kanbanBody.Columns) != 6 || kanbanBody.Sessions == nil {
		t.Errorf("expected valid loading KanbanResponse, got %+v", kanbanBody)
	}
}

func TestSnapshotCacheCoalescesAndPopulatesSubsequentRequests(t *testing.T) {
	t.Parallel()

	fleetRelease := make(chan struct{})
	fleetProv := &slowBlockingFleetProvider{
		release: fleetRelease,
		report: fleet.FleetReport{
			Project: "bordersquirrel",
			Sessions: []fleet.FleetSession{
				{Host: "local", Session: "BS-bordersquirrel", Project: "bordersquirrel", State: "working"},
			},
		},
	}
	kanbanRelease := make(chan struct{})
	kanbanProv := &slowBlockingKanbanProvider{
		release: kanbanRelease,
		resp: KanbanResponse{
			GeneratedAt: time.Now().UTC(),
			Project:     "bordersquirrel",
			Sessions:    []KanbanSession{{Session: "BS-bordersquirrel", Parity: "up_to_date"}},
			Columns:     emptyKanbanColumns(),
		},
	}

	srv := NewServer(Config{Project: "bordersquirrel"}, ServerDependencies{
		Fleet:  fleetProv,
		Kanban: kanbanProv,
	})
	defer srv.Close()

	// Fire 8 concurrent cold-start requests per endpoint; all must return quickly
	// and coalesce into a single background refresh per endpoint.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/fleet", nil))
			if rec.Code != http.StatusOK {
				t.Errorf("fleet status = %d", rec.Code)
			}
		}()
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/kanban", nil))
			if rec.Code != http.StatusOK {
				t.Errorf("kanban status = %d", rec.Code)
			}
		}()
	}
	wg.Wait()

	if got := fleetProv.calls.Load(); got != 1 {
		t.Fatalf("fleet Discover calls = %d, want 1 (coalesced)", got)
	}
	if got := kanbanProv.calls.Load(); got != 1 {
		t.Fatalf("kanban BuildBoard calls = %d, want 1 (coalesced)", got)
	}

	// Unblock the background refreshes and verify subsequent requests receive
	// the populated snapshots immediately without re-invoking providers.
	close(fleetRelease)
	close(kanbanRelease)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		fRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(fRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/fleet", nil))
		var fBody FleetAPIResponse
		if err := json.Unmarshal(fRec.Body.Bytes(), &fBody); err == nil && !fBody.Loading && len(fBody.Sessions) == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	fRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(fRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/fleet", nil))
	var fBody FleetAPIResponse
	if err := json.Unmarshal(fRec.Body.Bytes(), &fBody); err != nil {
		t.Fatalf("unmarshal fleet: %v", err)
	}
	if fBody.Loading || len(fBody.Sessions) != 1 || fBody.Sessions[0].Session != "BS-bordersquirrel" {
		t.Fatalf("expected populated fleet response, got %+v", fBody)
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		kRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(kRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/kanban", nil))
		var kBody KanbanResponse
		if err := json.Unmarshal(kRec.Body.Bytes(), &kBody); err == nil && !kBody.Loading && len(kBody.Sessions) == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	kRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(kRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/kanban", nil))
	var kBody KanbanResponse
	if err := json.Unmarshal(kRec.Body.Bytes(), &kBody); err != nil {
		t.Fatalf("unmarshal kanban: %v", err)
	}
	if kBody.Loading || len(kBody.Sessions) != 1 || kBody.Sessions[0].Session != "BS-bordersquirrel" {
		t.Fatalf("expected populated kanban response, got %+v", kBody)
	}
}

func TestSnapshotCacheBoundedEntries(t *testing.T) {
	t.Parallel()

	cache := newSnapshotCache(snapshotCacheOptions[string, int]{
		MaxEntries: 4,
		StaleTTL:   time.Minute,
		Timeout:    time.Second,
		ColdWait:   10 * time.Millisecond,
		Fetch: func(_ context.Context, key string) int {
			return len(key)
		},
	})
	defer cache.Close()

	for i := 0; i < 12; i++ {
		cache.RefreshSync(context.Background(), fmt.Sprintf("proj-%02d", i))
	}

	m := cache.snap.Load()
	if m == nil {
		t.Fatal("expected populated snapshot map")
	}
	if len(*m) > 4 {
		t.Fatalf("snapshot map len = %d, want <= 4", len(*m))
	}
}

func TestRunEventLoopSnapshotRefresherCleanShutdown(t *testing.T) {
	// Not parallel because we measure runtime.NumGoroutine() delta.
	fleetProv := &slowBlockingFleetProvider{
		delay: 5 * time.Millisecond,
		report: fleet.FleetReport{
			Project:  "bordersquirrel",
			Sessions: []fleet.FleetSession{{Host: "local", Session: "BS-1", State: "working"}},
		},
	}
	kanbanProv := &slowBlockingKanbanProvider{
		delay: 5 * time.Millisecond,
		resp: KanbanResponse{
			GeneratedAt: time.Now().UTC(),
			Project:     "bordersquirrel",
			Sessions:    []KanbanSession{{Session: "BS-1", Parity: "up_to_date"}},
			Columns:     emptyKanbanColumns(),
		},
	}

	baseGoroutines := runtime.NumGoroutine()

	srv := NewServer(Config{
		Project:      "bordersquirrel",
		PollInterval: 20 * time.Millisecond,
	}, ServerDependencies{
		Fleet:  fleetProv,
		Kanban: kanbanProv,
	})

	ctx, cancel := context.WithCancel(context.Background())
	loopDone := make(chan struct{})
	go func() {
		srv.RunEventLoop(ctx)
		close(loopDone)
	}()

	// Wait for the background refresher to populate at least one snapshot.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if fleetProv.calls.Load() >= 1 && kanbanProv.calls.Load() >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	cancel()
	select {
	case <-loopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("RunEventLoop did not exit cleanly after context cancellation")
	}
	srv.Close()

	// Allow runtime scheduler to reap exited goroutines.
	var leaked int
	for i := 0; i < 40; i++ {
		runtime.Gosched()
		leaked = runtime.NumGoroutine() - baseGoroutines
		if leaked <= 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if leaked > 0 {
		t.Fatalf("goroutine leak detected: %d goroutines above baseline (%d)", leaked, baseGoroutines)
	}
}
