package web

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultSnapshotRefreshTimeout caps a single background fleet/kanban refresh.
	DefaultSnapshotRefreshTimeout = 10 * time.Second
	// DefaultSnapshotStaleTTL is the age after which a warm snapshot triggers an
	// asynchronous background refresh while still serving the cached value immediately.
	DefaultSnapshotStaleTTL = DefaultPollInterval
	// DefaultSnapshotColdWait is the brief grace window on a cold cache miss so
	// fast in-memory providers populate the first response without blocking on slow I/O.
	DefaultSnapshotColdWait = 10 * time.Millisecond
	// DefaultSnapshotMaxEntries bounds the number of cached key variants in memory.
	DefaultSnapshotMaxEntries = 32
	// DefaultSnapshotMaxInflight bounds concurrent on-demand refresh goroutines.
	DefaultSnapshotMaxInflight = 8
)

type snapshotEntry[V any] struct {
	value     V
	updatedAt time.Time
}

type snapshotCacheOptions[K comparable, V any] struct {
	MaxEntries  int
	MaxInflight int
	StaleTTL    time.Duration
	Timeout     time.Duration
	ColdWait    time.Duration
	Fetch       func(ctx context.Context, key K) V
}

// snapshotCache serves immutable snapshots lock-free via atomic.Pointer while
// coalescing background refreshes and bounding memory to MaxEntries.
type snapshotCache[K comparable, V any] struct {
	snap        atomic.Pointer[map[K]snapshotEntry[V]]
	maxEntries  int
	maxInflight int
	staleTTL    time.Duration
	timeout     time.Duration
	coldWait    time.Duration
	fetch       func(ctx context.Context, key K) V

	mu       sync.Mutex
	inflight map[K]chan struct{}
	closed   bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newSnapshotCache[K comparable, V any](opts snapshotCacheOptions[K, V]) *snapshotCache[K, V] {
	maxEntries := opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultSnapshotMaxEntries
	}
	maxInflight := opts.MaxInflight
	if maxInflight <= 0 {
		maxInflight = DefaultSnapshotMaxInflight
	}
	staleTTL := opts.StaleTTL
	if staleTTL <= 0 {
		staleTTL = DefaultSnapshotStaleTTL
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultSnapshotRefreshTimeout
	}
	coldWait := opts.ColdWait
	if coldWait <= 0 {
		coldWait = DefaultSnapshotColdWait
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &snapshotCache[K, V]{
		maxEntries:  maxEntries,
		maxInflight: maxInflight,
		staleTTL:    staleTTL,
		timeout:     timeout,
		coldWait:    coldWait,
		fetch:       opts.Fetch,
		inflight:    make(map[K]chan struct{}),
		ctx:         ctx,
		cancel:      cancel,
	}
}

// Get returns the cached snapshot for key immediately without blocking on slow
// discovery. On a cold cache miss, it kicks an asynchronous refresh (coalesced
// across callers) and waits up to coldWait before returning emptyFn().
func (c *snapshotCache[K, V]) Get(reqCtx context.Context, key K, emptyFn func() V) V {
	if m := c.snap.Load(); m != nil {
		if entry, ok := (*m)[key]; ok {
			if c.staleTTL > 0 && time.Since(entry.updatedAt) > c.staleTTL {
				c.triggerAsync(key)
			}
			return entry.value
		}
	}

	done, started := c.triggerAsync(key)
	if !started && done == nil {
		return emptyFn()
	}

	timer := time.NewTimer(c.coldWait)
	defer timer.Stop()
	select {
	case <-done:
		if m := c.snap.Load(); m != nil {
			if entry, ok := (*m)[key]; ok {
				return entry.value
			}
		}
	case <-timer.C:
	case <-reqCtx.Done():
	}
	return emptyFn()
}

func (c *snapshotCache[K, V]) triggerAsync(key K) (chan struct{}, bool) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, false
	}
	if ch, exists := c.inflight[key]; exists {
		c.mu.Unlock()
		return ch, true
	}
	if len(c.inflight) >= c.maxInflight {
		c.mu.Unlock()
		return nil, false
	}
	ch := make(chan struct{})
	c.inflight[key] = ch
	c.wg.Add(1)
	c.mu.Unlock()

	go func() {
		defer c.wg.Done()
		c.runRefresh(c.ctx, key, ch)
	}()
	return ch, true
}

// RefreshSync executes or joins an in-flight refresh for key synchronously under
// parentCtx, bounded by c.timeout. Used by the single background refresher loop.
func (c *snapshotCache[K, V]) RefreshSync(parentCtx context.Context, key K) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if ch, exists := c.inflight[key]; exists {
		c.mu.Unlock()
		select {
		case <-ch:
		case <-parentCtx.Done():
		}
		return
	}
	ch := make(chan struct{})
	c.inflight[key] = ch
	c.wg.Add(1)
	c.mu.Unlock()

	defer c.wg.Done()
	c.runRefresh(parentCtx, key, ch)
}

func (c *snapshotCache[K, V]) runRefresh(parentCtx context.Context, key K, ch chan struct{}) {
	defer func() {
		c.mu.Lock()
		delete(c.inflight, key)
		c.mu.Unlock()
		close(ch)
	}()

	if parentCtx.Err() != nil {
		return
	}

	rctx, cancel := context.WithTimeout(parentCtx, c.timeout)
	defer cancel()

	// Never hold c.mu while executing discovery/scans.
	val := c.fetch(rctx, key)
	if parentCtx.Err() != nil || c.ctx.Err() != nil {
		return
	}

	now := time.Now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	old := c.snap.Load()
	nextSize := 1
	if old != nil {
		nextSize = len(*old) + 1
	}
	next := make(map[K]snapshotEntry[V], nextSize)
	if old != nil {
		for k, v := range *old {
			next[k] = v
		}
	}
	next[key] = snapshotEntry[V]{value: val, updatedAt: now}
	for len(next) > c.maxEntries {
		var oldestKey K
		var oldestTime time.Time
		first := true
		for k, v := range next {
			if k == key {
				continue
			}
			if first || v.updatedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.updatedAt
				first = false
			}
		}
		if first {
			break
		}
		delete(next, oldestKey)
	}
	c.snap.Store(&next)
}

// Close cancels any in-flight refreshes and waits for all background refresh
// goroutines to exit cleanly.
func (c *snapshotCache[K, V]) Close() {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.cancel()
	}
	c.mu.Unlock()
	c.wg.Wait()
}
