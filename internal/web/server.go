package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gofastercloud/bordersquirrel/internal/fleet"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Default tuneable values for Config.
const (
	DefaultListenAddr            = "127.0.0.1:19501"
	DefaultPollInterval          = 2 * time.Second
	DefaultReconcilePollInterval = 45 * time.Second
	DefaultEventDebounce         = 25 * time.Millisecond
	DefaultApprovalGrace         = 1500 * time.Millisecond
	DefaultPushTTL               = 3600 * time.Second
	DefaultSSEKeepalive          = 15 * time.Second
	DefaultMaxDocBytes           = 512 * 1024
	DefaultCaptureLines          = 25
	DefaultChatIdempotencyTTL    = 10 * time.Minute
	DefaultChatIdempotencyMax    = 1024
	DefaultReadHeaderTimeout     = 10 * time.Second
)

// ErrNonLoopbackBind is returned when ListenAndServe is called with a
// non-loopback ListenAddr while AllowNonLoopback is false.
var ErrNonLoopbackBind = errors.New("refusing to bind non-loopback address without AllowNonLoopback")

// Config holds all tuneable parameters for the BorderSquirrel web server.
type Config struct {
	ListenAddr            string
	AllowNonLoopback      bool
	PollInterval          time.Duration
	ReconcilePollInterval time.Duration
	EventDebounce         time.Duration
	ApprovalGrace         time.Duration
	PushTTL               time.Duration
	SSEKeepalive          time.Duration
	MaxDocBytes           int64
	CaptureLines          int
	ChatIdempotencyTTL    time.Duration
	ChatIdempotencyMax    int
	ReadHeaderTimeout     time.Duration
	Project               string
	BasePath              string
}

func orDefault[T ~int | ~int64](v, d T) T {
	if v <= 0 {
		return d
	}
	return v
}

// WithDefaults returns a copy of Config with zero-valued fields populated
// using documented defaults.
func (c Config) WithDefaults() Config {
	if strings.TrimSpace(c.ListenAddr) == "" {
		c.ListenAddr = DefaultListenAddr
	}
	c.PollInterval = orDefault(c.PollInterval, DefaultPollInterval)
	c.ReconcilePollInterval = orDefault(c.ReconcilePollInterval, DefaultReconcilePollInterval)
	c.ApprovalGrace = orDefault(c.ApprovalGrace, DefaultApprovalGrace)
	c.PushTTL = orDefault(c.PushTTL, DefaultPushTTL)
	c.SSEKeepalive = orDefault(c.SSEKeepalive, DefaultSSEKeepalive)
	c.MaxDocBytes = orDefault(c.MaxDocBytes, DefaultMaxDocBytes)
	c.CaptureLines = orDefault(c.CaptureLines, DefaultCaptureLines)
	c.ChatIdempotencyTTL = orDefault(c.ChatIdempotencyTTL, DefaultChatIdempotencyTTL)
	c.ChatIdempotencyMax = orDefault(c.ChatIdempotencyMax, DefaultChatIdempotencyMax)
	c.ReadHeaderTimeout = orDefault(c.ReadHeaderTimeout, DefaultReadHeaderTimeout)
	c.BasePath = normalizeBasePath(c.BasePath)
	return c
}

func normalizeBasePath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	trimmed = strings.TrimRight(trimmed, "/")
	if trimmed == "" {
		return "/"
	}
	return trimmed
}

// FleetProvider supplies live fleet discovery snapshots for GET /api/v1/fleet.
type FleetProvider interface {
	Discover(ctx context.Context, project string) fleet.FleetReport
}

// DefaultFleetProvider delegates to fleet.DiscoverFleet.
type DefaultFleetProvider struct{}

// Discover implements FleetProvider.
func (DefaultFleetProvider) Discover(_ context.Context, project string) fleet.FleetReport {
	return fleet.DiscoverFleet(fleet.FleetOptions{
		Project: project,
	})
}

// ServerDependencies groups injectable subsystems for Server.
type ServerDependencies struct {
	Fleet         FleetProvider
	AgentScanner  AgentScanner
	Stats         StatsProvider
	Summary       SummaryProvider
	Governance    GovernanceProvider
	Kanban        KanbanProvider
	Approvals     *ApprovalEngine
	Docs          DocBackend
	Chat          *ChatBridge
	SSE           *SSEHub
	RexEvents     <-chan fleet.RexEvent
	ErrorLog      io.Writer
	Identity      IdentityResolver
	Authenticator Authenticator
	WebAuthn      *WebAuthnGate
	ExtraRoutes   func(mux *http.ServeMux)
	StaticHandler http.Handler
}

type kanbanCacheKey struct {
	project       string
	sessionFilter string
}

// Server exposes the hardened HTTP API, SSE hub, and extension hooks.
type Server struct {
	cfg         Config
	fleet       FleetProvider
	agents      AgentScanner
	stats       StatsProvider
	summary     SummaryProvider
	governance  GovernanceProvider
	kanban      KanbanProvider
	fleetCache  *snapshotCache[string, FleetAPIResponse]
	kanbanCache *snapshotCache[kanbanCacheKey, KanbanResponse]
	approvals   *ApprovalEngine
	docs        DocBackend
	chat        *ChatBridge
	sse         *SSEHub
	mu          sync.RWMutex
	rexEvents   <-chan fleet.RexEvent
	errorLog    io.Writer
	identity    IdentityResolver
	auth        Authenticator
	webauthn    *WebAuthnGate
	handler     http.Handler
}

// NewServer constructs a configured Server with all API routes wired behind
// HardeningMiddleware.
func NewServer(cfg Config, deps ServerDependencies) *Server {
	cfg = cfg.WithDefaults()

	sse := deps.SSE
	if sse == nil {
		sse = NewSSEHub(cfg.SSEKeepalive, 64)
	}
	fleet := deps.Fleet
	if fleet == nil {
		fleet = DefaultFleetProvider{}
	}
	agents := deps.AgentScanner
	if agents == nil {
		agents = DefaultAgentScanner{}
	}
	stats := deps.Stats
	if stats == nil {
		stats = DefaultStatsProvider{}
	}
	summary := deps.Summary
	if summary == nil {
		summary = DefaultSummaryProvider{}
	}
	governance := deps.Governance
	if governance == nil {
		governance = DefaultGovernanceProvider{Fleet: fleet}
	}
	kanban := deps.Kanban
	if kanban == nil {
		kanban = NewDefaultKanbanProvider(fleet, agents)
	}
	approvals := deps.Approvals
	if approvals == nil {
		approvals = NewApprovalEngine(ApprovalEngineConfig{ApprovalGrace: cfg.ApprovalGrace, CaptureLines: cfg.CaptureLines}, nil, nil, nil, nil, sse)
	}
	chat := deps.Chat
	if chat == nil {
		chat = NewChatBridge(&DefaultChatSource{}, DefaultChatSender{}, sse, cfg.ChatIdempotencyTTL, cfg.ChatIdempotencyMax, nil)
	}
	sse.SetTickHook(chat.TriggerAssistantPoll)
	identity := deps.Identity
	if identity == nil {
		identity = TailscaleHeaderIdentity{}
	}
	auth := deps.Authenticator
	if auth == nil {
		auth = NoopAuthenticator{}
	}

	s := &Server{
		cfg: cfg, fleet: fleet, agents: agents, stats: stats, summary: summary,
		governance: governance, kanban: kanban, approvals: approvals, docs: deps.Docs, chat: chat, sse: sse,
		rexEvents: deps.RexEvents, errorLog: deps.ErrorLog, identity: identity, auth: auth, webauthn: deps.WebAuthn,
	}
	s.fleetCache = newSnapshotCache(snapshotCacheOptions[string, FleetAPIResponse]{
		StaleTTL: cfg.PollInterval,
		Fetch: func(ctx context.Context, project string) FleetAPIResponse {
			report := s.fleet.Discover(ctx, project)
			return buildFleetAPIResponse(ctx, report, s.agents)
		},
	})
	s.kanbanCache = newSnapshotCache(snapshotCacheOptions[kanbanCacheKey, KanbanResponse]{
		StaleTTL: cfg.PollInterval,
		Fetch: func(ctx context.Context, key kanbanCacheKey) KanbanResponse {
			if s.kanban == nil {
				return emptyKanbanResponse(key.project, key.sessionFilter, false)
			}
			return s.kanban.BuildBoard(ctx, key.project, key.sessionFilter)
		},
	})
	sse.SetOnConnectHook(func(send func(SSEEvent)) {
		items, rev := s.approvals.Snapshot()
		s.enrichApprovalsForClient(items)
		send(SSEEvent{Type: EventApprovalsSnapshot, Data: map[string]any{"approvals": items, "count": len(items), "revision": rev}})
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/fleet", s.handleFleet)
	mux.HandleFunc("GET /api/v1/stats", s.handleStats)
	mux.HandleFunc("GET /api/v1/summary", s.handleSummary)
	mux.HandleFunc("GET /api/v1/governance", s.handleGovernanceList)
	mux.HandleFunc("GET /api/v1/governance/doc", s.handleGovernanceDoc)
	mux.HandleFunc("GET /api/v1/kanban", s.handleKanban)
	mux.HandleFunc("GET /api/v1/approvals", s.handleListApprovals)
	mux.HandleFunc("POST /api/v1/approvals/{id}/resolve", s.handleResolveApproval)
	mux.HandleFunc("GET /api/v1/sessions/{host}/{session}/docs", s.handleListDocs)
	mux.HandleFunc("GET /api/v1/sessions/{host}/{session}/docs/{path...}", s.handleReadDoc)
	mux.HandleFunc("GET /api/v1/sessions/{host}/{session}/chat", s.handleGetChat)
	mux.HandleFunc("POST /api/v1/sessions/{host}/{session}/chat", s.handlePostChat)
	mux.HandleFunc("GET /api/v1/webauthn/status", s.handleWebAuthnStatus)
	mux.HandleFunc("POST /api/v1/webauthn/register/begin", s.handleWebAuthnRegisterBegin)
	mux.HandleFunc("POST /api/v1/webauthn/register/finish", s.handleWebAuthnRegisterFinish)
	mux.HandleFunc("POST /api/v1/webauthn/challenge", s.handleWebAuthnChallenge)
	mux.Handle("GET /api/v1/events", s.sse)

	if deps.ExtraRoutes != nil {
		deps.ExtraRoutes(mux)
	}
	if deps.StaticHandler != nil {
		mux.Handle("/", deps.StaticHandler)
	}

	var rootHandler http.Handler = AuthMiddleware(auth, mux)
	if cfg.BasePath != "/" {
		rootHandler = basePathHandler(cfg.BasePath, rootHandler)
	}

	s.handler = HardeningMiddleware(identity, rootHandler)
	return s
}

func stripURLPrefix(r *http.Request, prefix string) *http.Request {
	r2 := r.Clone(r.Context())
	urlCopy := *r.URL
	urlCopy.Path = firstNonEmpty(strings.TrimPrefix(r.URL.Path, prefix), "/")
	if r.URL.RawPath != "" && strings.HasPrefix(r.URL.RawPath, prefix) {
		urlCopy.RawPath = firstNonEmpty(strings.TrimPrefix(r.URL.RawPath, prefix), "/")
	}
	r2.URL = &urlCopy
	return r2
}

func basePathHandler(basePath string, next http.Handler) http.Handler {
	prefix := basePath + "/"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == basePath {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			target := prefix
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusMovedPermanently)
			return
		}
		if strings.HasPrefix(r.URL.Path, prefix) {
			r = stripURLPrefix(r, basePath)
		}
		next.ServeHTTP(w, r)
	})
}

// Handler returns the hardened HTTP handler for testing or custom listeners.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// SSE returns the server's SSEHub.
func (s *Server) SSE() *SSEHub {
	return s.sse
}

// Approvals returns the server's ApprovalEngine.
func (s *Server) Approvals() *ApprovalEngine {
	return s.approvals
}

// ValidateBindAddress checks that ListenAddr is loopback unless AllowNonLoopback is true.
func (s *Server) ValidateBindAddress() error {
	if !s.cfg.AllowNonLoopback && !IsLoopbackAddr(s.cfg.ListenAddr) {
		return fmt.Errorf("%w: %q", ErrNonLoopbackBind, s.cfg.ListenAddr)
	}
	return nil
}

// ListenAndServe validates the bind address, starts the HTTP server, and
// blocks until ctx is cancelled or the server fails.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if err := s.ValidateBindAddress(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.cfg.ListenAddr, err)
	}
	httpSrv := &http.Server{Handler: s.handler, ReadHeaderTimeout: s.cfg.ReadHeaderTimeout}
	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.sse.Close()
		s.Close()
		_ = httpSrv.Shutdown(shutdownCtx)
		return <-errCh
	case err := <-errCh:
		s.sse.Close()
		s.Close()
		return err
	}
}

// Close cancels background snapshot refreshers and waits for them to exit cleanly.
func (s *Server) Close() {
	if s.fleetCache != nil {
		s.fleetCache.Close()
	}
	if s.kanbanCache != nil {
		s.kanbanCache.Close()
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ident, _ := IdentityFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"identity": ident,
	})
}

func (s *Server) queryProject(r *http.Request) string {
	return firstNonEmpty(strings.TrimSpace(r.URL.Query().Get("project")), s.cfg.Project)
}

func (s *Server) handleFleet(w http.ResponseWriter, r *http.Request) {
	project := s.queryProject(r)
	if s.fleetCache == nil {
		report := s.fleet.Discover(r.Context(), project)
		writeJSON(w, http.StatusOK, buildFleetAPIResponse(r.Context(), report, s.agents))
		return
	}
	resp := s.fleetCache.Get(r.Context(), project, func() FleetAPIResponse {
		return emptyFleetAPIResponse(project, true)
	})
	writeJSON(w, http.StatusOK, resp)
}

func requireHostSessionSvc(w http.ResponseWriter, r *http.Request, unconfigured bool, msg string) (string, string, bool) {
	host := strings.TrimSpace(r.PathValue("host"))
	session := strings.TrimSpace(r.PathValue("session"))
	if host == "" || session == "" {
		writeErrorJSON(w, http.StatusBadRequest, "host and session are required")
		return "", "", false
	}
	if unconfigured {
		writeErrorJSON(w, http.StatusNotImplemented, msg)
		return "", "", false
	}
	return host, session, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErrorJSON(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// SetRexEvents sets the incoming Rex event stream channel used by RunEventLoop.
// Must be called before RunEventLoop starts.
func (s *Server) SetRexEvents(ch <-chan fleet.RexEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rexEvents = ch
}

// SetErrorLog configures an optional writer for background poll error messages.
func (s *Server) SetErrorLog(w io.Writer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errorLog = w
}

// RunEventLoop drives approval polling and SSE fleet/event broadcasts until ctx
// is cancelled. When RexEvents is configured, live Rex events broadcast
// EventRexEvent immediately and schedule a debounced approval/fleet refresh while
// slowing the background poll timer to ReconcilePollInterval (45s default). On
// RexEventStreamError or channel close, it gracefully falls back to PollInterval.
func (s *Server) RunEventLoop(ctx context.Context) {
	s.mu.RLock()
	rexEvents := s.rexEvents
	errLog := s.errorLog
	s.mu.RUnlock()

	pollInterval := orDefault(s.cfg.PollInterval, DefaultPollInterval)
	reconcileInterval := orDefault(s.cfg.ReconcilePollInterval, DefaultReconcilePollInterval)
	debounce := s.cfg.EventDebounce
	if debounce == 0 {
		debounce = DefaultEventDebounce
	} else if debounce < 0 {
		debounce = 0
	}

	refreshSig := make(chan struct{}, 1)
	var refresherWg sync.WaitGroup
	refresherWg.Add(1)
	go func() {
		defer refresherWg.Done()
		refreshSnapshots := func() {
			if s.fleetCache != nil {
				s.fleetCache.RefreshSync(ctx, s.cfg.Project)
			}
			if s.kanbanCache != nil && ctx.Err() == nil {
				s.kanbanCache.RefreshSync(ctx, kanbanCacheKey{project: s.cfg.Project})
			}
		}
		refreshSnapshots()
		for {
			select {
			case <-ctx.Done():
				return
			case <-refreshSig:
				refreshSnapshots()
			}
		}
	}()
	defer refresherWg.Wait()

	pollOnce := func() {
		if s.approvals != nil {
			if err := s.approvals.Poll(ctx); err != nil && errLog != nil && ctx.Err() == nil {
				fmt.Fprintf(errLog, "bsq web poll: %v\n", err)
			}
		}
		select {
		case refreshSig <- struct{}{}:
		default:
		}
		if s.sse != nil {
			s.sse.Broadcast(SSEEvent{Type: EventFleetTick, Data: map[string]any{"ts": time.Now().UTC()}})
		}
	}

	pollOnce()

	streamHealthy := rexEvents != nil
	initialInterval := pollInterval
	if streamHealthy {
		initialInterval = reconcileInterval
	}
	ticker := time.NewTicker(initialInterval)
	defer ticker.Stop()

	var debounceTimer *time.Timer
	var debounceCh <-chan time.Time
	defer stopEventTimer(&debounceTimer, &debounceCh)

	scheduleRefresh := func() {
		if debounce == 0 {
			pollOnce()
			return
		}
		if debounceTimer == nil {
			debounceTimer = time.NewTimer(debounce)
			debounceCh = debounceTimer.C
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			stopEventTimer(&debounceTimer, &debounceCh)
			pollOnce()
		case <-debounceCh:
			debounceTimer, debounceCh = nil, nil
			pollOnce()
		case ev, ok := <-rexEvents:
			if !ok {
				rexEvents = nil
				if streamHealthy {
					streamHealthy = false
					ticker.Reset(pollInterval)
				}
				continue
			}
			switch ev.Kind {
			case fleet.RexEventStreamError:
				if streamHealthy {
					streamHealthy = false
					ticker.Reset(pollInterval)
				}
			case fleet.RexEventReconcile:
				scheduleRefresh()
			default:
				if !streamHealthy {
					streamHealthy = true
					ticker.Reset(reconcileInterval)
				}
				if s.sse != nil {
					s.sse.Broadcast(SSEEvent{Type: EventRexEvent, Data: ev})
				}
				scheduleRefresh()
			}
		}
	}
}

func stopEventTimer(timer **time.Timer, ch *<-chan time.Time) {
	if *timer != nil {
		if !(*timer).Stop() {
			select {
			case <-(*timer).C:
			default:
			}
		}
		*timer = nil
	}
	*ch = nil
}
