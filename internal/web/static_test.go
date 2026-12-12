package web

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestStaticHandlerAPINeverServed(t *testing.T) {
	t.Parallel()
	h := NewStaticHandler()

	for _, p := range []string{"/api", "/api/", "/api/v1/health", "/api/v1/approvals"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: got status %d, want %d", p, rec.Code, http.StatusNotFound)
		}
	}
}

func TestStaticHandlerSPAFallbackAndMissingAsset(t *testing.T) {
	t.Parallel()
	h := NewStaticHandler()

	for _, p := range []string{"/", "/inbox", "/fleet/local/BS-App"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: got status %d, want %d", p, rec.Code, http.StatusOK)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("GET %s: Content-Type = %q, want text/html", p, ct)
		}
		if !strings.Contains(rec.Body.String(), `<section id="settings"`) {
			t.Errorf("GET %s: missing <section id=\"settings\"> container", p)
		}
	}

	for _, p := range []string{"/does-not-exist.js", "/icons/missing.png"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: got status %d, want %d", p, rec.Code, http.StatusNotFound)
		}
	}
}

func TestStaticHandlerServiceWorkerAndManifestHeaders(t *testing.T) {
	t.Parallel()
	h := NewStaticHandler()

	swReq := httptest.NewRequest(http.MethodGet, "/sw.js", nil)
	swRec := httptest.NewRecorder()
	h.ServeHTTP(swRec, swReq)
	if swRec.Code != http.StatusOK {
		t.Fatalf("GET /sw.js: status %d", swRec.Code)
	}
	if cc := swRec.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("GET /sw.js: Cache-Control = %q, want no-cache", cc)
	}
	if swa := swRec.Header().Get("Service-Worker-Allowed"); swa != "/" {
		t.Errorf("GET /sw.js: Service-Worker-Allowed = %q, want /", swa)
	}

	mReq := httptest.NewRequest(http.MethodGet, "/manifest.webmanifest", nil)
	mRec := httptest.NewRecorder()
	h.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusOK {
		t.Fatalf("GET /manifest.webmanifest: status %d", mRec.Code)
	}
	if ct := mRec.Header().Get("Content-Type"); ct != "application/manifest+json" {
		t.Errorf("GET /manifest.webmanifest: Content-Type = %q, want application/manifest+json", ct)
	}
	var manifest map[string]any
	if err := json.Unmarshal(mRec.Body.Bytes(), &manifest); err != nil {
		t.Fatalf("manifest.webmanifest invalid JSON: %v", err)
	}
	if manifest["name"] != "BorderSquirrel" {
		t.Errorf("manifest name = %v, want BorderSquirrel", manifest["name"])
	}
	if manifest["short_name"] != "BSQ" {
		t.Errorf("manifest short_name = %v, want BSQ", manifest["short_name"])
	}
	if manifest["display"] != "standalone" {
		t.Errorf("manifest display = %v, want standalone", manifest["display"])
	}
	if manifest["start_url"] != "./?source=pwa" {
		t.Errorf("manifest start_url = %v, want ./?source=pwa", manifest["start_url"])
	}
	if manifest["scope"] != "./" {
		t.Errorf("manifest scope = %v, want ./", manifest["scope"])
	}
	if !strings.Contains(swRec.Body.String(), "bsq-shell-v8") {
		t.Errorf("GET /sw.js: expected bsq-shell-v8 cache key")
	}
}

func TestStaticHandlerServiceWorkerAllowedWithBasePath(t *testing.T) {
	t.Parallel()
	h := NewStaticHandlerWithBasePath("/bsq")
	swReq := httptest.NewRequest(http.MethodGet, "/sw.js", nil)
	swRec := httptest.NewRecorder()
	h.ServeHTTP(swRec, swReq)
	if swRec.Code != http.StatusOK {
		t.Fatalf("GET /sw.js: status %d", swRec.Code)
	}
	if swa := swRec.Header().Get("Service-Worker-Allowed"); swa != "/bsq/" {
		t.Errorf("GET /sw.js: Service-Worker-Allowed = %q, want /bsq/", swa)
	}
	idxRec := httptest.NewRecorder()
	h.ServeHTTP(idxRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if !strings.Contains(idxRec.Body.String(), "<title>BorderSquirrel</title>") {
		t.Errorf("GET /: expected <title>BorderSquirrel</title>")
	}
	if !strings.Contains(idxRec.Body.String(), `<span class="brand-name">bsq</span>`) {
		t.Errorf("GET /: expected compact mobile header brand-name bsq")
	}
}

func TestStaticHandlerIconsDecodeAndDeterministic(t *testing.T) {
	t.Parallel()
	h1 := NewStaticHandler()
	h2 := NewStaticHandler()

	cases := []struct {
		path string
		size int
	}{
		{path: "/icons/icon-32.png", size: IconSizeFavicon},
		{path: "/icons/icon-180.png", size: IconSizeApple},
		{path: "/icons/icon-192.png", size: IconSizeSmall},
		{path: "/icons/icon-512.png", size: IconSizeLarge},
		{path: "/apple-touch-icon.png", size: IconSizeApple},
		{path: "/favicon.png", size: IconSizeFavicon},
		{path: "/favicon.ico", size: IconSizeFavicon},
	}

	pngMagic := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	for _, tc := range cases {
		rec1 := httptest.NewRecorder()
		h1.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec1.Code != http.StatusOK {
			t.Fatalf("GET %s: status %d", tc.path, rec1.Code)
		}
		if ct := rec1.Header().Get("Content-Type"); ct != "image/png" {
			t.Errorf("GET %s: Content-Type = %q, want image/png", tc.path, ct)
		}
		raw := rec1.Body.Bytes()
		if !bytes.HasPrefix(raw, pngMagic) {
			t.Fatalf("GET %s: missing PNG header", tc.path)
		}
		img, err := png.Decode(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("GET %s: png.Decode failed: %v", tc.path, err)
		}
		b := img.Bounds()
		if b.Dx() != tc.size || b.Dy() != tc.size {
			t.Errorf("GET %s: dimensions = %dx%d, want %dx%d", tc.path, b.Dx(), b.Dy(), tc.size, tc.size)
		}

		rec2 := httptest.NewRecorder()
		h2.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if !bytes.Equal(raw, rec2.Body.Bytes()) {
			t.Errorf("GET %s: icon bytes not deterministic across handlers", tc.path)
		}
	}
}

func TestStaticIndexHTMLCSPCompliance(t *testing.T) {
	t.Parallel()
	h := NewStaticHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/index.html", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /index.html: status %d", rec.Code)
	}
	html := rec.Body.String()

	if regexp.MustCompile(`(?is)<style[\s>]`).MatchString(html) {
		t.Error("index.html contains inline <style> tag (violates CSP default-src 'self')")
	}
	if regexp.MustCompile(`(?is)\sstyle\s*=`).MatchString(html) {
		t.Error("index.html contains inline style= attribute (violates CSP default-src 'self')")
	}
	if regexp.MustCompile(`(?is)\son[a-z]+\s*=`).MatchString(html) {
		t.Error("index.html contains inline on* event handler attribute (violates CSP default-src 'self')")
	}
	scriptMatches := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`).FindAllStringSubmatch(html, -1)
	for _, m := range scriptMatches {
		attrs, body := m[1], strings.TrimSpace(m[2])
		if body != "" {
			t.Errorf("index.html contains inline <script> body: %q", body)
		}
		if !strings.Contains(attrs, `src="./app.js"`) && !strings.Contains(attrs, `src="./kanban.js"`) && !strings.Contains(attrs, `src="./mermaid.js"`) {
			t.Errorf("unexpected <script> attributes: %q", attrs)
		}
	}
}

func TestStaticHandlerMethodNotAllowed(t *testing.T) {
	t.Parallel()
	h := NewStaticHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /: got %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
}

func TestStaticMobilePWAInvariants(t *testing.T) {
	t.Parallel()
	h := NewStaticHandler()

	idxRec := httptest.NewRecorder()
	h.ServeHTTP(idxRec, httptest.NewRequest(http.MethodGet, "/index.html", nil))
	if idxRec.Code != http.StatusOK {
		t.Fatalf("GET /index.html: status %d", idxRec.Code)
	}
	html := idxRec.Body.String()
	for _, want := range []string{
		`viewport-fit=cover`,
		`id="session-select"`,
		`id="chat-form"`,
		`id="test-push-btn"`,
		`id="test-push-status"`,
		`id="browse-quick-pills"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	cssRec := httptest.NewRecorder()
	h.ServeHTTP(cssRec, httptest.NewRequest(http.MethodGet, "/styles.css", nil))
	if cssRec.Code != http.StatusOK {
		t.Fatalf("GET /styles.css: status %d", cssRec.Code)
	}
	css := cssRec.Body.String()
	for _, want := range []string{
		`env(safe-area-inset-top)`,
		`env(safe-area-inset-bottom)`,
		`overflow-x: hidden`,
		`overflow-wrap: anywhere`,
		`min-height: 44px`,
		`touch-action: manipulation`,
		`backdrop-filter: blur(20px)`,
		`-webkit-backdrop-filter: blur(20px)`,
		`font-variant-numeric: tabular-nums`,
		`prefers-reduced-motion: reduce`,
		`font-size: 16px`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("styles.css missing %q", want)
		}
	}

	jsRec := httptest.NewRecorder()
	h.ServeHTTP(jsRec, httptest.NewRequest(http.MethodGet, "/app.js", nil))
	if jsRec.Code != http.StatusOK {
		t.Fatalf("GET /app.js: status %d", jsRec.Code)
	}
	js := jsRec.Body.String()
	if strings.Contains(js, ".innerHTML") {
		t.Error("app.js must not use .innerHTML (XSS / CSP hygiene)")
	}
	if !strings.Contains(js, "./api/v1/push/test") {
		t.Error("app.js missing ./api/v1/push/test wiring")
	}
}

func fetchStatic(t *testing.T, path string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	NewStaticHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: %d", path, rec.Code)
	}
	return rec.Body.String()
}

// funcBody returns the source of `function name(...) {...}` up to the next
// top-level (2-space indented) function declaration.
func funcBody(t *testing.T, src, name string) string {
	t.Helper()
	start := strings.Index(src, "function "+name+"(")
	if start < 0 {
		t.Fatalf("function %s not found", name)
	}
	rest := src[start+1:]
	end := regexp.MustCompile(`\n  (async )?function `).FindStringIndex(rest)
	if end == nil {
		return rest
	}
	return rest[:end[0]]
}

func TestStaticNotificationTapNeverApproves(t *testing.T) {
	t.Parallel()
	sw := fetchStatic(t, "/sw.js")
	app := fetchStatic(t, "/app.js")

	clickIdx := strings.Index(sw, "'notificationclick'")
	if clickIdx < 0 {
		t.Fatal("notificationclick handler missing")
	}
	msgIdx := strings.Index(sw[clickIdx:], "addEventListener('message'")
	click := sw[clickIdx:]
	if msgIdx > 0 {
		click = click[:msgIdx]
	}
	for _, banned := range []string{"fetch(", "resolve", "approve", "XMLHttpRequest", "method: 'POST'"} {
		if strings.Contains(click, banned) {
			t.Errorf("notificationclick handler must be navigation-only, found %q", banned)
		}
	}

	for _, fn := range []string{"applyDeepLink", "scrollToHighlightedApproval"} {
		body := funcBody(t, app, fn)
		for _, banned := range []string{"resolveApproval", "apiPost", "/resolve", "'approve'"} {
			if strings.Contains(body, banned) {
				t.Errorf("%s must not auto-submit approvals, found %q", fn, banned)
			}
		}
	}
	// The navigate message handler only re-applies the deep link.
	if idx := strings.Index(app, "'bsq.navigate'"); idx < 0 {
		t.Fatal("navigate message handler missing")
	} else if seg := app[idx : idx+400]; strings.Contains(seg, "resolveApproval") {
		t.Error("navigate handler must not call resolveApproval")
	}
	// resolveApproval may only be invoked from the approval card's button
	// handlers, never from load, deep-link, SSE or navigation paths.
	card := funcBody(t, app, "renderApprovalCard")
	if got, want := strings.Count(app, "resolveApproval("), strings.Count(card, "resolveApproval(")+1; got != want {
		t.Errorf("resolveApproval called %d times, want only definition + %d in renderApprovalCard", got, want-1)
	}
}

func TestStaticChatBubblesRenderMarkdownSafely(t *testing.T) {
	t.Parallel()
	app := fetchStatic(t, "/app.js")
	feed := funcBody(t, app, "renderChatFeed")
	if !strings.Contains(feed, "renderMarkdown(") {
		t.Error("chat bubbles must use renderMarkdown")
	}
	if strings.Contains(feed, "innerHTML") {
		t.Error("renderChatFeed must not use innerHTML")
	}
	inline := funcBody(t, app, "appendInlineMarkdown")
	if !strings.Contains(inline, "https?:") || !strings.Contains(inline, "noopener noreferrer") {
		t.Error("link rendering must validate http(s) and set rel=noopener noreferrer")
	}
	if strings.Contains(app, "innerHTML =") {
		t.Error("app.js must not assign innerHTML")
	}
}

func TestStaticHeaderHasNoIdentityPillAndSizesHumanReadable(t *testing.T) {
	t.Parallel()
	index := fetchStatic(t, "/index.html")
	if strings.Contains(index, "identity-pill") {
		t.Error("login pill must be removed from the top bar")
	}
	settings := index[strings.Index(index, `id="settings"`):]
	if !strings.Contains(settings, `id="settings-identity"`) {
		t.Error("settings sheet must show signed-in user")
	}
	app := fetchStatic(t, "/app.js")
	size := funcBody(t, app, "formatDocSize")
	for _, want := range []string{"1024", " B`", " KB`", " MB`"} {
		if !strings.Contains(size, want) {
			t.Errorf("formatDocSize missing %q", want)
		}
	}
	if !strings.Contains(fetchStatic(t, "/sw.js"), "bsq-shell-v8") {
		t.Error("service worker cache must be bsq-shell-v8")
	}
}

func TestStaticChatLiveUpdateWiring(t *testing.T) {
	t.Parallel()
	app := fetchStatic(t, "/app.js")
	for _, want := range []string{
		"visibilitychange",
		"addEventListener('chat.message'",
		"msg.source === 'assistant_response'",
		"startChatPoll",
		"stopChatPoll",
		"CHAT_POLL_MAX_MS",
		"noteFleetTransitions",
		"chatNearBottom",
		"isDesktopLayout",
	} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js missing live chat wiring %q", want)
		}
	}
	vis := app[strings.Index(app, "'visibilitychange'"):]
	if end := strings.Index(vis, "});"); end > 0 {
		vis = vis[:end]
	}
	if !strings.Contains(vis, "loadChatHistory") {
		t.Error("visibilitychange handler must refetch chat when visible")
	}
	if !strings.Contains(fetchStatic(t, "/sw.js"), "bsq-shell-") {
		t.Error("service worker missing bsq-shell- cache prefix")
	}
}

func TestPWA_StalledBadgeAndStyles(t *testing.T) {
	app := fetchStatic(t, "/app.js")
	for _, want := range []string{"stalled_workers", "state === 'stalled'", "STALLED", "pill-stalled"} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js missing %q for STALLED badge rendering", want)
		}
	}
	css := fetchStatic(t, "/styles.css")
	for _, want := range []string{".pill-stalled", ".session-card-stalled", ".stat-pill-stalled"} {
		if !strings.Contains(css, want) {
			t.Errorf("styles.css missing %q", want)
		}
	}
}

func TestStaticMobileApprovalResyncAndErrors(t *testing.T) {
	t.Parallel()
	app := fetchStatic(t, "/app.js")

	// visibilitychange must refetch approvals on resume.
	vis := app[strings.Index(app, "'visibilitychange'"):]
	if end := strings.Index(vis, "});"); end > 0 {
		vis = vis[:end]
	}
	if !strings.Contains(vis, "fetchApprovals()") {
		t.Error("visibilitychange handler must refetch approvals when visible")
	}

	// SSE reconnect must refetch approvals.
	sse := funcBody(t, app, "connectSSE")
	if !strings.Contains(sse, "sseNeedsResync") || !strings.Contains(sse, "fetchApprovals()") {
		t.Error("connectSSE must refetch approvals on SSE reconnect")
	}

	// resolveApproval must handle 404/409 by refreshing and showing a toast.
	res := funcBody(t, app, "resolveApproval")
	for _, want := range []string{"HTTP_NOT_FOUND", "HTTP_CONFLICT", "fetchApprovals()", "showToast("} {
		if !strings.Contains(res, want) {
			t.Errorf("resolveApproval missing %q", want)
		}
	}
}

func TestStaticStatsTabWiring(t *testing.T) {
	t.Parallel()
	index := fetchStatic(t, "/index.html")
	for _, want := range []string{
		`id="tab-stats"`,
		`data-tab="stats"`,
		`id="desktop-stats-toggle"`,
		`data-stats-scope="repo"`,
		`data-stats-scope="project"`,
		`data-stats-scope="user"`,
		`data-stats-scope="team"`,
		`data-stats-since="24h"`,
		`data-stats-since="7d"`,
		`data-stats-since="30d"`,
		`data-stats-since="all"`,
		`id="stats-kpis"`,
		`id="stats-rollups"`,
		`id="stats-warnings"`,
	} {
		if !strings.Contains(index, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	css := fetchStatic(t, "/styles.css")
	for _, want := range []string{
		`[data-active-tab="stats"] .pane-stats`,
		`grid-template-columns: repeat(6, 1fr)`,
		`.stats-kpi-grid`,
		`.stats-table`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("styles.css missing %q", want)
		}
	}

	app := fetchStatic(t, "/app.js")
	if strings.Contains(app, ".innerHTML") {
		t.Error("app.js must not use .innerHTML")
	}
	for _, want := range []string{
		`./api/v1/stats?scope=`,
		`function fetchStats(`,
		`function renderStats(`,
		`statsScope`,
		`statsSince`,
	} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
}

func TestStaticApprovalResyncAndSWTag(t *testing.T) {
	t.Parallel()
	app := fetchStatic(t, "/app.js")
	for _, want := range []string{
		`approvalsRevision`,
		`approvals.snapshot`,
		`function applyApprovalsSnapshot(`,
		`visibilitychange`,
		`pageshow`,
		`online`,
	} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js missing %q", want)
		}
	}

	sw := fetchStatic(t, "/sw.js")
	for _, want := range []string{
		`tag: data.approval_id`,
		`renotify: false`,
	} {
		if !strings.Contains(sw, want) {
			t.Errorf("sw.js missing %q", want)
		}
	}
}

func TestStaticPWAExperienceControlsAndMermaidCSP(t *testing.T) {
	t.Parallel()
	idx := fetchStatic(t, "/index.html")
	for _, want := range []string{
		`src="./mermaid.js"`,
		`id="status-update-btn"`,
		`id="status-modal"`,
		`id="stats-project-select"`,
		`id="summary-copy-btn"`,
	} {
		if !strings.Contains(idx, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	mmd := fetchStatic(t, "/mermaid.js")
	if strings.Contains(mmd, ".innerHTML") {
		t.Error("mermaid.js must not use .innerHTML")
	}
	if strings.Contains(mmd, "eval(") {
		t.Error("mermaid.js must not use eval(")
	}
	if !strings.Contains(mmd, "createElementNS") || !strings.Contains(mmd, "BSQMermaid") {
		t.Error("mermaid.js missing expected SVG DOM builder or BSQMermaid export")
	}

	app := fetchStatic(t, "/app.js")
	for _, want := range []string{
		`./api/v1/summary`,
		`BSQMermaid.render`,
		`syncFleetProjects`,
	} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
}

func TestStaticGovernanceViewAndSafety(t *testing.T) {
	t.Parallel()

	idx := fetchStatic(t, "/index.html")
	for _, want := range []string{
		`id="tab-governance"`,
		`data-tab="governance"`,
		`id="desktop-governance-toggle"`,
		`id="gov-repo-select"`,
		`id="gov-type-group"`,
		`data-gov-type="FR"`,
		`data-gov-type="NFR"`,
		`data-gov-type="ADR"`,
		`data-gov-type="SDR"`,
		`id="gov-status-select"`,
		`id="gov-inferred-only"`,
		`id="gov-list"`,
		`id="gov-viewer"`,
		`id="gov-doc-body"`,
	} {
		if !strings.Contains(idx, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	css := fetchStatic(t, "/styles.css")
	for _, want := range []string{
		`[data-active-tab="governance"] .pane-governance`,
		`.gov-controls`,
		`.gov-card`,
		`.gov-badge-inferred`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("styles.css missing %q", want)
		}
	}

	app := fetchStatic(t, "/app.js")
	if strings.Contains(app, ".innerHTML") {
		t.Error("app.js must not use .innerHTML")
	}
	for _, want := range []string{
		`./api/v1/governance`,
		`./api/v1/governance/doc`,
		`Inferred Backfill`,
		`renderMarkdown`,
	} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
}

func TestStaticPWAPolishFeaturesAndMobileHeader(t *testing.T) {
	t.Parallel()

	css := fetchStatic(t, "/styles.css")
	for _, want := range []string{
		`@media (max-width: 480px)`,
		`.fleet-project-group`,
		`.fleet-session-node`,
		`.fleet-agents-group`,
		`.browse-folder`,
		`.gov-empty-guidance`,
		`@media (min-width: 1024px)`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("styles.css missing %q", want)
		}
	}

	app := fetchStatic(t, "/app.js")
	if strings.Contains(app, ".innerHTML") {
		t.Error("app.js must not use .innerHTML")
	}
	for _, want := range []string{
		`normalizeFleetProjects`,
		`renderFleetSessionCard`,
		`fleet-agents-group`,
		`groupDocsByFolder`,
		`browse-folder`,
		`Partial / degraded data`,
		`bsq backfill`,
		`renderRolePill`,
		`classifyRoleFallback`,
		`role-acorn-sme`,
	} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
	for _, want := range []string{
		`.role-pill`,
		`.role-pm`,
		`.role-cos`,
		`.role-cto`,
		`.role-acorn-sme`,
		`.role-critic`,
		`.role-builder`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("styles.css missing %q", want)
		}
	}
}

func TestStaticMobileLayoutAndWebAgencyCompliance(t *testing.T) {
	t.Parallel()

	css := fetchStatic(t, "/styles.css")
	for _, want := range []string{
		`grid-template-columns: repeat(6, 1fr);`,
		`.topbar-actions .desktop-stats-btn`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("styles.css missing %q", want)
		}
	}
	if strings.Contains(css, "grid-template-columns: repeat(5, 1fr);") {
		t.Error("styles.css still has 5-column .bottom-nav grid; expected repeat(6, 1fr)")
	}

	idx := fetchStatic(t, "/index.html")
	if !strings.Contains(idx, `href="./icons/icon-180.png"`) {
		t.Error("index.html should reference ./icons/icon-180.png for apple-touch-icon")
	}
	if h1Count := strings.Count(idx, "<h1"); h1Count != 1 {
		t.Errorf("index.html has %d <h1> tags, want exactly 1", h1Count)
	}

	app := fetchStatic(t, "/app.js")
	for _, want := range []string{
		`docsRequestSeq`,
		`name === 'orchestrator'`,
		`name === 'chief of staff'`,
		`role === 'acorn-sme'`,
		`name.startsWith('qa-')`,
	} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
}
