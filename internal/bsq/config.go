package bsq

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gofastercloud/bordersquirrel/internal/lsp"
)

const (
	// Fleet, PM & Context thresholds
	EnvFleetAutoWake                  = "BSQ_FLEET_AUTO_WAKE"
	DefaultFleetAutoWake              = true
	EnvPMReportReminder               = "BSQ_PM_REPORT_REMINDER"
	DefaultPMReportReminder           = true
	EnvPMReportCooldown               = "BSQ_PM_REPORT_COOLDOWN"
	DefaultPMReportCooldown           = 15 * time.Minute
	EnvTestsStaleAfter                = "BSQ_TESTS_STALE_AFTER"
	DefaultTestsStaleAfter            = 30 * time.Minute
	EnvCTOWarnCtx                     = "BSQ_CTO_WARN_CTX"
	DefaultCTOWarnCtx           int64 = 150_000
	EnvCTORotateCtx                   = "BSQ_CTO_ROTATE_CTX"
	DefaultCTORotateCtx         int64 = 200_000
	EnvCoSWarnCtx                     = "BSQ_COS_WARN_CTX"
	DefaultCoSWarnCtx           int64 = 180_000
	EnvVerifyLandMaxBounces           = "BSQ_VERIFY_LAND_MAX_BOUNCES"
	DefaultVerifyLandMaxBounces int64 = 3
	EnvTestTimeout                    = "BSQ_TEST_TIMEOUT"
	DefaultTestTimeoutDefault         = 3 * time.Minute
	DefaultTestTimeoutARM64           = 5 * time.Minute

	// Remote Rex Fleet Transport & Discovery
	EnvRexTimeout                         = "BSQ_REX_TIMEOUT"
	DefaultRexTimeout                     = 5 * time.Second
	EnvRexCPTimeout                       = "BSQ_REX_CP_TIMEOUT"
	DefaultRexCPTimeout                   = 15 * time.Second
	EnvRexRunTimeout                      = "BSQ_REX_RUN_TIMEOUT"
	DefaultRexRunTimeout                  = 30 * time.Second
	EnvRexReconnectInterval               = "BSQ_REX_RECONNECT_INTERVAL"
	DefaultRexReconnectInterval           = 5 * time.Second
	EnvRexReconnectTimeout                = "BSQ_REX_RECONNECT_TIMEOUT"
	DefaultRexReconnectTimeout            = 30 * time.Second
	EnvFleetDiscoverConcurrency           = "BSQ_FLEET_DISCOVER_CONCURRENCY"
	DefaultFleetDiscoverConcurrency int64 = 6
	EnvClockSkewTolerance                 = "BSQ_CLOCK_SKEW_TOLERANCE"
	DefaultClockSkewTolerance             = 5 * time.Second
	EnvMaxParallelBuilders                = "BSQ_MAX_PARALLEL_BUILDERS"
	DefaultMaxParallelBuilders      int64 = 2
	DefaultYOLOMaxParallelBuilders  int64 = 6
	EnvRetroLast                          = "BSQ_RETRO_LAST"
	DefaultRetroLast                int64 = 3
	EnvBoardMaxRetries                    = "BSQ_BOARD_MAX_RETRIES"
	DefaultBoardMaxRetries          int64 = 3

	// Mechanical Role, Policy & Acorn
	EnvGrantKeyPath     = "BSQ_GRANT_KEY_PATH"
	EnvStrictPolicy     = "BSQ_STRICT_POLICY"
	DefaultStrictPolicy = true
	EnvOrgPackDir       = "BSQ_ORG_PACK_DIR"
	EnvAcorn            = "BSQ_ACORN"

	// Zero-Context Adversarial Critic
	EnvCriticEnabled               = "BSQ_CRITIC_ENABLED"
	DefaultCriticEnabled           = true
	EnvCriticMaxAttempts           = "BSQ_CRITIC_MAX_ATTEMPTS"
	DefaultCriticMaxAttempts int64 = 3
	EnvCriticBackend               = "BSQ_CRITIC_BACKEND"
	DefaultCriticBackend           = "agy"
	EnvCriticModel                 = "BSQ_CRITIC_MODEL"
	DefaultCriticModel             = ""
	EnvCriticEffort                = "BSQ_CRITIC_EFFORT"
	DefaultCriticEffort            = "high"
	EnvCriticTimeout               = "BSQ_CRITIC_TIMEOUT"
	DefaultCriticTimeout           = 4 * time.Minute
	EnvCriticRevertCheck           = "BSQ_CRITIC_REVERT_CHECK"
	DefaultCriticRevertCheck       = true
	EnvCriticRubric                = "BSQ_CRITIC_RUBRIC"
	DefaultCriticRubric            = ".bsq/critic-rubric.md"
	MaxCriticRubricBytes           = 16 * 1024

	// Serialised & Bisecting Merge Queue
	EnvMQBatchSize               = "BSQ_MQ_BATCH_SIZE"
	DefaultMQBatchSize     int64 = 4
	EnvMQVerifyTimeout           = "BSQ_MQ_VERIFY_TIMEOUT"
	DefaultMQVerifyTimeout       = 5 * time.Minute
	EnvMQFlakyRetries            = "BSQ_MQ_FLAKY_RETRIES"
	DefaultMQFlakyRetries  int64 = 1
	EnvMQMergeMethod             = "BSQ_MQ_MERGE_METHOD"
	DefaultMQMergeMethod         = "squash"
	EnvMQCheckInterval           = "BSQ_MQ_CHECK_INTERVAL"
	DefaultMQCheckInterval       = 15 * time.Second

	// Crash-Durable Run Ledger & Watchdog
	EnvWatchdogInterval                = "BSQ_WATCHDOG_INTERVAL"
	DefaultWatchdogInterval            = 15 * time.Second
	EnvWatchdogStallAfter              = "BSQ_WATCHDOG_STALL_AFTER"
	DefaultWatchdogStallAfter          = 5 * time.Minute
	EnvWatchdogMaxResets               = "BSQ_WATCHDOG_MAX_RESETS"
	DefaultWatchdogMaxResets     int64 = 3
	EnvWatchdogBackoffBase             = "BSQ_WATCHDOG_BACKOFF_BASE"
	DefaultWatchdogBackoffBase         = 30 * time.Second
	EnvWatchdogActiveProcs             = "BSQ_WATCHDOG_ACTIVE_PROCS"
	DefaultWatchdogActiveProcs         = "go,compile,link,gcc,clang,rustc,cargo,pytest,node,tsc,make,ninja"
	EnvLedgerCompactEvery              = "BSQ_LEDGER_COMPACT_EVERY"
	DefaultLedgerCompactEvery    int64 = 500
	EnvLedgerFsync                     = "BSQ_LEDGER_FSYNC"
	DefaultLedgerFsync                 = "always"
	EnvResetBriefingMaxBytes           = "BSQ_RESET_BRIEFING_MAX_BYTES"
	DefaultResetBriefingMaxBytes int64 = 14000
	EnvReconcileGHTimeout              = "BSQ_RECONCILE_GH_TIMEOUT"
	DefaultReconcileGHTimeout          = 10 * time.Second

	// Ephemeral Port-Block Leases & Orphan Reaper
	EnvPortRangeStart              = "BSQ_PORT_RANGE_START"
	DefaultPortRangeStart    int64 = 20000
	EnvPortStride                  = "BSQ_PORT_STRIDE"
	DefaultPortStride        int64 = 10
	EnvPortMaxSlots                = "BSQ_PORT_MAX_SLOTS"
	DefaultPortMaxSlots      int64 = 100
	EnvScratchRoot                 = "BSQ_SCRATCH_ROOT"
	EnvReapGrace                   = "BSQ_REAP_GRACE"
	DefaultReapGrace               = 2 * time.Second
	EnvAllowWildcardBind           = "BSQ_ALLOW_WILDCARD_BIND"
	DefaultAllowWildcardBind       = false

	// PRs, Issues & Multi-Tab Project Sessions
	DefaultPRsPoll                 = 90 * time.Second
	EnvIssuesPoll                  = "BSQ_ISSUES_POLL"
	DefaultIssuesPoll              = 90 * time.Second
	DefaultFleetDashInterval       = 15 * time.Second
	EnvIssuesLimit                 = "BSQ_ISSUES_LIMIT"
	DefaultIssuesLimit       int64 = 50
	EnvUpStandalone                = "BSQ_STANDALONE"
	DefaultUpStandalone            = false

	// Tailscale Web Console
	EnvWebListenAddr       = "BSQ_WEB_LISTEN"
	DefaultWebListenAddr   = "127.0.0.1:19501"
	EnvWebPublicOrigin     = "BSQ_WEB_ORIGIN"
	DefaultWebPublicOrigin = ""
	EnvWebBasePath         = "BSQ_WEB_BASE_PATH"
	DefaultWebBasePath     = "/bsq"
	EnvWebPollInterval     = "BSQ_WEB_POLL_INTERVAL"
	DefaultWebPollInterval = 2 * time.Second
	EnvWebPushDelay        = "BSQ_WEB_PUSH_DELAY"
	DefaultWebPushDelay    = 1500 * time.Millisecond
	EnvWebPushTTL          = "BSQ_WEB_PUSH_TTL"
	DefaultWebPushTTL      = 1 * time.Hour
	EnvWebVAPIDSubject     = "BSQ_WEB_VAPID_SUBJECT"
	DefaultWebVAPIDSubject = "mailto:bsq@localhost"
	EnvWebBiometric        = "BSQ_WEB_BIOMETRIC"
	DefaultWebBiometric    = "off"

	// Native GitHub App Integration
	EnvGHAppID             = "BSQ_GH_APP_ID"
	EnvGHAppInstallationID = "BSQ_GH_APP_INSTALLATION_ID"
	EnvGHAppPrivateKeyPath = "BSQ_GH_APP_PRIVATE_KEY_PATH"
	EnvGHAppConfigDir      = "BSQ_GH_APP_CONFIG_DIR"
	EnvGHAppAPIBaseURL     = "BSQ_GH_APP_API_BASE_URL"
	DefaultGHAPIBaseURL    = "https://api.github.com"

	// Proactive Watcher & Maintenance Orders
	EnvWatchRepos             = "BSQ_WATCH_REPOS"
	EnvWatchInterval          = "BSQ_WATCH_INTERVAL"
	DefaultWatchInterval      = 60 * time.Second
	EnvWatchLabel             = "BSQ_WATCH_LABEL"
	DefaultWatchLabel         = "bsq:ready"
	EnvWatchMaxConcurrent     = "BSQ_WATCH_MAX_CONCURRENT"
	DefaultWatchMaxConcurrent = 2
	EnvTrustedActors          = "BSQ_TRUSTED_ACTORS"
)

// StateRootDir returns $XDG_STATE_HOME/bsq or ~/.local/state/bsq.
func StateRootDir(getenv func(string) string) string {
	get := ResolveGetenv(getenv)
	if xdg := strings.TrimSpace(get("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "bsq")
	}
	if home := strings.TrimSpace(get("HOME")); home != "" {
		return filepath.Join(home, ".local", "state", "bsq")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "state", "bsq")
	}
	return filepath.Join(os.TempDir(), "bsq")
}

// ResolveStateFile resolves a host-scoped state path under StateRootDir.
func ResolveStateFile(getenv func(string) string, elem ...string) string {
	return filepath.Join(append([]string{StateRootDir(getenv)}, elem...)...)
}

// RepoStateDir returns <workdir>/.bsq.
func RepoStateDir(workdir string) string { return filepath.Join(workdir, ".bsq") }

// ResolveRepoStatePath resolves a per-repo state path under <workdir>/.bsq.
func ResolveRepoStatePath(workdir string, elem ...string) string {
	return filepath.Join(append([]string{RepoStateDir(workdir)}, elem...)...)
}

// ResolveLedgerDir resolves <workdir>/.bsq.
func ResolveLedgerDir(workdir string) string { return RepoStateDir(workdir) }

// DefaultGrantKeyPath returns $XDG_STATE_HOME/bsq/grant.key.
func DefaultGrantKeyPath(getenv func(string) string) string {
	return ResolveStateFile(getenv, "grant.key")
}

// StateScratchDir returns $XDG_STATE_HOME/bsq/scratch.
func StateScratchDir(getenv func(string) string) string {
	return ResolveStateFile(getenv, "scratch")
}

// DefaultScratchRoot returns StateScratchDir(getenv).
func DefaultScratchRoot(getenv func(string) string) string { return StateScratchDir(getenv) }

// StateWorktreesDir returns $XDG_STATE_HOME/bsq/worktrees.
func StateWorktreesDir(getenv func(string) string) string {
	return filepath.Join(StateRootDir(getenv), "worktrees")
}

// ResolveProjectEnvPath resolves $XDG_CONFIG_HOME/bsq/projects/<project>.env or ~/.config/bsq/projects/<project>.env.
func ResolveProjectEnvPath(project, homeDir string, getenv func(string) string) string {
	project = strings.TrimSpace(project)
	if project == "" || ValidateProjectName(project) != nil {
		return ""
	}
	get := ResolveGetenv(getenv)
	if xdg := strings.TrimSpace(get("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "bsq", "projects", project+".env")
	}
	home := cmp.Or(strings.TrimSpace(homeDir), strings.TrimSpace(get("HOME")))
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = strings.TrimSpace(h)
		}
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "bsq", "projects", project+".env")
}

// UpsertRepoEnvKey writes or updates KEY=VALUE in <workdir>/bsq.env (or .bsq.env) atomically.
func UpsertRepoEnvKey(workdir, key, value string) error {
	workdir, key = strings.TrimSpace(workdir), strings.TrimSpace(key)
	if workdir == "" {
		return errors.New("workdir is required")
	}
	if key == "" || strings.ContainsAny(key, "=\r\n\t ") {
		return fmt.Errorf("invalid env key %q", key)
	}
	if strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("invalid env value for %q: contains newline", key)
	}
	targetName := PrimaryEnvFileName
	for _, filename := range RepoEnvFileNames() {
		if info, err := os.Stat(filepath.Join(workdir, filename)); err == nil && !info.IsDir() {
			targetName = filename
			break
		}
	}
	envPath := filepath.Join(workdir, targetName)
	raw, err := os.ReadFile(envPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", envPath, err)
	}
	var outLines []string
	replaced := false
	if len(raw) > 0 {
		content := strings.ReplaceAll(string(raw), "\r\n", "\n")
		lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
		for _, rawLine := range lines {
			exportPrefix, k, _, ok := parseEnvAssignment(rawLine)
			if ok && k == key {
				if !replaced {
					outLines = append(outLines, exportPrefix+key+"="+value)
					replaced = true
				}
				continue
			}
			outLines = append(outLines, rawLine)
		}
	}
	if !replaced {
		outLines = append(outLines, key+"="+value)
	}
	return WriteFileAtomic(envPath, []byte(strings.Join(outLines, "\n")+"\n"), 0o644)
}

func resolveConfig[T any](workdir, key string, fallback T, getenv func(string) string, parse func(string) (T, bool)) T {
	key = strings.TrimSpace(key)
	if key == "" {
		return fallback
	}
	if v, ok := parse(ResolveGetenv(getenv)(key)); ok {
		return v
	}
	if strings.TrimSpace(workdir) != "" {
		for _, filename := range RepoEnvFileNames() {
			if v, ok := parse(ReadEnvFileKey(filepath.Join(workdir, filename), key)); ok {
				return v
			}
		}
	}
	return fallback
}

// ResolveStringConfig resolves a string setting: explicit -> env -> bsq.env -> .bsq.env -> fallback.
func ResolveStringConfig(explicit, workdir, key, fallback string, getenv func(string) string) string {
	if v := strings.TrimSpace(explicit); v != "" {
		return v
	}
	return resolveConfig(workdir, key, fallback, getenv, func(raw string) (string, bool) {
		v := strings.TrimSpace(raw)
		return v, v != ""
	})
}

// ResolveBoolConfig resolves a boolean setting (1/true/yes/on, 0/false/no/off).
func ResolveBoolConfig(explicit *bool, workdir, key string, fallback bool, getenv func(string) string) bool {
	if explicit != nil {
		return *explicit
	}
	return resolveConfig(workdir, key, fallback, getenv, func(raw string) (bool, bool) {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "1", "true", "yes", "on":
			return true, true
		case "0", "false", "no", "off":
			return false, true
		default:
			return false, false
		}
	})
}

// ResolveInt64Config resolves a positive int64 setting.
func ResolveInt64Config(explicit int64, workdir, key string, fallback int64, getenv func(string) string) int64 {
	if explicit > 0 {
		return explicit
	}
	return resolveConfig(workdir, key, fallback, getenv, func(raw string) (int64, bool) {
		v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		return v, err == nil && v > 0
	})
}

// ResolveMaxParallelBuilders resolves the maximum parallel builder limit.
func ResolveMaxParallelBuilders(explicit int64, workdir string, yolo bool, getenv func(string) string) int64 {
	fallback := DefaultMaxParallelBuilders
	if yolo {
		fallback = DefaultYOLOMaxParallelBuilders
	}
	return ResolveInt64Config(explicit, workdir, EnvMaxParallelBuilders, fallback, getenv)
}

// ResolveNonNegativeInt64Config resolves a non-negative (>= 0) int64 setting.
func ResolveNonNegativeInt64Config(explicit *int64, workdir, key string, fallback int64, getenv func(string) string) int64 {
	if explicit != nil && *explicit >= 0 {
		return *explicit
	}
	return resolveConfig(workdir, key, fallback, getenv, func(raw string) (int64, bool) {
		v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		return v, err == nil && v >= 0
	})
}

// ResolveDurationConfig resolves a duration setting.
func ResolveDurationConfig(explicit *time.Duration, workdir, key string, fallback time.Duration, allowZero bool, getenv func(string) string) time.Duration {
	valid := func(d time.Duration) bool { return d > 0 || (allowZero && d >= 0) }
	if explicit != nil && valid(*explicit) {
		return *explicit
	}
	return resolveConfig(workdir, key, fallback, getenv, func(raw string) (time.Duration, bool) {
		d, err := time.ParseDuration(strings.TrimSpace(raw))
		return d, err == nil && valid(d)
	})
}

// WebConfig holds the resolved configuration for `bsq web`.
type WebConfig struct {
	ListenAddr   string
	PublicOrigin string
	BasePath     string
	PollInterval time.Duration
	PushDelay    time.Duration
	PushTTL      time.Duration
	VAPIDSubject string
	Biometric    string
}

// ValidateWebBiometric normalises and validates the biometric gate mode (off, approvals, destructive).
func ValidateWebBiometric(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case "":
		return DefaultWebBiometric, nil
	case "off", "approvals", "destructive":
		return mode, nil
	default:
		return "", fmt.Errorf("invalid %s %q: must be one of off, approvals, destructive", EnvWebBiometric, raw)
	}
}

// NormalizeWebBasePath normalises and validates the URL base path for `bsq web`.
func NormalizeWebBasePath(raw string) (string, error) {
	if raw == "" {
		return DefaultWebBasePath, nil
	}
	if strings.ContainsAny(raw, " \t\r\n?#\\") {
		return "", fmt.Errorf("invalid %s %q: contains forbidden characters", EnvWebBasePath, raw)
	}
	if raw == "/" {
		return "/", nil
	}
	p := strings.TrimRight("/"+strings.TrimPrefix(raw, "/"), "/")
	if p == "" {
		return "/", nil
	}
	if strings.Contains(p, "//") {
		return "", fmt.Errorf("invalid %s %q: empty path segment", EnvWebBasePath, raw)
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "." || seg == ".." || seg == "" {
			return "", fmt.Errorf("invalid %s %q: path traversal not allowed", EnvWebBasePath, raw)
		}
	}
	return p, nil
}

func normalizeTailscaleHost(raw string) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if host == "" || strings.ContainsAny(host, " \t\r\n/?#:@\\") || !strings.HasSuffix(host, ".ts.net") || len(host) <= len(".ts.net") {
		return ""
	}
	for _, lbl := range strings.Split(host, ".") {
		if lbl == "" || strings.HasPrefix(lbl, "-") || strings.HasSuffix(lbl, "-") {
			return ""
		}
		for i := 0; i < len(lbl); i++ {
			if c := lbl[i]; !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return ""
			}
		}
	}
	return host
}

// DiscoverTailscaleOrigin queries `tailscale status --json` and returns the HTTPS origin.
func DiscoverTailscaleOrigin(runCmd func(string, ...string) ([]byte, error)) string {
	if runCmd == nil {
		runCmd = func(name string, args ...string) ([]byte, error) { return exec.Command(name, args...).Output() }
	}
	out, err := runCmd("tailscale", "status", "--json")
	if err != nil {
		return ""
	}
	var st struct {
		Self *struct {
			DNSName string `json:"DNSName"`
		} `json:"Self"`
		CertDomains []string `json:"CertDomains"`
	}
	if json.Unmarshal(out, &st) != nil {
		return ""
	}
	var candidates []string
	if st.Self != nil {
		candidates = append(candidates, st.Self.DNSName)
	}
	for _, c := range append(candidates, st.CertDomains...) {
		if domain := normalizeTailscaleHost(c); domain != "" {
			return "https://" + domain
		}
	}
	return ""
}

func optDuration(d time.Duration) *time.Duration {
	if d > 0 {
		return &d
	}
	return nil
}

// ResolveWebConfig resolves all web console tuneables.
func ResolveWebConfig(workdir string, explicit WebConfig, getenv func(string) string, discoverOrigin func() string) WebConfig {
	origin := ResolveStringConfig(explicit.PublicOrigin, workdir, EnvWebPublicOrigin, DefaultWebPublicOrigin, getenv)
	if origin == "" && discoverOrigin != nil {
		origin = strings.TrimSpace(discoverOrigin())
	}
	basePath := ResolveStringConfig(explicit.BasePath, workdir, EnvWebBasePath, DefaultWebBasePath, getenv)
	if norm, err := NormalizeWebBasePath(basePath); err == nil {
		basePath = norm
	}
	return WebConfig{
		ListenAddr:   ResolveStringConfig(explicit.ListenAddr, workdir, EnvWebListenAddr, DefaultWebListenAddr, getenv),
		PublicOrigin: origin,
		BasePath:     basePath,
		PollInterval: ResolveDurationConfig(optDuration(explicit.PollInterval), workdir, EnvWebPollInterval, DefaultWebPollInterval, false, getenv),
		PushDelay:    ResolveDurationConfig(optDuration(explicit.PushDelay), workdir, EnvWebPushDelay, DefaultWebPushDelay, false, getenv),
		PushTTL:      ResolveDurationConfig(optDuration(explicit.PushTTL), workdir, EnvWebPushTTL, DefaultWebPushTTL, false, getenv),
		VAPIDSubject: ResolveStringConfig(explicit.VAPIDSubject, workdir, EnvWebVAPIDSubject, DefaultWebVAPIDSubject, getenv),
		Biometric:    strings.ToLower(strings.TrimSpace(ResolveStringConfig(explicit.Biometric, workdir, EnvWebBiometric, DefaultWebBiometric, getenv))),
	}
}

// ResolveCoSWarnCtx resolves the CoS context-token warning threshold.
func ResolveCoSWarnCtx(explicit int64, workdir string, getenv func(string) string) int64 {
	return ResolveInt64Config(explicit, workdir, EnvCoSWarnCtx, DefaultCoSWarnCtx, getenv)
}

// ResolveVerifyLandMaxBounces resolves the maximum Critic bounce rounds for `bsq verify-and-land`.
func ResolveVerifyLandMaxBounces(explicit int64, workdir string, getenv func(string) string) int64 {
	return ResolveInt64Config(explicit, workdir, EnvVerifyLandMaxBounces, DefaultVerifyLandMaxBounces, getenv)
}

// ResolveOrgPackDir resolves the optional organisation pack directory.
func ResolveOrgPackDir(explicit, workdir string, getenv func(string) string) string {
	return ResolveStringConfig(explicit, workdir, EnvOrgPackDir, "", getenv)
}

// ResolveAcorn resolves the optional Acorn cartridge name.
func ResolveAcorn(explicit, workdir string, getenv func(string) string) string {
	return ResolveStringConfig(explicit, workdir, EnvAcorn, "", getenv)
}

// WatchConfig holds the resolved configuration for `bsq watch`.
type WatchConfig struct {
	Repos         []string
	Interval      time.Duration
	Label         string
	MaxConcurrent int
	TrustedActors []string
}

func parseCommaList(raw string, lower bool) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		item := strings.TrimSpace(p)
		if lower {
			item = strings.ToLower(item)
		}
		if item == "" {
			continue
		}
		if _, ok := seen[item]; !ok {
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

// ParseRepoList splits a comma-separated list of owner/repo entries.
func ParseRepoList(raw string) []string { return parseCommaList(raw, false) }

// ParseTrustedActors splits a comma-separated list of GitHub logins (trimmed lowercase, deduplicated).
func ParseTrustedActors(raw string) []string { return parseCommaList(raw, true) }

// ResolveWatchConfig resolves `bsq watch` settings.
func ResolveWatchConfig(workdir string, explicit WatchConfig, getenv func(string) string) WatchConfig {
	var repos []string
	for _, r := range explicit.Repos {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			repos = append(repos, trimmed)
		}
	}
	if len(repos) == 0 {
		repos = ParseRepoList(ResolveStringConfig("", workdir, EnvWatchRepos, "", getenv))
	}
	if len(repos) == 0 {
		if owner, repo, err := ResolveGitHubRepo(workdir); err == nil && owner != "" && repo != "" {
			repos = []string{owner + "/" + repo}
		}
	}
	maxConc := int(ResolveInt64Config(int64(explicit.MaxConcurrent), workdir, EnvWatchMaxConcurrent, int64(DefaultWatchMaxConcurrent), getenv))
	if maxConc <= 0 {
		maxConc = DefaultWatchMaxConcurrent
	}
	return WatchConfig{
		Repos:         repos,
		Interval:      ResolveDurationConfig(optDuration(explicit.Interval), workdir, EnvWatchInterval, DefaultWatchInterval, false, getenv),
		Label:         ResolveStringConfig(explicit.Label, workdir, EnvWatchLabel, DefaultWatchLabel, getenv),
		MaxConcurrent: maxConc,
		TrustedActors: ResolveTrustedActors(explicit.TrustedActors, workdir, getenv),
	}
}

// ResolveTrustedActors resolves the allowlist of trusted GitHub usernames.
func ResolveTrustedActors(explicit []string, workdir string, getenv func(string) string) []string {
	if len(explicit) > 0 {
		return ParseTrustedActors(strings.Join(explicit, ","))
	}
	return ParseTrustedActors(ResolveStringConfig("", workdir, EnvTrustedActors, "", getenv))
}

// IsBotActor reports whether actorLogin or actorType identifies a bot account.
func IsBotActor(actorLogin, actorType string) bool {
	if strings.EqualFold(strings.TrimSpace(actorType), "Bot") {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(actorLogin))
	return lower != "" && (strings.HasSuffix(lower, "[bot]") || strings.HasPrefix(lower, "app/"))
}

// IsTrustedActor enforces a fail-closed trust check for GitHub actors.
func IsTrustedActor(actorLogin, actorType, authorAssociation, repoOwner string, allowlist []string) bool {
	login := strings.ToLower(strings.TrimSpace(actorLogin))
	if login == "" || IsBotActor(login, actorType) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(authorAssociation), "OWNER") {
		return true
	}
	if owner := strings.ToLower(strings.TrimSpace(repoOwner)); owner != "" && login == owner {
		return true
	}
	for _, entry := range allowlist {
		if norm := strings.ToLower(strings.TrimSpace(entry)); norm != "" && !IsBotActor(norm, "") && login == norm {
			return true
		}
	}
	return false
}

// MergePolicy controls CTO pull-request merge authority.
type MergePolicy string

const (
	MergePolicyAuto          MergePolicy = "auto"
	MergePolicyCIGreen       MergePolicy = "ci-green"
	MergePolicyHumanApproval MergePolicy = "human-approval"
)

// ResolveMergePolicy resolves the merge policy from explicit flag or BSQ_MERGE_POLICY.
func ResolveMergePolicy(explicit string) (MergePolicy, error) {
	raw := cmp.Or(strings.TrimSpace(explicit), LookupEnv(nil, "BSQ_MERGE_POLICY"))
	if raw == "" {
		return MergePolicyAuto, nil
	}
	switch MergePolicy(strings.ToLower(raw)) {
	case MergePolicyAuto, MergePolicyCIGreen, MergePolicyHumanApproval:
		return MergePolicy(strings.ToLower(raw)), nil
	default:
		return "", fmt.Errorf("invalid merge policy %q: must be %q, %q, or %q", raw, MergePolicyAuto, MergePolicyCIGreen, MergePolicyHumanApproval)
	}
}

// ResolveSessionEnv returns BSQ_SESSION, falling back to deprecated BUILDER_SESSION.
func ResolveSessionEnv(getenv func(string) string) string {
	return cmp.Or(LookupEnv(getenv, "BSQ_SESSION"), strings.TrimSpace(ResolveGetenv(getenv)("BUILDER_SESSION")))
}

// ResolveUpSessionEnv returns the default --session value for `bsq up` (empty inside an active BSQ_ROLE pane).
func ResolveUpSessionEnv(getenv func(string) string) string {
	if LookupEnv(getenv, "BSQ_ROLE") != "" {
		return ""
	}
	return ResolveSessionEnv(getenv)
}

// ResolveYOLOEnv reports whether BSQ_YOLO is set to a truthy value.
func ResolveYOLOEnv(getenv func(string) string) bool {
	switch strings.ToLower(LookupEnv(getenv, "BSQ_YOLO")) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// ValidateMergePolicyYOLO rejects combining YOLO mode with non-auto merge policies.
func ValidateMergePolicyYOLO(policy MergePolicy, yolo bool) error {
	if yolo && policy != "" && policy != MergePolicyAuto {
		return fmt.Errorf("cannot combine --yolo (BSQ_YOLO=1) with --merge-policy=%s: YOLO mode merges verified PRs immediately with zero escalations (omit --merge-policy or use %q)", policy, MergePolicyAuto)
	}
	return nil
}

// ResolveGitHubRepo resolves (owner, repo) from `git remote get-url origin` in workdir.
func ResolveGitHubRepo(workdir string) (string, string, error) {
	args := []string{"remote", "get-url", "origin"}
	if wd := strings.TrimSpace(workdir); wd != "" {
		args = append([]string{"-C", wd}, args...)
	}
	out, err := exec.Command("git", args...).CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("git remote get-url origin: %s", cmp.Or(strings.TrimSpace(string(out)), err.Error()))
	}
	return ParseGitHubRemoteURL(string(out))
}

// ParseGitHubRemoteURL extracts (owner, repo) from an HTTPS or SSH GitHub remote URL.
func ParseGitHubRemoteURL(rawURL string) (string, string, error) {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return "", "", errors.New("empty git remote URL")
	}
	var pathPart string
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", "", fmt.Errorf("parse git remote URL %q: %w", s, err)
		}
		pathPart = strings.TrimPrefix(u.Path, "/")
	} else if idx := strings.IndexByte(s, ':'); idx > 0 && !strings.Contains(s[:idx], "/") {
		pathPart = s[idx+1:]
	} else {
		return "", "", fmt.Errorf("unsupported git remote URL %q", s)
	}
	pathPart = strings.TrimSuffix(strings.Trim(pathPart, "/"), ".git")
	parts := strings.Split(pathPart, "/")
	if len(parts) < 2 {
		return "", "", fmt.Errorf("cannot extract owner/repo from remote %q", s)
	}
	owner, repo := strings.TrimSpace(parts[len(parts)-2]), strings.TrimSpace(parts[len(parts)-1])
	if owner == "" || repo == "" {
		return "", "", fmt.Errorf("invalid owner/repo in remote %q", s)
	}
	return owner, repo, nil
}

// SplitOwnerRepo splits an "owner/repo" slug into (owner, repo).
func SplitOwnerRepo(fullRepo string) (string, string, error) {
	parts := strings.Split(strings.TrimSpace(fullRepo), "/")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", "", fmt.Errorf("invalid GitHub repository %q (expected owner/repo)", fullRepo)
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), nil
}

// ShortRepoName strips any leading "owner/" prefix from a repository slug.
func ShortRepoName(repo string) string {
	repo = strings.TrimSpace(repo)
	if idx := strings.LastIndex(repo, "/"); idx >= 0 && idx+1 < len(repo) {
		return repo[idx+1:]
	}
	return repo
}

// ReadConfiguredRepos returns deduplicated repository slugs from BSQ_REPOS.
func ReadConfiguredRepos(workdir string, getenv func(string) string) []string {
	raw := cmp.Or(LookupEnv(getenv, "BSQ_REPOS"), ReadRepoEnvKey(workdir, "BSQ_REPOS"))
	if raw == "" {
		return nil
	}
	return DeduplicateRepoList(strings.Fields(raw))
}

// IsCTOName reports whether name matches ^cto(-\d+)?$ (case-insensitive).
func IsCTOName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "cto" {
		return true
	}
	suffix, ok := strings.CutPrefix(lower, "cto-")
	if !ok || suffix == "" {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return false
		}
	}
	return true
}

// Backend identifies the agent runtime driving FlightDeck.
type Backend string

const (
	BackendAgy    Backend = "agy"
	BackendClaude Backend = "claude"
	BackendACP    Backend = "acp"
)

// EnvRuntime is the environment variable selecting the terminal multiplexer runtime.
const (
	EnvRuntime     = "BSQ_RUNTIME"
	DefaultRuntime = "rex"
)

// Runtime identifies the terminal multiplexer / session runtime backend.
type Runtime string

const (
	RuntimeRex      Runtime = "rex"
	RuntimeTmux     Runtime = "tmux"
	RuntimeHeadless Runtime = "headless"
)

// ResolveRuntime resolves the configured session runtime from explicit flag or BSQ_RUNTIME.
func ResolveRuntime(explicit string) (Runtime, error) {
	return ResolveRuntimeConfig(explicit, "", nil)
}

// ResolveRuntimeConfig resolves the session runtime from explicit flag, getenv(BSQ_RUNTIME),
// or bsq.env in workdir, defaulting to RuntimeRex.
func ResolveRuntimeConfig(explicit, workdir string, getenv func(string) string) (Runtime, error) {
	raw := ResolveStringConfig(explicit, workdir, EnvRuntime, DefaultRuntime, getenv)
	switch r := Runtime(strings.ToLower(raw)); r {
	case RuntimeRex, RuntimeTmux, RuntimeHeadless:
		return r, nil
	default:
		return "", fmt.Errorf("invalid runtime %q: must be %q, %q, or %q", raw, RuntimeRex, RuntimeTmux, RuntimeHeadless)
	}
}

// ResolveBackend resolves the configured backend from explicit flag or BSQ_BACKEND.
func ResolveBackend(explicit string) (Backend, error) {
	raw := cmp.Or(strings.TrimSpace(explicit), LookupEnv(nil, "BSQ_BACKEND"))
	if raw == "" {
		return BackendAgy, nil
	}
	switch Backend(strings.ToLower(raw)) {
	case BackendAgy, BackendClaude, BackendACP:
		return Backend(strings.ToLower(raw)), nil
	default:
		return "", fmt.Errorf("invalid backend %q: must be %q, %q, or %q", raw, BackendAgy, BackendClaude, BackendACP)
	}
}

// DefaultModelsForBackend returns the default (cos, cto, worker) model names for b.
func DefaultModelsForBackend(b Backend) (cos, cto, worker string) {
	switch b {
	case BackendClaude:
		return "sonnet", "opus", "sonnet"
	case BackendACP:
		return "google/gemini-2.5-flash", "google/gemini-2.5-pro", "google/gemini-2.5-flash"
	default:
		return "Gemini 4 Neon (Medium)", "gemini-4-neon-high", "gemini-4-hydrogen-medium"
	}
}

// FormatLSPAvailabilityHint returns a concise hint listing installed LSP servers for workdir.
func FormatLSPAvailabilityHint(workdir string) string {
	var installed []string
	for _, s := range lsp.DetectAll(workdir) {
		if s.Installed {
			installed = append(installed, s.Name)
		}
	}
	if len(installed) == 0 {
		return ""
	}
	return fmt.Sprintf("LSP code navigation available (%s): prefer `bsq lsp def|refs|hover <file>:<line>:<col>` and `bsq lsp syms <query>` over broad grep loops.", strings.Join(installed, ", "))
}

// IsPermissionError reports whether err represents a local filesystem or socket permission failure.
func IsPermissionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, fs.ErrPermission) ||
		errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "operation not permitted") || strings.Contains(lower, "permission denied")
}

// SanitiseTrailerValue strips CR, LF, and all ASCII control characters (< 0x20 and 0x7f).
func SanitiseTrailerValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 0x20 && c != 0x7f {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}
