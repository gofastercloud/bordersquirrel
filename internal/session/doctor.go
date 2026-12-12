package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gofastercloud/bordersquirrel/internal/acorn"
	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/dash"
	"github.com/gofastercloud/bordersquirrel/internal/fleet"
	"github.com/gofastercloud/bordersquirrel/internal/gh"
	"github.com/gofastercloud/bordersquirrel/internal/policy"
	"github.com/gofastercloud/bordersquirrel/internal/sandbox"
)

// CheckStatus represents the outcome of a single doctor diagnostic check.
type CheckStatus = bsq.CheckStatus

const (
	CheckPass = bsq.CheckPass
	CheckWarn = bsq.CheckWarn
	CheckFail = bsq.CheckFail
)

// CheckResult holds the result of one diagnostic check.
type CheckResult = bsq.CheckResult

// DoctorOptions configures dependencies and paths for RunDoctor.
type DoctorOptions struct {
	Home, XDGConfigHome, Workdir, StateDir string
	Backend                                bsq.Backend
	BlinktAddr, WebListenAddr              string
	WebAuthEnabled                         bool
	RemoteHost, Acorn, OrgPackDir, Project string
	DetectProjectRepos                     func(project string, explicit []string, opts fleet.FleetOptions) []string
	RepoVisibilityFetcher                  RepoVisibilityFetcher
	RemoteRunner                           RemoteDoctorRunner
	Getenv                                 func(string) string
	LookPath                               func(string) (string, error)
	RunCmd                                 func(name string, args ...string) ([]byte, error)
	ProbeHTTP                              func(addr string) bool
	CheckExecutable                        func(binPath string) error
	RunPreToolUseDryRun                    func(binPath string, backend bsq.Backend) ([]byte, error)
}

// RemoteDoctorOptions configures `flightdeck doctor --remote <host>`.
type RemoteDoctorOptions struct {
	Host                           string
	Backend                        bsq.Backend
	RexTimeout, ClockSkewTolerance time.Duration
	Runner                         RemoteDoctorRunner
}

// RemoteDoctorRunner probes a remote Rex host for pre-flight diagnostics.
type RemoteDoctorRunner interface {
	ProbeHost(host string, timeout time.Duration) (RemoteHostProbe, error)
}

// RemoteHostProbe captures the remote host's Rex, toolchain, resource, and clock telemetry.
type RemoteHostProbe struct {
	RexVersion, OS, Arch, GitVersion, GoVersion, GHVersion, AgentBin, FlightDeckBin, RaceProbeError string
	RexAPIRecv, NProc, MemAvailMiB, MaxOpenFiles                                                    int
	RemoteUnixNano, LocalUnixNano                                                                   int64
	GHAuthed, RaceSupported, FSAvailable                                                            bool
}

const (
	minRemoteRexAPIRevision = 31
	minGitMajorVersion      = 2
	minGitMinorVersion      = 38
	minRemoteMemAvailMiB    = 1024
	minRemoteOpenFiles      = 4096
	defaultWebPort          = "19501"
)

var (
	rexVersionLineRE = regexp.MustCompile(`(?m)^version:\s*(\S+)`)
	rexAPIRevLineRE  = regexp.MustCompile(`(?m)^api:\s*revision\s+(\d+)`)
	gitVersionRE     = regexp.MustCompile(`(\d+)\.(\d+)`)
)

func passOr(name string, ok bool, failStatus CheckStatus, passDetail, failDetail string) CheckResult {
	if ok {
		return CheckResult{Name: name, Status: CheckPass, Detail: passDetail}
	}
	return CheckResult{Name: name, Status: failStatus, Detail: failDetail}
}

func defaultRunCmd(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// RunDoctor executes the FlightDeck environment health checks in order.
func RunDoctor(opts DoctorOptions) []CheckResult {
	if strings.TrimSpace(opts.RemoteHost) != "" {
		return RunRemoteDoctor(RemoteDoctorOptions{Host: opts.RemoteHost, Backend: opts.Backend, Runner: opts.RemoteRunner})
	}
	backend, err := bsq.ResolveBackend(string(opts.Backend))
	if err != nil {
		return []CheckResult{{Name: "backend", Status: CheckFail, Detail: err.Error()}}
	}
	getenv := bsq.ResolveGetenv(opts.Getenv)
	home, xdg := opts.Home, opts.XDGConfigHome
	if home == "" {
		home, _ = os.UserHomeDir()
		xdg = defaultStr(xdg, getenv("XDG_CONFIG_HOME"))
	}
	workdir := defaultStr(resolveWorkdir(opts.Workdir), ".")
	blinktAddr := defaultStr(opts.BlinktAddr, getenv("BLINKT_ADDR"))
	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	runCmd := opts.RunCmd
	if runCmd == nil {
		runCmd = defaultRunCmd
	}
	probeHTTP := opts.ProbeHTTP
	if probeHTTP == nil {
		probeHTTP = func(addr string) bool { return dash.NewBlinktClient(addr, "doctor").Probe() }
	}
	checkExec := opts.CheckExecutable
	if checkExec == nil {
		checkExec = defaultCheckExecutable
	}
	runDryRun := opts.RunPreToolUseDryRun
	if runDryRun == nil {
		runDryRun = defaultRunPreToolUseDryRun
	}
	webPort := webPortFromAddr(bsq.ResolveStringConfig(opts.WebListenAddr, workdir, bsq.EnvWebListenAddr, bsq.DefaultWebListenAddr, getenv))

	results := []CheckResult{checkBinary("rex", lookPath)}
	if backend == bsq.BackendClaude {
		results = append(results, checkBinary("claude", lookPath))
		if err := CheckClaudeAgentTeams(lookPath, runCmd); err != nil {
			results = append(results, CheckResult{Name: "claude teams", Status: CheckFail, Detail: err.Error()})
		} else {
			results = append(results, CheckResult{Name: "claude teams", Status: CheckPass, Detail: "--teammate-mode supported"})
		}
	} else {
		results = append(results, checkBinary("agy", lookPath))
	}

	ghAppRes := checkGHApp(home, xdg, getenv)
	results = append(results, checkGHAuth(lookPath, runCmd, ghAppRes.Status == CheckPass && strings.HasPrefix(ghAppRes.Detail, "configured ")), ghAppRes)

	var cfgRes CheckResult
	var hookBin, rulesPath, skillPath string
	if backend == bsq.BackendClaude {
		cfgRes, hookBin = checkClaudeSettingsJSON(home, checkExec)
		rulesPath, skillPath = filepath.Join(home, ".claude", "bsq-cos.md"), filepath.Join(home, ".claude", "skills", "rex")
	} else {
		cfgRes, hookBin = checkHooksJSON(home, checkExec)
		rulesPath, skillPath = filepath.Join(home, ".gemini", "config", "rules", "bsq-cos.md"), filepath.Join(home, ".gemini", "config", "skills", "rex")
	}

	results = append(results,
		cfgRes,
		checkPreToolUseDryRun(hookBin, backend, runDryRun),
		checkCosRulesAt(rulesPath),
		checkRexSkillAt(skillPath),
		checkRexLuaModule(home, xdg),
		checkGrantKey(workdir, getenv),
		checkGitHooks(workdir, runCmd),
		checkPortLeases(opts.StateDir, getenv),
		checkSandbox(),
		checkBlinkt(blinktAddr, probeHTTP),
		CheckTailscaleFunnel(webPort, opts.WebAuthEnabled, lookPath, runCmd),
	)
	results = append(results, checkAcorn(opts, workdir, home, xdg, getenv, lookPath)...)
	results = append(results, checkRepoEnvFile(workdir)...)
	return append(results, checkProjectVisibility(opts, workdir, getenv)...)
}

// RunRemoteDoctor executes the 10-point RFC-001 remote host pre-flight checks.
func RunRemoteDoctor(opts RemoteDoctorOptions) []CheckResult {
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		return []CheckResult{{Name: "rex-reachability", Status: CheckFail, Detail: "remote host is required"}}
	}
	backend, err := bsq.ResolveBackend(string(opts.Backend))
	if err != nil {
		return []CheckResult{{Name: "rex-reachability", Status: CheckFail, Detail: err.Error()}}
	}
	var expTimeout, expTol *time.Duration
	if opts.RexTimeout > 0 {
		expTimeout = &opts.RexTimeout
	}
	if opts.ClockSkewTolerance > 0 {
		expTol = &opts.ClockSkewTolerance
	}
	timeout := bsq.ResolveDurationConfig(expTimeout, "", bsq.EnvRexTimeout, bsq.DefaultRexTimeout, false, os.Getenv)
	skewTol := bsq.ResolveDurationConfig(expTol, "", bsq.EnvClockSkewTolerance, bsq.DefaultClockSkewTolerance, true, os.Getenv)

	runner := opts.Runner
	if runner == nil {
		cfg := fleet.ResolveRexRemoteConfig("", fleet.RexRemoteConfig{Timeout: timeout}, os.Getenv)
		runner = &rexRemoteDoctorRunner{backend: backend, client: fleet.NewRexRemoteClient(fleet.RexRemoteOptions{Config: cfg})}
	}
	probe, err := runner.ProbeHost(host, timeout)
	if err != nil {
		return []CheckResult{{Name: "rex-reachability", Status: CheckFail, Detail: err.Error()}}
	}

	apiDetail := fmt.Sprintf("api %d", probe.RexAPIRecv)
	if probe.RexVersion != "" {
		apiDetail = fmt.Sprintf("api %d (%s)", probe.RexAPIRecv, probe.RexVersion)
	}
	ghDetail := "authenticated"
	if v := strings.TrimSpace(probe.GHVersion); v != "" {
		ghDetail = fmt.Sprintf("authenticated (%s)", v)
	}
	maj, minV, gitOK := parseGitVersion(probe.GitVersion)
	gitPass := gitOK && (maj > minGitMajorVersion || (maj == minGitMajorVersion && minV >= minGitMinorVersion))

	goRes := CheckResult{Name: "go-race", Status: CheckFail, Detail: "go missing on remote host"}
	if strings.TrimSpace(probe.GoVersion) != "" {
		if probe.RaceSupported {
			goRes = CheckResult{Name: "go-race", Status: CheckPass, Detail: probe.GoVersion}
		} else {
			d := fmt.Sprintf("%s: -race unsupported (e.g. VMA=39 ARM64); CI covers -race", probe.GoVersion)
			if e := strings.TrimSpace(probe.RaceProbeError); e != "" {
				d = fmt.Sprintf("%s: -race probe failed (%s); CI covers -race", probe.GoVersion, e)
			}
			goRes = CheckResult{Name: "go-race", Status: CheckWarn, Detail: d}
		}
	}

	clockRes := CheckResult{Name: "clock-skew", Status: CheckWarn, Detail: "clock timestamp unavailable"}
	if probe.RemoteUnixNano != 0 && probe.LocalUnixNano != 0 {
		offset := time.Duration(probe.RemoteUnixNano - probe.LocalUnixNano)
		if offset < 0 {
			offset = -offset
		}
		clockRes = passOr("clock-skew", offset <= skewTol, CheckWarn,
			fmt.Sprintf("offset %s (tolerance %s)", offset.Round(time.Millisecond), skewTol),
			fmt.Sprintf("offset %s exceeds tolerance %s", offset.Round(time.Millisecond), skewTol))
	}

	return []CheckResult{
		{Name: "rex-reachability", Status: CheckPass, Detail: host},
		passOr("rex-api-version", probe.RexAPIRecv >= minRemoteRexAPIRevision, CheckFail, apiDetail, fmt.Sprintf("incompatible api revision %d (require >= %d)", probe.RexAPIRecv, minRemoteRexAPIRevision)),
		passOr("rex-fs-block", probe.FSAvailable, CheckFail, "fs block active", "--no-fs active or fs block unavailable"),
		passOr("bsq-remote", strings.TrimSpace(probe.FlightDeckBin) != "", CheckFail, probe.FlightDeckBin, "bsq binary missing on remote host"),
		passOr("agent-backend", strings.TrimSpace(probe.AgentBin) != "", CheckFail, probe.AgentBin, fmt.Sprintf("%s binary missing on remote host", backend)),
		passOr("git-merge-tree", gitPass, CheckFail, probe.GitVersion, fmt.Sprintf("git >= %d.%d required (got %q)", minGitMajorVersion, minGitMinorVersion, probe.GitVersion)),
		passOr("gh-auth", probe.GHAuthed, CheckWarn, ghDetail, "gh missing or unauthenticated"),
		goRes,
		clockRes,
		passOr("host-headroom", probe.MemAvailMiB >= minRemoteMemAvailMiB && probe.MaxOpenFiles >= minRemoteOpenFiles, CheckWarn,
			fmt.Sprintf("mem=%dMiB, nofile=%d, nproc=%d", probe.MemAvailMiB, probe.MaxOpenFiles, probe.NProc),
			fmt.Sprintf("tight resources (mem=%dMiB, nofile=%d): recommend lowering max_parallel_builders", probe.MemAvailMiB, probe.MaxOpenFiles)),
	}
}

func parseGitVersion(raw string) (int, int, bool) {
	m := gitVersionRE.FindStringSubmatch(raw)
	if len(m) != 3 {
		return 0, 0, false
	}
	maj, e1 := strconv.Atoi(m[1])
	minV, e2 := strconv.Atoi(m[2])
	return maj, minV, e1 == nil && e2 == nil
}

type rexRemoteDoctorRunner struct {
	backend bsq.Backend
	client  *fleet.RexRemoteClient
}

func (r *rexRemoteDoctorRunner) ProbeHost(host string, timeout time.Duration) (RemoteHostProbe, error) {
	if timeout <= 0 {
		timeout = bsq.DefaultRexTimeout
	}
	lsCtx, lsCancel := context.WithTimeout(context.Background(), timeout)
	defer lsCancel()
	lsOut, err := r.client.RunRex(lsCtx, []string{"-S", host, "ls", "--json"})
	if err != nil {
		return RemoteHostProbe{}, fmt.Errorf("rex -S %s ls --json failed: %w", host, bsq.FormatRexCmdErr(err, lsOut))
	}
	targetSession := selectRemoteDoctorSession(lsOut)

	var probe RemoteHostProbe
	stCtx, stCancel := context.WithTimeout(context.Background(), timeout)
	defer stCancel()
	if stOut, err := r.client.RunRex(stCtx, []string{"-S", host, "server", "status"}); err == nil {
		if m := rexVersionLineRE.FindSubmatch(stOut); len(m) == 2 {
			probe.RexVersion = string(m[1])
		}
		if m := rexAPIRevLineRE.FindSubmatch(stOut); len(m) == 2 {
			probe.RexAPIRecv, _ = strconv.Atoi(string(m[1]))
		}
	}

	runT, cpT := r.client.Timeouts()
	if runT <= 0 {
		runT = bsq.DefaultRexRunTimeout
	}
	if cpT <= 0 {
		cpT = bsq.DefaultRexCPTimeout
	}
	probeTimeout := runT + cpT + timeout
	agentBin := "agy"
	if r.backend == bsq.BackendClaude {
		agentBin = "claude"
	}
	baseScript := fmt.Sprintf(`export PATH="$HOME/.local/bin:$HOME/go/bin:/usr/local/go/bin:$PATH"
os=$(uname -s 2>/dev/null || true); arch=$(uname -m 2>/dev/null || true)
nproc=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 1)
mem_mib=$(awk '/MemAvailable:/ {printf "%%d", $2/1024; found=1; exit} END {if (!found) print 0}' /proc/meminfo 2>/dev/null || echo 0)
if [ "$mem_mib" = "0" ] && command -v sysctl >/dev/null 2>&1; then mem_mib=$(( $(sysctl -n hw.memsize 2>/dev/null || echo 0) / 1048576 )); fi
git_v=$(git --version 2>/dev/null || true); go_v=$(go version 2>/dev/null || true); gh_v=$(gh --version 2>/dev/null | head -n1 || true)
gh_auth=0; if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then gh_auth=1; fi
agent_bin=$(command -v %s 2>/dev/null || true); fd_bin=$(command -v bsq 2>/dev/null || true)
ts_ns=$(date +%%s%%N 2>/dev/null || true); case "$ts_ns" in ""|*N*) ts_ns="$(date +%%s 2>/dev/null || echo 0)000000000" ;; esac
nofile=$(ulimit -n 2>/dev/null || echo 0)
printf 'OS=%%s\nARCH=%%s\nNPROC=%%s\nMEM=%%s\nGIT=%%s\nGO=%%s\nGH=%%s\nGH_AUTH=%%s\nAGENT=%%s\nFD=%%s\nTS_NS=%%s\nNOFILE=%%s\n' "$os" "$arch" "$nproc" "$mem_mib" "$git_v" "$go_v" "$gh_v" "$gh_auth" "$agent_bin" "$fd_bin" "$ts_ns" "$nofile"`, agentBin)

	baseCtx, baseCancel := context.WithTimeout(context.Background(), probeTimeout)
	defer baseCancel()
	res, runErr := r.client.Run(baseCtx, host, fleet.RemoteRunRequest{Session: targetSession, Command: baseScript, CheckBlockChurn: true})
	probe.LocalUnixNano = time.Now().UnixNano()
	if runErr != nil {
		if errMsg := strings.TrimSpace(string(res.Stderr)); errMsg != "" && !strings.Contains(runErr.Error(), errMsg) {
			return RemoteHostProbe{}, fmt.Errorf("remote probe on %s failed: %w: %s", host, runErr, errMsg)
		}
		return RemoteHostProbe{}, fmt.Errorf("remote probe on %s failed: %w", host, runErr)
	}
	probe.FSAvailable = true
	parseRemoteProbeOutput(&probe, string(res.Stdout))

	if strings.TrimSpace(probe.GoVersion) != "" {
		raceCtx, raceCancel := context.WithTimeout(context.Background(), probeTimeout)
		defer raceCancel()
		raceScript := fmt.Sprintf(`export PATH="$HOME/.local/bin:$HOME/go/bin:/usr/local/go/bin:$PATH"
race_ok=0; if command -v go >/dev/null 2>&1; then tmpd=$(mktemp -d 2>/dev/null || true); if [ -n "$tmpd" ]; then printf 'package main\nfunc main(){}\n' > "$tmpd/main.go"
if command -v timeout >/dev/null 2>&1; then if timeout %d go run -race "$tmpd/main.go" >/dev/null 2>&1; then race_ok=1; fi; else if go run -race "$tmpd/main.go" >/dev/null 2>&1; then race_ok=1; fi; fi; rm -rf "$tmpd"; fi; fi
printf 'RACE=%%s\n' "$race_ok"`, max(int(runT.Seconds()), 1))
		if raceRes, raceErr := r.client.Run(raceCtx, host, fleet.RemoteRunRequest{Session: targetSession, Command: raceScript, CheckBlockChurn: true}); raceErr != nil {
			probe.RaceProbeError = raceErr.Error()
		} else {
			parseRemoteProbeOutput(&probe, string(raceRes.Stdout))
		}
	}
	return probe, nil
}

func selectRemoteDoctorSession(lsOut []byte) string {
	var resp struct {
		Sessions []bsq.RexSessionInfo `json:"sessions"`
	}
	if json.Unmarshal(lsOut, &resp) != nil {
		return ""
	}
	var fallback string
	for _, s := range resp.Sessions {
		name := defaultStr(s.Label, strings.TrimSpace(s.SessionID))
		if name == "" {
			continue
		}
		if bsq.IsManagedSessionName(name) {
			return name
		}
		if fallback == "" {
			fallback = name
		}
	}
	return fallback
}

func parseRemoteProbeOutput(probe *RemoteHostProbe, stdout string) {
	strFields := map[string]*string{"OS": &probe.OS, "ARCH": &probe.Arch, "GIT": &probe.GitVersion, "GO": &probe.GoVersion, "GH": &probe.GHVersion, "AGENT": &probe.AgentBin, "FD": &probe.FlightDeckBin}
	intFields := map[string]*int{"NPROC": &probe.NProc, "MEM": &probe.MemAvailMiB, "NOFILE": &probe.MaxOpenFiles}
	for _, line := range strings.Split(stdout, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch {
		case strFields[k] != nil:
			*strFields[k] = v
		case intFields[k] != nil:
			*intFields[k], _ = strconv.Atoi(v)
		case k == "GH_AUTH":
			probe.GHAuthed = v == "1"
		case k == "TS_NS":
			probe.RemoteUnixNano, _ = strconv.ParseInt(v, 10, 64)
		case k == "RACE":
			probe.RaceSupported = v == "1"
		}
	}
}

func defaultCheckExecutable(binPath string) error {
	if strings.HasPrefix(binPath, "~/") || binPath == "~" {
		return fmt.Errorf("tilde path %q is not allowed; use an absolute path", binPath)
	}
	if !filepath.IsAbs(binPath) {
		return fmt.Errorf("binary path %q must be absolute", binPath)
	}
	info, err := os.Stat(binPath)
	if err != nil {
		return fmt.Errorf("stat %s: %w", binPath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory", binPath)
	}
	if info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not executable (mode %04o)", binPath, info.Mode().Perm())
	}
	return nil
}

func extractCommandBinary(cmd string) string {
	t := strings.TrimSpace(cmd)
	if strings.HasPrefix(t, `"`) {
		if end := strings.IndexByte(t[1:], '"'); end >= 0 {
			return t[1 : 1+end]
		}
	}
	if f := strings.Fields(t); len(f) > 0 {
		return f[0]
	}
	return ""
}

func checkBinary(name string, lookPath func(string) (string, error)) CheckResult {
	path, err := lookPath(name)
	return passOr(name, err == nil, CheckFail, path, missingBinaryDetail(name))
}

func missingBinaryDetail(name string) string {
	switch name {
	case "rex":
		return "not found in PATH — fix: install rex (https://github.com/gofastercloud/rex) or add it to PATH"
	case "agy":
		return "not found in PATH — fix: install Antigravity CLI (agy) or run 'bsq doctor --backend claude'"
	case "claude":
		return "not found in PATH — fix: npm install -g @anthropic-ai/claude-code"
	default:
		return "not found in PATH"
	}
}

func checkGHAuth(lookPath func(string) (string, error), runCmd func(string, ...string) ([]byte, error), ghAppHealthy bool) CheckResult {
	if _, err := lookPath("gh"); err != nil {
		return CheckResult{Name: "gh auth", Status: CheckFail, Detail: "gh not found in PATH — fix: install gh (e.g. 'brew install gh') then run 'bsq gh setup'"}
	}
	out, err := runCmd("gh", "auth", "status")
	if err == nil {
		if ghAppHealthy {
			return CheckResult{Name: "gh auth", Status: CheckPass, Detail: "authenticated (optional personal fallback; primary: GitHub App)"}
		}
		return CheckResult{Name: "gh auth", Status: CheckPass, Detail: "authenticated (personal fallback; run 'bsq gh setup' for scoped GitHub App auth)"}
	}
	if ghAppHealthy {
		return CheckResult{Name: "gh auth", Status: CheckPass, Detail: "optional personal fallback (authenticated via GitHub App)"}
	}
	detail := defaultStr(string(out), err.Error())
	if line, _, ok := strings.Cut(detail, "\n"); ok {
		detail = strings.TrimSpace(line)
	}
	return CheckResult{Name: "gh auth", Status: CheckFail, Detail: detail + "; run 'bsq gh setup' (recommended) or 'gh auth login' (fallback)"}
}

func checkGHApp(home, xdgConfigHome string, getenv func(string) string) CheckResult {
	get := bsq.ResolveGetenv(getenv)
	docGetenv := func(k string) string {
		if strings.TrimSpace(home) != "" {
			if k == "HOME" {
				return home
			}
			if k == "XDG_CONFIG_HOME" {
				return defaultStr(get("XDG_CONFIG_HOME"), xdgConfigHome)
			}
			return get(k)
		}
		if k == "XDG_CONFIG_HOME" {
			return defaultStr(get(k), strings.TrimSpace(xdgConfigHome))
		}
		return strings.TrimSpace(get(k))
	}
	cfg, ok, err := gh.ResolveGHAppConfig("", docGetenv)
	if err != nil {
		return CheckResult{Name: "github-app", Status: CheckFail, Detail: err.Error()}
	}
	if !ok {
		return CheckResult{Name: "github-app", Status: CheckPass, Detail: "not configured — run 'bsq gh setup' for scoped GitHub App auth (using local gh CLI fallback)"}
	}
	pemBytes, err := gh.LoadGHAppPrivateKeyPEM(cfg)
	if err != nil {
		return CheckResult{Name: "github-app", Status: CheckFail, Detail: err.Error()}
	}
	if _, err := gh.ParseRSAPrivateKeyPEM(pemBytes); err != nil {
		return CheckResult{Name: "github-app", Status: CheckFail, Detail: fmt.Sprintf("invalid GitHub App RSA private key %s: %v", cfg.PrivateKeyPath, err)}
	}
	if strings.TrimSpace(docGetenv("BSQ_GH_APP_OFFLINE")) != "1" {
		client := gh.NewGHClient(cfg.APIBaseURL, gh.NewGHAppTokenSource(cfg).For("cos"), cfg.HTTPClient)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := client.VerifyInstallation(ctx); err != nil {
			return CheckResult{Name: "github-app", Status: CheckFail, Detail: fmt.Sprintf("GitHub App verification failed: %v", err)}
		}
	}
	return CheckResult{Name: "github-app", Status: CheckPass, Detail: fmt.Sprintf("configured (app %s, installation %s)", cfg.AppID, cfg.InstallationID)}
}

func validateHookCmd(ev string, entry map[string]any, checkExec func(string) error, preToolUseBin *string) string {
	cmd, _ := entry["command"].(string)
	bin := extractCommandBinary(cmd)
	if bin == "" {
		return ev + ": empty command"
	}
	if err := checkExec(bin); err != nil {
		return fmt.Sprintf("%s: %v", ev, err)
	}
	if ev == "PreToolUse" && *preToolUseBin == "" {
		*preToolUseBin = bin
	}
	return ""
}

func readJSONConfigMap(name, path string) (map[string]any, *CheckResult) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &CheckResult{Name: name, Status: CheckFail, Detail: fmt.Sprintf("cannot read %s: %v", path, err)}
	}
	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, &CheckResult{Name: name, Status: CheckFail, Detail: fmt.Sprintf("invalid JSON in %s: %v", path, err)}
	}
	return parsed, nil
}

func checkHooksJSON(home string, checkExec func(string) error) (CheckResult, string) {
	return checkHookConfigFile("hooks.json", filepath.Join(home, ".gemini", "config", "hooks.json"),
		[]string{"SessionStart", "PreInvocation", "PreToolUse", "Stop"}, false, checkExec)
}

func checkClaudeSettingsJSON(home string, checkExec func(string) error) (CheckResult, string) {
	return checkHookConfigFile("settings.json", filepath.Join(home, ".claude", "settings.json"),
		[]string{"SessionStart", "PreToolUse", "UserPromptSubmit", "Stop", "StopFailure", "TeammateIdle", "CwdChanged", "SubagentStart"}, true, checkExec)
}

func checkHookConfigFile(name, path string, reqEvents []string, isClaude bool, checkExec func(string) error) (CheckResult, string) {
	parsed, failRes := readJSONConfigMap(name, path)
	if failRes != nil {
		return *failRes, ""
	}
	var problems []string
	var preToolUseBin string
	if !isClaude {
		var missing []string
		for _, ev := range reqEvents {
			entries, ok := findHookEventEntries(parsed, ev)
			if !ok {
				missing = append(missing, ev)
				continue
			}
			for _, entry := range entries {
				if m, ok := entry.(map[string]any); ok {
					if msg := validateHookCmd(ev, m, checkExec, &preToolUseBin); msg != "" {
						problems = append(problems, msg)
					}
				}
			}
		}
		if len(missing) > 0 {
			return CheckResult{Name: name, Status: CheckFail, Detail: "missing events: " + strings.Join(missing, ", ")}, preToolUseBin
		}
	} else {
		if envMap, _ := parsed["env"].(map[string]any); envMap["CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS"] != "1" {
			problems = append(problems, "missing env.CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS=1")
		}
		hooksMap, _ := parsed["hooks"].(map[string]any)
		for _, ev := range reqEvents {
			if items, ok := hooksMap[ev].([]any); !ok || len(items) == 0 {
				problems = append(problems, "missing hooks."+ev)
			}
		}
		nonMatcher := map[string]bool{"UserPromptSubmit": true, "Stop": true, "TeammateIdle": true, "CwdChanged": true, "WorktreeCreate": true}
		for ev, rawEntries := range hooksMap {
			entries, _ := rawEntries.([]any)
			for _, rawEntry := range entries {
				entry, ok := rawEntry.(map[string]any)
				if !ok {
					continue
				}
				if nonMatcher[ev] {
					if _, hasMatcher := entry["matcher"]; hasMatcher {
						problems = append(problems, "unexpected matcher key on non-matcher event "+ev)
					}
				}
				innerHooks, _ := entry["hooks"].([]any)
				for _, rawHook := range innerHooks {
					if h, ok := rawHook.(map[string]any); ok {
						if msg := validateHookCmd(ev, h, checkExec, &preToolUseBin); msg != "" {
							problems = append(problems, msg)
						}
					}
				}
			}
		}
	}
	if len(problems) > 0 {
		return CheckResult{Name: name, Status: CheckFail, Detail: strings.Join(problems, "; ")}, ""
	}
	return CheckResult{Name: name, Status: CheckPass, Detail: path}, preToolUseBin
}

func findHookEventEntries(doc map[string]any, event string) ([]any, bool) {
	if items, ok := doc[event].([]any); ok && len(items) > 0 {
		return items, true
	}
	for _, v := range doc {
		if group, ok := v.(map[string]any); ok {
			if items, ok := group[event].([]any); ok && len(items) > 0 {
				return items, true
			}
		}
	}
	return nil, false
}

func checkCosRulesAt(rulesPath string) CheckResult {
	data, err := os.ReadFile(rulesPath)
	if err != nil {
		return CheckResult{Name: "bsq-cos.md", Status: CheckFail, Detail: fmt.Sprintf("cannot read %s: %v", rulesPath, err)}
	}
	return passOr("bsq-cos.md", len(strings.TrimSpace(string(data))) > 0, CheckFail, rulesPath, rulesPath+" is empty")
}

func checkRexSkillAt(skillDir string) CheckResult {
	info, err := os.Lstat(skillDir)
	if err != nil {
		return CheckResult{Name: "rex skill", Status: CheckWarn, Detail: fmt.Sprintf("missing %s (optional)", skillDir)}
	}
	if _, err := os.ReadFile(filepath.Join(skillDir, "SKILL.md")); err != nil {
		return CheckResult{Name: "rex skill", Status: CheckWarn, Detail: fmt.Sprintf("unreadable %s/SKILL.md: %v", skillDir, err)}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if target, err := os.Readlink(skillDir); err == nil {
			return CheckResult{Name: "rex skill", Status: CheckPass, Detail: fmt.Sprintf("%s -> %s", skillDir, target)}
		}
	}
	return CheckResult{Name: "rex skill", Status: CheckPass, Detail: skillDir}
}

func defaultRunPreToolUseDryRun(binPath string, backend bsq.Backend) ([]byte, error) {
	payload := `{"conversationId":"doctor-dry-run","toolCall":{"name":"edit_file","args":{"Path":"README.md"}}}`
	if backend == bsq.BackendClaude {
		payload = `{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":"README.md"}}`
	}
	cmd := exec.Command(binPath, "hook", "pre-tool-use")
	cmd.Stdin = strings.NewReader(payload)
	cmd.Env = append(os.Environ(), "BSQ_ROLE=orchestrator", "BSQ_BACKEND="+string(backend))
	return cmd.CombinedOutput()
}

func checkPreToolUseDryRun(binPath string, backend bsq.Backend, runDryRun func(string, bsq.Backend) ([]byte, error)) CheckResult {
	if strings.TrimSpace(binPath) == "" {
		return CheckResult{Name: "pre-tool-use", Status: CheckFail, Detail: "PreToolUse hook binary not registered"}
	}
	out, err := runDryRun(binPath, backend)
	if err != nil {
		return CheckResult{Name: "pre-tool-use", Status: CheckFail, Detail: fmt.Sprintf("dry-run failed: %v (%s)", err, strings.TrimSpace(string(out)))}
	}
	trimmed := strings.TrimSpace(string(out))
	ok := strings.Contains(trimmed, `"decision":"deny"`) || strings.Contains(trimmed, `"permissionDecision":"deny"`)
	return passOr("pre-tool-use", ok, CheckFail, "orchestrator edit_file denied", fmt.Sprintf("expected deny decision in output, got %q", trimmed))
}

func checkGrantKey(workdir string, getenv func(string) string) CheckResult {
	keyPath := policy.ResolveGrantKeyPath("", workdir, getenv)
	info, err := os.Stat(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return CheckResult{Name: "grant-key", Status: CheckWarn, Detail: fmt.Sprintf("not yet created (%s)", keyPath)}
		}
		return CheckResult{Name: "grant-key", Status: CheckFail, Detail: fmt.Sprintf("stat %s: %v", keyPath, err)}
	}
	mode := info.Mode().Perm()
	return passOr("grant-key", mode&0o077 == 0, CheckFail,
		fmt.Sprintf("%s (%04o)", keyPath, mode),
		fmt.Sprintf("%s has permissive mode %04o (expected 0600)", keyPath, mode))
}

func checkSandbox() CheckResult {
	caps := sandbox.Capabilities()
	if !caps.Available {
		detail := caps.Detail
		if len(caps.Warnings) > 0 {
			detail = strings.Join(caps.Warnings, "; ")
		}
		if detail == "" {
			detail = "OS sandbox unavailable"
		}
		if !strings.Contains(detail, "fix:") {
			detail += " — fix: enable OS sandbox (macOS: sandbox-exec; Linux: install bubblewrap/bwrap)"
		}
		return CheckResult{Name: "sandbox", Status: CheckWarn, Detail: detail}
	}
	return CheckResult{Name: "sandbox", Status: CheckPass, Detail: caps.Detail}
}

func checkGitHooks(workdir string, runCmd func(string, ...string) ([]byte, error)) CheckResult {
	out, err := runCmd("git", "-C", workdir, "rev-parse", "--git-path", "hooks/prepare-commit-msg")
	if err != nil {
		return CheckResult{Name: "git-hooks", Status: CheckWarn, Detail: "not a git repository (skipping prepare-commit-msg check) — fix: run 'git init -b main' then 'bsq init'"}
	}
	hookPath := strings.TrimSpace(string(out))
	if hookPath == "" {
		return CheckResult{Name: "git-hooks", Status: CheckWarn, Detail: "prepare-commit-msg hook path empty — fix: run 'bsq init' or 'bsq install'"}
	}
	if !filepath.IsAbs(hookPath) {
		hookPath = filepath.Join(workdir, hookPath)
	}
	info, err := os.Stat(hookPath)
	if err != nil {
		return CheckResult{Name: "git-hooks", Status: CheckWarn, Detail: "missing " + hookPath + " — fix: run 'bsq init' or 'bsq install'"}
	}
	return passOr("git-hooks", !info.IsDir() && info.Mode().Perm()&0o111 != 0, CheckWarn, hookPath, hookPath+" is not executable — fix: chmod +x "+hookPath)
}

func checkPortLeases(stateDir string, getenv func(string) string) CheckResult {
	leases, err := ListPortLeases(PortLeaseOptions{StateDir: stateDir, Getenv: getenv})
	if err != nil {
		return CheckResult{Name: "port-leases", Status: CheckFail, Detail: err.Error()}
	}
	return CheckResult{Name: "port-leases", Status: CheckPass, Detail: fmt.Sprintf("%d active lease(s)", len(leases))}
}

func checkRexLuaModule(home, xdgConfigHome string) CheckResult {
	path := filepath.Join(bsq.RexConfigDir(home, xdgConfigHome), bsq.RexLuaModuleFileName)
	data, err := os.ReadFile(path)
	return passOr("rex lua module", err == nil && len(strings.TrimSpace(string(data))) > 0, CheckWarn,
		path, fmt.Sprintf("missing %s (optional; run bsq install)", path))
}

func checkBlinkt(addr string, probeHTTP func(string) bool) CheckResult {
	return passOr("blinkt", probeHTTP(addr), CheckWarn, defaultStr(addr, "reachable"), "not reachable (optional)")
}

func webPortFromAddr(addr string) string {
	if _, port, err := net.SplitHostPort(strings.TrimSpace(addr)); err == nil && port != "" {
		return port
	}
	return defaultWebPort
}

// CheckTailscaleFunnel verifies that no public Tailscale Funnel exposes the web console port.
func CheckTailscaleFunnel(webPort string, authEnabled bool, lookPath func(string) (string, error), runCmd func(string, ...string) ([]byte, error)) CheckResult {
	webPort = defaultStr(webPort, defaultWebPort)
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if runCmd == nil {
		runCmd = defaultRunCmd
	}
	if _, err := lookPath("tailscale"); err != nil {
		return CheckResult{Name: "tailscale-funnel", Status: CheckWarn, Detail: "tailscale not found in PATH (skipping Funnel check)"}
	}
	out, err := runCmd("tailscale", "funnel", "status")
	text := strings.TrimSpace(string(out))
	lower := strings.ToLower(text)
	isOff := strings.Contains(lower, "no serve config") || strings.Contains(lower, "not enabled") || strings.Contains(lower, "funnel is off")
	if err != nil && !isOff {
		return CheckResult{Name: "tailscale-funnel", Status: CheckWarn, Detail: "unable to query tailscale funnel status: " + defaultStr(text, err.Error())}
	}
	if text == "" || isOff {
		return CheckResult{Name: "tailscale-funnel", Status: CheckPass, Detail: "Funnel is off"}
	}
	publicBlocks := publicTailscaleFunnelBlocks(text)
	portRe := regexp.MustCompile(`:` + regexp.QuoteMeta(webPort) + `(?:\b|$|/)`)
	for _, block := range publicBlocks {
		if portRe.MatchString(block) {
			return passOr("tailscale-funnel", authEnabled, CheckFail,
				fmt.Sprintf("Tailscale Funnel targets port %s (auth enabled)", webPort),
				fmt.Sprintf("public Tailscale Funnel targets port %s with auth disabled (run: tailscale funnel off)", webPort))
		}
	}
	if len(publicBlocks) == 0 {
		return CheckResult{Name: "tailscale-funnel", Status: CheckPass, Detail: "Funnel is off"}
	}
	return CheckResult{Name: "tailscale-funnel", Status: CheckPass, Detail: fmt.Sprintf("Funnel is off for port %s", webPort)}
}

func publicTailscaleFunnelBlocks(text string) []string {
	var blocks [][]string
	for _, raw := range strings.Split(text, "\n") {
		if t := strings.TrimSpace(raw); t != "" {
			l := strings.ToLower(t)
			if strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "tcp://") {
				blocks = append(blocks, []string{t})
			} else if len(blocks) > 0 {
				blocks[len(blocks)-1] = append(blocks[len(blocks)-1], t)
			}
		}
	}
	var public []string
	for _, lines := range blocks {
		hLower := strings.ToLower(lines[0])
		body := strings.Join(lines, "\n")
		if !strings.Contains(hLower, "(tailnet only)") && (strings.Contains(hLower, "(funnel on)") || (strings.HasPrefix(hLower, "https://") && strings.Contains(strings.ToLower(body), "proxy"))) {
			public = append(public, body)
		}
	}
	return public
}

// RenderDoctor formats the diagnostic checklist and summary line.
func RenderDoctor(results []CheckResult) string {
	var b strings.Builder
	var counts [3]int
	for _, r := range results {
		switch r.Status {
		case CheckPass:
			counts[0]++
		case CheckWarn:
			counts[1]++
		case CheckFail:
			counts[2]++
		}
		fmt.Fprintf(&b, "%-4s  %-18s  %s\n", r.Status, r.Name, r.Detail)
	}
	fmt.Fprintf(&b, "\n%d passed, %d warnings, %d failed\n", counts[0], counts[1], counts[2])
	return b.String()
}

// DoctorExitCode returns 1 if any check failed, or 0 otherwise.
func DoctorExitCode(results []CheckResult) int {
	for _, r := range results {
		if r.Status == CheckFail {
			return 1
		}
	}
	return 0
}

func checkAcorn(opts DoctorOptions, workdir, home, xdgConfigHome string, getenv func(string) string, lookPath func(string) (string, error)) []CheckResult {
	acornName := bsq.ResolveAcorn(opts.Acorn, workdir, getenv)
	if acornName == "" {
		return nil
	}
	ac, err := acorn.Load(acornName, acorn.LoadOptions{
		OrgPackDir:    bsq.ResolveOrgPackDir(opts.OrgPackDir, workdir, getenv),
		XDGConfigHome: xdgConfigHome, HomeDir: home, Getenv: getenv,
	})
	if err != nil {
		return []CheckResult{{Name: "acorn:" + acornName, Status: CheckFail, Detail: err.Error()}}
	}
	results := []CheckResult{{Name: "acorn:" + acornName, Status: CheckPass, Detail: fmt.Sprintf("source=%s artifact_mode=%s", ac.Source, ac.Manifest.ArtifactMode)}}
	for _, bin := range ac.Manifest.Runtime.DoctorBinaries {
		name := strings.TrimSpace(bin.Name)
		if name == "" {
			continue
		}
		path, err := lookPath(name)
		failDetail := "not found in PATH"
		if hint := strings.TrimSpace(bin.Install); hint != "" {
			failDetail += fmt.Sprintf(" (install: %s)", hint)
		}
		failStatus := CheckWarn
		if bin.Required {
			failStatus = CheckFail
		}
		results = append(results, passOr("acorn-bin:"+name, err == nil, failStatus, path, failDetail))
	}
	return results
}

func checkRepoEnvFile(workdir string) []CheckResult {
	workdir = strings.TrimSpace(workdir)
	if workdir == "" {
		return nil
	}
	var present []string
	for _, filename := range bsq.RepoEnvFileNames() {
		if info, err := os.Stat(filepath.Join(workdir, filename)); err == nil && !info.IsDir() {
			present = append(present, filename)
		}
	}
	if len(present) == 0 {
		return nil
	}
	if present[0] == bsq.PrimaryEnvFileName {
		detail := bsq.PrimaryEnvFileName
		if len(present) > 1 {
			detail = fmt.Sprintf("%s (active; legacy %s also present)", bsq.PrimaryEnvFileName, strings.Join(present[1:], ", "))
		}
		return []CheckResult{{Name: "repo-env", Status: CheckPass, Detail: detail}}
	}
	return []CheckResult{{Name: "repo-env", Status: CheckWarn, Detail: fmt.Sprintf("using legacy %s; consider renaming to %s", strings.Join(present, ", "), bsq.PrimaryEnvFileName)}}
}

func checkProjectVisibility(opts DoctorOptions, workdir string, getenv func(string) string) []CheckResult {
	project, err := bsq.ResolveProject(opts.Project, workdir, getenv)
	if err != nil {
		return []CheckResult{{Name: "project-visibility", Status: CheckWarn, Detail: fmt.Sprintf("invalid project name: %v", err)}}
	}
	if project == "" {
		return nil
	}
	detect := opts.DetectProjectRepos
	if detect == nil {
		detect = fleet.DetectProjectRepos
	}
	repos := detect(project, bsq.ReadConfiguredRepos(workdir, getenv), fleet.FleetOptions{StateDir: opts.StateDir})
	if len(repos) < 2 {
		return []CheckResult{{Name: "project-visibility", Status: CheckPass, Detail: fmt.Sprintf("project %q: %d repository discovered (no mixed-visibility risk)", project, len(repos))}}
	}
	fetcher := opts.RepoVisibilityFetcher
	if fetcher == nil {
		fetcher = DefaultRepoVisibilityFetcher(workdir)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	vis := CheckMixedRepoVisibility(ctx, repos, fetcher)
	if vis.Mixed {
		return []CheckResult{{Name: "project-visibility", Status: CheckWarn, Detail: FormatMixedVisibilityWarning(project, vis)}}
	}
	if len(vis.UnknownRepos) == len(repos) {
		return []CheckResult{{Name: "project-visibility", Status: CheckPass, Detail: fmt.Sprintf("project %q: visibility check skipped (%d repo(s) unreachable/offline)", project, len(vis.UnknownRepos))}}
	}
	return []CheckResult{{
		Name:   "project-visibility",
		Status: CheckPass,
		Detail: fmt.Sprintf("project %q: %d repo(s) uniform visibility (public=%d, private=%d, unknown=%d)",
			project, len(repos), len(vis.PublicRepos), len(vis.PrivateRepos), len(vis.UnknownRepos)),
	}}
}
