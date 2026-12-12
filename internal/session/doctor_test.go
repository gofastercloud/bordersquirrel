package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/fleet"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeFakeFlightDeckBin(t *testing.T, dir string, denyOutput string) string {
	t.Helper()
	bin := filepath.Join(dir, "flightdeck")
	script := fmt.Sprintf("#!/bin/sh\necho '%s'\n", denyOutput)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func setupDoctorExtras(t *testing.T, stateDir, workdir string) string {
	t.Helper()
	keyPath := filepath.Join(stateDir, "grant.key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("secret-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hookPath := filepath.Join(workdir, ".git", "hooks", "prepare-commit-msg")
	if err := os.MkdirAll(filepath.Dir(hookPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return hookPath
}

func setupValidDoctorHome(t *testing.T, symlinkSkill bool) (string, string) {
	t.Helper()
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".gemini", "config")
	if err := os.MkdirAll(filepath.Join(cfgDir, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cfgDir, "skills"), 0o755); err != nil {
		t.Fatal(err)
	}

	bin := writeFakeFlightDeckBin(t, t.TempDir(), `{"decision":"deny","reason":"[bsq] orchestrator cannot edit"}`)
	hooks := fmt.Sprintf(`{
  "rex-osc7501": {
    "SessionStart": [{"type": "command", "command": "%s hook session-start", "timeout": 10}],
    "PreInvocation": [{"type": "command", "command": "%s hook working", "timeout": 10}],
    "PreToolUse": [{"type": "command", "command": "%s hook pre-tool-use", "timeout": 5}],
    "Stop": [{"type": "command", "command": "%s hook stop", "timeout": 10}]
  }
}`, bin, bin, bin, bin)
	if err := os.WriteFile(filepath.Join(cfgDir, "hooks.json"), []byte(hooks), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "rules", "bsq-cos.md"), []byte("# CoS rules\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	skillDst := filepath.Join(cfgDir, "skills", "rex")
	if symlinkSkill {
		skillSrc := filepath.Join(home, ".agents", "skills", "rex")
		if err := os.MkdirAll(skillSrc, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(skillSrc, "SKILL.md"), []byte("# Rex skill\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(skillSrc, skillDst); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.MkdirAll(skillDst, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(skillDst, "SKILL.md"), []byte("# Rex skill\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := bsq.InstallRexLuaModule(home, ""); err != nil {
		t.Fatal(err)
	}
	return home, bin
}

func TestRunDoctorAllPass(t *testing.T) {
	t.Parallel()
	home, _ := setupValidDoctorHome(t, true)
	stateDir := t.TempDir()
	workdir := t.TempDir()
	hookPath := setupDoctorExtras(t, stateDir, workdir)

	results := RunDoctor(DoctorOptions{
		Home:       home,
		Workdir:    workdir,
		StateDir:   stateDir,
		BlinktAddr: "127.0.0.1:8789",
		Getenv: func(k string) string {
			if k == bsq.EnvGrantKeyPath {
				return filepath.Join(stateDir, "grant.key")
			}
			return ""
		},
		LookPath: func(name string) (string, error) {
			return "/usr/local/bin/" + name, nil
		},
		RunCmd: func(name string, args ...string) ([]byte, error) {
			if name == "git" {
				return []byte(hookPath + "\n"), nil
			}
			return []byte("Logged in to github.com"), nil
		},
		ProbeHTTP: func(addr string) bool {
			return true
		},
	})

	if len(results) != 15 {
		t.Fatalf("expected 15 check results, got %d", len(results))
	}
	if code := DoctorExitCode(results); code != 0 {
		t.Fatalf("expected exit code 0, got %d", code)
	}
	for _, r := range results {
		if r.Status != CheckPass {
			t.Errorf("check %s expected PASS, got %s (%s)", r.Name, r.Status, r.Detail)
		}
	}

	// Symlink target should be noted in rex skill detail.
	if !strings.Contains(results[7].Detail, "->") {
		t.Errorf("expected symlink target in rex skill detail, got %q", results[7].Detail)
	}

	rendered := RenderDoctor(results)
	if !strings.Contains(rendered, "15 passed, 0 warnings, 0 failed") {
		t.Errorf("unexpected rendered summary:\n%s", rendered)
	}
}

func TestRunDoctorOptionalWarnings(t *testing.T) {
	t.Parallel()
	home, _ := setupValidDoctorHome(t, false)
	// Remove rex skill and rex lua module to trigger WARN.
	if err := os.RemoveAll(filepath.Join(home, ".gemini", "config", "skills", "rex")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(home, ".config", "rex", bsq.RexLuaModuleFileName)); err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()
	workdir := t.TempDir()

	results := RunDoctor(DoctorOptions{
		Home:     home,
		Workdir:  workdir,
		StateDir: stateDir,
		Getenv: func(k string) string {
			if k == bsq.EnvGrantKeyPath {
				return filepath.Join(stateDir, "missing-grant.key")
			}
			return ""
		},
		LookPath: func(name string) (string, error) {
			return "/usr/local/bin/" + name, nil
		},
		RunCmd: func(name string, args ...string) ([]byte, error) {
			if name == "git" {
				return []byte("fatal: not a git repository"), errors.New("exit 128")
			}
			return []byte("ok"), nil
		},
		ProbeHTTP: func(addr string) bool {
			return false
		},
	})

	if code := DoctorExitCode(results); code != 0 {
		t.Fatalf("expected exit code 0 on warnings only, got %d", code)
	}
	byName := map[string]CheckResult{}
	for _, r := range results {
		byName[r.Name] = r
	}
	for _, warnName := range []string{"rex skill", "rex lua module", "grant-key", "git-hooks", "blinkt"} {
		if byName[warnName].Status != CheckWarn {
			t.Errorf("expected %s to WARN, got %+v", warnName, byName[warnName])
		}
	}

	rendered := RenderDoctor(results)
	if !strings.Contains(rendered, "5 warnings, 0 failed") && !strings.Contains(rendered, "6 warnings, 0 failed") {
		t.Errorf("unexpected rendered summary:\n%s", rendered)
	}
}

func TestRunDoctorFailures(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".gemini", "config")
	if err := os.MkdirAll(filepath.Join(cfgDir, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	// hooks.json missing Stop event.
	if err := os.WriteFile(filepath.Join(cfgDir, "hooks.json"), []byte(`{"SessionStart":[{}],"PreInvocation":[{}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// Empty rules file should FAIL.
	if err := os.WriteFile(filepath.Join(cfgDir, "rules", "bsq-cos.md"), []byte("   \n"), 0o644); err != nil {
		t.Fatal(err)
	}

	results := RunDoctor(DoctorOptions{
		Home: home,
		LookPath: func(name string) (string, error) {
			if name == "rex" {
				return "", errors.New("not found")
			}
			return "/usr/local/bin/" + name, nil
		},
		RunCmd: func(name string, args ...string) ([]byte, error) {
			return []byte("not logged into any GitHub hosts"), errors.New("exit 1")
		},
		ProbeHTTP: func(addr string) bool {
			return false
		},
	})

	if code := DoctorExitCode(results); code != 1 {
		t.Fatalf("expected exit code 1, got %d", code)
	}

	byName := map[string]CheckResult{}
	for _, r := range results {
		byName[r.Name] = r
	}
	if byName["rex"].Status != CheckFail {
		t.Errorf("expected rex FAIL, got %+v", byName["rex"])
	}
	if byName["gh auth"].Status != CheckFail {
		t.Errorf("expected gh auth FAIL, got %+v", byName["gh auth"])
	}
	if byName["hooks.json"].Status != CheckFail || !strings.Contains(byName["hooks.json"].Detail, "Stop") {
		t.Errorf("expected hooks.json FAIL listing Stop, got %+v", byName["hooks.json"])
	}
	if byName["bsq-cos.md"].Status != CheckFail {
		t.Errorf("expected bsq-cos.md FAIL, got %+v", byName["bsq-cos.md"])
	}
}

func setupValidClaudeDoctorHome(t *testing.T, symlinkSkill bool) string {
	t.Helper()
	home := t.TempDir()
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(filepath.Join(claudeDir, "skills"), 0o755); err != nil {
		t.Fatal(err)
	}

	bin := writeFakeFlightDeckBin(t, t.TempDir(), `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"[bsq] orchestrator cannot edit"}}`)
	settings := fmt.Sprintf(`{
  "env": {
    "CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS": "1"
  },
  "hooks": {
    "SessionStart": [{"matcher": "", "hooks": [{"type": "command", "command": "%s hook session-start"}]}],
    "PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "%s hook pre-tool-use"}]}],
    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "%s hook working"}]}],
    "Stop": [{"hooks": [{"type": "command", "command": "%s hook stop"}]}],
    "StopFailure": [{"matcher": "", "hooks": [{"type": "command", "command": "%s hook stop-failure"}]}],
    "TeammateIdle": [{"hooks": [{"type": "command", "command": "%s hook teammate-idle"}]}],
    "CwdChanged": [{"hooks": [{"type": "command", "command": "%s hook env-sync"}]}],
    "SubagentStart": [{"matcher": "", "hooks": [{"type": "command", "command": "%s hook subagent-start"}]}]
  }
}`, bin, bin, bin, bin, bin, bin, bin, bin)
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(settings), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeDir, "bsq-cos.md"), []byte("# Claude CoS rules\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	skillDst := filepath.Join(claudeDir, "skills", "rex")
	if symlinkSkill {
		skillSrc := filepath.Join(home, ".agents", "skills", "rex")
		if err := os.MkdirAll(skillSrc, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(skillSrc, "SKILL.md"), []byte("# Rex skill\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(skillSrc, skillDst); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.MkdirAll(skillDst, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(skillDst, "SKILL.md"), []byte("# Rex skill\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := bsq.InstallRexLuaModule(home, ""); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestRunDoctorClaudeAllPass(t *testing.T) {
	t.Parallel()
	home := setupValidClaudeDoctorHome(t, true)
	stateDir := t.TempDir()
	workdir := t.TempDir()
	hookPath := setupDoctorExtras(t, stateDir, workdir)

	results := RunDoctor(DoctorOptions{
		Home:       home,
		Workdir:    workdir,
		StateDir:   stateDir,
		Backend:    bsq.BackendClaude,
		BlinktAddr: "127.0.0.1:8789",
		Getenv: func(k string) string {
			if k == bsq.EnvGrantKeyPath {
				return filepath.Join(stateDir, "grant.key")
			}
			return ""
		},
		LookPath: func(name string) (string, error) {
			return "/usr/local/bin/" + name, nil
		},
		RunCmd: func(name string, args ...string) ([]byte, error) {
			if name == "claude" && len(args) > 0 && args[0] == "--help" {
				return []byte("Usage: claude [options]\n  --teammate-mode <mode>\n"), nil
			}
			if name == "git" {
				return []byte(hookPath + "\n"), nil
			}
			return []byte("Logged in to github.com"), nil
		},
		ProbeHTTP: func(addr string) bool {
			return true
		},
	})

	if len(results) != 16 {
		t.Fatalf("expected 16 check results, got %d", len(results))
	}
	if code := DoctorExitCode(results); code != 0 {
		t.Fatalf("expected exit code 0, got %d", code)
	}
	for _, r := range results {
		if r.Status != CheckPass {
			t.Errorf("check %s expected PASS, got %s (%s)", r.Name, r.Status, r.Detail)
		}
	}

	if !strings.Contains(results[8].Detail, "->") {
		t.Errorf("expected symlink target in rex skill detail, got %q", results[8].Detail)
	}

	rendered := RenderDoctor(results)
	if !strings.Contains(rendered, "16 passed, 0 warnings, 0 failed") {
		t.Errorf("unexpected rendered summary:\n%s", rendered)
	}
}

func TestCheckRexLuaModule(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	xdg := filepath.Join(t.TempDir(), "xdg")

	// Missing module must WARN (never FAIL).
	res := checkRexLuaModule(home, xdg)
	if res.Status != CheckWarn {
		t.Fatalf("expected CheckWarn when missing, got %+v", res)
	}

	// Empty module must WARN.
	dst, err := bsq.InstallRexLuaModule(home, xdg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("  \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := checkRexLuaModule(home, xdg); res.Status != CheckWarn {
		t.Fatalf("expected CheckWarn when empty, got %+v", res)
	}

	// Valid module must PASS.
	if _, err := bsq.InstallRexLuaModule(home, xdg); err != nil {
		t.Fatal(err)
	}
	res = checkRexLuaModule(home, xdg)
	if res.Status != CheckPass || res.Detail != dst {
		t.Fatalf("expected CheckPass with %q, got %+v", dst, res)
	}
}

func TestRunDoctorClaudeAgentTeamsUnavailableFails(t *testing.T) {
	t.Parallel()
	home := setupValidClaudeDoctorHome(t, false)

	// Case 1: claude present, but --help lacks --teammate-mode.
	results := RunDoctor(DoctorOptions{
		Home:    home,
		Backend: bsq.BackendClaude,
		LookPath: func(name string) (string, error) {
			return "/usr/local/bin/" + name, nil
		},
		RunCmd: func(name string, args ...string) ([]byte, error) {
			if name == "claude" {
				return []byte("Usage: claude [options]\n  --model <model>\n"), nil
			}
			return []byte("Logged in"), nil
		},
		ProbeHTTP: func(addr string) bool { return false },
	})

	if code := DoctorExitCode(results); code != 1 {
		t.Fatalf("expected exit code 1 when --teammate-mode missing, got %d", code)
	}
	byName := map[string]CheckResult{}
	for _, r := range results {
		byName[r.Name] = r
	}
	if byName["claude"].Status != CheckPass {
		t.Errorf("expected claude PASS, got %+v", byName["claude"])
	}
	if byName["claude teams"].Status != CheckFail || !strings.Contains(byName["claude teams"].Detail, "--teammate-mode") {
		t.Errorf("expected claude teams FAIL mentioning --teammate-mode, got %+v", byName["claude teams"])
	}

	// Case 2: claude binary missing from PATH -> both claude and claude teams FAIL.
	resultsMissing := RunDoctor(DoctorOptions{
		Home:    home,
		Backend: bsq.BackendClaude,
		LookPath: func(name string) (string, error) {
			if name == "claude" {
				return "", errors.New("not found")
			}
			return "/usr/local/bin/" + name, nil
		},
		RunCmd:    func(name string, args ...string) ([]byte, error) { return []byte("ok"), nil },
		ProbeHTTP: func(addr string) bool { return false },
	})
	if code := DoctorExitCode(resultsMissing); code != 1 {
		t.Fatalf("expected exit code 1 when claude missing, got %d", code)
	}
	byNameMissing := map[string]CheckResult{}
	for _, r := range resultsMissing {
		byNameMissing[r.Name] = r
	}
	if byNameMissing["claude"].Status != CheckFail {
		t.Errorf("expected claude FAIL, got %+v", byNameMissing["claude"])
	}
	if byNameMissing["claude teams"].Status != CheckFail {
		t.Errorf("expected claude teams FAIL, got %+v", byNameMissing["claude teams"])
	}
}

func TestRunDoctorClaudeSettingsMissingEnvOrHooks(t *testing.T) {
	t.Parallel()
	home := setupValidClaudeDoctorHome(t, false)
	// Missing CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS and Stop hook.
	badSettings := `{
  "env": {},
  "hooks": {
    "UserPromptSubmit": [{"matcher": "", "hooks": [{"type": "command", "command": "flightdeck hook working"}]}]
  }
}`
	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(badSettings), 0o644); err != nil {
		t.Fatal(err)
	}

	results := RunDoctor(DoctorOptions{
		Home:    home,
		Backend: bsq.BackendClaude,
		LookPath: func(name string) (string, error) {
			return "/usr/local/bin/" + name, nil
		},
		RunCmd: func(name string, args ...string) ([]byte, error) {
			if name == "claude" {
				return []byte("--teammate-mode"), nil
			}
			return []byte("ok"), nil
		},
		ProbeHTTP: func(addr string) bool { return false },
	})

	if code := DoctorExitCode(results); code != 1 {
		t.Fatalf("expected exit code 1, got %d", code)
	}
	var settingsRes CheckResult
	for _, r := range results {
		if r.Name == "settings.json" {
			settingsRes = r
			break
		}
	}
	if settingsRes.Status != CheckFail {
		t.Fatalf("expected settings.json FAIL, got %+v", settingsRes)
	}
	if !strings.Contains(settingsRes.Detail, "CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS") || !strings.Contains(settingsRes.Detail, "hooks.Stop") {
		t.Errorf("expected settings.json detail to mention missing env and Stop hook, got %q", settingsRes.Detail)
	}
}

type fakeRemoteDoctorRunner struct {
	probe RemoteHostProbe
	err   error
}

func (f fakeRemoteDoctorRunner) ProbeHost(host string, timeout time.Duration) (RemoteHostProbe, error) {
	return f.probe, f.err
}

func TestRunRemoteDoctorAllPass(t *testing.T) {
	t.Parallel()
	now := time.Now().UnixNano()
	results := RunDoctor(DoctorOptions{
		RemoteHost: "hobby-pi",
		Backend:    bsq.BackendAgy,
		RemoteRunner: fakeRemoteDoctorRunner{
			probe: RemoteHostProbe{
				RexVersion:     "1.0.1",
				RexAPIRecv:     31,
				OS:             "Linux",
				Arch:           "aarch64",
				NProc:          4,
				MemAvailMiB:    2048,
				GitVersion:     "git version 2.43.0",
				GoVersion:      "go version go1.24.0 linux/arm64",
				GHVersion:      "gh version 2.50.0",
				GHAuthed:       true,
				AgentBin:       "/usr/local/bin/agy",
				FlightDeckBin:  "/usr/local/bin/flightdeck",
				RemoteUnixNano: now + int64(250*time.Millisecond),
				LocalUnixNano:  now,
				RaceSupported:  true,
				MaxOpenFiles:   8192,
				FSAvailable:    true,
			},
		},
	})
	if len(results) != 10 {
		t.Fatalf("expected 10 remote checks, got %d", len(results))
	}
	if DoctorExitCode(results) != 0 {
		t.Fatalf("expected exit code 0, got 1: %+v", results)
	}
	for _, r := range results {
		if r.Status != CheckPass {
			t.Errorf("check %s = %s (%s), want PASS", r.Name, r.Status, r.Detail)
		}
	}
}

func TestRunRemoteDoctorWarningsAndFailures(t *testing.T) {
	t.Parallel()
	now := time.Now().UnixNano()
	results := RunRemoteDoctor(RemoteDoctorOptions{
		Host:               "hobby-pi",
		Backend:            bsq.BackendClaude,
		ClockSkewTolerance: 2 * time.Second,
		Runner: fakeRemoteDoctorRunner{
			probe: RemoteHostProbe{
				RexVersion:     "0.9.0",
				RexAPIRecv:     29,
				OS:             "Linux",
				Arch:           "aarch64",
				NProc:          4,
				MemAvailMiB:    512,
				GitVersion:     "git version 2.30.0",
				GoVersion:      "go version go1.24.0 linux/arm64",
				GHAuthed:       false,
				AgentBin:       "",
				FlightDeckBin:  "",
				RemoteUnixNano: now + int64(10*time.Second),
				LocalUnixNano:  now,
				RaceSupported:  false,
				MaxOpenFiles:   1024,
				FSAvailable:    false,
			},
		},
	})
	if DoctorExitCode(results) != 1 {
		t.Fatalf("expected exit code 1")
	}
	byName := map[string]CheckResult{}
	for _, r := range results {
		byName[r.Name] = r
	}
	for _, failName := range []string{"rex-api-version", "rex-fs-block", "bsq-remote", "agent-backend", "git-merge-tree"} {
		if byName[failName].Status != CheckFail {
			t.Errorf("expected %s FAIL, got %+v", failName, byName[failName])
		}
	}
	for _, warnName := range []string{"gh-auth", "go-race", "clock-skew", "host-headroom"} {
		if byName[warnName].Status != CheckWarn {
			t.Errorf("expected %s WARN, got %+v", warnName, byName[warnName])
		}
	}
}

func TestRunRemoteDoctorUnreachableAndMissingGo(t *testing.T) {
	t.Parallel()
	unreach := RunRemoteDoctor(RemoteDoctorOptions{
		Host:   "bad-host",
		Runner: fakeRemoteDoctorRunner{err: errors.New("connection refused")},
	})
	if len(unreach) != 1 || unreach[0].Name != "rex-reachability" || unreach[0].Status != CheckFail {
		t.Fatalf("unexpected unreachable result: %+v", unreach)
	}

	noGo := RunRemoteDoctor(RemoteDoctorOptions{
		Host: "pi",
		Runner: fakeRemoteDoctorRunner{
			probe: RemoteHostProbe{RexAPIRecv: 31, GoVersion: ""},
		},
	})
	for _, r := range noGo {
		if r.Name == "go-race" && r.Status != CheckFail {
			t.Fatalf("expected go-race FAIL when GoVersion empty, got %+v", r)
		}
	}
}

func TestDoctorHardenedChecks(t *testing.T) {
	t.Parallel()
	t.Run("hooks.json rejects tilde and bare binary", func(t *testing.T) {
		for _, cmd := range []string{"~/bin/flightdeck hook stop", "flightdeck hook stop"} {
			home := t.TempDir()
			cfgDir := filepath.Join(home, ".gemini", "config")
			if err := os.MkdirAll(cfgDir, 0o755); err != nil {
				t.Fatal(err)
			}
			hooks := fmt.Sprintf(`{
  "SessionStart": [{"type": "command", "command": "%s"}],
  "PreInvocation": [{"type": "command", "command": "%s"}],
  "PreToolUse": [{"type": "command", "command": "%s"}],
  "Stop": [{"type": "command", "command": "%s"}]
}`, cmd, cmd, cmd, cmd)
			if err := os.WriteFile(filepath.Join(cfgDir, "hooks.json"), []byte(hooks), 0o644); err != nil {
				t.Fatal(err)
			}
			res, _ := checkHooksJSON(home, defaultCheckExecutable)
			if res.Status != CheckFail {
				t.Fatalf("cmd=%q: expected FAIL, got %+v", cmd, res)
			}
		}
	})

	t.Run("settings.json rejects matcher on non-matcher events", func(t *testing.T) {
		home := setupValidClaudeDoctorHome(t, false)
		bin := writeFakeFlightDeckBin(t, t.TempDir(), `{}`)
		bad := fmt.Sprintf(`{
  "env": {"CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS": "1"},
  "hooks": {
    "SessionStart": [{"matcher": "", "hooks": [{"type": "command", "command": "%s hook session-start"}]}],
    "PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "%s hook pre-tool-use"}]}],
    "UserPromptSubmit": [{"matcher": "", "hooks": [{"type": "command", "command": "%s hook working"}]}],
    "Stop": [{"hooks": [{"type": "command", "command": "%s hook stop"}]}],
    "StopFailure": [{"matcher": "", "hooks": [{"type": "command", "command": "%s hook stop-failure"}]}],
    "TeammateIdle": [{"hooks": [{"type": "command", "command": "%s hook teammate-idle"}]}],
    "CwdChanged": [{"hooks": [{"type": "command", "command": "%s hook env-sync"}]}],
    "SubagentStart": [{"matcher": "", "hooks": [{"type": "command", "command": "%s hook subagent-start"}]}]
  }
}`, bin, bin, bin, bin, bin, bin, bin, bin)
		if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		res, _ := checkClaudeSettingsJSON(home, defaultCheckExecutable)
		if res.Status != CheckFail || !strings.Contains(res.Detail, "matcher") {
			t.Fatalf("expected matcher hygiene FAIL, got %+v", res)
		}
	})

	t.Run("pre-tool-use dry-run fails when allow returned", func(t *testing.T) {
		res := checkPreToolUseDryRun("/usr/local/bin/flightdeck", bsq.BackendAgy, func(string, bsq.Backend) ([]byte, error) {
			return []byte("{}\n"), nil
		})
		if res.Status != CheckFail {
			t.Fatalf("expected pre-tool-use FAIL on allow, got %+v", res)
		}
	})

	t.Run("grant-key permissive mode fails", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "grant.key")
		if err := os.WriteFile(keyPath, []byte("k"), 0o644); err != nil {
			t.Fatal(err)
		}
		res := checkGrantKey(dir, func(k string) string {
			if k == bsq.EnvGrantKeyPath {
				return keyPath
			}
			return ""
		})
		if res.Status != CheckFail {
			t.Fatalf("expected grant-key FAIL on 0644, got %+v", res)
		}
	})

	t.Run("port-leases corrupted JSON fails", func(t *testing.T) {
		stateDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(stateDir, portLeasesFileName), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := checkPortLeases(stateDir, nil)
		if res.Status != CheckFail {
			t.Fatalf("expected port-leases FAIL on corrupt JSON, got %+v", res)
		}
	})
}

func TestCheckTailscaleFunnel(t *testing.T) {
	t.Parallel()
	hasTailscale := func(name string) (string, error) {
		if name == "tailscale" {
			return "/usr/bin/tailscale", nil
		}
		return "", errors.New("not found")
	}
	noTailscale := func(string) (string, error) {
		return "", errors.New("not found")
	}

	t.Run("tailscale absent warns", func(t *testing.T) {
		res := CheckTailscaleFunnel("19501", false, noTailscale, nil)
		if res.Name != "tailscale-funnel" || res.Status != CheckWarn {
			t.Fatalf("expected WARN, got %+v", res)
		}
	})

	t.Run("funnel off passes", func(t *testing.T) {
		res := CheckTailscaleFunnel("19501", false, hasTailscale, func(name string, args ...string) ([]byte, error) {
			return []byte("No serve config\n"), nil
		})
		if res.Status != CheckPass {
			t.Fatalf("expected PASS, got %+v", res)
		}
	})

	t.Run("funnel on targeting web port without auth fails", func(t *testing.T) {
		out := "https://pi.tailnet.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:19501\n"
		res := CheckTailscaleFunnel("19501", false, hasTailscale, func(name string, args ...string) ([]byte, error) {
			return []byte(out), nil
		})
		if res.Status != CheckFail {
			t.Fatalf("expected FAIL, got %+v", res)
		}
	})

	t.Run("funnel on targeting web port with auth enabled passes", func(t *testing.T) {
		out := "https://pi.tailnet.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:19501\n"
		res := CheckTailscaleFunnel("19501", true, hasTailscale, func(name string, args ...string) ([]byte, error) {
			return []byte(out), nil
		})
		if res.Status != CheckPass {
			t.Fatalf("expected PASS when authEnabled=true, got %+v", res)
		}
	})

	t.Run("funnel on targeting different port passes", func(t *testing.T) {
		out := "https://pi.tailnet.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:8080\n"
		res := CheckTailscaleFunnel("19501", false, hasTailscale, func(name string, args ...string) ([]byte, error) {
			return []byte(out), nil
		})
		if res.Status != CheckPass {
			t.Fatalf("expected PASS for other port, got %+v", res)
		}
	})

	t.Run("macOS tailnet-only serve config passes", func(t *testing.T) {
		out := "https://daves-macbook-pro.tapir-draco.ts.net (tailnet only)\n|-- /flightdeck proxy http://127.0.0.1:19501\n"
		res := CheckTailscaleFunnel("19501", false, hasTailscale, func(name string, args ...string) ([]byte, error) {
			return []byte(out), nil
		})
		if res.Status != CheckPass {
			t.Fatalf("expected PASS for tailnet-only serve config, got %+v", res)
		}
	})

	t.Run("mixed multi-block tailnet-only on web port and funnel on other port passes", func(t *testing.T) {
		out := strings.Join([]string{
			"https://daves-macbook-pro.tapir-draco.ts.net (tailnet only)",
			"|-- /flightdeck proxy http://127.0.0.1:19501",
			"",
			"https://daves-macbook-pro.tapir-draco.ts.net:8443 (Funnel on)",
			"|-- / proxy http://127.0.0.1:8080",
		}, "\n")
		res := CheckTailscaleFunnel("19501", false, hasTailscale, func(name string, args ...string) ([]byte, error) {
			return []byte(out), nil
		})
		if res.Status != CheckPass {
			t.Fatalf("expected PASS when only tailnet-only block targets web port, got %+v", res)
		}
	})

	t.Run("mixed multi-block tailnet-only on other port and funnel on web port fails", func(t *testing.T) {
		out := strings.Join([]string{
			"https://daves-macbook-pro.tapir-draco.ts.net (tailnet only)",
			"|-- / proxy http://127.0.0.1:8080",
			"",
			"https://daves-macbook-pro.tapir-draco.ts.net:8443 (Funnel on)",
			"|-- /flightdeck proxy http://127.0.0.1:19501",
		}, "\n")
		res := CheckTailscaleFunnel("19501", false, hasTailscale, func(name string, args ...string) ([]byte, error) {
			return []byte(out), nil
		})
		if res.Status != CheckFail {
			t.Fatalf("expected FAIL when a Funnel-on block targets web port, got %+v", res)
		}
	})
}

func TestRexRemoteDoctorProbeHostScriptAndIsolation(t *testing.T) {
	t.Parallel()

	now := time.Now().UnixNano()
	baseOut := fmt.Sprintf(
		"OS=Linux\nARCH=aarch64\nNPROC=4\nMEM=2048\nGIT=git version 2.43.0\nGO=go version go1.24.0 linux/arm64\nGH=gh version 2.50.0\nGH_AUTH=1\nAGENT=/home/pi/.local/bin/agy\nFD=/home/pi/.local/bin/bsq\nTS_NS=%d\nNOFILE=8192\n",
		now,
	)

	t.Run("prepends PATH, checks bsq then flightdeck, and isolates race probe timeout", func(t *testing.T) {
		t.Parallel()

		var runScripts []string
		var runDeadlines []time.Duration
		callIdx := 0

		runner := &mockRexRunner{}
		runner.handler = func(ctx context.Context, args []string) ([]byte, error) {
			switch {
			case slices.Contains(args, "ls"):
				return []byte("[]"), nil
			case slices.Contains(args, "status"):
				return []byte("version: 1.0.1\napi: revision 31\n"), nil
			case slices.Contains(args, "run"):
				script := args[len(args)-1]
				if strings.HasPrefix(script, "rm -f /tmp/bsq-rpc-") {
					return nil, nil
				}
				if dl, ok := ctx.Deadline(); ok {
					runDeadlines = append(runDeadlines, time.Until(dl))
				}
				runScripts = append(runScripts, script)
				callIdx++
				if callIdx == 2 {
					// Simulate -race probe timing out on a cold ARM64 compile.
					return nil, mockExitError{code: 124, msg: "command timed out"}
				}
				return []byte("blk_probe_01\n"), nil
			case slices.Contains(args, "cp"):
				dst := args[len(args)-1]
				if err := os.WriteFile(dst, []byte(baseOut), 0o600); err != nil {
					return nil, err
				}
				return nil, nil
			default:
				return nil, fmt.Errorf("unexpected rex args: %v", args)
			}
		}

		cfg := fleet.ResolveRexRemoteConfig("", fleet.RexRemoteConfig{
			Timeout:    bsq.DefaultRexTimeout,
			RunTimeout: bsq.DefaultRexRunTimeout,
		}, nil)
		dr := &rexRemoteDoctorRunner{
			backend: bsq.BackendAgy,
			client: fleet.NewRexRemoteClient(fleet.RexRemoteOptions{
				Config: cfg,
				Runner: runner,
				IDGen:  func() string { return "probe01" },
				Sleep:  func(context.Context, time.Duration) error { return nil },
			}),
		}

		probe, err := dr.ProbeHost("hobby-pi", bsq.DefaultRexTimeout)
		if err != nil {
			t.Fatalf("expected base ProbeHost to succeed when -race times out, got %v", err)
		}
		if len(runScripts) != 2 {
			t.Fatalf("expected 2 run scripts (base + race), got %d", len(runScripts))
		}

		baseScript := runScripts[0]
		if !strings.Contains(baseScript, `export PATH="$HOME/.local/bin:$HOME/go/bin:/usr/local/go/bin:$PATH"`) {
			t.Errorf("base probe script missing PATH prepend: %s", baseScript)
		}
		if !strings.Contains(baseScript, `command -v bsq 2>/dev/null || true`) {
			t.Errorf("base probe script missing bsq check: %s", baseScript)
		}
		if strings.Contains(baseScript, "go run -race") {
			t.Errorf("base probe script must not run go run -race")
		}

		raceScript := runScripts[1]
		if !strings.Contains(raceScript, `export PATH="$HOME/.local/bin:$HOME/go/bin:/usr/local/go/bin:$PATH"`) {
			t.Errorf("race probe script missing PATH prepend: %s", raceScript)
		}
		if !strings.Contains(raceScript, "go run -race") || !strings.Contains(raceScript, "timeout ") {
			t.Errorf("race probe script missing bounded go run -race: %s", raceScript)
		}

		// Verify context budget was not truncated to timeout*4 (20s) when RunTimeout is 30s.
		for i, rem := range runDeadlines {
			if rem < 25*time.Second {
				t.Errorf("run %d context deadline %s unexpectedly truncated below RunTimeout", i, rem)
			}
		}

		// Verify base probe fields remain intact despite -race failure.
		if !probe.FSAvailable || probe.OS != "Linux" || probe.FlightDeckBin != "/home/pi/.local/bin/bsq" || probe.GoVersion == "" {
			t.Fatalf("base probe fields poisoned by -race failure: %+v", probe)
		}
		if probe.RaceSupported {
			t.Errorf("expected RaceSupported=false when -race probe timed out")
		}
		if probe.RaceProbeError == "" {
			t.Errorf("expected RaceProbeError to be recorded when -race probe failed")
		}

		// Verify RunRemoteDoctor reports PASS on non-race checks and WARN on go-race.
		results := RunRemoteDoctor(RemoteDoctorOptions{
			Host:    "hobby-pi",
			Backend: bsq.BackendAgy,
			Runner:  fakeRemoteDoctorRunner{probe: probe},
		})
		byName := map[string]CheckResult{}
		for _, r := range results {
			byName[r.Name] = r
		}
		if byName["bsq-remote"].Status != CheckPass {
			t.Errorf("expected bsq-remote PASS, got %+v", byName["bsq-remote"])
		}
		if byName["go-race"].Status != CheckWarn {
			t.Errorf("expected go-race WARN, got %+v", byName["go-race"])
		}
	})

	t.Run("surfaces base probe RPC error instead of returning empty zero-values", func(t *testing.T) {
		t.Parallel()

		runner := &mockRexRunner{}
		runner.handler = func(_ context.Context, args []string) ([]byte, error) {
			switch {
			case slices.Contains(args, "ls"):
				return []byte("[]"), nil
			case slices.Contains(args, "status"):
				return []byte("version: 1.0.1\napi: revision 31\n"), nil
			case slices.Contains(args, "run"):
				script := args[len(args)-1]
				if strings.HasPrefix(script, "rm -f /tmp/bsq-rpc-") {
					return nil, nil
				}
				return nil, mockExitError{code: 42, msg: "rex run failed"}
			case slices.Contains(args, "cp"):
				return nil, errors.New("cp failed")
			default:
				return nil, nil
			}
		}

		dr := &rexRemoteDoctorRunner{
			backend: bsq.BackendAgy,
			client: fleet.NewRexRemoteClient(fleet.RexRemoteOptions{
				Runner: runner,
				IDGen:  func() string { return "probeerr" },
			}),
		}

		_, err := dr.ProbeHost("hobby-pi", bsq.DefaultRexTimeout)
		if err == nil {
			t.Fatalf("expected ProbeHost to surface base RPC error, got nil")
		}
		if !strings.Contains(err.Error(), "remote probe on hobby-pi failed") {
			t.Errorf("expected diagnostic error prefix, got %v", err)
		}
	})

	t.Run("bsq-remote failure mentions bsq", func(t *testing.T) {
		t.Parallel()

		results := RunRemoteDoctor(RemoteDoctorOptions{
			Host: "hobby-pi",
			Runner: fakeRemoteDoctorRunner{
				probe: RemoteHostProbe{RexAPIRecv: 31, FSAvailable: true},
			},
		})
		for _, r := range results {
			if r.Name == "bsq-remote" {
				if r.Status != CheckFail || !strings.Contains(r.Detail, "bsq binary missing on remote host") {
					t.Fatalf("unexpected bsq-remote result: %+v", r)
				}
				return
			}
		}
		t.Fatalf("bsq-remote check missing from results")
	})

	t.Run("parses ls --json and targets live session instead of _fd_rpc", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name        string
			lsJSON      string
			wantSession string
		}{
			{
				name:        "falls back to first live non-FD session such as devops",
				lsJSON:      `{"sessions":[{"session_id":"sess-1","label":"devops"}]}`,
				wantSession: "devops",
			},
			{
				name:        "prefers BS-* session over non-BS session",
				lsJSON:      `{"sessions":[{"session_id":"sess-1","label":"devops"},{"session_id":"sess-2","label":"BS-main"}]}`,
				wantSession: "BS-main",
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				var runSessions []string
				runner := &mockRexRunner{}
				runner.handler = func(_ context.Context, args []string) ([]byte, error) {
					switch {
					case slices.Contains(args, "ls"):
						return []byte(tc.lsJSON), nil
					case slices.Contains(args, "status"):
						return []byte("version: 1.0.1\napi: revision 31\n"), nil
					case slices.Contains(args, "run"):
						script := args[len(args)-1]
						if strings.HasPrefix(script, "rm -f /tmp/bsq-rpc-") {
							return nil, nil
						}
						for i := 0; i+1 < len(args); i++ {
							if args[i] == "-s" {
								runSessions = append(runSessions, args[i+1])
								break
							}
						}
						return []byte("blk_live_01\n"), nil
					case slices.Contains(args, "cp"):
						dst := args[len(args)-1]
						payload := baseOut
						if len(runSessions) > 1 {
							payload = "RACE=1\n"
						}
						if err := os.WriteFile(dst, []byte(payload), 0o600); err != nil {
							return nil, err
						}
						return nil, nil
					default:
						return nil, fmt.Errorf("unexpected rex args: %v", args)
					}
				}

				dr := &rexRemoteDoctorRunner{
					backend: bsq.BackendAgy,
					client: fleet.NewRexRemoteClient(fleet.RexRemoteOptions{
						Runner: runner,
						IDGen:  func() string { return "livesess" },
						Sleep:  func(context.Context, time.Duration) error { return nil },
					}),
				}

				probe, err := dr.ProbeHost("hobby-pi", bsq.DefaultRexTimeout)
				if err != nil {
					t.Fatalf("ProbeHost failed: %v", err)
				}
				if !probe.FSAvailable || !probe.RaceSupported {
					t.Fatalf("unexpected probe result: %+v", probe)
				}
				if len(runSessions) != 2 {
					t.Fatalf("expected 2 run calls (base + race), got %d (%v)", len(runSessions), runSessions)
				}
				for i, sess := range runSessions {
					if sess != tc.wantSession {
						t.Errorf("run call %d targeted session %q, want %q", i, sess, tc.wantSession)
					}
				}
			})
		}
	})
}

func TestCheckGHApp(t *testing.T) {
	t.Parallel()
	_, pkcs1, _ := generateTestRSAKeyPair(t)

	t.Run("unconfigured_passes_with_cli_fallback_message", func(t *testing.T) {
		home := t.TempDir()
		res := checkGHApp(home, "", func(string) string { return "" })
		if res.Name != "github-app" || res.Status != CheckPass || !strings.Contains(res.Detail, "gh CLI fallback") || !strings.Contains(res.Detail, "bsq gh setup") {
			t.Fatalf("unexpected check result: %+v", res)
		}
	})

	t.Run("permissive_key_fails_without_leaking_pem", func(t *testing.T) {
		cfgDir := t.TempDir()
		pemPath := filepath.Join(cfgDir, "github-app.pem")
		if err := os.WriteFile(pemPath, pkcs1, 0o644); err != nil {
			t.Fatal(err)
		}
		envPath := filepath.Join(cfgDir, "github-app.env")
		if err := os.WriteFile(envPath, []byte("APP_ID=1\nINSTALLATION_ID=2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := checkGHApp("", "", func(k string) string {
			if k == bsq.EnvGHAppConfigDir {
				return cfgDir
			}
			return ""
		})
		if res.Status != CheckFail || !strings.Contains(res.Detail, "chmod 0600") {
			t.Fatalf("unexpected check result: %+v", res)
		}
		if strings.Contains(res.Detail, "RSA PRIVATE KEY") {
			t.Fatalf("detail leaked PEM material: %s", res.Detail)
		}
	})

	t.Run("configured_0600_verifies_installation", func(t *testing.T) {
		cfgDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(cfgDir, "github-app.pem"), pkcs1, 0o600); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/app/installations/55/access_tokens":
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"token":      "ghs_doctor_ok",
					"expires_at": time.Now().Add(time.Hour),
				})
			case r.Method == http.MethodGet && r.URL.Path == "/installation/repositories":
				_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 1})
			default:
				t.Fatalf("unexpected request %s %s", r.Method, r.URL.String())
			}
		}))
		defer srv.Close()

		envData := "APP_ID=44\nINSTALLATION_ID=55\nAPI_BASE_URL=" + srv.URL + "\n"
		if err := os.WriteFile(filepath.Join(cfgDir, "github-app.env"), []byte(envData), 0o600); err != nil {
			t.Fatal(err)
		}
		res := checkGHApp("", "", func(k string) string {
			if k == bsq.EnvGHAppConfigDir {
				return cfgDir
			}
			return ""
		})
		if res.Status != CheckPass || !strings.Contains(res.Detail, "app 44, installation 55") {
			t.Fatalf("unexpected check result: %+v", res)
		}
	})
}

func TestCheckProjectVisibility_MixedUniformAndOffline(t *testing.T) {
	t.Parallel()
	detect := func(string, []string, fleet.FleetOptions) []string {
		return []string{"org/public-oss", "org/private-infra"}
	}

	t.Run("mixed public and private emits CheckWarn without failing", func(t *testing.T) {
		res := checkProjectVisibility(DoctorOptions{
			Project:            "alpha",
			DetectProjectRepos: detect,
			RepoVisibilityFetcher: func(_ context.Context, repo string) (bool, error) {
				return repo == "org/private-infra", nil
			},
		}, t.TempDir(), func(string) string { return "" })

		if len(res) != 1 || res[0].Name != "project-visibility" || res[0].Status != CheckWarn {
			t.Fatalf("unexpected check result: %+v", res)
		}
		if !strings.Contains(res[0].Detail, "PRIVACY GUARDRAIL") {
			t.Fatalf("expected PRIVACY GUARDRAIL in detail: %s", res[0].Detail)
		}
		if DoctorExitCode(res) != 0 {
			t.Fatalf("expected DoctorExitCode=0 for CheckWarn, got %d", DoctorExitCode(res))
		}
	})

	t.Run("uniform public emits CheckPass", func(t *testing.T) {
		res := checkProjectVisibility(DoctorOptions{
			Project:            "alpha",
			DetectProjectRepos: detect,
			RepoVisibilityFetcher: func(context.Context, string) (bool, error) {
				return false, nil
			},
		}, t.TempDir(), func(string) string { return "" })

		if len(res) != 1 || res[0].Status != CheckPass {
			t.Fatalf("expected CheckPass for uniform public, got %+v", res)
		}
	})

	t.Run("uniform private emits CheckPass", func(t *testing.T) {
		res := checkProjectVisibility(DoctorOptions{
			Project:            "alpha",
			DetectProjectRepos: detect,
			RepoVisibilityFetcher: func(context.Context, string) (bool, error) {
				return true, nil
			},
		}, t.TempDir(), func(string) string { return "" })

		if len(res) != 1 || res[0].Status != CheckPass {
			t.Fatalf("expected CheckPass for uniform private, got %+v", res)
		}
	})

	t.Run("offline degrades gracefully with CheckPass", func(t *testing.T) {
		res := checkProjectVisibility(DoctorOptions{
			Project:            "alpha",
			DetectProjectRepos: detect,
			RepoVisibilityFetcher: func(context.Context, string) (bool, error) {
				return false, errors.New("gh unavailable")
			},
		}, t.TempDir(), func(string) string { return "" })

		if len(res) != 1 || res[0].Status != CheckPass || !strings.Contains(res[0].Detail, "offline") {
			t.Fatalf("expected graceful CheckPass offline, got %+v", res)
		}
		if DoctorExitCode(res) != 0 {
			t.Fatalf("expected DoctorExitCode=0 offline, got %d", DoctorExitCode(res))
		}
	})
}

func TestSelectRemoteDoctorSession_PrefersManagedPrefixes(t *testing.T) {
	t.Parallel()
	bsPayload := []byte(`{"sessions":[{"session_id":"s1","label":"plain"},{"session_id":"s2","label":"BS-App"}]}`)
	if got := selectRemoteDoctorSession(bsPayload); got != "BS-App" {
		t.Fatalf("selectRemoteDoctorSession(BS-App) = %q, want BS-App", got)
	}

	fdPayload := []byte(`{"sessions":[{"session_id":"s1","label":"plain"},{"session_id":"s2","label":"BS-App"}]}`)
	if got := selectRemoteDoctorSession(fdPayload); got != "BS-App" {
		t.Fatalf("selectRemoteDoctorSession(BS-App) = %q, want BS-App", got)
	}

	fallbackPayload := []byte(`{"sessions":[{"session_id":"s1","label":"plain"}]}`)
	if got := selectRemoteDoctorSession(fallbackPayload); got != "plain" {
		t.Fatalf("selectRemoteDoctorSession(fallback) = %q, want plain", got)
	}
}

func TestCheckRepoEnvFile(t *testing.T) {
	t.Parallel()
	t.Run("no env files returns nil", func(t *testing.T) {
		if res := checkRepoEnvFile(t.TempDir()); len(res) != 0 {
			t.Fatalf("expected nil, got %+v", res)
		}
	})

	t.Run("legacy-only emits CheckWarn with bsq.env hint", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".bsq.env"), []byte("BSQ_PROJECT=alpha\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		res := checkRepoEnvFile(dir)
		if len(res) != 1 || res[0].Status != CheckWarn || !strings.Contains(res[0].Detail, "bsq.env") || !strings.Contains(res[0].Detail, ".bsq.env") {
			t.Fatalf("unexpected legacy check result: %+v", res)
		}
	})

	t.Run("bsq.env emits CheckPass and notes legacy if also present", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("BSQ_PROJECT=alpha\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".bsq.env"), []byte("BSQ_PROJECT=old\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		res := checkRepoEnvFile(dir)
		if len(res) != 1 || res[0].Status != CheckPass || !strings.Contains(res[0].Detail, "bsq.env") || !strings.Contains(res[0].Detail, ".bsq.env") {
			t.Fatalf("unexpected bsq.env check result: %+v", res)
		}
	})
}

func TestDoctorGHAuthOptionalWithGHApp(t *testing.T) {
	t.Parallel()
	home, _ := setupValidDoctorHome(t, true)
	_, pkcs1, _ := generateTestRSAKeyPair(t)
	keyPath := filepath.Join(t.TempDir(), "app.pem")
	if err := os.WriteFile(keyPath, pkcs1, 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"BSQ_GH_APP_ID":               "12345",
		"BSQ_GH_APP_INSTALLATION_ID":  "67890",
		"BSQ_GH_APP_PRIVATE_KEY_PATH": keyPath,
		"BSQ_GH_APP_OFFLINE":          "1",
	}

	results := RunDoctor(DoctorOptions{
		Home:    home,
		Workdir: t.TempDir(),
		Getenv:  func(k string) string { return env[k] },
		LookPath: func(name string) (string, error) {
			return "/usr/local/bin/" + name, nil
		},
		RunCmd: func(name string, args ...string) ([]byte, error) {
			if name == "gh" && len(args) >= 2 && args[0] == "auth" && args[1] == "status" {
				return []byte("not logged into any GitHub hosts"), errors.New("exit 1")
			}
			return []byte("ok"), nil
		},
		ProbeHTTP: func(string) bool { return true },
	})

	byName := map[string]CheckResult{}
	for _, r := range results {
		byName[r.Name] = r
	}
	if byName["github-app"].Status != CheckPass {
		t.Fatalf("expected github-app CheckPass, got %+v", byName["github-app"])
	}
	if byName["gh auth"].Status != CheckPass || !strings.Contains(byName["gh auth"].Detail, "GitHub App") {
		t.Fatalf("expected gh auth CheckPass with GitHub App detail, got %+v", byName["gh auth"])
	}
}

func TestCheckGHAuth_Messaging(t *testing.T) {
	t.Parallel()
	okLook := func(string) (string, error) { return "/usr/local/bin/gh", nil }
	okRun := func(string, ...string) ([]byte, error) { return []byte("Logged in"), nil }
	failRun := func(string, ...string) ([]byte, error) { return []byte("not logged in"), errors.New("exit 1") }

	if res := checkGHAuth(okLook, okRun, true); res.Status != CheckPass || !strings.Contains(res.Detail, "optional personal fallback") {
		t.Fatalf("unexpected detail when both healthy: %+v", res)
	}
	if res := checkGHAuth(okLook, okRun, false); res.Status != CheckPass || !strings.Contains(res.Detail, "bsq gh setup") {
		t.Fatalf("unexpected detail when only personal gh auth: %+v", res)
	}
	if res := checkGHAuth(okLook, failRun, false); res.Status != CheckFail || !strings.Contains(res.Detail, "bsq gh setup") {
		t.Fatalf("unexpected detail when both missing: %+v", res)
	}
}

func TestDoctorActionableFixHints(t *testing.T) {
	t.Parallel()
	missLook := func(string) (string, error) { return "", errors.New("not found") }

	if res := checkBinary("rex", missLook); res.Status != CheckFail || !strings.Contains(res.Detail, "fix:") {
		t.Errorf("rex missing should include fix hint, got: %+v", res)
	}
	if res := checkBinary("agy", missLook); res.Status != CheckFail || !strings.Contains(res.Detail, "bsq doctor --backend claude") {
		t.Errorf("agy missing should include backend fix hint, got: %+v", res)
	}
	if res := checkBinary("claude", missLook); res.Status != CheckFail || !strings.Contains(res.Detail, "npm install -g @anthropic-ai/claude-code") {
		t.Errorf("claude missing should include npm fix hint, got: %+v", res)
	}
	if res := checkGHAuth(missLook, nil, false); res.Status != CheckFail || !strings.Contains(res.Detail, "bsq gh setup") {
		t.Errorf("gh missing should include bsq gh setup fix hint, got: %+v", res)
	}

	dir := t.TempDir()
	res := checkGitHooks(dir, func(string, ...string) ([]byte, error) {
		return nil, errors.New("not a git repo")
	})
	if res.Status != CheckWarn || !strings.Contains(res.Detail, "bsq init") {
		t.Errorf("git-hooks non-repo should include bsq init hint, got: %+v", res)
	}

	resMissing := checkGitHooks(dir, func(string, ...string) ([]byte, error) {
		return []byte(".git/hooks/prepare-commit-msg"), nil
	})
	if resMissing.Status != CheckWarn || !strings.Contains(resMissing.Detail, "bsq init") {
		t.Errorf("git-hooks missing should include bsq init hint, got: %+v", resMissing)
	}
}
