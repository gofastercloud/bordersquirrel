//go:build darwin

package sandbox

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gofastercloud/bordersquirrel/internal/policy"
)

func TestDarwinSeatbeltEnforcement(t *testing.T) {
	t.Parallel()
	caps := Capabilities()
	if !caps.Available || !caps.SeatbeltAvailable {
		t.Skip("macOS Seatbelt sandbox-exec not available (#330)")
	}

	tmp := t.TempDir()
	// Resolve symlinks on tmp (macOS /var -> /private/var) for canonical Seatbelt paths.
	if resolved, err := filepath.EvalSymlinks(tmp); err == nil {
		tmp = resolved
	}

	fakeHome := filepath.Join(tmp, "home")
	wt := filepath.Join(tmp, "worktree")
	outsideDir := filepath.Join(tmp, "outside")

	// Create dummy credential files, worktree control-plane files, and normal files.
	mustWrite := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	sshKey := filepath.Join(fakeHome, ".ssh", "id_rsa")
	awsCreds := filepath.Join(fakeHome, ".aws", "credentials")
	pemFile := filepath.Join(wt, "github-app.pem")
	envFile := filepath.Join(wt, ".env")
	gitConfig := filepath.Join(wt, ".git", "config")
	gitHook := filepath.Join(wt, ".git", "hooks", "pre-commit")
	grantFile := filepath.Join(wt, ".bsq", "worktree-grant.json")
	claudeCfg := filepath.Join(wt, ".claude", "settings.json")
	geminiCfg := filepath.Join(wt, ".gemini", "settings.json")
	allowedFile := filepath.Join(wt, "src", "main.go")
	outsideTarget := filepath.Join(outsideDir, "escape.txt")

	mustWrite(sshKey, "DUMMY-SSH-SECRET")
	mustWrite(awsCreds, "DUMMY-AWS-SECRET")
	mustWrite(pemFile, "DUMMY-PEM-SECRET")
	mustWrite(envFile, "SECRET_TOKEN=dummy")
	mustWrite(gitConfig, "[core]\n\tbare = false\n")
	mustWrite(gitHook, "#!/bin/sh\nexit 0\n")
	mustWrite(grantFile, `{"version":2}`)
	mustWrite(claudeCfg, `{}`)
	mustWrite(geminiCfg, `{}`)
	mustWrite(allowedFile, "package main\n")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	grant := policy.NormaliseGrantV2Defaults(policy.WorktreeGrant{
		Version:        policy.WorktreeGrantVersion2,
		RunID:          "run-sb-1",
		Session:        "sess-sb-1",
		Role:           policy.RoleBuilder,
		TaskID:         "task-330",
		AgentID:        "builder-sb",
		WorktreeRoot:   wt,
		AllowedGlobs:   []string{"src/**"},
		NetworkPolicy:  policy.NetworkPolicyNone,
		SyscallProfile: policy.SyscallProfileStrict,
		IssuedAt:       now.Format(time.RFC3339),
		ExpiresAt:      now.Add(time.Hour).Format(time.RFC3339),
	})

	prof, err := CompileFromGrant(grant, CompileOptions{
		HomeDir: fakeHome,
		Getenv:  func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("CompileFromGrant: %v", err)
	}

	runSandboxed := func(p Profile, name string, args ...string) (string, error) {
		cmd, err := Command(context.Background(), p, name, args...)
		if err != nil {
			return "", err
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// 1. Normal read and write inside worktree must succeed.
	if out, err := runSandboxed(prof, "/bin/cat", allowedFile); err != nil || !strings.Contains(out, "package main") {
		t.Fatalf("expected normal worktree read to succeed, err=%v out=%q", err, out)
	}
	newSrc := filepath.Join(wt, "src", "ok.txt")
	if out, err := runSandboxed(prof, "/bin/sh", "-c", "echo ok > "+newSrc); err != nil {
		t.Fatalf("expected normal worktree write to succeed, err=%v out=%q", err, out)
	}

	// 2. Credential reads must be blocked at OS level.
	for _, secret := range []string{sshKey, awsCreds, pemFile, envFile} {
		if out, err := runSandboxed(prof, "/bin/cat", secret); err == nil {
			t.Fatalf("expected Seatbelt to block reading %q, but succeeded with out=%q", secret, out)
		}
	}

	// 3. Writes outside worktree must be blocked at OS level.
	if out, err := runSandboxed(prof, "/bin/sh", "-c", "echo escape > "+outsideTarget); err == nil {
		t.Fatalf("expected Seatbelt to block write outside worktree %q, but succeeded with out=%q", outsideTarget, out)
	}

	// 4. Hard write-locks on control-plane paths inside worktree must be blocked.
	for _, locked := range []string{gitConfig, gitHook, grantFile, claudeCfg, geminiCfg} {
		if out, err := runSandboxed(prof, "/bin/sh", "-c", "echo pwned > "+locked); err == nil {
			t.Fatalf("expected Seatbelt to block write to protected path %q, but succeeded with out=%q", locked, out)
		}
	}

	// 5. Binary allowlist enforcement via Seatbelt process-exec.
	restrictedProf := prof
	restrictedProf.AllowedBinaries = []string{"/bin/echo"}
	if out, err := runSandboxed(restrictedProf, "/bin/echo", "hello"); err != nil || !strings.Contains(out, "hello") {
		t.Fatalf("expected allowlisted /bin/echo to succeed, err=%v out=%q", err, out)
	}
	if out, err := runSandboxed(restrictedProf, "/usr/bin/true"); err == nil {
		t.Fatalf("expected non-allowlisted /usr/bin/true to be blocked, out=%q", out)
	}
}

func TestDarwinSeatbeltRegexQuoting(t *testing.T) {
	t.Parallel()
	wt := t.TempDir()
	sbpl, err := CompileSeatbeltProfile(Profile{
		WorktreeRoot:    wt,
		AllowedBinaries: []string{"python3.11", "g++"},
		NetworkPolicy:   policy.NetworkPolicyLoopback,
	})
	if err != nil {
		t.Fatalf("CompileSeatbeltProfile: %v", err)
	}
	for _, want := range []string{`#"^.*/python3\.11$"`, `#"^.*/g\+\+$"`} {
		if !strings.Contains(sbpl, want) {
			t.Fatalf("expected SBPL to contain %s, got:\n%s", want, sbpl)
		}
	}
	for _, bad := range []string{`python3\\.11`, `g\\+\\+`} {
		if strings.Contains(sbpl, bad) {
			t.Fatalf("SBPL contains double-escaped regex %s:\n%s", bad, sbpl)
		}
	}
}

func TestDarwinSeatbeltDNSBlocksExfiltrationAndAllowsLoopback(t *testing.T) {
	t.Parallel()
	caps := Capabilities()
	if !caps.Available || !caps.SeatbeltAvailable {
		t.Skip("macOS Seatbelt sandbox-exec not available (#184)")
	}

	wt := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(wt); err == nil {
		wt = resolved
	}

	for _, np := range []string{policy.NetworkPolicyNone, policy.NetworkPolicyLoopback} {
		sbpl, err := CompileSeatbeltProfile(Profile{
			WorktreeRoot:  wt,
			NetworkPolicy: np,
		})
		if err != nil {
			t.Fatalf("CompileSeatbeltProfile(%s): %v", np, err)
		}
		for _, want := range []string{
			`(deny network-outbound (remote unix-socket (path-literal "/var/run/mDNSResponder")))`,
			`(deny network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))`,
		} {
			if !strings.Contains(sbpl, want) {
				t.Fatalf("profile(%s) missing %s:\n%s", np, want, sbpl)
			}
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen loopback: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_, _ = io.WriteString(conn, "pong\n")
			_ = conn.Close()
		}
	}()

	selfBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	runProbe := func(networkPolicy, mode, target string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		prof := Profile{
			WorktreeRoot:  wt,
			NetworkPolicy: networkPolicy,
		}
		cmd, cmdErr := Command(ctx, prof, selfBin, "-test.run=^TestDarwinSeatbeltDNSAndLoopbackHelper$")
		if cmdErr != nil {
			return "", cmdErr
		}
		cmd.Env = append(os.Environ(),
			"BSQ_SB_HELPER=1",
			"BSQ_SB_MODE="+mode,
			"BSQ_SB_TARGET="+target,
		)
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	// 1. NetworkPolicyNone: DNS lookup and loopback TCP must both fail closed.
	if out, err := runProbe(policy.NetworkPolicyNone, "dns", "example.com"); err == nil {
		t.Fatalf("expected DNS lookup to fail under network_policy=none, out=%q", out)
	}
	if out, err := runProbe(policy.NetworkPolicyNone, "tcp", ln.Addr().String()); err == nil {
		t.Fatalf("expected loopback TCP to fail under network_policy=none, out=%q", out)
	}

	// 2. NetworkPolicyLoopback: DNS lookup must still fail closed, while loopback TCP succeeds.
	if out, err := runProbe(policy.NetworkPolicyLoopback, "dns", "example.com"); err == nil {
		t.Fatalf("expected DNS lookup to fail under network_policy=loopback, out=%q", out)
	}
	if out, err := runProbe(policy.NetworkPolicyLoopback, "tcp", ln.Addr().String()); err != nil || !strings.Contains(out, "pong") {
		t.Fatalf("expected loopback TCP to succeed under network_policy=loopback, err=%v out=%q", err, out)
	}
}

func TestDarwinSeatbeltDNSAndLoopbackHelper(t *testing.T) {
	if os.Getenv("BSQ_SB_HELPER") != "1" {
		return
	}
	mode := os.Getenv("BSQ_SB_MODE")
	target := os.Getenv("BSQ_SB_TARGET")
	switch mode {
	case "dns":
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupHost(ctx, target)
		if err != nil {
			t.Fatalf("dns lookup failed as expected: %v", err)
		}
		fmt.Printf("RESOLVED:%v\n", addrs)
	case "tcp":
		conn, err := net.DialTimeout("tcp", target, 3*time.Second)
		if err != nil {
			t.Fatalf("tcp dial failed: %v", err)
		}
		defer conn.Close()
		buf, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("tcp read failed: %v", err)
		}
		fmt.Printf("TCP:%s", string(buf))
	default:
		t.Fatalf("unknown BSQ_SB_MODE %q", mode)
	}
}
