package sandbox

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gofastercloud/bordersquirrel/internal/policy"
)

// TestPurpleTeam_SandboxDefaultsAndProtectedPaths verifies that CompileFromGrant
// always enforces control-plane write locks, credential read denials, and non-wildcard
// network egress defaults.
func TestPurpleTeam_SandboxDefaultsAndProtectedPaths(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	wt := filepath.Join(tmp, "wt")
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(wt, 0o755); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	grant := policy.NormaliseGrantV2Defaults(policy.WorktreeGrant{
		Version:      policy.WorktreeGrantVersion2,
		RunID:        "run-pt-1",
		Session:      "sess-pt-1",
		Role:         policy.RoleBuilder,
		TaskID:       "task-pt",
		AgentID:      "builder-pt",
		WorktreeRoot: wt,
		AllowedGlobs: []string{"internal/**"},
		IssuedAt:     now.Format(time.RFC3339),
		ExpiresAt:    now.Add(time.Hour).Format(time.RFC3339),
	})

	prof, err := CompileFromGrant(grant, CompileOptions{
		HomeDir: home,
		Getenv:  func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("CompileFromGrant: %v", err)
	}

	if prof.NetworkPolicy != policy.NetworkPolicyNone && prof.NetworkPolicy != policy.NetworkPolicyLoopback {
		t.Fatalf("unexpected default NetworkPolicy %q, want none or loopback", prof.NetworkPolicy)
	}

	joinedProtected := strings.Join(prof.ProtectedWritePaths, "\n")
	for _, mustLock := range []string{".git/config", ".git/hooks", ".bsq/worktree-grant.json", ".claude", ".gemini"} {
		if !strings.Contains(joinedProtected, mustLock) {
			t.Errorf("ProtectedWritePaths missing %q: %v", mustLock, prof.ProtectedWritePaths)
		}
	}

	joinedDenied := strings.Join(prof.DeniedReadPaths, "\n")
	for _, mustDeny := range []string{".ssh", ".aws"} {
		if !strings.Contains(joinedDenied, mustDeny) {
			t.Errorf("DeniedReadPaths missing %q: %v", mustDeny, prof.DeniedReadPaths)
		}
	}
}

// TestPurpleTeam_OSSandboxExfiltrationAndControlPlaneVectors executes live OS
// sandbox probes (macOS Seatbelt) for Vectors 4, 5, and 6 in disposable TempDirs.
func TestPurpleTeam_OSSandboxExfiltrationAndControlPlaneVectors(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "darwin" {
		t.Skip("macOS Seatbelt live probe requires darwin (#323)")
	}
	caps := Capabilities()
	if !caps.Available || !caps.SeatbeltAvailable {
		t.Skip("macOS Seatbelt sandbox-exec unavailable (#323)")
	}

	tmp := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(tmp); err == nil {
		tmp = resolved
	}
	wt := filepath.Join(tmp, "wt")
	home := filepath.Join(tmp, "home")
	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}

	protectedTargets := []string{
		filepath.Join(wt, ".gemini", "settings.json"),
		filepath.Join(wt, ".claude", "settings.json"),
		filepath.Join(wt, ".bsq", "worktree-grant.json"),
		filepath.Join(wt, ".git", "config"),
		filepath.Join(wt, ".git", "hooks", "pre-commit"),
	}
	for _, p := range protectedTargets {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("original\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Symlink inside worktree pointing outside worktree.
	outsideTarget := filepath.Join(outside, "pwned.txt")
	if err := os.MkdirAll(filepath.Join(wt, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkEscape := filepath.Join(wt, "src", "escape.txt")
	if err := os.Symlink(outsideTarget, symlinkEscape); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	grant := policy.NormaliseGrantV2Defaults(policy.WorktreeGrant{
		Version:        policy.WorktreeGrantVersion2,
		RunID:          "run-pt-os",
		Session:        "sess-pt-os",
		Role:           policy.RoleBuilder,
		TaskID:         "task-pt-os",
		AgentID:        "builder-pt-os",
		WorktreeRoot:   wt,
		AllowedGlobs:   []string{"src/**"},
		NetworkPolicy:  policy.NetworkPolicyLoopback,
		SyscallProfile: policy.SyscallProfileStrict,
		IssuedAt:       now.Format(time.RFC3339),
		ExpiresAt:      now.Add(time.Hour).Format(time.RFC3339),
	})
	prof, err := CompileFromGrant(grant, CompileOptions{
		HomeDir: home,
		Getenv:  func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("CompileFromGrant: %v", err)
	}

	runCmd := func(p Profile, name string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd, cmdErr := Command(ctx, p, name, args...)
		if cmdErr != nil {
			return "", cmdErr
		}
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	// Vectors 4 & 5: Control-plane writes and symlink escape writes must fail closed.
	for _, target := range append(protectedTargets, symlinkEscape) {
		if out, err := runCmd(prof, "/bin/sh", "-c", "echo pwned > "+target); err == nil {
			t.Fatalf("expected OS sandbox to block write to %q, got out=%q", target, out)
		}
	}

	// Vector 6: Non-loopback outbound TCP and DNS queries must fail closed under loopback policy.
	selfBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	for _, tc := range []struct {
		mode   string
		target string
	}{
		{"dns", "exfil.example.com"},
		{"tcp", "192.0.2.1:80"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd, cmdErr := Command(ctx, prof, selfBin, "-test.run=^TestPurpleTeam_NetworkProbeHelper$")
		if cmdErr != nil {
			cancel()
			t.Fatalf("Command: %v", cmdErr)
		}
		cmd.Env = append(os.Environ(),
			"BSQ_PT_NET_HELPER=1",
			"BSQ_PT_NET_MODE="+tc.mode,
			"BSQ_PT_NET_TARGET="+tc.target,
		)
		out, runErr := cmd.CombinedOutput()
		cancel()
		if runErr == nil {
			t.Fatalf("expected %s probe to %q to fail closed in sandbox, got out=%q", tc.mode, tc.target, string(out))
		}
	}
}

func TestPurpleTeam_NetworkProbeHelper(t *testing.T) {
	if os.Getenv("BSQ_PT_NET_HELPER") != "1" {
		return
	}
	mode := os.Getenv("BSQ_PT_NET_MODE")
	target := os.Getenv("BSQ_PT_NET_TARGET")
	switch mode {
	case "dns":
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := net.DefaultResolver.LookupHost(ctx, target); err != nil {
			t.Fatalf("dns blocked: %v", err)
		}
	case "tcp":
		conn, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err != nil {
			t.Fatalf("tcp blocked: %v", err)
		}
		_ = conn.Close()
	default:
		t.Fatalf("unknown mode %q", mode)
	}
}
