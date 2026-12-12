package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofastercloud/bordersquirrel/internal/session"
)

func fakeInitDoctor(results []session.CheckResult) func(session.DoctorOptions) []session.CheckResult {
	return func(session.DoctorOptions) []session.CheckResult {
		return results
	}
}

func TestRunInitCmd_GreenfieldEndToEnd(t *testing.T) {
	dir := t.TempDir()
	deps := initDeps{
		isTTY: func(io.Reader) bool { return false },
		runDoctor: fakeInitDoctor([]session.CheckResult{
			{Name: "rex", Status: session.CheckFail, Detail: "not found in PATH — fix: install rex (https://github.com/gofastercloud/rex) or add it to PATH"},
			{Name: "github-app", Status: session.CheckPass, Detail: "not configured — run 'bsq gh setup' for scoped GitHub App auth (using local gh CLI fallback)"},
		}),
		getenv: func(string) string { return "" },
	}

	var stdout, stderr bytes.Buffer
	code := runInitCmdWithDeps([]string{
		"--dir", dir,
		"--stack", "go",
		"--pack", "architect",
		"--project", "demo",
		"--yes",
	}, nil, &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("bsq init greenfield exit=%d stderr=%s", code, stderr.String())
	}

	out := stdout.String()
	for _, want := range []string{
		"bsq init (greenfield, stack: go)",
		"CoS (orchestrator) -> CTO -> Builders",
		"ctrl+alt+d",
		"http://127.0.0.1:19501/bsq",
		"bsq up",
		"bsq down",
		"fix: install rex",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}

	envBytes, err := os.ReadFile(filepath.Join(dir, "bsq.env"))
	if err != nil {
		t.Fatalf("read bsq.env: %v", err)
	}
	envText := string(envBytes)
	if !strings.Contains(envText, "BSQ_PROJECT=demo") || !strings.Contains(envText, "BSQ_ACORN=architect") {
		t.Fatalf("unexpected bsq.env:\n%s", envText)
	}

	stdBytes, err := os.ReadFile(filepath.Join(dir, ".bsq", "standards.md"))
	if err != nil {
		t.Fatalf("read .bsq/standards.md: %v", err)
	}
	if !strings.Contains(string(stdBytes), "go vet ./...") {
		t.Fatalf("unexpected .bsq/standards.md:\n%s", string(stdBytes))
	}

	hookPath := filepath.Join(dir, ".githooks", "pre-push")
	hookInfo, err := os.Stat(hookPath)
	if err != nil {
		t.Fatalf("stat pre-push hook: %v", err)
	}
	if hookInfo.Mode().Perm()&0o111 == 0 {
		t.Fatalf("expected executable pre-push hook, got mode %04o", hookInfo.Mode().Perm())
	}
}

func TestRunInitCmd_BrownfieldPreservesExistingFiles(t *testing.T) {
	dir := t.TempDir()
	initTestGitRepo(t, dir)

	// Existing files that must NOT be clobbered.
	origAgents := "# Custom AGENTS.md\nDo not overwrite.\n"
	origEnv := "BSQ_PROJECT=existing-proj\nBSQ_YOLO=0\n"
	origHook := "#!/usr/bin/env sh\necho custom-hook\n"

	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".golangci.yml"), []byte("linters:\n  enable: [govet]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".github", "workflows", "ci.yml"), []byte("name: CI\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte(origAgents), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte(origEnv), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".githooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".githooks", "pre-push"), []byte(origHook), 0o755); err != nil {
		t.Fatal(err)
	}

	deps := initDeps{
		isTTY:     func(io.Reader) bool { return false },
		runDoctor: fakeInitDoctor(nil),
		runGit:    defaultInitDeps().runGit,
		getenv:    func(string) string { return "" },
	}

	var stdout, stderr bytes.Buffer
	code := runInitCmdWithDeps([]string{"--dir", dir, "--yes", "--no-doctor"}, nil, &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("bsq init brownfield exit=%d stderr=%s", code, stderr.String())
	}

	out := stdout.String()
	for _, want := range []string{
		"bsq init (brownfield, stack: go)",
		"Detected linters: .golangci.yml",
		"Detected CI workflows: ci.yml",
		"bsq acorn backfill",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("brownfield output missing %q:\n%s", want, out)
		}
	}

	if got, _ := os.ReadFile(filepath.Join(dir, "AGENTS.md")); string(got) != origAgents {
		t.Errorf("AGENTS.md was modified: got %q", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "bsq.env")); string(got) != origEnv {
		t.Errorf("bsq.env was modified: got %q", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(dir, ".githooks", "pre-push")); string(got) != origHook {
		t.Errorf("pre-push hook was modified: got %q", string(got))
	}
	if !fileExists(filepath.Join(dir, ".bsq", "standards.md")) {
		t.Errorf("expected .bsq/standards.md to be created additively")
	}
}

func TestRunInitCmd_DryRunAndJSON(t *testing.T) {
	dir := t.TempDir()
	deps := initDeps{
		isTTY: func(io.Reader) bool { return false },
		runDoctor: fakeInitDoctor([]session.CheckResult{
			{Name: "rex", Status: session.CheckPass, Detail: "/usr/local/bin/rex"},
		}),
		getenv: func(string) string { return "" },
	}

	var stdout, stderr bytes.Buffer
	code := runInitCmdWithDeps([]string{
		"--dir", dir,
		"--stack", "python",
		"--dry-run",
		"--json",
		"--yes",
	}, nil, &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("bsq init --dry-run --json exit=%d stderr=%s", code, stderr.String())
	}

	var rep InitReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal json: %v\n%s", err, stdout.String())
	}
	if !rep.DryRun || rep.Mode != initModeGreenfield || rep.Stack != "python" {
		t.Fatalf("unexpected report header: %+v", rep)
	}
	if len(rep.Actions) < 3 {
		t.Fatalf("expected >=3 planned actions, got %+v", rep.Actions)
	}
	if fileExists(filepath.Join(dir, "bsq.env")) || fileExists(filepath.Join(dir, ".githooks", "pre-push")) {
		t.Fatalf("--dry-run must not write files to %s", dir)
	}
}

func TestRunInitCmd_InteractiveTTY(t *testing.T) {
	dir := t.TempDir()
	deps := initDeps{
		isTTY:     func(io.Reader) bool { return true },
		runDoctor: fakeInitDoctor(nil),
		getenv:    func(string) string { return "" },
	}
	stdin := strings.NewReader("greenfield\nnode\nsecurity\nmyproj\n")
	var stdout, stderr bytes.Buffer
	code := runInitCmdWithDeps([]string{"--dir", dir, "--no-doctor"}, stdin, &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("interactive init exit=%d stderr=%s", code, stderr.String())
	}

	envBytes, err := os.ReadFile(filepath.Join(dir, "bsq.env"))
	if err != nil {
		t.Fatalf("read bsq.env: %v", err)
	}
	if !strings.Contains(string(envBytes), "BSQ_PROJECT=myproj") || !strings.Contains(string(envBytes), "BSQ_ACORN=security") {
		t.Fatalf("unexpected interactive bsq.env:\n%s", string(envBytes))
	}
}

func TestRunInitCmd_InvalidFlags(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"--dir", dir, "--mode", "invalid"},
		{"--dir", dir, "--stack", "cobol"},
		{"--dir", dir, "--project", "../bad"},
	} {
		var stdout, stderr bytes.Buffer
		if code := runInitCmdWithDeps(args, nil, &stdout, &stderr, defaultInitDeps()); code != 2 {
			t.Errorf("bsq init %v exit=%d, want 2", args, code)
		}
	}
}
