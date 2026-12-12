package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofastercloud/bordersquirrel/internal/acorn"
)

func setupTestAcornOrgPack(t *testing.T) string {
	t.Helper()
	orgPack := t.TempDir()
	root := filepath.Join(orgPack, "acorns", "lean4-proof")
	if err := os.MkdirAll(filepath.Join(root, "personas"), 0o755); err != nil {
		t.Fatalf("mkdir personas: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "skills", "tactics"), 0o755); err != nil {
		t.Fatalf("mkdir skills: %v", err)
	}
	manifest := `{
		"name": "lean4-proof",
		"version": "1.2.0",
		"description": "Formal Lean 4 proof engineering",
		"artifact_mode": "proof",
		"grant_defaults": {
			"allowed_write_globs": ["*.lean", "lakefile.lean"],
			"locked_globs": ["lake-manifest.json"],
			"allow_web_research": false
		},
		"verify": {
			"revert_check": false,
			"layer1_commands": [
				{"name": "lake-build", "command": "lake", "args": ["build"]}
			]
		},
		"runtime": {
			"watchdog_active_procs": ["lean", "lake"],
			"preview_port": false,
			"doctor_binaries": [
				{"name": "lake", "required": true, "install": "elan toolchain install stable"}
			]
		}
	}`
	if err := os.WriteFile(filepath.Join(root, "acorn.json"), []byte(manifest), 0o644); err != nil {
		t.Fatalf("write acorn.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "personas", "builder.md"), []byte("# Builder\n"), 0o644); err != nil {
		t.Fatalf("write persona: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "skills", "tactics", "SKILL.md"), []byte("# Tactics\n"), 0o644); err != nil {
		t.Fatalf("write skill: %v", err)
	}
	return orgPack
}

func TestRunAcornCmdListAndShow(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	orgPack := setupTestAcornOrgPack(t)

	t.Run("list text", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"list", "--org-pack", orgPack}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
		}
		got := out.String()
		if !strings.Contains(got, "lean4-proof") || !strings.Contains(got, "1.2.0") || !strings.Contains(got, "proof") {
			t.Fatalf("unexpected list output:\n%s", got)
		}
	})

	t.Run("list json", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"list", "--json", "--org-pack", orgPack}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
		}
		var views []acornSummaryView
		if err := json.Unmarshal(out.Bytes(), &views); err != nil {
			t.Fatalf("unmarshal json: %v\n%s", err, out.String())
		}
		var found bool
		for _, v := range views {
			if v.Name == "lean4-proof" && v.Version == "1.2.0" && v.Source == "org" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected lean4-proof in json list: %+v", views)
		}
	})

	t.Run("show text", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"show", "--org-pack", orgPack, "lean4-proof"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
		}
		got := out.String()
		for _, want := range []string{
			"Name:          lean4-proof",
			"Version:       1.2.0",
			"Source:        org",
			"Artifact Mode: proof",
			"Personas:      builder",
			"Skills:        tactics",
			"revert_check=false",
			"lake-build: lake build",
			"watchdog_active_procs=lean, lake",
			"lake (required, install: elan toolchain install stable)",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("show output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("show json", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"show", "--json", "--org-pack", orgPack, "lean4-proof"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
		}
		var view acornDetailView
		if err := json.Unmarshal(out.Bytes(), &view); err != nil {
			t.Fatalf("unmarshal json: %v\n%s", err, out.String())
		}
		if view.Name != "lean4-proof" || view.RevertCheck || len(view.Personas) != 1 || len(view.Skills) != 1 {
			t.Fatalf("unexpected show json: %+v", view)
		}
	})

	t.Run("show builtin models text and json", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"show", "threat-model"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "Models:        cos=inherit cto=gemini-4-neon-high worker=gemini-4-neon-medium critic=gemini-4-neon-high") {
			t.Fatalf("unexpected Models line in show output:\n%s", out.String())
		}

		out.Reset()
		errBuf.Reset()
		code = runAcornCmd([]string{"show", "web-agency"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "Models:        inherit") {
			t.Fatalf("expected inherit Models line for web-agency:\n%s", out.String())
		}

		out.Reset()
		errBuf.Reset()
		code = runAcornCmd([]string{"show", "--json", "software-architect"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
		}
		var view acornDetailView
		if err := json.Unmarshal(out.Bytes(), &view); err != nil {
			t.Fatalf("unmarshal json: %v", err)
		}
		if view.Models == nil || view.Models.Worker != "gemini-4-neon-medium" || view.Models.Critic != "gemini-4-neon-high" {
			t.Fatalf("unexpected Models in json view: %+v", view.Models)
		}
	})
}

func TestRunAcornCmdErrors(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	cases := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{name: "no args", args: nil, wantCode: 2},
		{name: "unknown subcommand", args: []string{"bogus"}, wantCode: 2},
		{name: "show missing name", args: []string{"show"}, wantCode: 2},
		{name: "show unknown cartridge", args: []string{"show", "does-not-exist"}, wantCode: 1},
		{name: "check missing name", args: []string{"check"}, wantCode: 2},
		{name: "check unknown name", args: []string{"check", "bogus"}, wantCode: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runAcornCmd(tc.args, &out, &errBuf)
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d (stderr: %s)", code, tc.wantCode, errBuf.String())
			}
		})
	}
}

func TestRunAcornCmdCheck(t *testing.T) {
	t.Run("threat-model pass", func(t *testing.T) {
		dir := t.TempDir()
		secDir := filepath.Join(dir, "security")
		if err := os.MkdirAll(secDir, 0o755); err != nil {
			t.Fatalf("mkdir security: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
			t.Fatalf("write main.go: %v", err)
		}
		if err := os.WriteFile(filepath.Join(secDir, "threat-model.md"), []byte("See `main.go:1-2` and ATT&CK: T1190.\n"), 0o644); err != nil {
			t.Fatalf("write threat-model.md: %v", err)
		}

		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"check", "threat-model", dir}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, want 0 (stdout: %s, stderr: %s)", code, out.String(), errBuf.String())
		}
	})

	t.Run("threat-model fail", func(t *testing.T) {
		dir := t.TempDir()
		secDir := filepath.Join(dir, "security")
		if err := os.MkdirAll(secDir, 0o755); err != nil {
			t.Fatalf("mkdir security: %v", err)
		}
		if err := os.WriteFile(filepath.Join(secDir, "threat-model.md"), []byte("Broken `missing.go:10` and ATT&CK: BADID.\n"), 0o644); err != nil {
			t.Fatalf("write threat-model.md: %v", err)
		}

		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"check", "threat-model", dir}, &out, &errBuf)
		if code != 1 {
			t.Fatalf("code = %d, want 1 (stdout: %s, stderr: %s)", code, out.String(), errBuf.String())
		}
		if !strings.Contains(out.String(), "security/threat-model.md:1:1: blocking:") {
			t.Fatalf("expected diagnostic on stdout, got:\n%s", out.String())
		}
	})

	t.Run("architect pass", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
			t.Fatalf("write main.go: %v", err)
		}
		for _, sub := range []string{"architecture", "architecture/diagrams", "architecture/adrs"} {
			if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", sub, err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "architecture/README.md"), []byte("# Architecture\nSee `main.go:1-2`.\n"), 0o644); err != nil {
			t.Fatalf("write README.md: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "architecture/diagrams/01-context.mmd"), []byte("flowchart LR\n  A --> B\n"), 0o644); err != nil {
			t.Fatalf("write 01-context.mmd: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "architecture/adrs/ADR-001-init.md"), []byte("## Context\nC\n## Decision\nD\n## Consequences\nCo\n## Alternatives Considered\nA\n"), 0o644); err != nil {
			t.Fatalf("write ADR-001-init.md: %v", err)
		}

		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"check", "software-architect", dir}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, want 0 (stdout: %s, stderr: %s)", code, out.String(), errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "deprecated") {
			t.Fatalf("expected deprecation warning on stderr, got:\n%s", errBuf.String())
		}
	})

	t.Run("software-architect fail json", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "architecture"), 0o755); err != nil {
			t.Fatalf("mkdir architecture: %v", err)
		}

		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"check", "software-architect", dir, "--json"}, &out, &errBuf)
		if code != 1 {
			t.Fatalf("code = %d, want 1 (stdout: %s, stderr: %s)", code, out.String(), errBuf.String())
		}
		var rep acorn.VerifierReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal VerifierReport: %v\n%s", err, out.String())
		}
		if rep.Passed || len(rep.Findings) == 0 {
			t.Fatalf("expected failing VerifierReport, got %+v", rep)
		}
	})

	t.Run("unknown check exits 2", func(t *testing.T) {
		dir := t.TempDir()
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"check", "nonexistent-acorn", dir}, &out, &errBuf)
		if code != 2 {
			t.Fatalf("code = %d, want 2 (stdout: %s, stderr: %s)", code, out.String(), errBuf.String())
		}
	})

	t.Run("ssrf guard rejects non-loopback url", func(t *testing.T) {
		dir := t.TempDir()
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"check", "web-designer", "--url", "https://example.com:8080", dir}, &out, &errBuf)
		if code != 1 {
			t.Fatalf("code = %d, want 1 (stdout: %s, stderr: %s)", code, out.String(), errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "loopback") {
			t.Fatalf("expected loopback error on stderr, got:\n%s", errBuf.String())
		}
	})

	t.Run("help exits 0 on acorn subcommands", func(t *testing.T) {
		for _, args := range [][]string{
			{"--help"},
			{"-h"},
			{"list", "--help"},
			{"list", "-h"},
			{"show", "--help"},
			{"show", "-h"},
			{"check", "--help"},
			{"check", "-h"},
			{"install", "--help"},
			{"install", "-h"},
			{"remove", "--help"},
			{"remove", "-h"},
			{"verify", "--help"},
			{"verify", "-h"},
		} {
			var out, errBuf bytes.Buffer
			code := runAcornCmd(args, &out, &errBuf)
			if code != 0 {
				t.Errorf("runAcornCmd(%v) = %d, want 0 (stderr: %s)", args, code, errBuf.String())
			}
		}
	})

	t.Run("hostmaster pass and advisory", func(t *testing.T) {
		dir := t.TempDir()
		postsDir := filepath.Join(dir, "posts")
		if err := os.MkdirAll(postsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		post := "---\ntitle: \"Draft Post\"\ndate: 2026-12-10\ndraft: true\n---\n\n# Draft Post\n"
		if err := os.WriteFile(filepath.Join(postsDir, "draft.md"), []byte(post), 0o644); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"check", "hostmaster", dir}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, want 0 (stdout: %s, stderr: %s)", code, out.String(), errBuf.String())
		}
		if !strings.Contains(out.String(), "advisory: [content-posts-frontmatter]") {
			t.Fatalf("expected advisory line on stdout, got:\n%s", out.String())
		}
	})

	t.Run("hostmaster fail and json", func(t *testing.T) {
		dir := t.TempDir()
		contentDir := filepath.Join(dir, "content")
		if err := os.MkdirAll(contentDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(contentDir, "bad.md"), []byte("# Missing Frontmatter\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"check", "hostmaster", "--json", dir}, &out, &errBuf)
		if code != 1 {
			t.Fatalf("code = %d, want 1 (stdout: %s, stderr: %s)", code, out.String(), errBuf.String())
		}
		var report acorn.VerifierReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatalf("unmarshal json: %v\n%s", err, out.String())
		}
		if report.Passed || report.FilesChecked != 1 || len(report.Findings) == 0 {
			t.Fatalf("unexpected report: %+v", report)
		}
		if !strings.Contains(errBuf.String(), "deprecated") {
			t.Fatalf("expected deprecation warning on stderr, got:\n%s", errBuf.String())
		}
	})

	t.Run("web-agency help exits 0", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"check", "web-agency", "--help"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, want 0 (stderr: %s)", code, errBuf.String())
		}
	})

	t.Run("web-agency pass and json", func(t *testing.T) {
		dir := t.TempDir()
		html := "<!DOCTYPE html><html lang=\"en\"><head><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Test</title></head><body><main><h1>Hi</h1></main></body></html>"
		if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(html), 0o644); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"check", "web-agency", "--json", dir}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, want 0 (stdout: %s, stderr: %s)", code, out.String(), errBuf.String())
		}
		var report acorn.VerifierReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatalf("unmarshal json: %v\n%s", err, out.String())
		}
		if !report.Passed || report.FilesChecked != 1 {
			t.Fatalf("unexpected report: %+v", report)
		}
	})

	t.Run("web-agency fail and ssrf guard", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "bad.html"), []byte("<html><body><img src=\"x.png\"></body></html>"), 0o644); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"check", "web-agency", dir}, &out, &errBuf)
		if code != 1 {
			t.Fatalf("code = %d, want 1", code)
		}
		if !strings.Contains(out.String(), "blocking:") {
			t.Fatalf("expected blocking diagnostic, got:\n%s", out.String())
		}

		var out2, errBuf2 bytes.Buffer
		code2 := runAcornCmd([]string{"check", "web-agency", "--url", "https://example.com", dir}, &out2, &errBuf2)
		if code2 != 1 {
			t.Fatalf("expected SSRF rejection code 1, got %d", code2)
		}
		if !strings.Contains(errBuf2.String(), "loopback") {
			t.Fatalf("expected loopback error, got:\n%s", errBuf2.String())
		}
	})
}

func createTestAcornDir(t *testing.T, name, version string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name)
	if err := os.MkdirAll(filepath.Join(dir, "personas"), 0o755); err != nil {
		t.Fatalf("mkdir personas: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "skills", "review"), 0o755); err != nil {
		t.Fatalf("mkdir skills: %v", err)
	}
	manifest := `{
		"name": "` + name + `",
		"version": "` + version + `",
		"description": "Custom test Acorn cartridge",
		"artifact_mode": "code",
		"grant_defaults": {
			"allowed_write_globs": ["*.go"],
			"allow_web_research": false
		}
	}`
	if err := os.WriteFile(filepath.Join(dir, "acorn.json"), []byte(manifest), 0o644); err != nil {
		t.Fatalf("write acorn.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "personas", "builder.md"), []byte("# Builder\n"), 0o644); err != nil {
		t.Fatalf("write persona: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "skills", "review", "SKILL.md"), []byte("# Review\n"), 0o644); err != nil {
		t.Fatalf("write skill: %v", err)
	}
	return dir
}

func TestRunAcornCmdInstallListVerifyRemove(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	validDir := createTestAcornDir(t, "custom-go", "0.1.0")
	updatedDir := createTestAcornDir(t, "custom-go", "0.2.0")

	t.Run("install local valid dir", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"install", validDir}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, want 0 (stderr: %s)", code, errBuf.String())
		}
		got := out.String()
		for _, want := range []string{"custom-go", "0.1.0", "1 personas, 1 skills"} {
			if !strings.Contains(got, want) {
				t.Fatalf("install output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("install duplicate without force fails", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"install", updatedDir}, &out, &errBuf)
		if code != 1 {
			t.Fatalf("code = %d, want 1", code)
		}
		if !strings.Contains(errBuf.String(), "--force") {
			t.Fatalf("expected --force hint, got:\n%s", errBuf.String())
		}
	})

	t.Run("install with force and json after positional arg", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"install", updatedDir, "--force", "--json"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, want 0 (stderr: %s)", code, errBuf.String())
		}
		var res acorn.InstallResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal install json: %v\n%s", err, out.String())
		}
		if res.Name != "custom-go" || res.Version != "0.2.0" || !res.Report.Passed {
			t.Fatalf("unexpected install result: %+v", res)
		}
	})

	t.Run("install fail-closed on invalid cartridge", func(t *testing.T) {
		badDir := filepath.Join(t.TempDir(), "bad-acorn")
		if err := os.MkdirAll(badDir, 0o755); err != nil {
			t.Fatal(err)
		}
		badManifest := `{
			"name": "bad-acorn",
			"version": "0.1.0",
			"grant_defaults": {
				"allowed_write_globs": ["~/.ssh/*"]
			}
		}`
		if err := os.WriteFile(filepath.Join(badDir, "acorn.json"), []byte(badManifest), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"install", badDir}, &out, &errBuf)
		if code != 1 {
			t.Fatalf("code = %d, want 1", code)
		}
		if !strings.Contains(errBuf.String(), "verification failed") {
			t.Fatalf("expected verification failed error, got:\n%s", errBuf.String())
		}
	})

	t.Run("list shows built-in and user tiers clearly", func(t *testing.T) {
		orgPack := setupTestAcornOrgPack(t)
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"list", "--org-pack", orgPack}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
		}
		got := out.String()
		for _, want := range []string{"org-pack", "user", "built-in", "custom-go"} {
			if !strings.Contains(got, want) {
				t.Fatalf("list output missing %q:\n%s", want, got)
			}
		}

		var outJSON, errJSON bytes.Buffer
		code = runAcornCmd([]string{"list", "--json", "--org-pack", orgPack}, &outJSON, &errJSON)
		if code != 0 {
			t.Fatalf("json list code = %d, stderr = %s", code, errJSON.String())
		}
		var views []acornSummaryView
		if err := json.Unmarshal(outJSON.Bytes(), &views); err != nil {
			t.Fatalf("unmarshal json: %v", err)
		}
		var sawUser, sawBuiltin, sawOrg bool
		for _, v := range views {
			switch v.Source {
			case acorn.SourceUser:
				if v.SourceTier == "user" {
					sawUser = true
				}
			case acorn.SourceBuiltin:
				if v.SourceTier == "built-in" {
					sawBuiltin = true
				}
			case acorn.SourceOrg:
				if v.SourceTier == "org-pack" {
					sawOrg = true
				}
			}
		}
		if !sawUser || !sawBuiltin || !sawOrg {
			t.Fatalf("missing expected source/source_tier combos: user=%t builtin=%t org=%t", sawUser, sawBuiltin, sawOrg)
		}
	})

	t.Run("verify valid path, invalid path, and installed name", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"verify", validDir}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("verify validDir code = %d, want 0 (stderr: %s)", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "Status:    PASSED") {
			t.Fatalf("expected PASSED status, got:\n%s", out.String())
		}

		invalidDir := filepath.Join(t.TempDir(), "invalid-acorn")
		if err := os.MkdirAll(invalidDir, 0o755); err != nil {
			t.Fatal(err)
		}
		var outBad, errBad bytes.Buffer
		code = runAcornCmd([]string{"verify", invalidDir, "--json"}, &outBad, &errBad)
		if code != 1 {
			t.Fatalf("verify invalidDir code = %d, want 1 (stderr: %s)", code, errBad.String())
		}
		var rep acorn.VerifyReport
		if err := json.Unmarshal(outBad.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal verify json: %v\n%s", err, outBad.String())
		}
		if rep.Passed || len(rep.Issues) == 0 {
			t.Fatalf("expected failed verify report with issues, got: %+v", rep)
		}

		var outInst, errInst bytes.Buffer
		code = runAcornCmd([]string{"verify", "custom-go"}, &outInst, &errInst)
		if code != 0 {
			t.Fatalf("verify installed name code = %d, want 0 (stderr: %s)", code, errInst.String())
		}
		if !strings.Contains(outInst.String(), "Source:    user") {
			t.Fatalf("expected user source in verify output, got:\n%s", outInst.String())
		}
	})

	t.Run("remove user acorn succeeds and built-in is refused", func(t *testing.T) {
		var outBuiltin, errBuiltin bytes.Buffer
		code := runAcornCmd([]string{"remove", "security-threat-model"}, &outBuiltin, &errBuiltin)
		if code != 1 {
			t.Fatalf("remove built-in code = %d, want 1", code)
		}

		var outUser, errUser bytes.Buffer
		code = runAcornCmd([]string{"remove", "custom-go", "--json"}, &outUser, &errUser)
		if code != 0 {
			t.Fatalf("remove user code = %d, want 0 (stderr: %s)", code, errUser.String())
		}
		var view acornRemoveView
		if err := json.Unmarshal(outUser.Bytes(), &view); err != nil {
			t.Fatalf("unmarshal remove json: %v\n%s", err, outUser.String())
		}
		if view.Name != "custom-go" || view.RemovedPath == "" {
			t.Fatalf("unexpected remove view: %+v", view)
		}

		var outVerify, errVerify bytes.Buffer
		code = runAcornCmd([]string{"verify", "custom-go"}, &outVerify, &errVerify)
		if code != 1 {
			t.Fatalf("verify after remove code = %d, want 1", code)
		}
	})
}

func TestRunAcornCheckDevOps(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM golang:1.24-alpine\nUSER 65532:65532\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "vercel.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var outPass, errPass bytes.Buffer
	code := runAcornCmd([]string{"check", "devops", dir, "--json"}, &outPass, &errPass)
	if code != 0 {
		t.Fatalf("check devops pass code = %d, want 0 (stdout=%s stderr=%s)", code, outPass.String(), errPass.String())
	}
	var passRep acorn.VerifierReport
	if err := json.Unmarshal(outPass.Bytes(), &passRep); err != nil {
		t.Fatalf("unmarshal pass json: %v\n%s", err, outPass.String())
	}
	if !passRep.Passed || len(passRep.Findings) != 0 {
		t.Fatalf("unexpected pass report: %+v", passRep)
	}

	// Introduce a blocking Dockerfile violation.
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM alpine:latest\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var outFail, errFail bytes.Buffer
	code = runAcornCmd([]string{"check", "devops", dir, "--json"}, &outFail, &errFail)
	if code != 1 {
		t.Fatalf("check devops fail code = %d, want 1", code)
	}
	var failRep acorn.VerifierReport
	if err := json.Unmarshal(outFail.Bytes(), &failRep); err != nil {
		t.Fatalf("unmarshal fail json: %v\n%s", err, outFail.String())
	}
	if failRep.Passed || len(failRep.Findings) == 0 {
		t.Fatalf("expected failed report with findings, got %+v", failRep)
	}
}

func TestAcornListTierFilteringAndJSON(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	// Default list hides Tier 3 built-ins (press, studio) and includes all 7 Tier 1 built-ins.
	var outDef, errDef bytes.Buffer
	if code := runAcornCmd([]string{"list", "--json"}, &outDef, &errDef); code != 0 {
		t.Fatalf("list --json code = %d, stderr=%s", code, errDef.String())
	}
	var defViews []acornSummaryView
	if err := json.Unmarshal(outDef.Bytes(), &defViews); err != nil {
		t.Fatalf("unmarshal default list: %v", err)
	}
	names := make(map[string]acornSummaryView, len(defViews))
	for _, v := range defViews {
		names[v.Name] = v
		if v.TierLabel != "tier-1" {
			t.Errorf("default list item %q has tier_label=%q, want tier-1", v.Name, v.TierLabel)
		}
	}
	for _, want := range []string{"architect", "devops", "proof", "qa-engineer", "security", "technical-writer", "web-designer"} {
		if _, ok := names[want]; !ok {
			t.Errorf("default list missing Tier 1 cartridge %q", want)
		}
	}
	for _, hidden := range []string{"press", "studio"} {
		if _, ok := names[hidden]; ok {
			t.Errorf("default list unexpectedly included Tier 3 cartridge %q", hidden)
		}
	}

	// --all includes Tier 3 cartridges.
	var outAll, errAll bytes.Buffer
	if code := runAcornCmd([]string{"list", "--all", "--json"}, &outAll, &errAll); code != 0 {
		t.Fatalf("list --all --json code = %d, stderr=%s", code, errAll.String())
	}
	var allViews []acornSummaryView
	if err := json.Unmarshal(outAll.Bytes(), &allViews); err != nil {
		t.Fatalf("unmarshal --all list: %v", err)
	}
	allNames := make(map[string]bool, len(allViews))
	for _, v := range allViews {
		allNames[v.Name] = true
	}
	if !allNames["press"] || !allNames["studio"] {
		t.Fatalf("list --all missing press or studio: %+v", allViews)
	}

	// --tier 3 filters to Tier 3 only.
	var outT3, errT3 bytes.Buffer
	if code := runAcornCmd([]string{"list", "--tier", "3"}, &outT3, &errT3); code != 0 {
		t.Fatalf("list --tier 3 code = %d, stderr=%s", code, errT3.String())
	}
	if !strings.Contains(outT3.String(), "TIER") || !strings.Contains(outT3.String(), "tier-3") || !strings.Contains(outT3.String(), "press") {
		t.Fatalf("unexpected --tier 3 output:\n%s", outT3.String())
	}
}

func TestAcornShowDeprecationAndInitAndNewChecks(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	// Deprecated alias emits warning to stderr while keeping --json stdout valid.
	var showOut, showErr bytes.Buffer
	if code := runAcornCmd([]string{"show", "--json", "threat-model"}, &showOut, &showErr); code != 0 {
		t.Fatalf("show --json threat-model code = %d, stderr=%s", code, showErr.String())
	}
	if !strings.Contains(showErr.String(), "deprecated") {
		t.Errorf("expected deprecation warning on stderr, got %q", showErr.String())
	}
	var detail acornDetailView
	if err := json.Unmarshal(showOut.Bytes(), &detail); err != nil {
		t.Fatalf("unmarshal show json: %v\n%s", err, showOut.String())
	}
	if detail.Name != "security" || detail.Tier != 1 || detail.TierLabel != "tier-1" {
		t.Fatalf("unexpected detail view: %+v", detail)
	}

	// bsq acorn init scaffolds a Tier 4 cartridge that passes verify.
	initDir := filepath.Join(t.TempDir(), "my-custom-acorn")
	var initOut, initErr bytes.Buffer
	if code := runAcornCmd([]string{"init", "my-custom-acorn", "--dir", initDir, "--mode", "document", "--tier", "4", "--json"}, &initOut, &initErr); code != 0 {
		t.Fatalf("acorn init code = %d, stderr=%s", code, initErr.String())
	}
	var initRes acornInitResult
	if err := json.Unmarshal(initOut.Bytes(), &initRes); err != nil {
		t.Fatalf("unmarshal init json: %v", err)
	}
	if initRes.Name != "my-custom-acorn" || initRes.Tier != 4 || !initRes.Report.Passed {
		t.Fatalf("unexpected init result: %+v", initRes)
	}

	// New Tier 1 checks: qa-engineer, technical-writer, proof, web-designer, visual-reviewer.
	workDir := t.TempDir()
	for _, checkName := range []string{"qa-engineer", "technical-writer", "proof", "web-designer", "visual-reviewer"} {
		var chkOut, chkErr bytes.Buffer
		if code := runAcornCmd([]string{"check", checkName, workDir, "--json"}, &chkOut, &chkErr); code != 0 {
			t.Fatalf("check %s empty dir code = %d, out=%s err=%s", checkName, code, chkOut.String(), chkErr.String())
		}
	}

	// visual-reviewer check flags blocking HTML issues and supports --skip-playwright --json.
	if err := os.WriteFile(filepath.Join(workDir, "bad.html"), []byte("<html><body><img src=\"x.png\"></body></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	var vrOut, vrErr bytes.Buffer
	if code := runAcornCmd([]string{"check", "visual-reviewer", workDir, "--skip-playwright", "--json"}, &vrOut, &vrErr); code != 1 {
		t.Fatalf("check visual-reviewer bad html code = %d, want 1 (out=%s err=%s)", code, vrOut.String(), vrErr.String())
	}
	var vrRep acorn.VerifierReport
	if err := json.Unmarshal(vrOut.Bytes(), &vrRep); err != nil {
		t.Fatalf("unmarshal visual-reviewer report: %v\n%s", err, vrOut.String())
	}
	if vrRep.Passed || len(vrRep.Findings) == 0 {
		t.Fatalf("expected failing visual-reviewer report, got %+v", vrRep)
	}
}

func TestRunAcornCmdListGuideAndMatch(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	t.Run("list guide", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"list", "--guide"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
		}
		got := out.String()
		if !strings.Contains(got, "## Acorn Routing Decision Table") || !strings.Contains(got, "| architect | 1 |") || !strings.Contains(got, "| visual-reviewer | 1 |") {
			t.Fatalf("unexpected --guide output:\n%s", got)
		}
		if strings.Contains(got, "| press | 3 |") {
			t.Fatalf("did not expect tier-3 press without --all:\n%s", got)
		}

		out.Reset()
		errBuf.Reset()
		code = runAcornCmd([]string{"list", "--all", "--guide"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "| press | 3 |") || !strings.Contains(out.String(), "| studio | 3 |") {
			t.Fatalf("expected tier-3 acorns with --all --guide:\n%s", out.String())
		}
	})

	t.Run("match files and signals json", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"match", "--files", "internal/web/app.css,site/index.html", "--json"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
		}
		var res []acorn.MatchResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal json: %v\n%s", err, out.String())
		}
		if len(res) == 0 || res[0].Name != "visual-reviewer" {
			t.Fatalf("expected visual-reviewer first, got %+v", res)
		}

		out.Reset()
		errBuf.Reset()
		code = runAcornCmd([]string{"match", "--signals", "stride,sarif"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "security") {
			t.Fatalf("expected security in match output:\n%s", out.String())
		}
	})

	t.Run("match diff and issue with deps", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		deps := acornMatchDeps{
			diffFiles: func(_ context.Context, _, _ string) ([]string, error) {
				return []string{"proofs/invariant.lean"}, nil
			},
			issueText: func(_ context.Context, _ string, num int) (string, error) {
				if num != 42 {
					t.Fatalf("unexpected issue num %d", num)
				}
				return "Formal verification theorem in Lean 4", nil
			},
		}
		code := runAcornMatchCmdWithDeps([]string{"--diff", "main..HEAD", "--issue", "42", "--json"}, &out, &errBuf, deps)
		if code != 0 {
			t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
		}
		var res []acorn.MatchResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal json: %v", err)
		}
		if len(res) == 0 || res[0].Name != "proof" {
			t.Fatalf("expected proof first, got %+v", res)
		}
	})

	t.Run("match missing input returns 2", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runAcornCmd([]string{"match"}, &out, &errBuf)
		if code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
	})
}
