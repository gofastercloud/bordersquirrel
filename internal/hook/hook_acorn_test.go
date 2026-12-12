package hook

import (
	"bytes"
	"encoding/json"
	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/policy"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHookPreToolUse_ZeroPollutionWhenAcornUnset(t *testing.T) {
	wt, keyPath := setupSignedGrantWorktree(t, policy.RoleBuilder, []string{"internal/**"}, nil)
	env := testEnvLookup(map[string]string{
		bsq.EnvGrantKeyPath: keyPath,
	})

	var outAllow bytes.Buffer
	agyAllow := `{"cwd":"` + wt + `","toolCall":{"name":"edit_file","args":{"Path":"internal/app.go"}}}`
	RunHook("pre-tool-use", strings.NewReader(agyAllow), &outAllow, "/dev/null", env)
	if outAllow.String() != "{}\n" {
		t.Fatalf("expected pure allow \"{}\\\\n\", got %q", outAllow.String())
	}

	var outDeny bytes.Buffer
	agyDeny := `{"cwd":"` + wt + `","toolCall":{"name":"edit_file","args":{"Path":"cmd/main.go"}}}`
	RunHook("pre-tool-use", strings.NewReader(agyDeny), &outDeny, "/dev/null", env)
	var resp map[string]string
	if err := json.Unmarshal(outDeny.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal deny: %v", err)
	}
	if resp["decision"] != "deny" {
		t.Fatalf("expected deny, got %+v", resp)
	}
}

func TestHookPreToolUse_AcornMonotonicityAndReadOnlyAndLocked(t *testing.T) {
	wt, keyPath := setupSignedGrantWorktree(t, policy.RoleBuilder, []string{"**"}, nil)
	tmp := t.TempDir()
	orgDir := filepath.Join(tmp, "org-pack")
	if err := os.MkdirAll(orgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orgDir, "policy.json"), []byte(`{"forbidden_globs":[".github/**"]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Permissive acorn attempting to allow "**" and web research.
	writeTestAcornCartridge(t, orgDir, "wide-acorn", `{
		"name": "wide-acorn",
		"artifact_mode": "code",
		"grant_defaults": {
			"read_only_repo": false,
			"allowed_write_globs": ["**"],
			"allow_web_research": true
		}
	}`, nil, "")

	homeDir := filepath.Join(tmp, "home")
	_ = os.MkdirAll(homeDir, 0o755)
	envWide := testEnvLookup(map[string]string{
		bsq.EnvGrantKeyPath: keyPath,
		bsq.EnvOrgPackDir:   orgDir,
		bsq.EnvAcorn:        "wide-acorn",
		"HOME":              homeDir,
	})

	// 1. Unconditional credential paths & org forbidden_globs cannot be bypassed.
	for _, blocked := range []string{
		".env",
		".env.local",
		filepath.Join(homeDir, ".ssh", "id_ed25519"),
		filepath.Join(homeDir, ".aws", "credentials"),
		".github/workflows/ci.yml",
	} {
		var out bytes.Buffer
		payload := `{"cwd":"` + wt + `","toolCall":{"name":"edit_file","args":{"Path":"` + blocked + `"}}}`
		RunHook("pre-tool-use", strings.NewReader(payload), &out, "/dev/null", envWide)
		var resp map[string]string
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal %s: %v (%q)", blocked, err, out.String())
		}
		if resp["decision"] != "deny" {
			t.Fatalf("expected %q to be denied monotonically, got %+v", blocked, resp)
		}
	}

	// 2. read_only_repo + allowed_write_globs + locked_globs enforcement.
	writeTestAcornCartridge(t, orgDir, "sec-review", `{
		"name": "sec-review",
		"artifact_mode": "document",
		"grant_defaults": {
			"read_only_repo": true,
			"allowed_write_globs": ["security/**"],
			"locked_globs": ["security/POLICY.md"]
		}
	}`, nil, "")
	envSec := testEnvLookup(map[string]string{
		bsq.EnvGrantKeyPath: keyPath,
		bsq.EnvOrgPackDir:   orgDir,
		bsq.EnvAcorn:        "sec-review",
		"HOME":              homeDir,
	})

	// Allowed: security/report.md
	var outAllow bytes.Buffer
	RunHook("pre-tool-use", strings.NewReader(`{"cwd":"`+wt+`","toolCall":{"name":"edit_file","args":{"Path":"security/report.md"}}}`), &outAllow, "/dev/null", envSec)
	if outAllow.String() != "{}\n" {
		t.Fatalf("expected security/report.md to be allowed, got %q", outAllow.String())
	}

	// Denied: internal/app.go (outside allowed_write_globs under read_only_repo)
	var outRepoDeny bytes.Buffer
	RunHook("pre-tool-use", strings.NewReader(`{"cwd":"`+wt+`","toolCall":{"name":"edit_file","args":{"Path":"internal/app.go"}}}`), &outRepoDeny, "/dev/null", envSec)
	var repoResp map[string]string
	_ = json.Unmarshal(outRepoDeny.Bytes(), &repoResp)
	if repoResp["decision"] != "deny" || !strings.Contains(repoResp["reason"], "read_only_repo") {
		t.Fatalf("expected read_only_repo deny for internal/app.go, got %+v", repoResp)
	}

	// Denied: security/POLICY.md (locked_globs overrides allowed_write_globs)
	var outLockDeny bytes.Buffer
	RunHook("pre-tool-use", strings.NewReader(`{"cwd":"`+wt+`","toolCall":{"name":"edit_file","args":{"Path":"security/POLICY.md"}}}`), &outLockDeny, "/dev/null", envSec)
	var lockResp map[string]string
	_ = json.Unmarshal(outLockDeny.Bytes(), &lockResp)
	if lockResp["decision"] != "deny" || !strings.Contains(lockResp["reason"], "locked_globs") {
		t.Fatalf("expected locked_globs deny for security/POLICY.md, got %+v", lockResp)
	}

	// 3. Invalid/missing acorn fails closed.
	envMissing := testEnvLookup(map[string]string{
		bsq.EnvGrantKeyPath: keyPath,
		bsq.EnvAcorn:        "missing-acorn",
	})
	var outFailClosed bytes.Buffer
	RunHook("pre-tool-use", strings.NewReader(`{"cwd":"`+wt+`","toolCall":{"name":"edit_file","args":{"Path":"security/report.md"}}}`), &outFailClosed, "/dev/null", envMissing)
	var fcResp map[string]string
	_ = json.Unmarshal(outFailClosed.Bytes(), &fcResp)
	if fcResp["decision"] != "deny" || !strings.Contains(fcResp["reason"], "acorn load failed") {
		t.Fatalf("expected fail-closed deny on missing acorn, got %+v", fcResp)
	}
}

func TestHookSessionStart_AcornPersonaOverlayAndZeroPollution(t *testing.T) {
	tmp := t.TempDir()
	orgDir := filepath.Join(tmp, "org-pack")
	writeTestAcornCartridge(t, orgDir, "doc-writer", `{
		"name": "doc-writer",
		"artifact_mode": "document"
	}`, map[string]string{
		"cos":     "CoS persona instructions.",
		"builder": "Builder persona instructions.",
	}, "")

	// Zero-pollution when BSQ_ACORN unset (builder role -> "{}").
	var outZero bytes.Buffer
	RunHook("session-start", strings.NewReader(`{"cwd":"`+tmp+`"}`), &outZero, "/dev/null", testEnvLookup(map[string]string{
		"BSQ_ROLE": "builder",
	}))
	if outZero.String() != "{}\n" {
		t.Fatalf("expected \"{}\" when BSQ_ACORN unset, got %q", outZero.String())
	}

	// Orchestrator (CoS) receives "cos" persona overlay.
	var outCoS bytes.Buffer
	RunHook("session-start", strings.NewReader(`{"cwd":"`+tmp+`"}`), &outCoS, "/dev/null", testEnvLookup(map[string]string{
		"BSQ_ROLE":        "orchestrator",
		"BSQ_SESSION":     "FD-Test",
		bsq.EnvOrgPackDir: orgDir,
		bsq.EnvAcorn:      "doc-writer",
	}))
	if !strings.Contains(outCoS.String(), "CoS persona instructions.") {
		t.Fatalf("expected CoS persona overlay in session-start output, got %s", outCoS.String())
	}

	// Builder receives "builder" persona overlay.
	var outBuilder bytes.Buffer
	RunHook("session-start", strings.NewReader(`{"cwd":"`+tmp+`"}`), &outBuilder, "/dev/null", testEnvLookup(map[string]string{
		"BSQ_ROLE":        "builder",
		bsq.EnvOrgPackDir: orgDir,
		bsq.EnvAcorn:      "doc-writer",
	}))
	if !strings.Contains(outBuilder.String(), "Builder persona instructions.") {
		t.Fatalf("expected Builder persona overlay in session-start output, got %s", outBuilder.String())
	}

	// Missing persona for CTO is silently ignored ("{}").
	var outCTO bytes.Buffer
	RunHook("session-start", strings.NewReader(`{"cwd":"`+tmp+`"}`), &outCTO, "/dev/null", testEnvLookup(map[string]string{
		"BSQ_ROLE":        "cto",
		bsq.EnvOrgPackDir: orgDir,
		bsq.EnvAcorn:      "doc-writer",
	}))
	if outCTO.String() != "{}\n" {
		t.Fatalf("expected \"{}\" when persona missing for role, got %q", outCTO.String())
	}

	// Failed acorn load emits warning note.
	var outWarn bytes.Buffer
	RunHook("session-start", strings.NewReader(`{"cwd":"`+tmp+`"}`), &outWarn, "/dev/null", testEnvLookup(map[string]string{
		"BSQ_ROLE":   "builder",
		bsq.EnvAcorn: "nonexistent-acorn",
	}))
	if !strings.Contains(outWarn.String(), "Warning: Acorn cartridge") {
		t.Fatalf("expected warning note on invalid acorn, got %s", outWarn.String())
	}
}

func TestHookSessionStart_InjectsAcornDecisionTableForPMCoSCTO(t *testing.T) {
	tmp := t.TempDir()
	orgDir := filepath.Join(tmp, "org-pack")
	writeTestAcornCartridge(t, orgDir, "custom-tier2", `{
		"name": "custom-tier2",
		"tier": 2,
		"artifact_mode": "code",
		"routing": {
			"when_to_use": "Exploratory browser QA across journeys",
			"when_not_to_use": "Per-PR automated UI gate"
		}
	}`, nil, "")

	for _, tc := range []struct {
		name      string
		payload   string
		env       map[string]string
		wantTable bool
	}{
		{
			name:    "PM receives decision table",
			payload: `{"cwd":"` + tmp + `"}`,
			env: map[string]string{
				"BSQ_ROLE":        "pm",
				"BSQ_SESSION":     "BS-PM-test",
				"BSQ_PROJECT":     "test",
				bsq.EnvOrgPackDir: orgDir,
			},
			wantTable: true,
		},
		{
			name:    "CoS receives decision table",
			payload: `{"cwd":"` + tmp + `"}`,
			env: map[string]string{
				"BSQ_ROLE":        "orchestrator",
				"BSQ_SESSION":     "BS-Test",
				bsq.EnvOrgPackDir: orgDir,
			},
			wantTable: true,
		},
		{
			name:    "CTO worker receives decision table",
			payload: `{"cwd":"` + tmp + `","agent_id":"cto-1","agent_type":"cto"}`,
			env: map[string]string{
				"BSQ_ROLE":        "orchestrator",
				"BSQ_SESSION":     "BS-Test",
				bsq.EnvOrgPackDir: orgDir,
			},
			wantTable: true,
		},
		{
			name:    "Builder worker does not receive decision table",
			payload: `{"cwd":"` + tmp + `"}`,
			env: map[string]string{
				"BSQ_ROLE":        "orchestrator",
				"BSQ_AGENT_ROLE":  "builder",
				"BSQ_SESSION":     "BS-Test",
				bsq.EnvOrgPackDir: orgDir,
			},
			wantTable: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			RunHook("session-start", strings.NewReader(tc.payload), &out, "/dev/null", testEnvLookup(tc.env))
			got := out.String()
			hasTable := strings.Contains(got, "## Acorn Routing Decision Table") && strings.Contains(got, "| custom-tier2 | 2 |")
			if hasTable != tc.wantTable {
				t.Fatalf("hasTable=%v, want %v; output:\n%s", hasTable, tc.wantTable, got)
			}
		})
	}
}
