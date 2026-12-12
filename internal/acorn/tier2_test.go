package acorn

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTier2BuiltinCartridges(t *testing.T) {
	t.Parallel()
	tier2 := []string{"cli-api-qa", "purple-teamer", "visual-qa"}

	for _, name := range tier2 {
		t.Run(name, func(t *testing.T) {
			opts := LoadOptions{XDGConfigHome: t.TempDir()}
			a, err := Load(name, opts)
			if err != nil {
				t.Fatalf("Load(%q) error = %v", name, err)
			}
			if a.Source != SourceBuiltin {
				t.Errorf("Source = %q, want %q", a.Source, SourceBuiltin)
			}
			if a.Manifest.Tier != TierBusiness {
				t.Errorf("Tier = %d, want %d (TierBusiness)", a.Manifest.Tier, TierBusiness)
			}
			if a.Manifest.Routing == nil {
				t.Fatalf("Routing is nil, want populated routing block")
			}
			if strings.TrimSpace(a.Manifest.Routing.WhenToUse) == "" {
				t.Errorf("Routing.WhenToUse is empty")
			}
			if strings.TrimSpace(a.Manifest.Routing.WhenNotToUse) == "" {
				t.Errorf("Routing.WhenNotToUse is empty")
			}
			if len(a.Manifest.Routing.FileGlobs) == 0 || len(a.Manifest.Routing.Signals) == 0 {
				t.Errorf("Routing FileGlobs (%d) and Signals (%d) must be non-empty", len(a.Manifest.Routing.FileGlobs), len(a.Manifest.Routing.Signals))
			}
			for _, role := range ValidPersonaRoles {
				if strings.TrimSpace(a.Personas[role]) == "" {
					t.Errorf("Personas[%q] is empty", role)
				}
			}
			if strings.TrimSpace(a.CriticRubric) == "" {
				t.Errorf("CriticRubric is empty")
			}
			if len(a.Skills) == 0 {
				t.Errorf("len(Skills) = 0, want > 0")
			}

			// Verify cartridge passes RunVerifier on a clean fixture dir.
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Clean\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			rep, err := RunVerifier(dir, a.Manifest.Verify, VerifierOptions{SkipCommands: true})
			if err != nil {
				t.Fatalf("RunVerifier(%q) error = %v", name, err)
			}
			if !rep.Passed {
				t.Fatalf("RunVerifier(%q) failed on clean dir: %+v", name, rep)
			}

			// Verify embedded cartridge directory passes bsq acorn verify/check security rules.
			cartDir := filepath.Join("cartridges", name)
			vrep, err := VerifyPath(cartDir)
			if err != nil {
				t.Fatalf("VerifyPath(%q) error = %v", cartDir, err)
			}
			if !vrep.Passed {
				t.Fatalf("VerifyPath(%q) failed: %+v", cartDir, vrep.Issues)
			}
		})
	}

	// Verify List() reports all three Tier-2 cartridges with Tier == TierBusiness.
	summaries, err := List(LoadOptions{XDGConfigHome: t.TempDir()})
	if err != nil {
		t.Fatalf("List error = %v", err)
	}
	foundTier2 := make([]string, 0, len(tier2))
	for _, s := range summaries {
		if s.Tier == TierBusiness {
			foundTier2 = append(foundTier2, s.Name)
		}
	}
	if !slices.Equal(foundTier2, tier2) {
		t.Fatalf("Tier-2 summaries = %v, want %v", foundTier2, tier2)
	}

	// Verify MatchAcorns and RenderDecisionTable cover all three Tier-2 cartridges.
	all, err := LoadAll(LoadOptions{XDGConfigHome: t.TempDir()})
	if err != nil {
		t.Fatalf("LoadAll error = %v", err)
	}
	table := RenderDecisionTable(all)
	for _, name := range tier2 {
		if !strings.Contains(table, name) {
			t.Errorf("RenderDecisionTable missing Tier-2 acorn %q", name)
		}
	}

	matchCases := []struct {
		want  string
		input MatchInput
	}{
		{
			want: "visual-qa",
			input: MatchInput{
				Files: []string{"visual-qa/report.md", "e2e/checkout.spec.ts"},
				Text:  "Run exploratory QA across viewport matrix, dark mode, and keyboard traversal",
			},
		},
		{
			want: "cli-api-qa",
			input: MatchInput{
				Files: []string{"openapi.yaml", "qa-reports/cli.md"},
				Text:  "Verify CLI exit code, JSON schema, idempotency, and rate limit contract",
			},
		},
		{
			want: "purple-teamer",
			input: MatchInput{
				Files: []string{"internal/sandbox/purple_team_test.go"},
				Text:  "Adversarial purple-teamer bypass and seatbelt exfiltration probes",
			},
		},
	}
	for _, mc := range matchCases {
		results := MatchAcorns(all, mc.input)
		if len(results) == 0 || results[0].Name != mc.want {
			t.Errorf("MatchAcorns(%+v) top = %+v, want %q", mc.input, results, mc.want)
		}
	}
}

func TestTier2VerifierCatchesViolations(t *testing.T) {
	t.Parallel()

	t.Run("cli-api-qa_rejects_untracked_skip", func(t *testing.T) {
		a, err := Load("cli-api-qa", LoadOptions{XDGConfigHome: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "api_test.go"), []byte("package api\nimport \"testing\"\nfunc TestX(t *testing.T) {\n\tt.Skip(\"later\")\n}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err := RunVerifier(dir, a.Manifest.Verify, VerifierOptions{SkipCommands: true})
		if err != nil || rep.Passed {
			t.Fatalf("expected cli-api-qa verifier to fail on untracked skip, got rep=%+v err=%v", rep, err)
		}
	})

	t.Run("purple-teamer_rejects_untracked_skip", func(t *testing.T) {
		a, err := Load("purple-teamer", LoadOptions{XDGConfigHome: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "vec_purple_team_test.go"), []byte("package sec\nimport \"testing\"\nfunc TestV(t *testing.T) {\n\tt.Skip(\"later\")\n}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err := RunVerifier(dir, a.Manifest.Verify, VerifierOptions{SkipCommands: true})
		if err != nil || rep.Passed {
			t.Fatalf("expected purple-teamer verifier to fail on untracked skip, got rep=%+v err=%v", rep, err)
		}
	})

	t.Run("visual-qa_requires_viewport_meta", func(t *testing.T) {
		a, err := Load("visual-qa", LoadOptions{XDGConfigHome: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html><head><title>No Viewport</title></head><body></body></html>\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err := RunVerifier(dir, a.Manifest.Verify, VerifierOptions{SkipCommands: true})
		if err != nil || rep.Passed {
			t.Fatalf("expected visual-qa verifier to fail on missing viewport meta, got rep=%+v err=%v", rep, err)
		}
	})
}
