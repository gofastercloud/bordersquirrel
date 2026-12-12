package acorn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRoutingValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		manifest string
		wantErr  string
	}{
		{
			name:     "unknown field inside routing",
			manifest: `{"name":"bad-route","routing":{"when_to_use":"ok","extra":true}}`,
			wantErr:  "unknown field",
		},
		{
			name:     "when_to_use exceeds max length",
			manifest: `{"name":"bad-route","routing":{"when_to_use":"` + strings.Repeat("a", maxRoutingTextBytes+1) + `"}}`,
			wantErr:  "exceeds max length",
		},
		{
			name:     "when_not_to_use has newline",
			manifest: `{"name":"bad-route","routing":{"when_not_to_use":"line1\nline2"}}`,
			wantErr:  "control characters",
		},
		{
			name:     "file_glob path traversal",
			manifest: `{"name":"bad-route","routing":{"file_globs":["../secret/**"]}}`,
			wantErr:  "without '..'",
		},
		{
			name:     "file_glob absolute path",
			manifest: `{"name":"bad-route","routing":{"file_globs":["/etc/passwd"]}}`,
			wantErr:  "relative pattern",
		},
		{
			name:     "file_glob invalid syntax",
			manifest: `{"name":"bad-route","routing":{"file_globs":["internal/[unclosed"]}}`,
			wantErr:  "invalid glob syntax",
		},
		{
			name:     "blank signal",
			manifest: `{"name":"bad-route","routing":{"signals":["   "]}}`,
			wantErr:  "non-empty",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseManifest("bad-route", []byte(tc.manifest))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestMatchGlob(t *testing.T) {
	t.Parallel()

	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"**/*.html", "index.html", true},
		{"**/*.html", "site/pages/index.html", true},
		{"**/*.html", "./site/pages/index.html", true},
		{"**/*.html", "site/pages/index.css", false},
		{"internal/web/**", "internal/web/server.go", true},
		{"internal/web/**", "internal/web/static/app.js", true},
		{"internal/web/**", "internal/acorn/routing.go", false},
		{"**/Dockerfile*", "Dockerfile", true},
		{"**/Dockerfile*", "services/api/Dockerfile.prod", true},
		{"docs/**/*.md", "docs/acorns-authoring.md", true},
		{"docs/**/*.md", "docs/adr/001.md", true},
		{"docs/**/*.md", "README.md", false},
	}

	for _, tc := range cases {
		if got := MatchGlob(tc.pattern, tc.path); got != tc.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}

	// Multi-** non-matching regression test (must complete in < 5ms, no exponential backtracking).
	pat := strings.Repeat("**/a", 12) + "/**/z"
	path := strings.Repeat("a/", 30) + "y"
	start := time.Now()
	if MatchGlob(pat, path) {
		t.Fatalf("expected non-matching multi-** path to return false")
	}
	if elapsed := time.Since(start); elapsed >= 5*time.Millisecond {
		t.Fatalf("multi-** MatchGlob took %v, expected < 5ms", elapsed)
	}
}

func TestMatchAcornsAndWordBoundaries(t *testing.T) {
	t.Parallel()

	acorns, err := LoadAll(LoadOptions{})
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(acorns) < 10 {
		t.Fatalf("expected >= 10 built-in acorns, got %d", len(acorns))
	}

	// Verify all Tier 1 and Tier 3 built-in acorns have complete routing blocks.
	for _, a := range acorns {
		r := a.Manifest.Routing
		if r == nil || r.WhenToUse == "" || r.WhenNotToUse == "" || len(r.FileGlobs) == 0 || len(r.Signals) == 0 {
			t.Fatalf("acorn %q missing complete routing block: %+v", a.Manifest.Name, r)
		}
	}

	// Ensure "decision" does NOT falsely match devops signal "ci".
	resNoFalseCI := MatchAcorns(acorns, MatchInput{Text: "Record architecture decision for NFRs"})
	for _, r := range resNoFalseCI {
		if r.Name == "devops" {
			t.Fatalf("devops should not match 'decision' via 'ci' substring: %+v", r)
		}
	}
	if len(resNoFalseCI) == 0 || resNoFalseCI[0].Name != "architect" {
		t.Fatalf("expected architect first for ADR/NFR text, got %+v", resNoFalseCI)
	}

	// Verify UI files match visual-reviewer.
	start := time.Now()
	resUI := MatchAcorns(acorns, MatchInput{
		Files: []string{"internal/web/templates/index.html", "internal/web/static/app.css"},
	})
	elapsed := time.Since(start)
	if elapsed >= 5*time.Millisecond {
		t.Fatalf("MatchAcorns took %v, expected < 5ms", elapsed)
	}
	if len(resUI) == 0 || resUI[0].Name != "visual-reviewer" {
		t.Fatalf("expected visual-reviewer first for UI files, got %+v", resUI)
	}
	if resUI[0].Score != 20 {
		t.Fatalf("expected score 20 for 2 matched UI files, got %d", resUI[0].Score)
	}
}

func TestRenderDecisionTableDeterministicAndTierSorted(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	orgDir := filepath.Join(dir, "org-pack", "acorns", "custom-t2")
	if err := os.MkdirAll(orgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orgDir, "acorn.json"), []byte(`{
		"name": "custom-t2",
		"tier": 2,
		"routing": {
			"when_to_use": "Exploratory | QA",
			"when_not_to_use": "Unit tests"
		}
	}`), 0o644); err != nil {
		t.Fatal(err)
	}

	opts := LoadOptions{
		OrgPackDir:    filepath.Join(dir, "org-pack"),
		XDGConfigHome: filepath.Join(dir, "xdg"),
		HomeDir:       dir,
	}
	acorns, err := LoadAll(opts)
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	table1 := RenderDecisionTable(acorns)
	table2 := RenderDecisionTable(acorns)
	if table1 != table2 {
		t.Fatalf("RenderDecisionTable is non-deterministic")
	}
	if !strings.Contains(table1, "| custom-t2 | 2 | Exploratory \\| QA | Unit tests |") {
		t.Fatalf("expected escaped custom-t2 row in table:\n%s", table1)
	}

	idxT1 := strings.Index(table1, "| architect | 1 |")
	idxT2 := strings.Index(table1, "| custom-t2 | 2 |")
	idxT3 := strings.Index(table1, "| press | 3 |")
	if !(idxT1 >= 0 && idxT1 < idxT2 && idxT2 < idxT3) {
		t.Fatalf("expected tier ordering 1 < 2 < 3, got %d, %d, %d\n%s", idxT1, idxT2, idxT3, table1)
	}

	summaries, err := List(opts)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	sumTable := RenderSummaryDecisionTable(summaries)
	if sumTable != table1 {
		t.Fatalf("RenderSummaryDecisionTable mismatch vs RenderDecisionTable:\n%s\n---\n%s", sumTable, table1)
	}
}
