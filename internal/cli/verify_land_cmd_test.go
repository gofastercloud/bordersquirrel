package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/gofastercloud/bordersquirrel/internal/acorn"
	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/gate"
)

func TestVerifyAndLandCmd_FlagsAndFormats(t *testing.T) {
	var gotOpts gate.VerifyAndLandOptions
	var out, errBuf bytes.Buffer

	code := runVerifyAndLandCmdWithRunner(
		[]string{"106", "--max-bounces", "4", "--format", "json", "--merge-policy", "ci-green", "--workdir", "/tmp/repo", "--dry-run"},
		&out,
		&errBuf,
		func(_ context.Context, opts gate.VerifyAndLandOptions) (gate.VerifyAndLandReceipt, error) {
			gotOpts = opts
			return gate.VerifyAndLandReceipt{
				PR:            opts.PRNumber,
				HeadSHA:       "abc1234",
				Status:        "dry_run",
				Stage:         "complete",
				CriticVerdict: "PASS",
				CIStatus:      "PASSED",
			}, nil
		},
	)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	if gotOpts.PRNumber != 106 || gotOpts.MaxBounces != 4 || gotOpts.MergePolicy != bsq.MergePolicyCIGreen || gotOpts.Workdir != "/tmp/repo" || !gotOpts.DryRun {
		t.Fatalf("unexpected options: %+v", gotOpts)
	}
	var parsed gate.VerifyAndLandReceipt
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json output %q: %v", out.String(), err)
	}
	if parsed.PR != 106 || parsed.Status != "dry_run" {
		t.Fatalf("unexpected parsed receipt: %+v", parsed)
	}
}

func TestVerifyAndLandCmd_FailureAndUsage(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runVerifyAndLandCmdWithRunner(nil, &out, &errBuf, nil)
	if code != 2 {
		t.Fatalf("missing PR exit code = %d, want 2", code)
	}

	out.Reset()
	errBuf.Reset()
	code = runVerifyAndLandCmdWithRunner(
		[]string{"--format", "yaml", "99"},
		&out,
		&errBuf,
		func(_ context.Context, opts gate.VerifyAndLandOptions) (gate.VerifyAndLandReceipt, error) {
			return gate.VerifyAndLandReceipt{
				PR:     opts.PRNumber,
				Status: "failed",
				Stage:  "critic",
				Error:  "blocking finding",
			}, errors.New("blocking finding")
		},
	)
	if code != 1 {
		t.Fatalf("runner failure exit code = %d, want 1", code)
	}
	if !strings.Contains(out.String(), "pr: 99") || !strings.Contains(out.String(), "status: failed") {
		t.Fatalf("expected yaml failure receipt, got:\n%s", out.String())
	}
}

func TestVerifyAndLandCmd_VisualFlags(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantMode string
		wantCmd  string
		wantURL  string
		wantCode int
	}{
		{name: "default auto", args: []string{"42"}, wantMode: "auto", wantCode: 0},
		{name: "bool --visual", args: []string{"42", "--visual"}, wantMode: "on", wantCode: 0},
		{name: "explicit --visual=off", args: []string{"42", "--visual=off"}, wantMode: "off", wantCode: 0},
		{name: "explicit --visual=auto with cmd/url", args: []string{"42", "--visual=auto", "--visual-cmd", "npm run dev", "--visual-url", "http://127.0.0.1:4173"}, wantMode: "auto", wantCmd: "npm run dev", wantURL: "http://127.0.0.1:4173", wantCode: 0},
		{name: "invalid --visual=bogus", args: []string{"42", "--visual=bogus"}, wantCode: 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotOpts gate.VerifyAndLandOptions
			var out, errBuf bytes.Buffer
			code := runVerifyAndLandCmdWithRunner(tc.args, &out, &errBuf, func(_ context.Context, opts gate.VerifyAndLandOptions) (gate.VerifyAndLandReceipt, error) {
				gotOpts = opts
				return gate.VerifyAndLandReceipt{PR: opts.PRNumber, Status: "merged", Stage: "complete", Merged: true}, nil
			})
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d (stderr=%s)", code, tc.wantCode, errBuf.String())
			}
			if tc.wantCode != 0 {
				return
			}
			if gotOpts.VisualMode != tc.wantMode || gotOpts.VisualCommand != tc.wantCmd || gotOpts.VisualURL != tc.wantURL {
				t.Fatalf("got VisualMode=%q VisualCommand=%q VisualURL=%q, want %q / %q / %q",
					gotOpts.VisualMode, gotOpts.VisualCommand, gotOpts.VisualURL, tc.wantMode, tc.wantCmd, tc.wantURL)
			}
		})
	}
}

func TestVerifyAndLand_SpecialistAcornMatching(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	if !isVisualGateSpecialistMatched([]string{"internal/web/static/app.css"}, acorn.LoadOptions{}) {
		t.Fatalf("expected visual-reviewer to match internal/web/static/app.css")
	}
	if isVisualGateSpecialistMatched([]string{"internal/cli/verify_land_cmd.go"}, acorn.LoadOptions{}) {
		t.Fatalf("did not expect visual-reviewer to match Go CLI file")
	}

	matches, err := matchVerifyLandSpecialists([]string{".github/workflows/ci.yml", "docs/acorns-authoring.md"}, acorn.LoadOptions{})
	if err != nil {
		t.Fatalf("matchVerifyLandSpecialists: %v", err)
	}
	if len(matches) < 2 {
		t.Fatalf("expected at least 2 specialist matches, got %+v", matches)
	}

	// Verify live runVerifyAndLandCmdWithDeps promotes --visual=auto -> "on" when PR files match visual-reviewer.
	var gotOpts gate.VerifyAndLandOptions
	var out, errBuf bytes.Buffer
	code := runVerifyAndLandCmdWithDeps([]string{"77"}, &out, &errBuf, verifyAndLandDeps{
		prChangedFiles: func(_ context.Context, _ string, pr int) ([]string, error) {
			if pr != 77 {
				t.Fatalf("unexpected PR %d", pr)
			}
			return []string{"site/index.html"}, nil
		},
		runner: func(_ context.Context, opts gate.VerifyAndLandOptions) (gate.VerifyAndLandReceipt, error) {
			gotOpts = opts
			return gate.VerifyAndLandReceipt{PR: opts.PRNumber, Status: "merged", Stage: "complete", Merged: true}, nil
		},
	})
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
	}
	if gotOpts.VisualMode != "on" {
		t.Fatalf("expected VisualMode=on when visual-reviewer routing globs match, got %q", gotOpts.VisualMode)
	}

	// Non-UI PR files keep VisualMode="auto".
	out.Reset()
	errBuf.Reset()
	code = runVerifyAndLandCmdWithDeps([]string{"78"}, &out, &errBuf, verifyAndLandDeps{
		prChangedFiles: func(_ context.Context, _ string, _ int) ([]string, error) {
			return []string{"internal/cli/verify_land_cmd.go"}, nil
		},
		runner: func(_ context.Context, opts gate.VerifyAndLandOptions) (gate.VerifyAndLandReceipt, error) {
			gotOpts = opts
			return gate.VerifyAndLandReceipt{PR: opts.PRNumber, Status: "merged", Stage: "complete", Merged: true}, nil
		},
	})
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errBuf.String())
	}
	if gotOpts.VisualMode != "auto" {
		t.Fatalf("expected VisualMode=auto for non-UI files, got %q", gotOpts.VisualMode)
	}
}
