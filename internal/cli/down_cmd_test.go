package cli

import (
	"bytes"
	"errors"
	"github.com/gofastercloud/bordersquirrel/internal/session"
	"io"
	"os"
	"strings"
	"testing"
)

func TestRunDownCmd_FlagsAndValidation(t *testing.T) {
	t.Run("help exits 0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runDownCmdWithRunner([]string{"--help"}, &stdout, &stderr, nil)
		if code != 0 {
			t.Fatalf("code = %d, want 0", code)
		}
		if !strings.Contains(stderr.String(), "Usage: bsq down") {
			t.Fatalf("expected usage in stderr, got %q", stderr.String())
		}
	})

	t.Run("mutually exclusive project and session exits 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		called := false
		code := runDownCmdWithRunner([]string{"--project", "alpha", "--session", "BS-alpha"}, &stdout, &stderr, func(session.DownOptions) (session.DownResult, error) {
			called = true
			return session.DownResult{}, nil
		})
		if code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
		if called {
			t.Fatalf("runner must not be called when --project and --session are both set")
		}
		if !strings.Contains(stderr.String(), "mutually exclusive") {
			t.Fatalf("expected mutually exclusive message, got %q", stderr.String())
		}
	})

	t.Run("unexpected positional arg exits 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runDownCmdWithRunner([]string{"extra"}, &stdout, &stderr, nil)
		if code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
	})

	t.Run("passes flags and renders summary", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		var gotOpts session.DownOptions
		code := runDownCmdWithRunner([]string{"--project", "alpha", "--dry-run", "--force"}, &stdout, &stderr, func(opts session.DownOptions) (session.DownResult, error) {
			gotOpts = opts
			return session.DownResult{
				Mode:    "project",
				Project: "alpha",
				DryRun:  true,
				Force:   true,
				Targets: []session.DownTarget{{Session: "BS-PM-alpha", Kind: session.DownTargetKillSession}},
			}, nil
		})
		if code != 0 {
			t.Fatalf("code = %d, want 0 (stderr=%q)", code, stderr.String())
		}
		if gotOpts.Project != "alpha" || !gotOpts.DryRun || !gotOpts.Force {
			t.Fatalf("unexpected opts: %+v", gotOpts)
		}
		if !strings.Contains(stdout.String(), "[dry-run]") || !strings.Contains(stdout.String(), "BS-PM-alpha") {
			t.Fatalf("unexpected stdout:\n%s", stdout.String())
		}
	})

	t.Run("runner error exits 1", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runDownCmdWithRunner([]string{"--session", "BS-alpha"}, &stdout, &stderr, func(session.DownOptions) (session.DownResult, error) {
			return session.DownResult{}, errors.New("permission denied")
		})
		if code != 1 {
			t.Fatalf("code = %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "bsq down: permission denied") {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
	})

	t.Run("runtime flag passes validated runtime and rejects invalid", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		var gotOpts session.DownOptions
		code := runDownCmdWithRunner([]string{"--session", "BS-alpha", "--runtime", "tmux", "--dry-run"}, &stdout, &stderr, func(opts session.DownOptions) (session.DownResult, error) {
			gotOpts = opts
			return session.DownResult{Mode: "session", Session: "BS-alpha", DryRun: true}, nil
		})
		if code != 0 {
			t.Fatalf("code = %d, want 0 (stderr=%q)", code, stderr.String())
		}
		if gotOpts.Runtime != "tmux" {
			t.Fatalf("got Runtime = %q, want %q", gotOpts.Runtime, "tmux")
		}

		stderr.Reset()
		badCode := runDownCmdWithRunner([]string{"--session", "BS-alpha", "--runtime", "bogus"}, &stdout, &stderr, nil)
		if badCode != 2 {
			t.Fatalf("badCode = %d, want 2", badCode)
		}
		if !strings.Contains(stderr.String(), "invalid runtime") {
			t.Fatalf("expected invalid runtime error, got %q", stderr.String())
		}
	})
}

func TestUsageIncludesDown(t *testing.T) {
	origStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stderr = w
	usage()
	_ = w.Close()
	os.Stderr = origStderr

	out, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	text := string(out)
	if !strings.Contains(text, "\n  down ") {
		t.Fatalf("expected down in usage(), got:\n%s", text)
	}
}
