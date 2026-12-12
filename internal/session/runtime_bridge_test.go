package session

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/runtime"
)

func TestSessionLifecycle_HeadlessRuntimeBridge(t *testing.T) {
	workdir := t.TempDir()
	stateDir := t.TempDir()
	homeDir := t.TempDir()
	scratchRoot := t.TempDir()

	drv, err := runtime.NewDriver("headless")
	if err != nil {
		t.Fatalf("NewDriver(headless): %v", err)
	}

	envMap := map[string]string{
		"BSQ_RUNTIME": "headless",
		"HOME":        homeDir,
	}
	getenv := func(k string) string { return envMap[k] }
	noInstall := func(string, bsq.Backend) error { return nil }
	var stdout, stderr bytes.Buffer

	if err := RunUp(UpOptions{
		Session:        "BS-headless-test",
		Workdir:        workdir,
		Standalone:     true,
		Backend:        bsq.BackendAgy,
		Runtime:        bsq.RuntimeHeadless,
		RuntimeDriver:  drv,
		StateDir:       stateDir,
		HomeDir:        homeDir,
		ScratchRoot:    scratchRoot,
		Getenv:         getenv,
		Stdout:         &stdout,
		Stderr:         &stderr,
		InstallBackend: noInstall,
	}); err != nil {
		t.Fatalf("RunUp(headless): %v", err)
	}

	ctx := context.Background()
	sessions, err := drv.ListSessions(ctx)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0].Label != "BS-headless-test" {
		t.Fatalf("unexpected sessions: %+v", sessions)
	}

	panes, err := drv.ListPanes(ctx, "BS-headless-test", "")
	if err != nil {
		t.Fatalf("ListPanes: %v", err)
	}
	if len(panes) != 4 {
		t.Fatalf("expected 4 CoS panes, got %d (%+v)", len(panes), panes)
	}

	// Verify RunReset respawns a pane cleanly via RuntimeDriver.
	if err := RunReset(ResetOptions{
		Session:       "BS-headless-test",
		Block:         "tests",
		Workdir:       workdir,
		StateDir:      stateDir,
		HomeDir:       homeDir,
		ScratchRoot:   scratchRoot,
		SkipBriefing:  true,
		SkipReap:      true,
		Runtime:       bsq.RuntimeHeadless,
		RuntimeDriver: drv,
		Getenv:        getenv,
	}); err != nil {
		t.Fatalf("RunReset(headless): %v", err)
	}

	panesAfterReset, err := drv.ListPanes(ctx, "BS-headless-test", "")
	if err != nil {
		t.Fatalf("ListPanes after reset: %v", err)
	}
	if len(panesAfterReset) != 4 {
		t.Fatalf("expected 4 panes after reset, got %d", len(panesAfterReset))
	}

	// Verify RunDown tears down the session cleanly via RuntimeDriver.
	if err := os.MkdirAll(filepath.Join(stateDir), 0o755); err != nil {
		t.Fatal(err)
	}
	downRes, err := RunDown(DownOptions{
		Session:       "BS-headless-test",
		Workdir:       workdir,
		StateDir:      stateDir,
		PortStateDir:  stateDir,
		ScratchRoot:   scratchRoot,
		Runtime:       bsq.RuntimeHeadless,
		RuntimeDriver: drv,
		Getenv:        getenv,
		ReapLease: func(PortLeaseOptions, PortLease, []int) (ReapResult, error) {
			return ReapResult{}, nil
		},
	})
	if err != nil {
		t.Fatalf("RunDown(headless): %v", err)
	}
	if len(downRes.StoppedSessions) != 1 || downRes.StoppedSessions[0] != "BS-headless-test" {
		t.Fatalf("unexpected StoppedSessions: %+v", downRes.StoppedSessions)
	}

	remaining, err := drv.ListSessions(ctx)
	if err != nil {
		t.Fatalf("ListSessions after down: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("expected 0 remaining sessions, got %+v", remaining)
	}
}
