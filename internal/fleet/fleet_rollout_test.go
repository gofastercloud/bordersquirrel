package fleet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRunFleetRollout_DryRunZeroMutations(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	mutated := false
	deps := &FleetRolloutDeps{
		DiscoverFleet: func(opts FleetOptions) FleetReport {
			return FleetReport{
				Sessions: []FleetSession{
					{
						Host:          "local",
						Session:       "BS-PM-proj-alpha",
						Project:       "proj-alpha",
						Role:          "pm",
						Workspace:     "/tmp/ws-alpha",
						ActiveWorkers: 2,
					},
					{
						Host:          "remote-host",
						Session:       "BS-PM-proj-beta",
						Project:       "proj-beta",
						Role:          "pm",
						Workspace:     "/tmp/ws-beta",
						ActiveWorkers: 0,
					},
				},
			}
		},
		PostBoard:         func(string, string, string, string) error { mutated = true; return nil },
		PollActiveWorkers: func(string, string) (int, error) { mutated = true; return 0, nil },
		UpgradeLocal:      func(string) error { mutated = true; return nil },
		UpgradeRemote:     func(string, string) error { mutated = true; return nil },
		DownProject:       func(string, string) error { mutated = true; return nil },
		UpProject:         func(string, string, string, []string) error { mutated = true; return nil },
		RunDoctorLocal:    func() []bsq.CheckResult { mutated = true; return nil },
		RunDoctorRemote:   func(string) []bsq.CheckResult { mutated = true; return nil },
		LocalVersion:      func() (string, error) { mutated = true; return "v1.3.0", nil },
		RemoteVersion:     func(string) (string, error) { mutated = true; return "v1.3.0", nil },
	}

	res, err := RunFleetRollout(context.Background(), FleetRolloutOptions{
		Target:  "v1.3.0",
		Remotes: []string{"remote-host"},
		DryRun:  true,
		Out:     &out,
		Deps:    deps,
	})
	if err != nil {
		t.Fatalf("RunFleetRollout dry-run error = %v", err)
	}
	if mutated {
		t.Fatal("dry-run performed mutations; expected zero mutations")
	}
	if !res.DryRun || len(res.Projects) != 2 {
		t.Fatalf("unexpected dry-run result: %+v", res)
	}
	plan := out.String()
	for _, want := range []string{"target=v1.3.0", "proj-alpha", "active_workers=2", "proj-beta", "remote-host", "BS-PM-proj-alpha"} {
		if !strings.Contains(plan, want) {
			t.Errorf("dry-run plan missing %q:\n%s", want, plan)
		}
	}
}

func TestRunFleetRollout_WarnFirstAndStraightEdgeWait(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var events []string
	record := func(ev string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, ev)
	}

	pollSeq := []int{2, 1, 0}
	pollIdx := 0
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	deps := &FleetRolloutDeps{
		DiscoverFleet: func(FleetOptions) FleetReport {
			return FleetReport{
				Sessions: []FleetSession{
					{
						Host:          "local",
						Session:       "BS-PM-proj-alpha",
						Project:       "proj-alpha",
						Role:          "pm",
						Workspace:     "/tmp/ws-alpha",
						Repos:         []string{"org/proj-alpha"},
						ActiveWorkers: 2,
					},
				},
			}
		},
		PostBoard: func(host, project, targetSession, message string) error {
			if strings.HasPrefix(message, "[status]") {
				record("warn:" + project)
			} else if strings.HasPrefix(message, "[done]") {
				record("done:" + project)
			}
			return nil
		},
		PollActiveWorkers: func(host, project string) (int, error) {
			record("poll:" + project)
			v := pollSeq[pollIdx]
			if pollIdx < len(pollSeq)-1 {
				pollIdx++
			}
			return v, nil
		},
		UpgradeLocal: func(target string) error {
			record("upgrade_local:" + target)
			return nil
		},
		UpgradeRemote: func(host, target string) error {
			record("upgrade_remote:" + host + ":" + target)
			return nil
		},
		DownProject: func(host, project string) error {
			record("down:" + project)
			return nil
		},
		UpProject: func(host, project, workspace string, repos []string) error {
			record("up:" + project)
			return nil
		},
		RunDoctorLocal: func() []bsq.CheckResult {
			record("doctor_local")
			return []bsq.CheckResult{{Name: "rex", Status: bsq.CheckPass, Detail: "ok"}}
		},
		RunDoctorRemote: func(host string) []bsq.CheckResult {
			record("doctor_remote:" + host)
			return []bsq.CheckResult{{Name: "rex-reachability", Status: bsq.CheckPass, Detail: host}}
		},
		LocalVersion:  func() (string, error) { return "v1.3.0", nil },
		RemoteVersion: func(string) (string, error) { return "v1.3.0", nil },
		Now:           func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error {
			now = now.Add(d)
			return nil
		},
	}

	res, err := RunFleetRollout(context.Background(), FleetRolloutOptions{
		Target:       "v1.3.0",
		Remotes:      []string{"remote-host"},
		Timeout:      1 * time.Minute,
		PollInterval: 5 * time.Second,
		Yes:          true,
		Deps:         deps,
	})
	if err != nil {
		t.Fatalf("RunFleetRollout error = %v", err)
	}
	if res.HasFailures() {
		t.Fatalf("expected no failures, got %+v", res)
	}
	if len(res.Projects) != 1 || res.Projects[0].State != RolloutStateDone || !res.Projects[0].DonePosted || !res.Projects[0].Cycled {
		t.Fatalf("unexpected project result: %+v", res.Projects)
	}

	wantOrder := []string{
		"warn:proj-alpha",
		"poll:proj-alpha",
		"poll:proj-alpha",
		"poll:proj-alpha",
		"upgrade_local:v1.3.0",
		"upgrade_remote:remote-host:v1.3.0",
		"down:proj-alpha",
		"up:proj-alpha",
		"doctor_local",
		"doctor_remote:remote-host",
		"done:proj-alpha",
	}
	if len(events) != len(wantOrder) {
		t.Fatalf("events = %v, want %v", events, wantOrder)
	}
	for i := range wantOrder {
		if events[i] != wantOrder[i] {
			t.Errorf("events[%d] = %q, want %q (all=%v)", i, events[i], wantOrder[i], events)
		}
	}
}

func TestRunFleetRollout_StraightEdgeTimeoutSafetyFloor(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	downCalled := false
	upCalled := false
	donePosted := false

	deps := &FleetRolloutDeps{
		DiscoverFleet: func(FleetOptions) FleetReport {
			return FleetReport{
				Sessions: []FleetSession{
					{
						Host:          "local",
						Session:       "BS-PM-proj-alpha",
						Project:       "proj-alpha",
						Role:          "pm",
						ActiveWorkers: 3,
					},
				},
			}
		},
		PostBoard: func(_, _, _, msg string) error {
			if strings.HasPrefix(msg, "[done]") {
				donePosted = true
			}
			return nil
		},
		PollActiveWorkers: func(string, string) (int, error) {
			return 3, nil
		},
		UpgradeLocal:   func(string) error { return nil },
		DownProject:    func(string, string) error { downCalled = true; return nil },
		UpProject:      func(string, string, string, []string) error { upCalled = true; return nil },
		RunDoctorLocal: func() []bsq.CheckResult { return []bsq.CheckResult{{Name: "rex", Status: bsq.CheckPass}} },
		LocalVersion:   func() (string, error) { return "v1.3.0", nil },
		Now:            func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error {
			now = now.Add(d)
			return nil
		},
	}

	res, err := RunFleetRollout(context.Background(), FleetRolloutOptions{
		Target:       "v1.3.0",
		Timeout:      10 * time.Second,
		PollInterval: 5 * time.Second,
		Yes:          true,
		Deps:         deps,
	})
	if err == nil {
		t.Fatal("expected non-nil error on straight-edge timeout")
	}
	if downCalled || upCalled {
		t.Fatalf("SAFETY FLOOR VIOLATED: downCalled=%v upCalled=%v on busy project", downCalled, upCalled)
	}
	if donePosted {
		t.Fatal("must not post [done] for timed-out project")
	}
	if len(res.Projects) != 1 || res.Projects[0].State != RolloutStateSkippedTimeout {
		t.Fatalf("project state = %+v, want %q", res.Projects, RolloutStateSkippedTimeout)
	}
	if !res.HasFailures() || len(res.Warnings) == 0 {
		t.Fatalf("expected failure flag and timeout warning, got %+v", res)
	}
}

func TestRunFleetRollout_DoctorAndParityFailureSkipsDoneAndReportsRollback(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name          string
		upgradeErr    error
		remoteDoctor  []bsq.CheckResult
		remoteVersion string
		wantErrSubstr string
	}{
		{
			name:          "upgrade_local_failure",
			upgradeErr:    errors.New("checksum mismatch"),
			remoteDoctor:  []bsq.CheckResult{{Name: "rex", Status: bsq.CheckPass}},
			remoteVersion: "v1.3.0",
			wantErrSubstr: "checksum mismatch",
		},
		{
			name:          "remote_doctor_failure",
			remoteDoctor:  []bsq.CheckResult{{Name: "rex-reachability", Status: bsq.CheckFail, Detail: "ssh refused"}},
			remoteVersion: "v1.3.0",
			wantErrSubstr: "doctor failed on remote-host",
		},
		{
			name:          "version_parity_mismatch",
			remoteDoctor:  []bsq.CheckResult{{Name: "rex-reachability", Status: bsq.CheckPass}},
			remoteVersion: "v1.2.0",
			wantErrSubstr: "version parity mismatch",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			donePosted := false
			deps := &FleetRolloutDeps{
				DiscoverFleet: func(FleetOptions) FleetReport {
					return FleetReport{
						Sessions: []FleetSession{
							{Host: "local", Session: "BS-PM-proj-alpha", Project: "proj-alpha", Role: "pm", ActiveWorkers: 0},
						},
					}
				},
				PostBoard: func(_, _, _, msg string) error {
					if strings.HasPrefix(msg, "[done]") {
						donePosted = true
					}
					return nil
				},
				PollActiveWorkers: func(string, string) (int, error) { return 0, nil },
				UpgradeLocal:      func(string) error { return tc.upgradeErr },
				UpgradeRemote:     func(string, string) error { return nil },
				DownProject:       func(string, string) error { return nil },
				UpProject:         func(string, string, string, []string) error { return nil },
				RunDoctorLocal:    func() []bsq.CheckResult { return []bsq.CheckResult{{Name: "rex", Status: bsq.CheckPass}} },
				RunDoctorRemote:   func(string) []bsq.CheckResult { return tc.remoteDoctor },
				LocalVersion:      func() (string, error) { return "v1.3.0", nil },
				RemoteVersion:     func(string) (string, error) { return tc.remoteVersion, nil },
			}

			res, err := RunFleetRollout(context.Background(), FleetRolloutOptions{
				Target:  "v1.3.0",
				Remotes: []string{"remote-host"},
				Yes:     true,
				Deps:    deps,
			})
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErrSubstr)
			}
			if donePosted {
				t.Fatal("must NOT post [done] when upgrade/doctor/parity fails")
			}
			if len(res.RollbackSteps) == 0 {
				t.Fatal("expected actionable rollback steps on failure")
			}
		})
	}
}

func TestRunFleetRollout_ProjectsCSVFilter(t *testing.T) {
	t.Parallel()
	var warned []string
	var cycled []string
	deps := &FleetRolloutDeps{
		DiscoverFleet: func(FleetOptions) FleetReport {
			return FleetReport{
				Sessions: []FleetSession{
					{Host: "local", Session: "BS-PM-proj-alpha", Project: "proj-alpha", Role: "pm"},
					{Host: "local", Session: "BS-PM-proj-beta", Project: "proj-beta", Role: "pm"},
				},
			}
		},
		PostBoard: func(_, project, _, msg string) error {
			if strings.HasPrefix(msg, "[status]") {
				warned = append(warned, project)
			}
			return nil
		},
		PollActiveWorkers: func(string, string) (int, error) { return 0, nil },
		UpgradeLocal:      func(string) error { return nil },
		DownProject:       func(_, project string) error { cycled = append(cycled, project); return nil },
		UpProject:         func(string, string, string, []string) error { return nil },
		RunDoctorLocal:    func() []bsq.CheckResult { return []bsq.CheckResult{{Name: "rex", Status: bsq.CheckPass}} },
		LocalVersion:      func() (string, error) { return "v1.3.0", nil },
	}

	res, err := RunFleetRollout(context.Background(), FleetRolloutOptions{
		Target:   "local",
		Projects: ParseCSVList("proj-alpha"),
		Yes:      true,
		Deps:     deps,
	})
	if err != nil {
		t.Fatalf("RunFleetRollout error = %v", err)
	}
	if len(res.Projects) != 1 || res.Projects[0].Project != "proj-alpha" {
		t.Fatalf("expected only proj-alpha, got %+v", res.Projects)
	}
	if len(warned) != 1 || warned[0] != "proj-alpha" || len(cycled) != 1 || cycled[0] != "proj-alpha" {
		t.Fatalf("unexpected warned=%v cycled=%v", warned, cycled)
	}
}

func TestParseCSVList(t *testing.T) {
	t.Parallel()
	got := ParseCSVList(" proj-alpha, , proj-beta , proj-alpha ")
	if len(got) != 2 || got[0] != "proj-alpha" || got[1] != "proj-beta" {
		t.Fatalf("ParseCSVList = %v, want [proj-alpha proj-beta]", got)
	}
	if got := ParseCSVList("   "); got != nil {
		t.Fatalf("ParseCSVList(blank) = %v, want nil", got)
	}
}

func TestFleetRolloutRemoteResolvesLiveSessionInsteadOfFallback(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		lsJSON      string
		wantSession string
	}{
		{
			name:        "prefers BS-* managed session",
			lsJSON:      `{"sessions":[{"session_id":"s1","label":"devops"},{"session_id":"s2","label":"BS-App"}]}`,
			wantSession: "BS-App",
		},
		{
			name:        "falls back to first live non-BS session",
			lsJSON:      `{"sessions":[{"session_id":"s1","label":"devops"}]}`,
			wantSession: "devops",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var runSessions []string
			var runCommands []string
			runner := &mockRexRunner{}
			runner.handler = func(_ context.Context, args []string) ([]byte, error) {
				if slices.Contains(args, "_fd_rpc") {
					t.Fatalf("must never fall back to _fd_rpc, got args: %v", args)
				}
				switch {
				case slices.Contains(args, "ls"):
					return []byte(tc.lsJSON), nil
				case slices.Contains(args, "run"):
					script := args[len(args)-1]
					if strings.HasPrefix(script, "rm -f /tmp/bsq-rpc-") {
						return nil, nil
					}
					for i := 0; i+1 < len(args); i++ {
						if args[i] == "-s" {
							runSessions = append(runSessions, args[i+1])
							break
						}
					}
					runCommands = append(runCommands, script)
					return []byte("blk_rollout_1\n"), nil
				case slices.Contains(args, "cp"):
					dst := args[len(args)-1]
					if err := os.WriteFile(dst, []byte("v1.4.0\n"), 0o600); err != nil {
						return nil, err
					}
					return nil, nil
				default:
					return nil, fmt.Errorf("unexpected rex args: %v", args)
				}
			}

			client := NewRexRemoteClient(RexRemoteOptions{
				Runner: runner,
				IDGen:  func() string { return "roll1" },
				Sleep:  func(context.Context, time.Duration) error { return nil },
			})

			ctx := context.Background()
			if err := upgradeRemoteWithClient(ctx, client, "remote-host", "v1.4.0"); err != nil {
				t.Fatalf("upgradeRemoteWithClient: %v", err)
			}
			if err := downProjectWithClient(ctx, client, "remote-host", "proj-alpha"); err != nil {
				t.Fatalf("downProjectWithClient: %v", err)
			}
			if err := upProjectWithClient(ctx, client, "remote-host", "proj-alpha", "/srv/alpha", nil); err != nil {
				t.Fatalf("upProjectWithClient: %v", err)
			}
			ver, err := remoteVersionWithClient(ctx, client, "remote-host")
			if err != nil {
				t.Fatalf("remoteVersionWithClient: %v", err)
			}
			if ver != "v1.4.0" {
				t.Fatalf("remoteVersionWithClient = %q, want %q", ver, "v1.4.0")
			}

			if len(runSessions) != 4 {
				t.Fatalf("expected 4 remote run calls, got %d (%v)", len(runSessions), runSessions)
			}
			for i, sess := range runSessions {
				if sess != tc.wantSession {
					t.Errorf("run %d targeted session %q, want %q", i, sess, tc.wantSession)
				}
			}
			wantSubs := []string{"bsq upgrade", "bsq down --project", "bsq up --project", "bsq version"}
			for i, sub := range wantSubs {
				if !strings.Contains(runCommands[i], sub) {
					t.Errorf("run %d script missing %q: %s", i, sub, runCommands[i])
				}
			}
		})
	}
}

func TestFleetRolloutRemoteErrorsWithoutLiveSession(t *testing.T) {
	t.Parallel()

	runner := &mockRexRunner{}
	runner.handler = func(_ context.Context, args []string) ([]byte, error) {
		if slices.Contains(args, "ls") {
			return []byte(`{"sessions":[]}`), nil
		}
		t.Fatalf("expected no rex command beyond ls when no live session exists, got %v", args)
		return nil, nil
	}

	client := NewRexRemoteClient(RexRemoteOptions{Runner: runner})
	ctx := context.Background()

	for _, tc := range []struct {
		name string
		fn   func() error
	}{
		{name: "upgrade", fn: func() error { return upgradeRemoteWithClient(ctx, client, "remote-host", "v1.4.0") }},
		{name: "down", fn: func() error { return downProjectWithClient(ctx, client, "remote-host", "proj-alpha") }},
		{name: "up", fn: func() error { return upProjectWithClient(ctx, client, "remote-host", "proj-alpha", "/srv/alpha", nil) }},
		{name: "version", fn: func() error { _, err := remoteVersionWithClient(ctx, client, "remote-host"); return err }},
	} {
		err := tc.fn()
		if err == nil || !strings.Contains(err.Error(), "no live Rex session found on remote-host") {
			t.Fatalf("%s: expected clear no-live-session error, got %v", tc.name, err)
		}
	}
}

func TestRunFleetRollout_PMModeRelaunchAndAutoResumeActiveVsIdle(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	upModes := make(map[string]bool)
	probed := make(map[string]int)
	injected := make(map[string]string)

	deps := &FleetRolloutDeps{
		DiscoverFleet: func(FleetOptions) FleetReport {
			return FleetReport{
				Sessions: []FleetSession{
					{
						Host:      "local",
						Session:   "BS-PM-proj-pm",
						Project:   "proj-pm",
						Role:      "pm",
						Workspace: "/tmp/ws-pm",
						Repos:     []string{"org/pm-repo"},
					},
					{
						Host:      "local",
						Session:   "BS-Env-Repo",
						Project:   "proj-env",
						Role:      "orchestrator",
						Workspace: "/tmp/ws-env",
					},
					{
						Host:      "local",
						Session:   "BS-Solo",
						Project:   "proj-solo",
						Role:      "orchestrator",
						Workspace: "/tmp/ws-solo",
					},
				},
			}
		},
		HasProjectEnv: func(host, project string) bool {
			return project == "proj-env"
		},
		ListDispatchedIssues: func(host, project, workspace string, repos []string) ([]string, string, error) {
			if project == "proj-pm" {
				return []string{"org/pm-repo#299: Auto-resume"}, "v1.4.0", nil
			}
			return nil, "", nil
		},
		ReadUnreadBoard: func(host, project, targetSession string) ([]bsq.FleetBoardMessage, error) {
			if project == "proj-pm" {
				return []bsq.FleetBoardMessage{
					{Seq: 12, From: "BS-Core", To: "BS-PM-proj-pm", Text: "[done] PR #44 merged"},
				}, nil
			}
			return nil, nil
		},
		PostBoard:         func(string, string, string, string) error { return nil },
		PollActiveWorkers: func(string, string) (int, error) { return 0, nil },
		UpgradeLocal:      func(string) error { return nil },
		DownProject:       func(string, string) error { return nil },
		UpProjectWithMode: func(host, project, workspace string, repos []string, pmMode bool) error {
			upModes[project] = pmMode
			return nil
		},
		ProbePromptReady: func(host, project, targetSession string) (bool, string, error) {
			probed[project]++
			if probed[project] < 2 {
				return false, "no_idle_prompt", nil
			}
			return true, "empty_prompt", nil
		},
		InjectResume: func(host, project, targetSession, capsule string) error {
			injected[project] = capsule
			return nil
		},
		RunDoctorLocal: func() []bsq.CheckResult {
			return []bsq.CheckResult{{Name: "rex", Status: bsq.CheckPass, Detail: "ok"}}
		},
		LocalVersion: func() (string, error) { return "v1.4.0", nil },
		Now:          func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error {
			now = now.Add(d)
			return nil
		},
	}

	res, err := RunFleetRollout(context.Background(), FleetRolloutOptions{
		Target:                  "v1.4.0",
		PromptReadyTimeout:      10 * time.Second,
		PromptReadyPollInterval: 2 * time.Second,
		Deps:                    deps,
	})
	if err != nil {
		t.Fatalf("RunFleetRollout error = %v", err)
	}

	if !upModes["proj-pm"] || !upModes["proj-env"] {
		t.Fatalf("expected pmMode=true for proj-pm and proj-env, got %+v", upModes)
	}
	if upModes["proj-solo"] {
		t.Fatalf("expected pmMode=false for proj-solo, got %+v", upModes)
	}
	if probed["proj-env"] != 0 || probed["proj-solo"] != 0 {
		t.Fatalf("expected zero prompt probes for idle projects, got %+v", probed)
	}
	if _, ok := injected["proj-pm"]; !ok {
		t.Fatal("expected resume capsule injection for proj-pm")
	}
	if !strings.Contains(injected["proj-pm"], "org/pm-repo#299: Auto-resume") || !strings.Contains(injected["proj-pm"], "[done] PR #44 merged") {
		t.Fatalf("unexpected injected capsule:\n%s", injected["proj-pm"])
	}
	if _, ok := injected["proj-env"]; ok {
		t.Fatal("did not expect injection for idle proj-env")
	}

	for _, p := range res.Projects {
		switch p.Project {
		case "proj-pm":
			if !p.PMMode || p.PreviousMode != "pm" || !p.Resumed {
				t.Fatalf("unexpected proj-pm result: %+v", p)
			}
		case "proj-env":
			if !p.PMMode || p.PreviousMode != "pm" || p.Resumed || p.ResumeSkippedReason != "no_active_work" {
				t.Fatalf("unexpected proj-env result: %+v", p)
			}
		case "proj-solo":
			if p.PMMode || p.PreviousMode != "standalone" || p.Resumed || p.ResumeSkippedReason != "no_active_work" {
				t.Fatalf("unexpected proj-solo result: %+v", p)
			}
		}
	}
}

func TestRunFleetRollout_AutoResumePromptTimeoutIsNonFatalWarning(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	deps := &FleetRolloutDeps{
		DiscoverFleet: func(FleetOptions) FleetReport {
			return FleetReport{
				Sessions: []FleetSession{
					{Host: "local", Session: "BS-PM-alpha", Project: "alpha", Role: "pm", Workspace: "/tmp/alpha"},
				},
			}
		},
		ListDispatchedIssues: func(string, string, string, []string) ([]string, string, error) {
			return []string{"#1: Active"}, "", nil
		},
		ReadUnreadBoard:   func(string, string, string) ([]bsq.FleetBoardMessage, error) { return nil, nil },
		PostBoard:         func(string, string, string, string) error { return nil },
		PollActiveWorkers: func(string, string) (int, error) { return 0, nil },
		UpgradeLocal:      func(string) error { return nil },
		DownProject:       func(string, string) error { return nil },
		UpProjectWithMode: func(string, string, string, []string, bool) error { return nil },
		ProbePromptReady:  func(string, string, string) (bool, string, error) { return false, "session_not_found", nil },
		InjectResume:      func(string, string, string, string) error { t.Fatal("must not inject on timeout"); return nil },
		RunDoctorLocal:    func() []bsq.CheckResult { return []bsq.CheckResult{{Name: "rex", Status: bsq.CheckPass}} },
		LocalVersion:      func() (string, error) { return "v1.4.0", nil },
		Now:               func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error {
			now = now.Add(d)
			return nil
		},
	}

	res, err := RunFleetRollout(context.Background(), FleetRolloutOptions{
		Target:                  "v1.4.0",
		PromptReadyTimeout:      4 * time.Second,
		PromptReadyPollInterval: 2 * time.Second,
		Deps:                    deps,
	})
	if err != nil {
		t.Fatalf("expected non-fatal warning on prompt timeout, got error: %v", err)
	}
	if len(res.Projects) != 1 || res.Projects[0].Resumed {
		t.Fatalf("expected Resumed=false, got %+v", res.Projects)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "auto-resume skipped") {
		t.Fatalf("expected auto-resume warning, got %v", res.Warnings)
	}
}

func TestResolveFleetRolloutDeps_NoMutualRecursion(t *testing.T) {
	t.Parallel()

	t.Run("zero deps returns unconfigured error without stack overflow", func(t *testing.T) {
		deps := resolveFleetRolloutDeps(FleetRolloutOptions{})
		if deps.UpProjectWithMode == nil || deps.UpProject == nil {
			t.Fatal("expected resolved UpProjectWithMode and UpProject")
		}
		if err := deps.UpProjectWithMode("local", "alpha", "/tmp/alpha", []string{"org/alpha"}, true); err == nil || !strings.Contains(err.Error(), "local up handler is not configured") {
			t.Fatalf("unexpected UpProjectWithMode error: %v", err)
		}
		if err := deps.UpProject("local", "alpha", "/tmp/alpha", []string{"org/alpha"}); err == nil || !strings.Contains(err.Error(), "local up handler is not configured") {
			t.Fatalf("unexpected UpProject error: %v", err)
		}
	})

	t.Run("local up handlers without UpProject or UpProjectWithMode", func(t *testing.T) {
		var modeCalls []string
		var legacyCalls int
		deps := resolveFleetRolloutDeps(FleetRolloutOptions{
			Deps: &FleetRolloutDeps{
				LocalUpProjectWithMode: func(project, workspace string, repos []string, pmMode bool) error {
					modeCalls = append(modeCalls, fmt.Sprintf("%s:%v:%s", project, pmMode, workspace))
					return nil
				},
				LocalUpProject: func(project, workspace string, repos []string) error {
					legacyCalls++
					return nil
				},
			},
		})
		if err := deps.UpProjectWithMode("local", "alpha", "/tmp/alpha", []string{"org/alpha"}, true); err != nil {
			t.Fatalf("UpProjectWithMode(pm) error = %v", err)
		}
		if err := deps.UpProjectWithMode("", "beta", "/tmp/beta", nil, false); err != nil {
			t.Fatalf("UpProjectWithMode(standalone) error = %v", err)
		}
		if err := deps.UpProject("local", "alpha", "/tmp/alpha", []string{"org/alpha"}); err != nil {
			t.Fatalf("UpProject error = %v", err)
		}
		if legacyCalls != 0 {
			t.Fatalf("expected LocalUpProject not to be called when LocalUpProjectWithMode is set, got %d", legacyCalls)
		}
		want := []string{"alpha:true:/tmp/alpha", "beta:false:/tmp/beta", "alpha:true:/tmp/alpha"}
		if strings.Join(modeCalls, ",") != strings.Join(want, ",") {
			t.Fatalf("calls = %v, want %v", modeCalls, want)
		}
	})

	t.Run("legacy LocalUpProject fallback", func(t *testing.T) {
		var called string
		deps := resolveFleetRolloutDeps(FleetRolloutOptions{
			Deps: &FleetRolloutDeps{
				LocalUpProject: func(project, workspace string, repos []string) error {
					called = project + ":" + workspace
					return nil
				},
			},
		})
		if err := deps.UpProjectWithMode("local", "alpha", "/tmp/alpha", nil, false); err != nil {
			t.Fatalf("UpProjectWithMode error = %v", err)
		}
		if called != "alpha:/tmp/alpha" {
			t.Fatalf("called = %q, want %q", called, "alpha:/tmp/alpha")
		}
	})

	t.Run("caller UpProject only delegates cleanly", func(t *testing.T) {
		var called string
		deps := resolveFleetRolloutDeps(FleetRolloutOptions{
			Deps: &FleetRolloutDeps{
				UpProject: func(host, project, workspace string, repos []string) error {
					called = host + "/" + project
					return nil
				},
			},
		})
		if err := deps.UpProjectWithMode("local", "alpha", "/tmp/alpha", nil, false); err != nil {
			t.Fatalf("UpProjectWithMode error = %v", err)
		}
		if called != "local/alpha" {
			t.Fatalf("called = %q, want %q", called, "local/alpha")
		}
	})

	t.Run("caller UpProjectWithMode only delegates cleanly", func(t *testing.T) {
		var gotPM bool
		deps := resolveFleetRolloutDeps(FleetRolloutOptions{
			Deps: &FleetRolloutDeps{
				UpProjectWithMode: func(host, project, workspace string, repos []string, pmMode bool) error {
					gotPM = pmMode
					return nil
				},
			},
		})
		if err := deps.UpProject("local", "alpha", "/tmp/alpha", nil); err != nil {
			t.Fatalf("UpProject error = %v", err)
		}
		if !gotPM {
			t.Fatal("expected UpProject to default pmMode=true")
		}
	})
}

func TestRunFleetRollout_DefaultUpProjectWithModeViaLocalHandlers(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	upModes := make(map[string]bool)
	deps := &FleetRolloutDeps{
		DiscoverFleet: func(FleetOptions) FleetReport {
			return FleetReport{
				Sessions: []FleetSession{
					{Host: "local", Session: "BS-PM-alpha", Project: "alpha", Role: "pm", Workspace: "/tmp/alpha"},
					{Host: "local", Session: "BS-Beta", Project: "beta", Role: "orchestrator", Workspace: "/tmp/beta"},
				},
			}
		},
		HasProjectEnv:     func(string, string) bool { return false },
		PostBoard:         func(string, string, string, string) error { return nil },
		PollActiveWorkers: func(string, string) (int, error) { return 0, nil },
		UpgradeLocal:      func(string) error { return nil },
		LocalDownProject:  func(string) error { return nil },
		LocalUpProjectWithMode: func(project, workspace string, repos []string, pmMode bool) error {
			upModes[project] = pmMode
			return nil
		},
		ListDispatchedIssues: func(string, string, string, []string) ([]string, string, error) { return nil, "", nil },
		ReadUnreadBoard:      func(string, string, string) ([]bsq.FleetBoardMessage, error) { return nil, nil },
		RunDoctorLocal:       func() []bsq.CheckResult { return []bsq.CheckResult{{Name: "rex", Status: bsq.CheckPass}} },
		LocalVersion:         func() (string, error) { return "v1.4.0", nil },
		Now:                  func() time.Time { return now },
		Sleep:                func(context.Context, time.Duration) error { return nil },
	}

	res, err := RunFleetRollout(context.Background(), FleetRolloutOptions{
		Target: "v1.4.0",
		Deps:   deps,
	})
	if err != nil {
		t.Fatalf("RunFleetRollout error = %v", err)
	}
	if !upModes["alpha"] || upModes["beta"] {
		t.Fatalf("unexpected upModes: %+v", upModes)
	}
	if len(res.Projects) != 2 || res.Projects[0].State != RolloutStateDone || res.Projects[1].State != RolloutStateDone {
		t.Fatalf("unexpected project states: %+v", res.Projects)
	}
}
