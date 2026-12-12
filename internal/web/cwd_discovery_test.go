package web

import (
	"encoding/json"
	"github.com/gofastercloud/bordersquirrel/internal/fleet"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gofastercloud/bordersquirrel/internal/report"
)

func TestWebEndpointsDiscoverReposFromFleetWhenCwdNotGit(t *testing.T) {
	origWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	emptyDir := t.TempDir()
	if err := os.Chdir(emptyDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWd)
	})

	repoWorkspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoWorkspace, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoWorkspace, "docs", "README.md"), []byte("# Doc\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	fleetStub := stubFleetProvider{
		report: fleet.FleetReport{
			Project: "bordersquirrel",
			Sessions: []fleet.FleetSession{
				{
					Session:   "BS-bordersquirrel",
					Host:      "local",
					Project:   "bordersquirrel",
					Workspace: repoWorkspace,
					Repos:     []string{"gofastercloud/bordersquirrel"},
					State:     "working",
				},
			},
		},
	}
	statsStub := &stubStatsProvider{report: sampleStatsReport()}
	summaryStub := &stubSummaryProvider{report: sampleSummaryReport()}

	srv := NewServer(Config{}, ServerDependencies{
		Fleet:        fleetStub,
		AgentScanner: stubAgentScanner{},
		Stats:        statsStub,
		Summary:      summaryStub,
	})

	// 1. /api/v1/fleet
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/fleet", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/fleet status=%d body=%s", rec.Code, rec.Body.String())
	}
	var fleetResp fleet.FleetReport
	if err := json.Unmarshal(rec.Body.Bytes(), &fleetResp); err != nil {
		t.Fatal(err)
	}
	if len(fleetResp.Sessions) != 1 || fleetResp.Sessions[0].Session != "BS-bordersquirrel" {
		t.Fatalf("unexpected fleet response: %+v", fleetResp)
	}

	// 2. /api/v1/stats and /api/stats
	for _, path := range []string{"/api/v1/stats"} {
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
	}
	if statsStub.lastOpts.Project != "bordersquirrel" || statsStub.lastOpts.Scope != report.StatsScopeProject {
		t.Fatalf("expected stats auto-detected project=bordersquirrel scope=project, got %+v", statsStub.lastOpts)
	}

	// 3. /api/v1/summary
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/summary", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/summary status=%d body=%s", rec.Code, rec.Body.String())
	}
	if summaryStub.lastOpts.Project != "bordersquirrel" {
		t.Fatalf("expected summary auto-detected project=bordersquirrel, got %+v", summaryStub.lastOpts)
	}

	// 4. /api/governance and /api/v1/governance
	for _, path := range []string{"/api/v1/governance"} {
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		var govResp GovernanceInventory
		if err := json.Unmarshal(rec.Body.Bytes(), &govResp); err != nil {
			t.Fatal(err)
		}
		if len(govResp.Repos) != 1 || govResp.Repos[0] != "gofastercloud/bordersquirrel" {
			t.Fatalf("GET %s expected repo gofastercloud/bordersquirrel, got %+v", path, govResp.Repos)
		}
	}
}
