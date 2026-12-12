package web

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gofastercloud/bordersquirrel/internal/fleet"
	"github.com/gofastercloud/bordersquirrel/internal/gh"
)

// Ordered Kanban column IDs and display titles.
const (
	KanbanColCurrentVersion = "current_version"
	KanbanColQueued         = "queued"
	KanbanColInFlight       = "in_flight"
	KanbanColInQA           = "in_qa"
	KanbanColMerged         = "merged"
	KanbanColReleased       = "released"
)

type kanbanColumnSpec struct {
	ID    string
	Title string
}

var kanbanColumnOrder = []kanbanColumnSpec{
	{ID: KanbanColCurrentVersion, Title: "Current Version"},
	{ID: KanbanColQueued, Title: "Queued"},
	{ID: KanbanColInFlight, Title: "In-Flight"},
	{ID: KanbanColInQA, Title: "In QA"},
	{ID: KanbanColMerged, Title: "Merged"},
	{ID: KanbanColReleased, Title: "Released"},
}

// KanbanSession summarises an active BorderSquirrel session and its version parity.
type KanbanSession struct {
	Session          string   `json:"session"`
	Host             string   `json:"host,omitempty"`
	Project          string   `json:"project,omitempty"`
	Repo             string   `json:"repo,omitempty"`
	Repos            []string `json:"repos,omitempty"`
	Role             string   `json:"role,omitempty"`
	State            string   `json:"state,omitempty"`
	InstalledVersion string   `json:"installed_version,omitempty"`
	LatestVersion    string   `json:"latest_version,omitempty"`
	Parity           string   `json:"parity"`
	ActiveWorkers    int      `json:"active_workers"`
	WaitingWorkers   int      `json:"waiting_workers"`
	OpenPRs          int      `json:"open_prs"`
	TestsStatus      string   `json:"tests_status,omitempty"`
}

// KanbanCheck represents a CI check status entry on a PR card.
type KanbanCheck struct {
	Name       string `json:"name"`
	Status     string `json:"status,omitempty"`
	Conclusion string `json:"conclusion,omitempty"`
}

// KanbanCardDetails holds secondary metadata revealed via progressive disclosure.
type KanbanCardDetails struct {
	Summary      string        `json:"summary,omitempty"`
	Checks       []KanbanCheck `json:"checks,omitempty"`
	Commits      []string      `json:"commits,omitempty"`
	Additions    int           `json:"additions,omitempty"`
	Deletions    int           `json:"deletions,omitempty"`
	ChangedFiles int           `json:"changed_files,omitempty"`
	Labels       []string      `json:"labels,omitempty"`
	Branch       string        `json:"branch,omitempty"`
	UpdatedAt    *time.Time    `json:"updated_at,omitempty"`
	URL          string        `json:"url,omitempty"`
}

// KanbanCard represents one item in a Kanban lifecycle column.
type KanbanCard struct {
	ID      string             `json:"id"`
	Title   string             `json:"title"`
	Session string             `json:"session,omitempty"`
	Repo    string             `json:"repo,omitempty"`
	Role    string             `json:"role,omitempty"`
	Status  string             `json:"status"`
	Ref     string             `json:"ref,omitempty"`
	Column  string             `json:"column"`
	Details *KanbanCardDetails `json:"details,omitempty"`
}

// KanbanColumn represents one of the 6 ordered lifecycle columns.
type KanbanColumn struct {
	ID    string       `json:"id"`
	Title string       `json:"title"`
	Count int          `json:"count"`
	Cards []KanbanCard `json:"cards"`
}

// KanbanResponse is the JSON payload returned by GET /api/v1/kanban.
type KanbanResponse struct {
	GeneratedAt   time.Time       `json:"generated_at"`
	Project       string          `json:"project,omitempty"`
	SessionFilter string          `json:"session_filter,omitempty"`
	Sessions      []KanbanSession `json:"sessions"`
	Columns       []KanbanColumn  `json:"columns"`
	Warnings      []string        `json:"warnings,omitempty"`
	Loading       bool            `json:"loading,omitempty"`
}

// KanbanRelease represents a GitHub release tag used for version parity and the Released column.
type KanbanRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	HTMLURL     string    `json:"html_url"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	CreatedAt   time.Time `json:"created_at"`
	PublishedAt time.Time `json:"published_at"`
}

// KanbanProvider builds the 6-column Kanban board snapshot.
type KanbanProvider interface {
	BuildBoard(ctx context.Context, project, sessionFilter string) KanbanResponse
}

// GitHubKanbanSource fetches cached GitHub issues, PRs, and releases for a repository.
type GitHubKanbanSource interface {
	ListOpenIssues(ctx context.Context, owner, repo string) ([]gh.IssueItem, error)
	ListOpenPRs(ctx context.Context, owner, repo string) ([]gh.PRItem, error)
	ListRecentMergedPRs(ctx context.Context, owner, repo string, since *time.Time) ([]gh.PRItem, error)
	ListReleases(ctx context.Context, owner, repo string, limit int) ([]KanbanRelease, error)
}

// LocalRepoInspector inspects a local workspace for installed version tags.
type LocalRepoInspector interface {
	InstalledVersion(ctx context.Context, workspace string) string
}

// DefaultLocalRepoInspector runs git describe/rev-parse on local workspaces.
type DefaultLocalRepoInspector struct{}

// InstalledVersion returns the latest reachable git tag (or short SHA) for workspace.
func (DefaultLocalRepoInspector) InstalledVersion(ctx context.Context, workspace string) string {
	ws := strings.TrimSpace(workspace)
	if ws == "" {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "git", "-C", ws, "describe", "--tags", "--abbrev=0").Output()
	if err == nil {
		if tag := strings.TrimSpace(string(out)); tag != "" {
			return tag
		}
	}
	out, err = exec.CommandContext(cctx, "git", "-C", ws, "rev-parse", "--short", "HEAD").Output()
	if err == nil {
		return strings.TrimSpace(string(out))
	}
	return ""
}

// DefaultKanbanProvider aggregates fleet sessions, agents, local versions, and GitHub state.
type DefaultKanbanProvider struct {
	Fleet  FleetProvider
	Agents AgentScanner
	GitHub GitHubKanbanSource
	Local  LocalRepoInspector
	Now    func() time.Time
}

// NewDefaultKanbanProvider constructs a DefaultKanbanProvider wired to shared GHCache.
func NewDefaultKanbanProvider(fleetProv FleetProvider, agents AgentScanner) *DefaultKanbanProvider {
	if fleetProv == nil {
		fleetProv = DefaultFleetProvider{}
	}
	if agents == nil {
		agents = DefaultAgentScanner{}
	}
	return &DefaultKanbanProvider{
		Fleet:  fleetProv,
		Agents: agents,
		GitHub: NewDefaultGitHubKanbanSource(),
		Local:  DefaultLocalRepoInspector{},
		Now:    time.Now,
	}
}

type repoKanbanSnapshot struct {
	Issues   []gh.IssueItem
	OpenPRs  []gh.PRItem
	Merged   []gh.PRItem
	Releases []KanbanRelease
	Latest   string
}

// BuildBoard aggregates all active sessions (or the filtered session) into 6 ordered columns.
func (p *DefaultKanbanProvider) BuildBoard(ctx context.Context, project, sessionFilter string) KanbanResponse {
	nowFn := p.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	sessionFilter = strings.TrimSpace(sessionFilter)

	var report fleet.FleetReport
	if p.Fleet != nil {
		report = p.Fleet.Discover(ctx, project)
	}

	cols := make([]KanbanColumn, len(kanbanColumnOrder))
	colIdx := make(map[string]int, len(kanbanColumnOrder))
	for i, spec := range kanbanColumnOrder {
		cols[i] = KanbanColumn{
			ID:    spec.ID,
			Title: spec.Title,
			Cards: []KanbanCard{},
		}
		colIdx[spec.ID] = i
	}

	repoCache := make(map[string]*repoKanbanSnapshot)
	warnSet := make(map[string]bool)
	var warnings []string
	addWarning := func(msg string) {
		msg = strings.TrimSpace(msg)
		if msg != "" && !warnSet[msg] {
			warnSet[msg] = true
			warnings = append(warnings, msg)
		}
	}

	fetchRepo := func(repoFull string) *repoKanbanSnapshot {
		key := strings.ToLower(strings.TrimSpace(repoFull))
		if key == "" {
			return nil
		}
		if snap, ok := repoCache[key]; ok {
			return snap
		}
		snap := &repoKanbanSnapshot{}
		repoCache[key] = snap
		if p.GitHub == nil {
			return snap
		}
		owner, repo, ok := splitOwnerRepo(repoFull)
		if !ok {
			return snap
		}

		rels, err := p.GitHub.ListReleases(ctx, owner, repo, 10)
		if err != nil {
			addWarning(fmt.Sprintf("%s: releases unavailable (%v)", repoFull, err))
		} else {
			for _, r := range rels {
				if r.Draft {
					continue
				}
				snap.Releases = append(snap.Releases, r)
				if snap.Latest == "" {
					snap.Latest = strings.TrimSpace(r.TagName)
				}
			}
		}

		var since *time.Time
		if len(snap.Releases) > 0 {
			ts := snap.Releases[0].PublishedAt
			if ts.IsZero() {
				ts = snap.Releases[0].CreatedAt
			}
			if !ts.IsZero() {
				since = &ts
			}
		}

		issues, err := p.GitHub.ListOpenIssues(ctx, owner, repo)
		if err != nil {
			addWarning(fmt.Sprintf("%s: issues unavailable (%v)", repoFull, err))
		} else {
			snap.Issues = issues
		}

		openPRs, err := p.GitHub.ListOpenPRs(ctx, owner, repo)
		if err != nil {
			addWarning(fmt.Sprintf("%s: open PRs unavailable (%v)", repoFull, err))
		} else {
			snap.OpenPRs = openPRs
		}

		mergedPRs, err := p.GitHub.ListRecentMergedPRs(ctx, owner, repo, since)
		if err != nil {
			addWarning(fmt.Sprintf("%s: merged PRs unavailable (%v)", repoFull, err))
		} else {
			snap.Merged = mergedPRs
		}
		return snap
	}

	sessionsOut := make([]KanbanSession, 0, len(report.Sessions))
	seenCards := make(map[string]bool)
	addCard := func(card KanbanCard) {
		idx, ok := colIdx[card.Column]
		if !ok {
			return
		}
		if seenCards[card.ID] {
			return
		}
		seenCards[card.ID] = true
		cols[idx].Cards = append(cols[idx].Cards, card)
	}

	for _, sess := range report.Sessions {
		if ctx.Err() != nil {
			break
		}
		primaryRepo := ""
		if len(sess.Repos) > 0 {
			primaryRepo = strings.TrimSpace(sess.Repos[0])
		}
		installed := ""
		if p.Local != nil && (sess.Host == "" || strings.EqualFold(sess.Host, "local")) {
			installed = p.Local.InstalledVersion(ctx, sess.Workspace)
		}
		var snap *repoKanbanSnapshot
		if primaryRepo != "" {
			snap = fetchRepo(primaryRepo)
		}
		latest := ""
		if snap != nil {
			latest = snap.Latest
		}
		parity := compareSemVerParity(installed, latest)

		ks := KanbanSession{
			Session:          sess.Session,
			Host:             sess.Host,
			Project:          sess.Project,
			Repo:             primaryRepo,
			Repos:            append([]string(nil), sess.Repos...),
			Role:             sess.Role,
			State:            sess.State,
			InstalledVersion: installed,
			LatestVersion:    latest,
			Parity:           parity,
			ActiveWorkers:    sess.ActiveWorkers,
			WaitingWorkers:   sess.WaitingWorkers,
			OpenPRs:          sess.OpenPRs,
			TestsStatus:      sess.TestsStatus,
		}
		sessionsOut = append(sessionsOut, ks)

		if sessionFilter != "" && !strings.EqualFold(sess.Session, sessionFilter) {
			continue
		}

		// Column 1: Current Version
		verRef := cmp.Or(installed, "untagged")
		verTitle := sess.Session
		if primaryRepo != "" {
			verTitle = fmt.Sprintf("%s · %s", sess.Session, shortRepoName(primaryRepo))
		}
		verSummary := fmt.Sprintf("Installed: %s | Latest release: %s | Parity: %s",
			cmp.Or(installed, "unknown"), cmp.Or(latest, "none"), parity)
		if sess.TestsStatus != "" {
			verSummary += fmt.Sprintf(" | Tests: %s", sess.TestsStatus)
		}
		addCard(KanbanCard{
			ID:      fmt.Sprintf("ver:%s", sess.Session),
			Title:   verTitle,
			Session: sess.Session,
			Repo:    primaryRepo,
			Role:    cmp.Or(sess.Role, "cos"),
			Status:  parity,
			Ref:     verRef,
			Column:  KanbanColCurrentVersion,
			Details: &KanbanCardDetails{
				Summary: verSummary,
			},
		})

		// Column 3 (in_flight): Active / waiting / stalled agents in this session.
		if p.Agents != nil {
			agents := p.Agents.ScanAgents(ctx, sess)
			for _, ag := range agents {
				if (ag.Role == "chief" || ag.Role == "cos" || ag.Role == "pm") && strings.TrimSpace(ag.Task) == "" {
					continue
				}
				status := ag.State
				if ag.Stalled {
					status = "stalled"
				}
				title := ag.Name
				if ag.Task != "" {
					title = ag.Task
				}
				addCard(KanbanCard{
					ID:      fmt.Sprintf("worker:%s:%s", sess.Session, ag.Name),
					Title:   title,
					Session: sess.Session,
					Repo:    primaryRepo,
					Role:    ag.Role,
					Status:  cmp.Or(status, "working"),
					Ref:     ag.Name,
					Column:  KanbanColInFlight,
					Details: &KanbanCardDetails{
						Summary: cmp.Or(ag.LastAction, ag.Model),
					},
				})
			}
		}

		// Repo-backed columns (2: queued, 3: dispatched issues, 4: in_qa, 5: merged, 6: released).
		repos := sess.Repos
		if len(repos) == 0 && primaryRepo != "" {
			repos = []string{primaryRepo}
		}
		for _, repoFull := range repos {
			repoFull = strings.TrimSpace(repoFull)
			if repoFull == "" {
				continue
			}
			rsnap := fetchRepo(repoFull)
			if rsnap == nil {
				continue
			}

			for _, issue := range rsnap.Issues {
				col, status := classifyIssueColumn(issue.Labels)
				labels := make([]string, 0, len(issue.Labels))
				for _, l := range issue.Labels {
					labels = append(labels, l.Name)
				}
				ts := issue.UpdatedAt
				var updatedPtr *time.Time
				if !ts.IsZero() {
					updatedPtr = &ts
				}
				addCard(KanbanCard{
					ID:      fmt.Sprintf("issue:%s#%d", repoFull, issue.Number),
					Title:   issue.Title,
					Session: sess.Session,
					Repo:    repoFull,
					Role:    "issue",
					Status:  status,
					Ref:     fmt.Sprintf("#%d", issue.Number),
					Column:  col,
					Details: &KanbanCardDetails{
						Labels:    labels,
						UpdatedAt: updatedPtr,
						URL:       issue.URL,
					},
				})
			}

			for _, pr := range rsnap.OpenPRs {
				checks, prStatus := summarisePRChecks(pr)
				additions, deletions := 0, 0
				for _, f := range pr.Files {
					additions += f.Additions
					deletions += f.Deletions
				}
				var commits []string
				if pr.HeadRefOid != "" {
					commits = []string{shortSHA(pr.HeadRefOid)}
				}
				ts := pr.UpdatedAt
				var updatedPtr *time.Time
				if !ts.IsZero() {
					updatedPtr = &ts
				}
				addCard(KanbanCard{
					ID:      fmt.Sprintf("pr:%s#%d", repoFull, pr.Number),
					Title:   pr.Title,
					Session: sess.Session,
					Repo:    repoFull,
					Role:    "pr",
					Status:  prStatus,
					Ref:     fmt.Sprintf("PR #%d", pr.Number),
					Column:  KanbanColInQA,
					Details: &KanbanCardDetails{
						Summary:      truncateSummary(pr.Body, 240),
						Checks:       checks,
						Commits:      commits,
						Additions:    additions,
						Deletions:    deletions,
						ChangedFiles: len(pr.Files),
						Branch:       pr.HeadRefName,
						UpdatedAt:    updatedPtr,
						URL:          pr.URL,
					},
				})
			}

			for _, pr := range rsnap.Merged {
				ts := pr.MergedAt
				if ts.IsZero() {
					ts = pr.UpdatedAt
				}
				var updatedPtr *time.Time
				if !ts.IsZero() {
					updatedPtr = &ts
				}
				addCard(KanbanCard{
					ID:      fmt.Sprintf("merged:%s#%d", repoFull, pr.Number),
					Title:   pr.Title,
					Session: sess.Session,
					Repo:    repoFull,
					Role:    "pr",
					Status:  "merged",
					Ref:     fmt.Sprintf("PR #%d", pr.Number),
					Column:  KanbanColMerged,
					Details: &KanbanCardDetails{
						Summary:   truncateSummary(pr.Body, 240),
						Branch:    pr.HeadRefName,
						UpdatedAt: updatedPtr,
						URL:       pr.URL,
					},
				})
			}

			for _, rel := range rsnap.Releases {
				ts := rel.PublishedAt
				if ts.IsZero() {
					ts = rel.CreatedAt
				}
				var updatedPtr *time.Time
				if !ts.IsZero() {
					updatedPtr = &ts
				}
				status := "released"
				if rel.Prerelease {
					status = "prerelease"
				}
				addCard(KanbanCard{
					ID:      fmt.Sprintf("rel:%s@%s", repoFull, rel.TagName),
					Title:   cmp.Or(strings.TrimSpace(rel.Name), rel.TagName),
					Session: sess.Session,
					Repo:    repoFull,
					Role:    "release",
					Status:  status,
					Ref:     rel.TagName,
					Column:  KanbanColReleased,
					Details: &KanbanCardDetails{
						Summary:   truncateSummary(rel.Body, 240),
						UpdatedAt: updatedPtr,
						URL:       rel.HTMLURL,
					},
				})
			}
		}
	}

	sort.Slice(sessionsOut, func(i, j int) bool {
		return sessionsOut[i].Session < sessionsOut[j].Session
	})
	for i := range cols {
		cols[i].Count = len(cols[i].Cards)
	}

	return KanbanResponse{
		GeneratedAt:   now,
		Project:       strings.TrimSpace(project),
		SessionFilter: sessionFilter,
		Sessions:      sessionsOut,
		Columns:       cols,
		Warnings:      warnings,
	}
}

func (s *Server) handleKanban(w http.ResponseWriter, r *http.Request) {
	project := s.queryProject(r)
	sessionFilter := strings.TrimSpace(r.URL.Query().Get("session"))
	if s.kanban == nil || s.kanbanCache == nil {
		writeJSON(w, http.StatusOK, emptyKanbanResponse(project, sessionFilter, false))
		return
	}
	resp := s.kanbanCache.Get(r.Context(), kanbanCacheKey{project: project, sessionFilter: sessionFilter}, func() KanbanResponse {
		return emptyKanbanResponse(project, sessionFilter, true)
	})
	writeJSON(w, http.StatusOK, resp)
}

func emptyKanbanResponse(project, sessionFilter string, loading bool) KanbanResponse {
	return KanbanResponse{
		GeneratedAt:   time.Now().UTC(),
		Project:       project,
		SessionFilter: sessionFilter,
		Sessions:      []KanbanSession{},
		Columns:       emptyKanbanColumns(),
		Loading:       loading,
	}
}

func emptyKanbanColumns() []KanbanColumn {
	cols := make([]KanbanColumn, len(kanbanColumnOrder))
	for i, spec := range kanbanColumnOrder {
		cols[i] = KanbanColumn{ID: spec.ID, Title: spec.Title, Cards: []KanbanCard{}}
	}
	return cols
}

func splitOwnerRepo(full string) (owner, repo string, ok bool) {
	parts := strings.Split(strings.TrimSpace(full), "/")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", "", false
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), true
}

func shortRepoName(full string) string {
	if _, repo, ok := splitOwnerRepo(full); ok {
		return repo
	}
	return full
}

func shortSHA(sha string) string {
	sha = strings.TrimSpace(sha)
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}

func truncateSummary(body string, maxLen int) string {
	s := strings.Join(strings.Fields(strings.TrimSpace(body)), " ")
	runes := []rune(s)
	if maxLen <= 0 || len(runes) <= maxLen {
		return s
	}
	return strings.TrimSpace(string(runes[:maxLen-1])) + "…"
}

func classifyIssueColumn(labels []gh.IssueLabel) (col, status string) {
	for _, l := range labels {
		switch strings.ToLower(strings.TrimSpace(l.Name)) {
		case "dispatched", "in-flight", "in_flight", "in-progress":
			return KanbanColInFlight, "dispatched"
		}
	}
	for _, l := range labels {
		switch strings.ToLower(strings.TrimSpace(l.Name)) {
		case "ready":
			return KanbanColQueued, "ready"
		case "blocked":
			return KanbanColQueued, "blocked"
		}
	}
	return KanbanColQueued, "open"
}

func summarisePRChecks(pr gh.PRItem) ([]KanbanCheck, string) {
	if pr.IsDraft {
		return nil, "draft"
	}
	checks := make([]KanbanCheck, 0, len(pr.StatusCheckRollup))
	hasFail := false
	hasPending := false
	hasSuccess := false
	for _, c := range pr.StatusCheckRollup {
		name := cmp.Or(strings.TrimSpace(c.Name), strings.TrimSpace(c.Context))
		if name == "" {
			continue
		}
		concl := strings.ToUpper(strings.TrimSpace(c.Conclusion))
		st := strings.ToUpper(cmp.Or(strings.TrimSpace(c.Status), strings.TrimSpace(c.State)))
		checks = append(checks, KanbanCheck{
			Name:       name,
			Status:     strings.ToLower(st),
			Conclusion: strings.ToLower(concl),
		})
		switch concl {
		case "FAILURE", "ERROR", "TIMED_OUT", "CANCELLED", "ACTION_REQUIRED":
			hasFail = true
		case "SUCCESS", "NEUTRAL", "SKIPPED":
			hasSuccess = true
		default:
			if st == "FAILURE" || st == "ERROR" {
				hasFail = true
			} else if st == "SUCCESS" {
				hasSuccess = true
			} else {
				hasPending = true
			}
		}
	}
	if hasFail {
		return checks, "ci_failing"
	}
	if !hasPending && hasSuccess {
		return checks, "ci_passing"
	}
	return checks, "in_qa"
}

// compareSemVerParity compares installed vs latest SemVer tags ("v1.4.0" etc.).
func compareSemVerParity(installed, latest string) string {
	instNums, okInst := parseSemVerTuple(installed)
	latNums, okLat := parseSemVerTuple(latest)
	if !okInst || !okLat {
		return "unknown"
	}
	for i := 0; i < 3; i++ {
		if instNums[i] < latNums[i] {
			return "behind"
		}
		if instNums[i] > latNums[i] {
			return "ahead"
		}
	}
	return "up_to_date"
}

func parseSemVerTuple(raw string) ([3]int, bool) {
	var out [3]int
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return out, false
	}
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
