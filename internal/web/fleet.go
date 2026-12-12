package web

import (
	"context"
	"github.com/gofastercloud/bordersquirrel/internal/fleet"
	"sort"
	"strings"
	"time"

	"github.com/gofastercloud/bordersquirrel/internal/dash"
	"github.com/gofastercloud/bordersquirrel/internal/roles"
	"github.com/gofastercloud/bordersquirrel/internal/telemetry"
)

// AgentScanner discovers active/waiting/stalled agents (CTO and /swarm builders)
// for a fleet session.
type AgentScanner interface {
	ScanAgents(ctx context.Context, sess fleet.FleetSession) []FleetAgentNode
}

// DefaultAgentScanner uses dash.ScanBrain to inspect local session workspaces.
type DefaultAgentScanner struct{}

// ScanAgents implements AgentScanner.
func (DefaultAgentScanner) ScanAgents(_ context.Context, sess fleet.FleetSession) []FleetAgentNode {
	host := strings.TrimSpace(sess.Host)
	if host != "" && !strings.EqualFold(host, "local") {
		return stalledFallbackAgents(sess, nil)
	}
	ws := strings.TrimSpace(sess.Workspace)
	if ws == "" {
		return stalledFallbackAgents(sess, nil)
	}
	snap := dash.ScanBrain(dash.ScanOptions{
		Session:  sess.Session,
		Workdir:  ws,
		Role:     sess.Role,
		BrainDir: telemetry.DefaultBrainDir(),
		Now:      time.Now().UTC(),
	})
	if len(snap.Agents) == 0 {
		return stalledFallbackAgents(sess, nil)
	}

	stalledSet := make(map[string]bool, len(sess.StalledWorkers))
	for _, w := range sess.StalledWorkers {
		if trimmed := strings.TrimSpace(w); trimmed != "" {
			stalledSet[strings.ToLower(trimmed)] = true
		}
	}

	agents := make([]FleetAgentNode, 0, len(snap.Agents))
	seenNames := make(map[string]bool, len(snap.Agents))
	for _, a := range snap.Agents {
		stateStr := string(a.State)
		if stateStr == "killed" {
			continue
		}
		name := firstNonEmpty(strings.TrimSpace(a.Name), strings.TrimSpace(a.ID))
		if name == "" {
			continue
		}
		badge := classifyWebAgentWithAcorn(sess.Session, a.Role, name, "")
		role := string(badge.Kind)
		isStalled := a.State == dash.StateStalled || stalledSet[strings.ToLower(name)]
		if isStalled {
			stateStr = "stalled"
		}
		var ctxPct float64
		if a.MaxContextTokens > 0 && a.LastContextTokens > 0 {
			ctxPct = float64(a.LastContextTokens) * 100 / float64(a.MaxContextTokens)
			if ctxPct > 100 {
				ctxPct = 100
			}
		}
		seenNames[strings.ToLower(name)] = true
		agents = append(agents, FleetAgentNode{
			ID: a.ID, Name: name, Role: role, RoleBadge: &badge, State: stateStr,
			Model: strings.TrimSpace(a.Model), Task: strings.TrimSpace(a.Task),
			LastAction: strings.TrimSpace(a.LastAction), ContextPct: ctxPct, Stalled: isStalled,
		})
	}
	agents = append(agents, stalledFallbackAgents(sess, seenNames)...)
	sortFleetAgents(agents)
	return agents
}

func stalledFallbackAgents(sess fleet.FleetSession, seen map[string]bool) []FleetAgentNode {
	if len(sess.StalledWorkers) == 0 {
		return nil
	}
	var out []FleetAgentNode
	for _, w := range sess.StalledWorkers {
		name := strings.TrimSpace(w)
		if name == "" {
			continue
		}
		if seen != nil && seen[strings.ToLower(name)] {
			continue
		}
		badge := roles.Classify(name, "worker", sess.Acorn)
		out = append(out, FleetAgentNode{
			ID: name, Name: name, Role: string(badge.Kind), RoleBadge: &badge, State: "stalled", Stalled: true,
		})
	}
	return out
}

func classifyWebAgentWithAcorn(session, rawRole, name, acorn string) roles.Badge {
	lowerRole := strings.ToLower(strings.TrimSpace(rawRole))
	if (lowerRole == "chief" || lowerRole == "cos" || lowerRole == "orchestrator" || lowerRole == "pm") &&
		strings.HasPrefix(strings.ToUpper(strings.TrimSpace(session)), "BS-PM-") {
		return roles.Classify(session, rawRole, acorn)
	}
	return roles.Classify(name, rawRole, acorn)
}

var fleetRoleRank = map[string]int{
	"chief": 0, "cos": 0, "pm": 0,
	"cto":       1,
	"acorn_sme": 2,
	"critic":    3,
}

func sortFleetAgents(agents []FleetAgentNode) {
	roleRank := func(role string) int {
		if r, ok := fleetRoleRank[role]; ok {
			return r
		}
		return 4
	}
	sort.Slice(agents, func(i, j int) bool {
		if ri, rj := roleRank(agents[i].Role), roleRank(agents[j].Role); ri != rj {
			return ri < rj
		}
		return agents[i].Name < agents[j].Name
	})
}

// FleetAgentNode represents a CTO or /swarm worker inside a session.
type FleetAgentNode struct {
	ID         string       `json:"id,omitempty"`
	Name       string       `json:"name"`
	Role       string       `json:"role"`
	Acorn      string       `json:"acorn,omitempty"`
	RoleBadge  *roles.Badge `json:"role_badge,omitempty"`
	State      string       `json:"state"`
	Model      string       `json:"model,omitempty"`
	Task       string       `json:"task,omitempty"`
	LastAction string       `json:"last_action,omitempty"`
	ContextPct float64      `json:"context_pct,omitempty"`
	Stalled    bool         `json:"stalled,omitempty"`
}

// FleetSessionNode represents a BorderSquirrel session with nested agents.
type FleetSessionNode struct {
	fleet.FleetSession
	RoleBadge *roles.Badge         `json:"role_badge,omitempty"`
	Agents    []FleetAgentNode     `json:"agents,omitempty"`
	Deadman   *fleet.DeadmanStatus `json:"deadman,omitempty"`
}

// FleetProjectNode groups sessions under a top-level project (PM-level).
type FleetProjectNode struct {
	Project        string             `json:"project"`
	PMSession      string             `json:"pm_session,omitempty"`
	State          string             `json:"state"`
	SessionCount   int                `json:"session_count"`
	ActiveWorkers  int                `json:"active_workers"`
	WaitingWorkers int                `json:"waiting_workers"`
	TotalWorkers   int                `json:"total_workers"`
	Sessions       []FleetSessionNode `json:"sessions"`
}

// FleetAPIResponse extends fleet.FleetReport with a top-down Project -> Session -> Agent
// hierarchy while preserving all top-level FleetReport fields.
type FleetAPIResponse struct {
	fleet.FleetReport
	Projects []FleetProjectNode `json:"projects"`
	Loading  bool               `json:"loading,omitempty"`
}

func emptyFleetAPIResponse(project string, loading bool) FleetAPIResponse {
	return FleetAPIResponse{
		FleetReport: fleet.FleetReport{
			Project:          project,
			GeneratedAt:      time.Now().UTC(),
			Sessions:         []fleet.FleetSession{},
			UnreachableHosts: []fleet.UnreachableHost{},
		},
		Projects: []FleetProjectNode{},
		Loading:  loading,
	}
}

func buildFleetAPIResponse(ctx context.Context, report fleet.FleetReport, scanner AgentScanner) FleetAPIResponse {
	if scanner == nil {
		scanner = DefaultAgentScanner{}
	}
	deadmanByKey := ApplyDeadmanToFleetReport("", &report)

	const standaloneProject = "Standalone"
	grouped := make(map[string][]FleetSessionNode)
	var projectOrder []string

	for _, sess := range report.Sessions {
		if ctx.Err() != nil {
			break
		}
		proj := firstNonEmpty(strings.TrimSpace(sess.Project), standaloneProject)
		if _, exists := grouped[proj]; !exists {
			projectOrder = append(projectOrder, proj)
		}
		agents := scanner.ScanAgents(ctx, sess)
		for i := range agents {
			if agents[i].RoleBadge == nil {
				b := classifyWebAgentWithAcorn(sess.Session, agents[i].Role, agents[i].Name, agents[i].Acorn)
				agents[i].RoleBadge = &b
			}
		}
		sessBadge := roles.Classify(sess.Session, sess.Role, sess.Acorn)
		var dmPtr *fleet.DeadmanStatus
		if dm, ok := deadmanByKey[firstNonEmpty(strings.TrimSpace(sess.Host), "local")+"\x00"+strings.TrimSpace(sess.Session)]; ok {
			dmCopy := dm
			dmPtr = &dmCopy
		}
		grouped[proj] = append(grouped[proj], FleetSessionNode{FleetSession: sess, RoleBadge: &sessBadge, Agents: agents, Deadman: dmPtr})
	}

	primaryProj := strings.TrimSpace(report.Project)
	sort.Slice(projectOrder, func(i, j int) bool {
		pi, pj := projectOrder[i], projectOrder[j]
		if primaryProj != "" {
			if pi == primaryProj && pj != primaryProj {
				return true
			}
			if pj == primaryProj && pi != primaryProj {
				return false
			}
		}
		if pi == standaloneProject && pj != standaloneProject {
			return false
		}
		if pj == standaloneProject && pi != standaloneProject {
			return true
		}
		return pi < pj
	})

	projects := make([]FleetProjectNode, 0, len(projectOrder))
	for _, proj := range projectOrder {
		sessions := grouped[proj]
		sort.Slice(sessions, func(i, j int) bool {
			iPM := isPMSession(sessions[i].FleetSession)
			jPM := isPMSession(sessions[j].FleetSession)
			if iPM != jPM {
				return iPM
			}
			if sessions[i].Session != sessions[j].Session {
				return sessions[i].Session < sessions[j].Session
			}
			return sessions[i].Host < sessions[j].Host
		})

		node := FleetProjectNode{Project: proj, State: "idle", SessionCount: len(sessions), Sessions: sessions}
		for _, s := range sessions {
			if node.PMSession == "" && isPMSession(s.FleetSession) {
				node.PMSession = s.Session
			}
			node.ActiveWorkers += s.ActiveWorkers
			node.WaitingWorkers += s.WaitingWorkers
			node.TotalWorkers += s.TotalWorkers
			sessState := s.State
			if s.Stalled && sessState != "stalled" && sessState != "approval_needed" && sessState != "error" {
				sessState = "stalled"
			}
			if fleetStateRank(sessState) > fleetStateRank(node.State) {
				node.State = sessState
			}
		}
		projects = append(projects, node)
	}

	return FleetAPIResponse{
		FleetReport: report,
		Projects:    projects,
	}
}

func isPMSession(s fleet.FleetSession) bool {
	return strings.EqualFold(strings.TrimSpace(s.Role), "pm") || strings.HasPrefix(s.Session, "BS-PM-")
}

func fleetStateRank(state string) int {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "approval_needed":
		return 6
	case "error", "blocked":
		return 5
	case "stalled":
		return 4
	case "working", "bg-cmd":
		return 3
	case "waiting":
		return 2
	default:
		return 1
	}
}
