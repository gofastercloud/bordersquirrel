package acorn

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	globMatchWeight   = 10
	signalMatchWeight = 5
)

// MatchInput describes the repository diff, file paths, signals, or issue text
// used by MatchAcorns to recommend matching Acorn cartridges.
type MatchInput struct {
	Files   []string `json:"files,omitempty"`
	Signals []string `json:"signals,omitempty"`
	Text    string   `json:"text,omitempty"`
}

// MatchResult describes a single matched Acorn cartridge and its deterministic score.
type MatchResult struct {
	Name           string   `json:"name"`
	Tier           int      `json:"tier"`
	Score          int      `json:"score"`
	MatchedGlobs   []string `json:"matched_globs,omitempty"`
	MatchedFiles   []string `json:"matched_files,omitempty"`
	MatchedSignals []string `json:"matched_signals,omitempty"`
	WhenToUse      string   `json:"when_to_use,omitempty"`
	WhenNotToUse   string   `json:"when_not_to_use,omitempty"`
}

// MatchGlob reports whether a repository-relative path matches a glob pattern
// supporting recursive "**" directory segments in O(P*T) time without backtracking blowup.
func MatchGlob(pattern, target string) bool {
	normPat := normalizeMatchPath(pattern)
	normTarget := normalizeMatchPath(target)
	if normPat == "" || normTarget == "" {
		return false
	}
	return matchGlobSegments(strings.Split(normPat, "/"), strings.Split(normTarget, "/"))
}

func matchGlobSegments(pat, path []string) bool {
	pi, ti := 0, 0
	starP, starT := -1, -1
	for ti < len(path) {
		if pi < len(pat) && pat[pi] == "**" {
			starP = pi
			starT = ti
			pi++
			continue
		}
		if pi < len(pat) {
			if ok, err := filepath.Match(pat[pi], path[ti]); err == nil && ok {
				pi++
				ti++
				continue
			}
		}
		if starP != -1 {
			pi = starP + 1
			starT++
			ti = starT
			continue
		}
		return false
	}
	for pi < len(pat) && pat[pi] == "**" {
		pi++
	}
	return pi == len(pat)
}

// MatchAnyGlob reports whether target matches any pattern in globs.
func MatchAnyGlob(target string, globs []string) bool {
	for _, g := range globs {
		if MatchGlob(g, target) {
			return true
		}
	}
	return false
}

func normalizeMatchPath(p string) string {
	s := strings.TrimSpace(filepath.ToSlash(p))
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	s = strings.TrimPrefix(s, "/")
	return s
}

// MatchAcorns deterministically scores and ranks Acorns against input using
// zero-token glob and signal matching.
func MatchAcorns(acorns []*Acorn, input MatchInput) []MatchResult {
	normFiles := make([]string, 0, len(input.Files))
	seenFiles := make(map[string]struct{}, len(input.Files))
	for _, f := range input.Files {
		nf := normalizeMatchPath(f)
		if nf == "" {
			continue
		}
		if _, ok := seenFiles[nf]; ok {
			continue
		}
		seenFiles[nf] = struct{}{}
		normFiles = append(normFiles, nf)
	}

	normSignals := make([]string, 0, len(input.Signals))
	for _, s := range input.Signals {
		if t := strings.ToLower(strings.TrimSpace(s)); t != "" {
			normSignals = append(normSignals, t)
		}
	}
	lowerText := strings.ToLower(input.Text)

	var results []MatchResult
	for _, a := range acorns {
		if a == nil || a.Manifest.Routing == nil {
			continue
		}
		r := a.Manifest.Routing
		matchedFiles, matchedGlobs := matchFilesAgainstGlobs(normFiles, r.FileGlobs)
		matchedSignals := matchSignalsAgainstInput(r.Signals, normSignals, lowerText)
		score := len(matchedFiles)*globMatchWeight + len(matchedSignals)*signalMatchWeight
		if score == 0 {
			continue
		}
		results = append(results, MatchResult{
			Name:           a.Manifest.Name,
			Tier:           a.Manifest.Tier,
			Score:          score,
			MatchedGlobs:   matchedGlobs,
			MatchedFiles:   matchedFiles,
			MatchedSignals: matchedSignals,
			WhenToUse:      r.WhenToUse,
			WhenNotToUse:   r.WhenNotToUse,
		})
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].Score != results[j].Score {
			return results[i].Score > results[j].Score
		}
		if results[i].Tier != results[j].Tier {
			return results[i].Tier < results[j].Tier
		}
		return results[i].Name < results[j].Name
	})
	return results
}

func matchFilesAgainstGlobs(files, globs []string) (matchedFiles, matchedGlobs []string) {
	if len(files) == 0 || len(globs) == 0 {
		return nil, nil
	}
	globSet := make(map[string]struct{})
	for _, f := range files {
		fileMatched := false
		for _, g := range globs {
			if MatchGlob(g, f) {
				fileMatched = true
				globSet[g] = struct{}{}
			}
		}
		if fileMatched {
			matchedFiles = append(matchedFiles, f)
		}
	}
	if len(globSet) > 0 {
		matchedGlobs = make([]string, 0, len(globSet))
		for g := range globSet {
			matchedGlobs = append(matchedGlobs, g)
		}
		sort.Strings(matchedGlobs)
	}
	sort.Strings(matchedFiles)
	return matchedFiles, matchedGlobs
}

func matchSignalsAgainstInput(acornSignals, inputSignals []string, lowerText string) []string {
	if len(acornSignals) == 0 || (len(inputSignals) == 0 && lowerText == "") {
		return nil
	}
	var matched []string
	seen := make(map[string]struct{})
	for _, sig := range acornSignals {
		ls := strings.ToLower(strings.TrimSpace(sig))
		if ls == "" {
			continue
		}
		if _, dup := seen[ls]; dup {
			continue
		}
		if signalMatches(ls, inputSignals, lowerText) {
			seen[ls] = struct{}{}
			matched = append(matched, sig)
		}
	}
	sort.Strings(matched)
	return matched
}

func signalMatches(lowerSig string, inputSignals []string, lowerText string) bool {
	for _, in := range inputSignals {
		if in == lowerSig || containsWordOrPhrase(in, lowerSig) {
			return true
		}
	}
	if lowerText != "" && containsWordOrPhrase(lowerText, lowerSig) {
		return true
	}
	return false
}

func containsWordOrPhrase(haystack, needle string) bool {
	start := 0
	for {
		idx := strings.Index(haystack[start:], needle)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(needle)
		leftOK := pos == 0
		if !leftOK {
			r, _ := utf8.DecodeLastRuneInString(haystack[:pos])
			leftOK = !isWordChar(r)
		}
		rightOK := end == len(haystack)
		if !rightOK {
			r, _ := utf8.DecodeRuneInString(haystack[end:])
			rightOK = !isWordChar(r)
		}
		if leftOK && rightOK {
			return true
		}
		_, size := utf8.DecodeRuneInString(haystack[pos:])
		if size <= 0 {
			size = 1
		}
		start = pos + size
	}
}

func isWordChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}

type routingGuideEntry struct {
	Name         string
	Tier         int
	WhenToUse    string
	WhenNotToUse string
}

// RenderDecisionTable renders a compact 1-line-per-Acorn routing decision table
// sorted deterministically by tier then name.
func RenderDecisionTable(acorns []*Acorn) string {
	entries := make([]routingGuideEntry, 0, len(acorns))
	for _, a := range acorns {
		if a == nil || a.Manifest.Routing == nil {
			continue
		}
		entries = append(entries, routingGuideEntry{
			Name:         a.Manifest.Name,
			Tier:         a.Manifest.Tier,
			WhenToUse:    a.Manifest.Routing.WhenToUse,
			WhenNotToUse: a.Manifest.Routing.WhenNotToUse,
		})
	}
	return renderRoutingGuide(entries)
}

// RenderSummaryDecisionTable renders a compact 1-line-per-Acorn routing decision
// table from Summary records sorted deterministically by tier then name.
func RenderSummaryDecisionTable(summaries []Summary) string {
	entries := make([]routingGuideEntry, 0, len(summaries))
	for _, s := range summaries {
		if s.Routing == nil {
			continue
		}
		entries = append(entries, routingGuideEntry{
			Name:         s.Name,
			Tier:         s.Tier,
			WhenToUse:    s.Routing.WhenToUse,
			WhenNotToUse: s.Routing.WhenNotToUse,
		})
	}
	return renderRoutingGuide(entries)
}

func renderRoutingGuide(entries []routingGuideEntry) string {
	filtered := make([]routingGuideEntry, 0, len(entries))
	for _, e := range entries {
		if strings.TrimSpace(e.WhenToUse) == "" && strings.TrimSpace(e.WhenNotToUse) == "" {
			continue
		}
		filtered = append(filtered, e)
	}
	if len(filtered) == 0 {
		return ""
	}
	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].Tier != filtered[j].Tier {
			return filtered[i].Tier < filtered[j].Tier
		}
		return filtered[i].Name < filtered[j].Name
	})

	var b strings.Builder
	b.WriteString("## Acorn Routing Decision Table\n")
	b.WriteString("| Acorn | Tier | When to use | When NOT to use |\n")
	b.WriteString("| :--- | :--- | :--- | :--- |\n")
	for _, e := range filtered {
		use := sanitizeTableCell(e.WhenToUse)
		notUse := sanitizeTableCell(e.WhenNotToUse)
		if use == "" {
			use = "-"
		}
		if notUse == "" {
			notUse = "-"
		}
		fmt.Fprintf(&b, "| %s | %d | %s | %s |\n", e.Name, e.Tier, use, notUse)
	}
	return strings.TrimRight(b.String(), "\n")
}

func sanitizeTableCell(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}

// LoadAll loads all deduplicated Acorn cartridges across org, user, and builtin
// tiers, sorted by tier then name.
func LoadAll(opts LoadOptions) ([]*Acorn, error) {
	summaries, err := List(opts)
	if err != nil {
		return nil, err
	}
	out := make([]*Acorn, 0, len(summaries))
	for _, s := range summaries {
		a, err := Load(s.Name, opts)
		if err != nil {
			return nil, fmt.Errorf("load acorn %q: %w", s.Name, err)
		}
		if a != nil {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Manifest.Tier != out[j].Manifest.Tier {
			return out[i].Manifest.Tier < out[j].Manifest.Tier
		}
		return out[i].Manifest.Name < out[j].Manifest.Name
	})
	return out, nil
}
