package acorn

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/gofastercloud/bordersquirrel/internal/standards"
)

const maxEmbeddedSkillBytes = 512 * 1024

var nameRegexp = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
var modelIdentifierRegexp = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/ ()-]{0,127}$`)

// ValidateName validates that an Acorn or skill name is a safe lowercase identifier.
func ValidateName(name string) error {
	if !nameRegexp.MatchString(name) {
		return fmt.Errorf("invalid acorn name %q: must match ^[a-z0-9][a-z0-9_-]{0,63}$", name)
	}
	return nil
}

// ValidateModelIdentifier validates that a model identifier is non-blank and free
// of control characters, path traversal, or shell metacharacters.
func ValidateModelIdentifier(model string) error {
	if strings.TrimSpace(model) == "" {
		return errors.New("model identifier cannot be blank")
	}
	if model != strings.TrimSpace(model) {
		return fmt.Errorf("invalid model identifier %q: must not have leading or trailing whitespace", model)
	}
	if strings.Contains(model, "..") {
		return fmt.Errorf("invalid model identifier %q: must not contain '..'", model)
	}
	if !modelIdentifierRegexp.MatchString(model) {
		return fmt.Errorf("invalid model identifier %q: must match ^[A-Za-z0-9][A-Za-z0-9._:/ ()-]{0,127}$", model)
	}
	return nil
}

// UnmarshalJSON decodes ModelDefaults strictly, rejecting unknown fields and
// distinguishing omitted keys from explicit blank or malformed model identifiers.
func (m *ModelDefaults) UnmarshalJSON(data []byte) error {
	var raw struct {
		CoS    *string `json:"cos"`
		CTO    *string `json:"cto"`
		Worker *string `json:"worker"`
		Critic *string `json:"critic"`
	}
	if err := decodeStrictJSON(data, &raw); err != nil {
		return err
	}
	for _, entry := range []struct {
		role string
		val  *string
		dst  *string
	}{
		{role: "cos", val: raw.CoS, dst: &m.CoS},
		{role: "cto", val: raw.CTO, dst: &m.CTO},
		{role: "worker", val: raw.Worker, dst: &m.Worker},
		{role: "critic", val: raw.Critic, dst: &m.Critic},
	} {
		if entry.val == nil {
			continue
		}
		if err := ValidateModelIdentifier(*entry.val); err != nil {
			return fmt.Errorf("models.%s: %w", entry.role, err)
		}
		*entry.dst = *entry.val
	}
	return nil
}

var deprecatedAliases = map[string]string{
	"threat-model":       "security",
	"software-architect": "architect",
	"web-agency":         "web-designer",
	"hostmaster":         "web-designer",
}

// ResolveAlias maps deprecated Acorn cartridge names to their canonical name.
func ResolveAlias(name string) (canonical string, deprecated bool) {
	if target, ok := deprecatedAliases[strings.TrimSpace(name)]; ok {
		return target, true
	}
	return name, false
}

// FormatTierLabel formats a numeric Acorn tier (1..4) as a CLI label (e.g. "tier-1").
func FormatTierLabel(tier int) string {
	if tier < TierCore || tier > TierCustom {
		return "tier-?"
	}
	return fmt.Sprintf("tier-%d", tier)
}

// Load discovers and loads an Acorn cartridge by name using 3-tier precedence:
// org -> user -> builtin. Empty or whitespace names return (nil, nil).
func Load(name string, opts LoadOptions) (*Acorn, error) {
	if strings.TrimSpace(name) == "" {
		return nil, nil
	}
	if err := ValidateName(name); err != nil {
		return nil, err
	}

	orgBase, hasOrg, err := resolveOrgTierBase(opts)
	if err != nil {
		return nil, err
	}
	userBase := resolveUserTierBase(opts)
	builtinFS := opts.BuiltinFS
	if builtinFS == nil {
		builtinFS = DefaultBuiltinFS()
	}

	loadOSTiers := func(target string) (*Acorn, bool, error) {
		if hasOrg {
			if a, found, err := loadFromOSTier(orgBase, target, SourceOrg); err != nil || found {
				return a, found, err
			}
		}
		if userBase != "" {
			if a, found, err := loadFromOSTier(userBase, target, SourceUser); err != nil || found {
				return a, found, err
			}
		}
		return nil, false, nil
	}

	if a, found, err := loadOSTiers(name); err != nil || found {
		return a, err
	}

	if canon, deprecated := ResolveAlias(name); deprecated {
		if a, found, err := loadOSTiers(canon); err != nil {
			return nil, err
		} else if found {
			a.LoadedViaAlias = name
			return a, nil
		}
		if a, found, err := loadCartridgeFromFS(builtinFS, canon, canon, SourceBuiltin, ""); err != nil {
			return nil, err
		} else if found {
			a.LoadedViaAlias = name
			return a, nil
		}
	} else if a, found, err := loadCartridgeFromFS(builtinFS, name, name, SourceBuiltin, ""); err != nil {
		return nil, err
	} else if found {
		return a, nil
	}

	return nil, fmt.Errorf("acorn %q not found", name)
}

// List enumerates valid Acorn cartridges across org, user, and builtin tiers,
// deduplicated by name with higher-precedence tiers winning, sorted by Name.
func List(opts LoadOptions) ([]Summary, error) {
	seen := make(map[string]Summary)

	if orgBase, ok, err := resolveOrgTierBase(opts); err != nil {
		return nil, err
	} else if ok {
		if err := collectOSDirSummaries(orgBase, SourceOrg, seen); err != nil {
			return nil, err
		}
	}

	if userBase := resolveUserTierBase(opts); userBase != "" {
		if err := collectOSDirSummaries(userBase, SourceUser, seen); err != nil {
			return nil, err
		}
	}

	builtinFS := opts.BuiltinFS
	if builtinFS == nil {
		builtinFS = DefaultBuiltinFS()
	}
	if entries, err := fs.ReadDir(builtinFS, "."); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("read builtin cartridges dir: %w", err)
		}
	} else if err := collectSummaries(entries, false, func(name string) (*Acorn, bool, error) {
		return loadCartridgeFromFS(builtinFS, name, name, SourceBuiltin, "")
	}, seen); err != nil {
		return nil, err
	}

	out := make([]Summary, 0, len(seen))
	for _, s := range seen {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func collectOSDirSummaries(tierBase string, source SourceKind, seen map[string]Summary) error {
	entries, err := os.ReadDir(tierBase)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s acorns dir %q: %w", source, tierBase, err)
	}
	return collectSummaries(entries, true, func(name string) (*Acorn, bool, error) {
		return loadFromOSTier(tierBase, name, source)
	}, seen)
}

func collectSummaries(entries []fs.DirEntry, allowSymlinks bool, loader func(string) (*Acorn, bool, error), seen map[string]Summary) error {
	for _, entry := range entries {
		name := entry.Name()
		if name == ".gitkeep" || (!entry.IsDir() && (!allowSymlinks || entry.Type()&os.ModeSymlink == 0)) {
			continue
		}
		if _, exists := seen[name]; exists {
			continue
		}
		if err := ValidateName(name); err != nil {
			return err
		}
		a, found, err := loader(name)
		if err != nil {
			return err
		}
		if found {
			seen[name] = Summary{
				Name:         a.Manifest.Name,
				Version:      a.Manifest.Version,
				Tier:         a.Manifest.Tier,
				Aliases:      a.Manifest.Aliases,
				Description:  a.Manifest.Description,
				ArtifactMode: a.Manifest.ArtifactMode,
				Source:       a.Source,
				Routing:      a.Manifest.Routing,
			}
		}
	}
	return nil
}

func resolveGetenv(getenv func(string) string) func(string) string {
	if getenv != nil {
		return getenv
	}
	return os.Getenv
}

func evalDirIfExists(dir string) (string, bool, error) {
	if _, err := os.Lstat(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	canon, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", false, err
	}
	return canon, true, nil
}

func evalContainedSubdir(canonParent, child string) (string, bool, error) {
	expected := filepath.Join(canonParent, child)
	canon, found, err := evalDirIfExists(expected)
	if err != nil || !found {
		return "", found, err
	}
	if !pathWithinRoot(canon, expected) {
		return "", false, fmt.Errorf("path %q escapes %q via symlink", expected, canonParent)
	}
	return canon, true, nil
}

func resolveOrgTierBase(opts LoadOptions) (string, bool, error) {
	trimmed := strings.TrimSpace(opts.OrgPackDir)
	if trimmed == "" {
		return "", false, nil
	}
	absOrg, err := filepath.Abs(trimmed)
	if err != nil {
		return "", false, fmt.Errorf("resolve org-pack dir %q: %w", trimmed, err)
	}
	canonOrg, found, err := evalDirIfExists(absOrg)
	if err != nil || !found {
		return "", false, err
	}
	return evalContainedSubdir(canonOrg, "acorns")
}

func resolveUserTierBase(opts LoadOptions) string {
	get := resolveGetenv(opts.Getenv)
	cfgDir := strings.TrimSpace(opts.XDGConfigHome)
	if cfgDir == "" {
		cfgDir = strings.TrimSpace(get("XDG_CONFIG_HOME"))
	}
	if cfgDir == "" {
		home := strings.TrimSpace(opts.HomeDir)
		if home == "" {
			home = strings.TrimSpace(get("HOME"))
		}
		if home == "" {
			if h, err := os.UserHomeDir(); err == nil {
				home = h
			}
		}
		if home == "" {
			return ""
		}
		cfgDir = filepath.Join(home, ".config")
	}
	joined := filepath.Join(cfgDir, "bsq", "acorns")
	if abs, err := filepath.Abs(joined); err == nil {
		return abs
	}
	return joined
}

func loadFromOSTier(tierBase, name string, source SourceKind) (*Acorn, bool, error) {
	canonBase, found, err := evalDirIfExists(tierBase)
	if err != nil || !found {
		return nil, false, err
	}
	canonRoot, found, err := evalContainedSubdir(canonBase, name)
	if err != nil || !found {
		return nil, false, err
	}
	info, err := os.Stat(canonRoot)
	if err != nil {
		return nil, false, fmt.Errorf("stat acorn %q: %w", name, err)
	}
	if !info.IsDir() {
		return nil, false, fmt.Errorf("acorn %q path %q is not a directory", name, canonRoot)
	}
	return loadCartridgeFromFS(safeDirFS{root: canonRoot}, ".", name, source, canonRoot)
}

type safeDirFS struct {
	root string
}

func (f safeDirFS) resolve(name string) (string, error) {
	if name == "." {
		return f.root, nil
	}
	return resolveSafeSubpath(f.root, filepath.FromSlash(name))
}

func (f safeDirFS) Open(name string) (fs.File, error) {
	p, err := f.resolve(name)
	if err != nil {
		return nil, err
	}
	return os.Open(p)
}

func (f safeDirFS) Stat(name string) (fs.FileInfo, error) {
	p, err := f.resolve(name)
	if err != nil {
		return nil, err
	}
	return os.Stat(p)
}

func (f safeDirFS) ReadDir(name string) ([]fs.DirEntry, error) {
	p, err := f.resolve(name)
	if err != nil {
		return nil, err
	}
	return os.ReadDir(p)
}

func loadCartridgeFromFS(fsys fs.FS, prefix, name string, source SourceKind, osRoot string) (*Acorn, bool, error) {
	manifestPath := path.Join(prefix, "acorn.json")
	if _, err := fs.Stat(fsys, manifestPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) && osRoot == "" {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("acorn %q manifest: %w", name, err)
	}
	rawManifest, err := readBoundedFSFile(fsys, manifestPath, MaxManifestBytes, true)
	if err != nil {
		return nil, false, fmt.Errorf("read acorn %q manifest: %w", name, err)
	}
	manifest, err := parseManifest(name, rawManifest)
	if err != nil {
		return nil, false, err
	}
	if manifest.Tier == 0 {
		if source == SourceBuiltin {
			manifest.Tier = TierCore
		} else {
			manifest.Tier = TierCustom
		}
	}

	personas, err := loadPersonasFromFS(fsys, prefix)
	if err != nil {
		return nil, false, fmt.Errorf("acorn %q: %w", name, err)
	}
	rubric, err := loadRubricFromFS(fsys, prefix)
	if err != nil {
		return nil, false, fmt.Errorf("acorn %q: %w", name, err)
	}
	skills, err := loadSkillsFromFS(fsys, prefix, osRoot)
	if err != nil {
		return nil, false, fmt.Errorf("acorn %q: %w", name, err)
	}

	return &Acorn{
		Manifest:     manifest,
		Source:       source,
		RootDir:      osRoot,
		Personas:     personas,
		CriticRubric: rubric,
		Skills:       skills,
	}, true, nil
}

func loadPersonasFromFS(fsys fs.FS, prefix string) (map[string]string, error) {
	personas := make(map[string]string)
	for _, role := range ValidPersonaRoles {
		raw, err := readBoundedFSFile(fsys, path.Join(prefix, "personas", role+".md"), MaxPersonaBytes, true)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("persona %q: %w", role, err)
		}
		personas[role] = string(raw)
	}
	return personas, nil
}

func loadRubricFromFS(fsys fs.FS, prefix string) (string, error) {
	raw, err := readBoundedFSFile(fsys, path.Join(prefix, "critic-rubric.md"), MaxRubricBytes, true)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("critic-rubric.md: %w", err)
	}
	return string(raw), nil
}

func loadSkillsFromFS(fsys fs.FS, prefix, osRoot string) ([]Skill, error) {
	skillsRoot := path.Join(prefix, "skills")
	info, err := fs.Stat(fsys, skillsRoot)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("skills dir: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("skills path %q is not a directory", skillsRoot)
	}
	entries, err := fs.ReadDir(fsys, skillsRoot)
	if err != nil {
		return nil, fmt.Errorf("read skills dir: %w", err)
	}

	var skills []Skill
	for _, entry := range entries {
		skillName := entry.Name()
		if skillName == ".gitkeep" {
			continue
		}
		skillDir := path.Join(skillsRoot, skillName)
		st, err := fs.Stat(fsys, skillDir)
		if err != nil {
			if osRoot != "" && !errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("skill %q: %w", skillName, err)
			}
			continue
		}
		if !st.IsDir() {
			continue
		}
		if err := ValidateName(skillName); err != nil {
			return nil, fmt.Errorf("invalid skill name %q: %w", skillName, err)
		}
		mdInfo, err := fs.Stat(fsys, path.Join(skillDir, "SKILL.md"))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("skill %q SKILL.md: %w", skillName, err)
		}
		if mdInfo.IsDir() {
			continue
		}

		if osRoot != "" {
			resolvedDir, err := resolveSafeSubpath(osRoot, filepath.Join("skills", skillName))
			if err != nil {
				return nil, fmt.Errorf("skill %q: %w", skillName, err)
			}
			skills = append(skills, Skill{Name: skillName, Dir: resolvedDir})
			continue
		}

		files := make(map[string][]byte)
		var totalBytes int
		walkErr := fs.WalkDir(fsys, skillDir, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil || d.IsDir() {
				return wErr
			}
			rel := strings.TrimPrefix(p, skillDir+"/")
			if rel == "" || rel == p {
				return nil
			}
			data, err := readBoundedFSFile(fsys, p, maxEmbeddedSkillBytes-totalBytes, false)
			if err != nil {
				return fmt.Errorf("skill %q file %q: %w", skillName, rel, err)
			}
			totalBytes += len(data)
			files[rel] = data
			return nil
		})
		if walkErr != nil {
			return nil, walkErr
		}
		skills = append(skills, Skill{Name: skillName, Files: files})
	}
	sort.Slice(skills, func(i, j int) bool { return skills[i].Name < skills[j].Name })
	return skills, nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

func parseManifest(expectedName string, raw []byte) (Manifest, error) {
	var m Manifest
	if err := decodeStrictJSON(raw, &m); err != nil {
		return Manifest{}, fmt.Errorf("parse acorn %q manifest: %w", expectedName, err)
	}

	if m.Name == "" {
		m.Name = expectedName
	} else if m.Name != expectedName {
		return Manifest{}, fmt.Errorf("acorn %q manifest name %q does not match directory name", expectedName, m.Name)
	}

	if m.Tier != 0 && (m.Tier < TierCore || m.Tier > TierCustom) {
		return Manifest{}, fmt.Errorf("acorn %q invalid tier %d: must be between %d and %d", expectedName, m.Tier, TierCore, TierCustom)
	}
	for _, alias := range m.Aliases {
		if err := ValidateName(alias); err != nil {
			return Manifest{}, fmt.Errorf("acorn %q invalid alias %q: %w", expectedName, alias, err)
		}
	}

	if m.ArtifactMode == "" {
		m.ArtifactMode = ArtifactModeCode
	}
	switch m.ArtifactMode {
	case ArtifactModeCode, ArtifactModeProof, ArtifactModeDocument:
	default:
		return Manifest{}, fmt.Errorf("acorn %q invalid artifact_mode %q", expectedName, m.ArtifactMode)
	}

	for i := range m.Verify.Layer1Commands {
		cmd := &m.Verify.Layer1Commands[i]
		if strings.TrimSpace(cmd.Name) == "" {
			return Manifest{}, fmt.Errorf("acorn %q layer1_commands[%d] missing name", expectedName, i)
		}
		if strings.TrimSpace(cmd.Command) == "" {
			return Manifest{}, fmt.Errorf("acorn %q layer1_commands[%d] (%s) missing command", expectedName, i, cmd.Name)
		}
		if cmd.Severity == "" {
			cmd.Severity = "blocking"
		}
		if cmd.Severity != "blocking" && cmd.Severity != "advisory" {
			return Manifest{}, fmt.Errorf("acorn %q layer1_commands[%d] (%s) invalid severity %q", expectedName, i, cmd.Name, cmd.Severity)
		}
	}

	if m.Backfill != nil && strings.TrimSpace(m.Backfill.Prompt) == "" {
		return Manifest{}, fmt.Errorf("acorn %q backfill.prompt must be non-empty when backfill is configured", expectedName)
	}
	if err := validateRoutingConfig(expectedName, m.Routing); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

const (
	maxRoutingTextBytes   = 512
	maxRoutingGlobBytes   = 256
	maxRoutingSignalBytes = 128
	maxRoutingGlobs       = 64
	maxRoutingSignals     = 64
)

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateRoutingConfig(expectedName string, r *RoutingConfig) error {
	if r == nil {
		return nil
	}
	for _, field := range []struct {
		name string
		val  string
	}{
		{name: "when_to_use", val: r.WhenToUse},
		{name: "when_not_to_use", val: r.WhenNotToUse},
	} {
		if len(field.val) > maxRoutingTextBytes {
			return fmt.Errorf("acorn %q routing.%s exceeds max length of %d bytes", expectedName, field.name, maxRoutingTextBytes)
		}
		if hasControlChars(field.val) {
			return fmt.Errorf("acorn %q routing.%s must not contain control characters", expectedName, field.name)
		}
	}
	if len(r.FileGlobs) > maxRoutingGlobs {
		return fmt.Errorf("acorn %q routing.file_globs exceeds max count of %d", expectedName, maxRoutingGlobs)
	}
	for i, g := range r.FileGlobs {
		trimmed := strings.TrimSpace(g)
		if trimmed == "" || trimmed != g {
			return fmt.Errorf("acorn %q routing.file_globs[%d] must be non-empty without leading/trailing whitespace", expectedName, i)
		}
		if len(g) > maxRoutingGlobBytes {
			return fmt.Errorf("acorn %q routing.file_globs[%d] exceeds max length of %d bytes", expectedName, i, maxRoutingGlobBytes)
		}
		if hasControlChars(g) {
			return fmt.Errorf("acorn %q routing.file_globs[%d] must not contain control characters", expectedName, i)
		}
		slashed := filepath.ToSlash(g)
		if strings.HasPrefix(slashed, "/") || strings.HasPrefix(slashed, "~") || strings.Contains(slashed, "..") {
			return fmt.Errorf("acorn %q routing.file_globs[%d] %q must be a relative pattern without '..'", expectedName, i, g)
		}
		for _, seg := range strings.Split(slashed, "/") {
			if seg == "**" {
				continue
			}
			if _, err := filepath.Match(seg, ""); err != nil {
				return fmt.Errorf("acorn %q routing.file_globs[%d] %q has invalid glob syntax: %w", expectedName, i, g, err)
			}
		}
	}
	if len(r.Signals) > maxRoutingSignals {
		return fmt.Errorf("acorn %q routing.signals exceeds max count of %d", expectedName, maxRoutingSignals)
	}
	for i, sig := range r.Signals {
		trimmed := strings.TrimSpace(sig)
		if trimmed == "" || trimmed != sig {
			return fmt.Errorf("acorn %q routing.signals[%d] must be non-empty without leading/trailing whitespace", expectedName, i)
		}
		if len(sig) > maxRoutingSignalBytes {
			return fmt.Errorf("acorn %q routing.signals[%d] exceeds max length of %d bytes", expectedName, i, maxRoutingSignalBytes)
		}
		if hasControlChars(sig) {
			return fmt.Errorf("acorn %q routing.signals[%d] must not contain control characters", expectedName, i)
		}
	}
	return nil
}

func resolveSafeSubpath(root, rel string) (string, error) {
	return standards.ResolveSafeSubpath(root, rel)
}

func pathWithinRoot(target, root string) bool {
	if target == "" || root == "" || !filepath.IsAbs(target) || !filepath.IsAbs(root) {
		return false
	}
	return standards.IsPathWithinRoot(filepath.Clean(root), filepath.Clean(target))
}

func readBoundedOSFile(filePath string, maxBytes int) ([]byte, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBoundedFile(f, filePath, maxBytes, true)
}

func readBoundedFSFile(fsys fs.FS, filePath string, maxBytes int, checkUTF8 bool) ([]byte, error) {
	f, err := fsys.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBoundedFile(f, filePath, maxBytes, checkUTF8)
}

func readBoundedFile(f fs.File, filePath string, maxBytes int, checkUTF8 bool) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%q is a directory", filePath)
	}
	if info.Size() > int64(maxBytes) {
		return nil, fmt.Errorf("file %q exceeds max size of %d bytes", filePath, maxBytes)
	}
	data, err := readBoundedReader(f, maxBytes)
	if err != nil {
		return nil, err
	}
	if checkUTF8 && !utf8.Valid(data) {
		return nil, fmt.Errorf("file %q is not valid UTF-8", filePath)
	}
	return data, nil
}

func readBoundedReader(r io.Reader, maxBytes int) ([]byte, error) {
	if maxBytes < 0 {
		return nil, fmt.Errorf("exceeds max size")
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("exceeds max size of %d bytes", maxBytes)
	}
	return data, nil
}
