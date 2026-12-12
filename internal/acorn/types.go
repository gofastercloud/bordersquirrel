package acorn

import (
	"context"
	"io/fs"
	"time"
)

const (
	// MaxManifestBytes is the maximum permitted size of acorn.json.
	MaxManifestBytes = 64 * 1024
	// MaxPersonaBytes is the maximum permitted size of each persona markdown file.
	MaxPersonaBytes = 16 * 1024
	// MaxRubricBytes is the maximum permitted size of critic-rubric.md.
	MaxRubricBytes = 16 * 1024
)

// Tier constants classify Acorn cartridges by packaging and support boundary.
const (
	TierCore     = 1 // Software Core (embedded built-in)
	TierBusiness = 2 // Business & Product (opt-in/installable)
	TierExternal = 3 // Externals/Publishing (opt-in/installable)
	TierCustom   = 4 // 3P/Custom Acorns
)

// ArtifactMode defines the primary output mode of an Acorn cartridge.
type ArtifactMode string

const (
	ArtifactModeCode     ArtifactMode = "code"
	ArtifactModeProof    ArtifactMode = "proof"
	ArtifactModeDocument ArtifactMode = "document"
)

// SourceKind identifies which resolution tier provided an Acorn cartridge.
type SourceKind string

const (
	SourceOrg     SourceKind = "org"
	SourceUser    SourceKind = "user"
	SourceBuiltin SourceKind = "builtin"
)

// ValidPersonaRoles lists the supported role-specific persona markdown files.
var ValidPersonaRoles = []string{"cos", "cto", "builder", "critic"}

// GrantDefaults configures default mechanical grant restrictions for an Acorn.
type GrantDefaults struct {
	ReadOnlyRepo      bool     `json:"read_only_repo,omitempty"`
	AllowedWriteGlobs []string `json:"allowed_write_globs,omitempty"`
	LockedGlobs       []string `json:"locked_globs,omitempty"`
	AllowWebResearch  bool     `json:"allow_web_research,omitempty"`
}

// Layer1Command defines a declarative deterministic check command for an Acorn.
type Layer1Command struct {
	Name           string   `json:"name"`
	Command        string   `json:"command"`
	Args           []string `json:"args,omitempty"`
	Severity       string   `json:"severity,omitempty"`
	Patterns       []string `json:"patterns,omitempty"`
	Optional       bool     `json:"optional,omitempty"`
	SkipIfMissing  bool     `json:"skip_if_missing,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	Format         string   `json:"format,omitempty"`
}

// VerifierSeverity classifies a declarative verifier finding.
type VerifierSeverity = string

// VerifierFinding represents a single diagnostic produced by RunVerifier.
type VerifierFinding struct {
	Severity VerifierSeverity `json:"severity"`
	File     string           `json:"file"`
	Line     int              `json:"line"`
	Rule     string           `json:"rule"`
	Message  string           `json:"message"`
}

// VerifierReport summarises a RunVerifier execution.
type VerifierReport struct {
	Passed          bool              `json:"passed"`
	FilesChecked    int               `json:"files_checked"`
	Findings        []VerifierFinding `json:"findings,omitempty"`
	SkippedCommands []string          `json:"skipped_commands,omitempty"`
}

// VerifierOptions configures RunVerifier execution and deterministic test hooks.
type VerifierOptions struct {
	SkipCommands   bool
	IncludeRootDir bool
	AcornName      string
	PreviewURL     string
	PreviewCmd     string
	OutDir         string
	CartridgeDir   string
	LookPath       func(string) (string, error)
	CommandRunner  func(ctx context.Context, dir, bin string, args ...string) ([]byte, error)
	CommandTimeout time.Duration
}

// FrontmatterCondition enforces extra frontmatter constraints when a trigger field matches.
type FrontmatterCondition struct {
	WhenField          string              `json:"when_field"`
	WhenValue          string              `json:"when_value,omitempty"`
	RequireFields      []string            `json:"require_fields,omitempty"`
	NonEmptyListFields []string            `json:"non_empty_list_fields,omitempty"`
	Enums              map[string][]string `json:"enums,omitempty"`
}

// VerifierRule defines a single declarative verification rule inside VerifyConfig.
type VerifierRule struct {
	Name         string           `json:"name"`
	Type         string           `json:"type"`
	Severity     VerifierSeverity `json:"severity,omitempty"`
	Message      string           `json:"message,omitempty"`
	Globs        []string         `json:"globs,omitempty"`
	ExcludeGlobs []string         `json:"exclude_globs,omitempty"`

	// file_exists
	Paths         []string `json:"paths,omitempty"`
	MinCount      int      `json:"min_count,omitempty"`
	NonEmpty      bool     `json:"non_empty,omitempty"`
	WhenDirExists string   `json:"when_dir_exists,omitempty"`

	// regex_rule
	Pattern                 string   `json:"pattern,omitempty"`
	Mode                    string   `json:"mode,omitempty"`
	MatchPattern            string   `json:"match_pattern,omitempty"`
	ForbidMatchPattern      string   `json:"forbid_match_pattern,omitempty"`
	IgnoreCommentPrefixes   []string `json:"ignore_comment_prefixes,omitempty"`
	RequireOnSameOrPrevLine string   `json:"require_on_same_or_prev_line,omitempty"`
	AllowPlaceholders       bool     `json:"allow_placeholders,omitempty"`
	LastMatchForbid         []string `json:"last_match_forbid,omitempty"`
	WhenContentMatches      string   `json:"when_content_matches,omitempty"`
	UnlessContentMatches    string   `json:"unless_content_matches,omitempty"`
	StripHTMLComments       bool     `json:"strip_html_comments,omitempty"`
	MaxMatches              int      `json:"max_matches,omitempty"`
	WholeFile               bool     `json:"whole_file,omitempty"`

	// frontmatter_schema
	Required             bool                   `json:"required,omitempty"`
	FilenameRegex        string                 `json:"filename_regex,omitempty"`
	IgnoreFilenames      []string               `json:"ignore_filenames,omitempty"`
	IDField              string                 `json:"id_field,omitempty"`
	IDPrefixFromFilename bool                   `json:"id_prefix_from_filename,omitempty"`
	RequiredFields       []string               `json:"required_fields,omitempty"`
	NonEmptyListFields   []string               `json:"non_empty_list_fields,omitempty"`
	Enums                map[string][]string    `json:"enums,omitempty"`
	DateFields           []string               `json:"date_fields,omitempty"`
	AdvisoryTrueFields   []string               `json:"advisory_true_fields,omitempty"`
	ConditionalRules     []FrontmatterCondition `json:"conditional_rules,omitempty"`
	CheckEvidenceAnchors bool                   `json:"check_evidence_anchors,omitempty"`

	// markdown_hygiene
	CheckFences         bool     `json:"check_fences,omitempty"`
	CheckMermaid        bool     `json:"check_mermaid,omitempty"`
	CheckEmptyHeadings  bool     `json:"check_empty_headings,omitempty"`
	SingleH1            bool     `json:"single_h1,omitempty"`
	CheckHeadingOrder   bool     `json:"check_heading_order,omitempty"`
	CheckRelativeLinks  bool     `json:"check_relative_links,omitempty"`
	CheckCodeAnchors    bool     `json:"check_code_anchors,omitempty"`
	IncludePlainAnchors bool     `json:"include_plain_anchors,omitempty"`
	RequiredSections    []string `json:"required_sections,omitempty"`
	SkipFrontmatter     bool     `json:"skip_frontmatter,omitempty"`

	// json_schema
	AllowJSONC    bool     `json:"allow_jsonc,omitempty"`
	RequiredPaths []string `json:"required_paths,omitempty"`
	CheckSARIF    bool     `json:"check_sarif,omitempty"`

	// command_check
	Command           string   `json:"command,omitempty"`
	Args              []string `json:"args,omitempty"`
	Optional          bool     `json:"optional,omitempty"`
	SkipIfMissing     bool     `json:"skip_if_missing,omitempty"`
	TimeoutSeconds    int      `json:"timeout_seconds,omitempty"`
	WhenPathExists    string   `json:"when_path_exists,omitempty"`
	WhenAnyPathExists []string `json:"when_any_path_exists,omitempty"`
	RequiresPreview   bool     `json:"requires_preview,omitempty"`
	ArgGlobs          []string `json:"arg_globs,omitempty"`
}

// VerifyConfig configures verification behaviour for an Acorn.
type VerifyConfig struct {
	RevertCheck    *bool           `json:"revert_check,omitempty"`
	Layer1Commands []Layer1Command `json:"layer1_commands,omitempty"`
	Rules          []VerifierRule  `json:"rules,omitempty"`
}

// EffectiveRevertCheck returns whether revert-based verification should run
// for the given ArtifactMode, respecting any explicit RevertCheck override.
func (v VerifyConfig) EffectiveRevertCheck(mode ArtifactMode) bool {
	if v.RevertCheck != nil {
		return *v.RevertCheck
	}
	return mode == "" || mode == ArtifactModeCode
}

// DoctorBinary declares a binary dependency checked by `doctor`.
type DoctorBinary struct {
	Name     string `json:"name"`
	Required bool   `json:"required,omitempty"`
	Install  string `json:"install,omitempty"`
}

// RuntimeConfig configures runtime watchdog, preview, and doctor behaviour.
type RuntimeConfig struct {
	WatchdogActiveProcs []string       `json:"watchdog_active_procs,omitempty"`
	PreviewPort         bool           `json:"preview_port,omitempty"`
	DoctorBinaries      []DoctorBinary `json:"doctor_binaries,omitempty"`
}

// ModelDefaults configures optional per-role default model identifiers for an Acorn.
type ModelDefaults struct {
	CoS    string `json:"cos,omitempty"`
	CTO    string `json:"cto,omitempty"`
	Worker string `json:"worker,omitempty"`
	Critic string `json:"critic,omitempty"`
}

// BackfillSpec configures declarative governance document backfilling for an Acorn.
type BackfillSpec struct {
	Description string   `json:"description,omitempty"`
	Artifacts   []string `json:"artifacts,omitempty"`
	Inputs      []string `json:"inputs,omitempty"`
	Provenance  []string `json:"provenance,omitempty"`
	Guardrails  []string `json:"guardrails,omitempty"`
	Prompt      string   `json:"prompt,omitempty"`
}

// RoutingConfig configures declarative self-describing routing metadata for an Acorn.
type RoutingConfig struct {
	WhenToUse    string   `json:"when_to_use,omitempty"`
	WhenNotToUse string   `json:"when_not_to_use,omitempty"`
	FileGlobs    []string `json:"file_globs,omitempty"`
	Signals      []string `json:"signals,omitempty"`
}

// Manifest represents the parsed acorn.json cartridge manifest.
type Manifest struct {
	Name          string         `json:"name"`
	Version       string         `json:"version,omitempty"`
	Tier          int            `json:"tier,omitempty"`
	Aliases       []string       `json:"aliases,omitempty"`
	Description   string         `json:"description,omitempty"`
	ArtifactMode  ArtifactMode   `json:"artifact_mode,omitempty"`
	Models        *ModelDefaults `json:"models,omitempty"`
	Routing       *RoutingConfig `json:"routing,omitempty"`
	GrantDefaults GrantDefaults  `json:"grant_defaults,omitempty"`
	Verify        VerifyConfig   `json:"verify,omitempty"`
	Runtime       RuntimeConfig  `json:"runtime,omitempty"`
	Backfill      *BackfillSpec  `json:"backfill,omitempty"`
}

// Skill represents a cartridge-bundled skill directory.
type Skill struct {
	Name  string
	Dir   string
	Files map[string][]byte
}

// Acorn holds a fully loaded and validated Acorn cartridge.
type Acorn struct {
	Manifest       Manifest
	Source         SourceKind
	RootDir        string
	LoadedViaAlias string
	Personas       map[string]string
	CriticRubric   string
	Skills         []Skill
}

// Summary provides lightweight metadata for cartridge listing.
type Summary struct {
	Name         string
	Version      string
	Tier         int
	Aliases      []string
	Description  string
	ArtifactMode ArtifactMode
	Source       SourceKind
	Routing      *RoutingConfig
}

// LoadOptions configures 3-tier cartridge discovery and loading.
type LoadOptions struct {
	OrgPackDir    string
	XDGConfigHome string
	HomeDir       string
	BuiltinFS     fs.FS
	Getenv        func(string) string
}
