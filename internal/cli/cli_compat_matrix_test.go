package cli

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func runCLIForTest(stdin io.Reader, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	argv := append([]string{"bsq"}, args...)
	code := runMain(argv, "v1.4.0-test", stdin, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestHelp_14VisibleCommandsAndFooter(t *testing.T) {
	visible := []string{
		"up", "down", "ls", "reset", "clip",
		"fleet", "web",
		"review", "report", "acorn",
		"install", "upgrade", "doctor", "version",
	}
	notVisible := []string{
		// 9 hidden
		"dash", "prs", "issues", "tests", "hook", "git-credential", "gh", "lsp", "release",
		// 5 internal
		"critic", "eval", "grant", "ledger", "repomap", "internal",
		// 11 deprecated soft aliases
		"summary", "stats", "retro", "verify-and-land", "mq", "lint", "spec",
		"standards", "backfill", "promote", "watch",
		// 2 extracted/deleted
		"orders", "acp",
	}

	for _, flag := range []string{"--help", "-h", "help"} {
		code, _, stderr := runCLIForTest(nil, flag)
		if code != 0 {
			t.Fatalf("bsq %s exit=%d, want 0", flag, code)
		}
		for _, cmd := range visible {
			if !strings.Contains(stderr, "\n  "+cmd+" ") {
				t.Errorf("bsq %s missing visible command %q:\n%s", flag, cmd, stderr)
			}
		}
		for _, cmd := range notVisible {
			if strings.Contains(stderr, "\n  "+cmd+" ") {
				t.Errorf("bsq %s leaked hidden/deprecated command %q:\n%s", flag, cmd, stderr)
			}
		}
		wantFooter := "Run 'bsq help --all' to list hidden pane, hook, and 'bsq internal' plumbing commands."
		if !strings.Contains(stderr, wantFooter) {
			t.Errorf("bsq %s missing footer %q:\n%s", flag, wantFooter, stderr)
		}
	}
}

func TestHelpAll_ShowsHiddenAndInternal(t *testing.T) {
	expected := []string{
		// 14 visible
		"up", "down", "ls", "reset", "clip",
		"fleet", "web", "review", "report", "acorn",
		"install", "upgrade", "doctor", "version",
		// 9 hidden
		"dash", "prs", "issues", "tests", "hook", "git-credential", "gh", "lsp", "release",
		// 5 internal
		"critic", "eval", "grant", "ledger", "repomap",
	}

	for _, args := range [][]string{{"help", "--all"}, {"--help", "--all"}} {
		code, _, stderr := runCLIForTest(nil, args...)
		if code != 0 {
			t.Fatalf("bsq %v exit=%d, want 0", args, code)
		}
		for _, cmd := range expected {
			if !strings.Contains(stderr, "\n  "+cmd+" ") {
				t.Errorf("bsq %v missing %q:\n%s", args, cmd, stderr)
			}
		}
		if !strings.Contains(stderr, "bsq internal <cmd>") {
			t.Errorf("bsq %v missing internal section header:\n%s", args, stderr)
		}
	}
}

func TestCompatMatrix_KeptVisibleAndNewSubcommands(t *testing.T) {
	cases := []struct {
		args     []string
		wantCode int
		wantOut  string
	}{
		// 13 kept visible + report
		{[]string{"up", "--help"}, 0, ""},
		{[]string{"down", "--help"}, 0, ""},
		{[]string{"ls", "--help"}, 0, ""},
		{[]string{"reset", "--help"}, 0, ""},
		{[]string{"clip", "--help"}, 0, ""},
		{[]string{"fleet", "--help"}, 0, ""},
		{[]string{"web", "--help"}, 0, ""},
		{[]string{"review", "--help"}, 0, ""},
		{[]string{"report", "--help"}, 0, ""},
		{[]string{"acorn", "--help"}, 0, ""},
		{[]string{"install", "--help"}, 0, ""},
		{[]string{"init", "--help"}, 0, ""},
		{[]string{"upgrade", "--help"}, 0, ""},
		{[]string{"doctor", "--help"}, 0, ""},
		{[]string{"version"}, 0, "bsq v1.4.0-test"},
		{[]string{"--version"}, 0, "bsq v1.4.0-test"},
		{[]string{"-v"}, 0, "bsq v1.4.0-test"},

		// New / consolidated subcommands
		{[]string{"fleet", "rollout", "--help"}, 2, ""},
		{[]string{"fleet", "promote", "--help"}, 0, ""},
		{[]string{"fleet", "watch", "--help"}, 0, ""},
		{[]string{"fleet", "acp"}, 2, ""},
		{[]string{"review", "drawer", "--help"}, 0, ""},
		{[]string{"review", "land", "--help"}, 0, ""},
		{[]string{"review", "mq", "--help"}, 0, ""},
		{[]string{"review", "lint", "--help"}, 0, ""},
		{[]string{"review", "spec", "--help"}, 0, ""},
		{[]string{"report", "summary", "--help"}, 0, ""},
		{[]string{"report", "stats", "--help"}, 0, ""},
		{[]string{"report", "retro", "--help"}, 0, ""},
		{[]string{"report", "unknown"}, 2, ""},
		{[]string{"acorn", "standards", "--help"}, 0, ""},
		{[]string{"acorn", "backfill", "--help"}, 0, ""},
		{[]string{"internal", "--help"}, 0, ""},
		{[]string{"internal", "critic", "--help"}, 0, ""},
		{[]string{"internal", "eval", "--help"}, 0, ""},
		{[]string{"internal", "grant", "--help"}, 0, ""},
		{[]string{"internal", "ledger", "--help"}, 0, ""},
		{[]string{"internal", "repomap", "--help"}, 0, ""},
		{[]string{"internal", "unknown"}, 2, ""},
	}

	for _, tc := range cases {
		code, stdout, stderr := runCLIForTest(nil, tc.args...)
		if code != tc.wantCode {
			t.Errorf("bsq %v exit=%d, want %d (stdout=%q stderr=%q)", tc.args, code, tc.wantCode, stdout, stderr)
		}
		if tc.wantOut != "" && !strings.Contains(stdout, tc.wantOut) {
			t.Errorf("bsq %v stdout=%q, want %q", tc.args, stdout, tc.wantOut)
		}
		if strings.Contains(stderr, "deprecated") {
			t.Errorf("bsq %v unexpectedly emitted deprecation stderr: %q", tc.args, stderr)
		}
	}
}

func TestCompatMatrix_PermanentSilentHiddenAndInternalAliases(t *testing.T) {
	// 9 permanent silent hidden commands
	silentHidden := []struct {
		args     []string
		stdin    string
		wantCode int
	}{
		{[]string{"dash", "--help"}, "", 0},
		{[]string{"prs", "--help"}, "", 0},
		{[]string{"issues", "--help"}, "", 0},
		{[]string{"tests", "--help"}, "", 0},
		{[]string{"hook", "working"}, "{}", 0},
		{[]string{"git-credential"}, "", 2},
		{[]string{"gh", "--help"}, "", 0},
		{[]string{"lsp", "--help"}, "", 0},
		{[]string{"release", "--help"}, "", 0},
	}
	for _, tc := range silentHidden {
		var stdin io.Reader
		if tc.stdin != "" {
			stdin = strings.NewReader(tc.stdin)
		}
		code, _, stderr := runCLIForTest(stdin, tc.args...)
		if code != tc.wantCode {
			t.Errorf("bsq %v exit=%d, want %d (stderr=%q)", tc.args, code, tc.wantCode, stderr)
		}
		if strings.Contains(stderr, "deprecated") {
			t.Errorf("permanent silent command %v emitted deprecation stderr: %q", tc.args, stderr)
		}
	}

	// 5 v1.4 silent internal compatibility aliases
	internalAliases := []string{"critic", "eval", "grant", "ledger", "repomap"}
	for _, cmd := range internalAliases {
		code, _, stderr := runCLIForTest(nil, cmd, "--help")
		if code != 0 {
			t.Errorf("bsq %s --help exit=%d, want 0 (stderr=%q)", cmd, code, stderr)
		}
		if strings.Contains(stderr, "deprecated") {
			t.Errorf("v1.4 silent internal alias %q emitted deprecation stderr: %q", cmd, stderr)
		}
	}
}

func TestCompatMatrix_11SoftAliasesAndSuppression(t *testing.T) {
	origIsTerm := isTerminalWriter
	isTerminalWriter = func(io.Writer) bool { return true }
	defer func() { isTerminalWriter = origIsTerm }()

	aliases := []struct {
		oldCmd string
		newCmd string
	}{
		{"summary", "report summary"},
		{"stats", "report stats"},
		{"retro", "report retro"},
		{"verify-and-land", "review land"},
		{"mq", "review mq"},
		{"lint", "review lint"},
		{"spec", "review spec"},
		{"standards", "acorn standards"},
		{"backfill", "acorn backfill"},
		{"promote", "fleet promote"},
		{"watch", "fleet watch"},
	}

	t.Setenv("BSQ_NO_DEPRECATION_WARNINGS", "")
	for _, tc := range aliases {
		code, _, stderr := runCLIForTest(nil, tc.oldCmd, "--help")
		if code != 0 {
			t.Errorf("bsq %s --help exit=%d, want 0 (stderr=%q)", tc.oldCmd, code, stderr)
		}
		want := "bsq: \"bsq " + tc.oldCmd + "\" is deprecated and will be removed in v2.0.0; use \"bsq " + tc.newCmd + "\" instead\n"
		if !strings.Contains(stderr, want) {
			t.Errorf("bsq %s --help stderr=%q, want deprecation %q", tc.oldCmd, stderr, want)
		}

		// Suppressed on JSON/JSONL flags
		for _, jsonArgs := range [][]string{
			{tc.oldCmd, "--help", "--json"},
			{tc.oldCmd, "--help", "--jsonl"},
			{tc.oldCmd, "--help", "--format", "json"},
			{tc.oldCmd, "--help", "--format=json"},
		} {
			_, _, jStderr := runCLIForTest(nil, jsonArgs...)
			if strings.Contains(jStderr, "deprecated") {
				t.Errorf("bsq %v should suppress deprecation warning, got %q", jsonArgs, jStderr)
			}
		}
	}

	// Suppressed via BSQ_NO_DEPRECATION_WARNINGS=1
	t.Setenv("BSQ_NO_DEPRECATION_WARNINGS", "1")
	for _, tc := range aliases {
		_, _, stderr := runCLIForTest(nil, tc.oldCmd, "--help")
		if strings.Contains(stderr, "deprecated") {
			t.Errorf("bsq %s with BSQ_NO_DEPRECATION_WARNINGS=1 should suppress deprecation, got %q", tc.oldCmd, stderr)
		}
	}

	// Special rule for watch: suppressed on non-TTY stderr even without env/json
	t.Setenv("BSQ_NO_DEPRECATION_WARNINGS", "")
	isTerminalWriter = func(io.Writer) bool { return false }
	code, _, stderr := runCLIForTest(nil, "watch", "--help")
	if code != 0 {
		t.Fatalf("bsq watch --help (non-TTY) exit=%d, want 0", code)
	}
	if strings.Contains(stderr, "deprecated") {
		t.Fatalf("bsq watch on non-TTY stderr should suppress deprecation, got %q", stderr)
	}
}

func TestCompatMatrix_OrdersAndACP(t *testing.T) {
	code, _, stderr := runCLIForTest(nil, "orders")
	if code == 0 {
		t.Fatalf("bsq orders exit=0, want non-zero")
	}
	if !strings.Contains(stderr, "bsq-orders") || !strings.Contains(stderr, "OS timers") {
		t.Fatalf("bsq orders missing migration notice: %q", stderr)
	}

	code, _, stderr = runCLIForTest(nil, "acp")
	if code != 2 {
		t.Fatalf("bsq acp exit=%d, want 2", code)
	}
	if !strings.Contains(stderr, `unknown subcommand "acp"`) {
		t.Fatalf("bsq acp stderr=%q, want unknown subcommand", stderr)
	}
}
