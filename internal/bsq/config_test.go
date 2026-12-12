package bsq

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testEnvMap(vals map[string]string) func(string) string {
	return func(key string) string { return vals[key] }
}

func testEnvLookup(m map[string]string) func(string) string {
	return func(key string) string { return m[key] }
}

func TestReadRepoEnvKey(t *testing.T) {
	if got := ReadRepoEnvKey("", "FOO"); got != "" {
		t.Fatalf("empty workdir: got %q, want empty", got)
	}

	dir := t.TempDir()
	if got := ReadRepoEnvKey(dir, "FOO"); got != "" {
		t.Fatalf("missing file: got %q, want empty", got)
	}

	content := `
# comment line
  # indented comment
PLAIN=alpha
export EXPORTED=beta
DOUBLE_QUOTED="gamma delta"
SINGLE_QUOTED='epsilon'
SPACED =  zeta  
`
	if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte(content), 0o644); err != nil {
		t.Fatalf("write bsq.env: %v", err)
	}

	cases := []struct {
		key  string
		want string
	}{
		{"PLAIN", "alpha"},
		{"EXPORTED", "beta"},
		{"DOUBLE_QUOTED", "gamma delta"},
		{"SINGLE_QUOTED", "epsilon"},
		{"SPACED", "zeta"},
		{"MISSING", ""},
	}
	for _, tc := range cases {
		if got := ReadRepoEnvKey(dir, tc.key); got != tc.want {
			t.Errorf("ReadRepoEnvKey(%q): got %q, want %q", tc.key, got, tc.want)
		}
	}
}

func TestResolveStringConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("TEST_KEY=from-file\n"), 0o644); err != nil {
		t.Fatalf("write bsq.env: %v", err)
	}
	env := map[string]string{"TEST_KEY": "from-env"}
	getenv := func(k string) string { return env[k] }

	if got := ResolveStringConfig(" from-flag ", dir, "TEST_KEY", "fallback", getenv); got != "from-flag" {
		t.Fatalf("explicit precedence: got %q, want from-flag", got)
	}
	if got := ResolveStringConfig("   ", dir, "TEST_KEY", "fallback", getenv); got != "from-env" {
		t.Fatalf("env precedence: got %q, want from-env", got)
	}
	env["TEST_KEY"] = "  "
	if got := ResolveStringConfig("", dir, "TEST_KEY", "fallback", getenv); got != "from-file" {
		t.Fatalf("file precedence: got %q, want from-file", got)
	}
	if got := ResolveStringConfig("", t.TempDir(), "TEST_KEY", "fallback", getenv); got != "fallback" {
		t.Fatalf("fallback: got %q, want fallback", got)
	}

	t.Setenv("TEST_NIL_GETENV_STR", "from-os-env")
	if got := ResolveStringConfig("", "", "TEST_NIL_GETENV_STR", "fallback", nil); got != "from-os-env" {
		t.Fatalf("nil getenv: got %q, want from-os-env", got)
	}
}

func TestResolveBoolConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("BOOL_KEY=OFF\n"), 0o644); err != nil {
		t.Fatalf("write bsq.env: %v", err)
	}

	falseVal := false
	trueVal := true
	env := map[string]string{"BOOL_KEY": "Yes"}
	getenv := func(k string) string { return env[k] }

	if got := ResolveBoolConfig(&falseVal, dir, "BOOL_KEY", true, getenv); got != false {
		t.Fatalf("explicit false should override env: got %v, want false", got)
	}
	if got := ResolveBoolConfig(&trueVal, dir, "BOOL_KEY", false, getenv); got != true {
		t.Fatalf("explicit true: got %v, want true", got)
	}
	if got := ResolveBoolConfig(nil, dir, "BOOL_KEY", false, getenv); got != true {
		t.Fatalf("env Yes should override file OFF: got %v, want true", got)
	}

	// Invalid env string falls through to bsq.env (OFF -> false).
	env["BOOL_KEY"] = "maybe"
	if got := ResolveBoolConfig(nil, dir, "BOOL_KEY", true, getenv); got != false {
		t.Fatalf("invalid env should fall through to file OFF: got %v, want false", got)
	}

	// Invalid file and env fall through to fallback.
	if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("BOOL_KEY=invalid\n"), 0o644); err != nil {
		t.Fatalf("write bsq.env: %v", err)
	}
	if got := ResolveBoolConfig(nil, dir, "BOOL_KEY", true, getenv); got != true {
		t.Fatalf("invalid env and file should fall through to fallback: got %v, want true", got)
	}

	for _, raw := range []string{"1", "true", "TRUE", "yes", "on", "On"} {
		env["BOOL_KEY"] = raw
		if !ResolveBoolConfig(nil, "", "BOOL_KEY", false, getenv) {
			t.Errorf("expected %q to parse as true", raw)
		}
	}
	for _, raw := range []string{"0", "false", "FALSE", "no", "off", "Off"} {
		env["BOOL_KEY"] = raw
		if ResolveBoolConfig(nil, "", "BOOL_KEY", true, getenv) {
			t.Errorf("expected %q to parse as false", raw)
		}
	}
}

func TestResolveInt64Config(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("INT_KEY=42\n"), 0o644); err != nil {
		t.Fatalf("write bsq.env: %v", err)
	}
	env := map[string]string{"INT_KEY": "99"}
	getenv := func(k string) string { return env[k] }

	if got := ResolveInt64Config(7, dir, "INT_KEY", 10, getenv); got != 7 {
		t.Fatalf("explicit > 0: got %d, want 7", got)
	}
	if got := ResolveInt64Config(0, dir, "INT_KEY", 10, getenv); got != 99 {
		t.Fatalf("env override: got %d, want 99", got)
	}
	env["INT_KEY"] = "-5"
	if got := ResolveInt64Config(-1, dir, "INT_KEY", 10, getenv); got != 42 {
		t.Fatalf("negative env should fall through to file: got %d, want 42", got)
	}
	env["INT_KEY"] = "not-a-number"
	if got := ResolveInt64Config(0, t.TempDir(), "INT_KEY", 10, getenv); got != 10 {
		t.Fatalf("fallback: got %d, want 10", got)
	}
}

func TestResolveDurationConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("DUR_KEY=7m\n"), 0o644); err != nil {
		t.Fatalf("write bsq.env: %v", err)
	}
	env := map[string]string{"DUR_KEY": "2m"}
	getenv := func(k string) string { return env[k] }

	explicit := 30 * time.Second
	if got := ResolveDurationConfig(&explicit, dir, "DUR_KEY", 5*time.Minute, false, getenv); got != 30*time.Second {
		t.Fatalf("explicit duration: got %s, want 30s", got)
	}

	zero := time.Duration(0)
	if got := ResolveDurationConfig(&zero, dir, "DUR_KEY", 5*time.Minute, true, getenv); got != 0 {
		t.Fatalf("explicit zero with allowZero=true: got %s, want 0", got)
	}
	if got := ResolveDurationConfig(&zero, dir, "DUR_KEY", 5*time.Minute, false, getenv); got != 2*time.Minute {
		t.Fatalf("explicit zero with allowZero=false should fall through to env: got %s, want 2m", got)
	}

	env["DUR_KEY"] = "-1m"
	if got := ResolveDurationConfig(nil, dir, "DUR_KEY", 5*time.Minute, false, getenv); got != 7*time.Minute {
		t.Fatalf("negative env should fall through to file: got %s, want 7m", got)
	}

	env["DUR_KEY"] = "bad"
	if got := ResolveDurationConfig(nil, t.TempDir(), "DUR_KEY", 5*time.Minute, false, getenv); got != 5*time.Minute {
		t.Fatalf("fallback: got %s, want 5m", got)
	}
}

func TestResolveNonNegativeInt64Config(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("NN_KEY=0\n"), 0o644); err != nil {
		t.Fatalf("write bsq.env: %v", err)
	}
	env := map[string]string{"NN_KEY": "5"}
	getenv := func(k string) string { return env[k] }

	zero := int64(0)
	if got := ResolveNonNegativeInt64Config(&zero, dir, "NN_KEY", 9, getenv); got != 0 {
		t.Fatalf("explicit zero: got %d, want 0", got)
	}
	neg := int64(-1)
	if got := ResolveNonNegativeInt64Config(&neg, dir, "NN_KEY", 9, getenv); got != 5 {
		t.Fatalf("negative explicit should fall through to env: got %d, want 5", got)
	}
	env["NN_KEY"] = "-2"
	if got := ResolveNonNegativeInt64Config(nil, dir, "NN_KEY", 9, getenv); got != 0 {
		t.Fatalf("negative env should fall through to file 0: got %d, want 0", got)
	}
	env["NN_KEY"] = "invalid"
	if got := ResolveNonNegativeInt64Config(nil, t.TempDir(), "NN_KEY", 9, getenv); got != 9 {
		t.Fatalf("fallback: got %d, want 9", got)
	}
}

func TestConfigXDGStatePaths(t *testing.T) {
	xdgEnv := func(k string) string {
		if k == "XDG_STATE_HOME" {
			return "/var/state/xdg"
		}
		return "/home/alice"
	}
	if got, want := DefaultGrantKeyPath(xdgEnv), filepath.Join("/var/state/xdg", "bsq", "grant.key"); got != want {
		t.Fatalf("DefaultGrantKeyPath(xdg): got %q, want %q", got, want)
	}
	if got, want := DefaultScratchRoot(xdgEnv), filepath.Join("/var/state/xdg", "bsq", "scratch"); got != want {
		t.Fatalf("DefaultScratchRoot(xdg): got %q, want %q", got, want)
	}

	homeEnv := func(k string) string {
		if k == "HOME" {
			return "/home/bob"
		}
		return ""
	}
	if got, want := DefaultGrantKeyPath(homeEnv), filepath.Join("/home/bob", ".local", "state", "bsq", "grant.key"); got != want {
		t.Fatalf("DefaultGrantKeyPath(home): got %q, want %q", got, want)
	}
	if got, want := DefaultScratchRoot(homeEnv), filepath.Join("/home/bob", ".local", "state", "bsq", "scratch"); got != want {
		t.Fatalf("DefaultScratchRoot(home): got %q, want %q", got, want)
	}
}

func TestConfigRegistryAllKeys(t *testing.T) {
	if DefaultTestTimeoutDefault != 3*time.Minute || DefaultTestTimeoutARM64 != 5*time.Minute {
		t.Fatalf("unexpected test timeout defaults: %v / %v", DefaultTestTimeoutDefault, DefaultTestTimeoutARM64)
	}
	if EnvTestTimeout != "BSQ_TEST_TIMEOUT" {
		t.Fatalf("unexpected EnvTestTimeout: %q", EnvTestTimeout)
	}

	t.Run("durations", func(t *testing.T) {
		cases := []struct {
			key      string
			def      time.Duration
			envVal   string
			envDur   time.Duration
			fileVal  string
			fileDur  time.Duration
			explicit time.Duration
		}{
			{EnvRexTimeout, DefaultRexTimeout, "9s", 9 * time.Second, "7s", 7 * time.Second, 2 * time.Second},
			{EnvRexCPTimeout, DefaultRexCPTimeout, "20s", 20 * time.Second, "12s", 12 * time.Second, 3 * time.Second},
			{EnvRexRunTimeout, DefaultRexRunTimeout, "45s", 45 * time.Second, "25s", 25 * time.Second, 4 * time.Second},
			{EnvRexReconnectInterval, DefaultRexReconnectInterval, "8s", 8 * time.Second, "6s", 6 * time.Second, 1 * time.Second},
			{EnvRexReconnectTimeout, DefaultRexReconnectTimeout, "60s", 60 * time.Second, "40s", 40 * time.Second, 10 * time.Second},
			{EnvClockSkewTolerance, DefaultClockSkewTolerance, "7s", 7 * time.Second, "4s", 4 * time.Second, 2 * time.Second},
			{EnvCriticTimeout, DefaultCriticTimeout, "6m", 6 * time.Minute, "3m", 3 * time.Minute, 1 * time.Minute},
			{EnvMQVerifyTimeout, DefaultMQVerifyTimeout, "8m", 8 * time.Minute, "4m", 4 * time.Minute, 2 * time.Minute},
			{EnvMQCheckInterval, DefaultMQCheckInterval, "20s", 20 * time.Second, "10s", 10 * time.Second, 5 * time.Second},
			{EnvWatchdogInterval, DefaultWatchdogInterval, "25s", 25 * time.Second, "12s", 12 * time.Second, 3 * time.Second},
			{EnvWatchdogStallAfter, DefaultWatchdogStallAfter, "8m", 8 * time.Minute, "4m", 4 * time.Minute, 1 * time.Minute},
			{EnvWatchdogBackoffBase, DefaultWatchdogBackoffBase, "45s", 45 * time.Second, "20s", 20 * time.Second, 5 * time.Second},
			{EnvReconcileGHTimeout, DefaultReconcileGHTimeout, "15s", 15 * time.Second, "8s", 8 * time.Second, 2 * time.Second},
			{EnvReapGrace, DefaultReapGrace, "4s", 4 * time.Second, "3s", 3 * time.Second, 1 * time.Second},
			{EnvIssuesPoll, DefaultIssuesPoll, "45s", 45 * time.Second, "20s", 20 * time.Second, 10 * time.Second},
		}
		for _, tc := range cases {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte(tc.key+"="+tc.fileVal+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			env := map[string]string{tc.key: tc.envVal}
			getenv := func(k string) string { return env[k] }
			if got := ResolveDurationConfig(&tc.explicit, dir, tc.key, tc.def, false, getenv); got != tc.explicit {
				t.Errorf("%s explicit: got %s, want %s", tc.key, got, tc.explicit)
			}
			if got := ResolveDurationConfig(nil, dir, tc.key, tc.def, false, getenv); got != tc.envDur {
				t.Errorf("%s env: got %s, want %s", tc.key, got, tc.envDur)
			}
			env[tc.key] = "invalid"
			if got := ResolveDurationConfig(nil, dir, tc.key, tc.def, false, getenv); got != tc.fileDur {
				t.Errorf("%s file fallthrough: got %s, want %s", tc.key, got, tc.fileDur)
			}
			if got := ResolveDurationConfig(nil, t.TempDir(), tc.key, tc.def, false, getenv); got != tc.def {
				t.Errorf("%s default: got %s, want %s", tc.key, got, tc.def)
			}
		}
	})

	t.Run("int64s", func(t *testing.T) {
		cases := []struct {
			key      string
			def      int64
			envVal   string
			envInt   int64
			fileVal  string
			fileInt  int64
			explicit int64
		}{
			{EnvFleetDiscoverConcurrency, DefaultFleetDiscoverConcurrency, "12", 12, "8", 8, 4},
			{EnvMaxParallelBuilders, DefaultMaxParallelBuilders, "5", 5, "3", 3, 1},
			{EnvRetroLast, DefaultRetroLast, "7", 7, "4", 4, 2},
			{EnvBoardMaxRetries, DefaultBoardMaxRetries, "6", 6, "2", 2, 1},
			{EnvCriticMaxAttempts, DefaultCriticMaxAttempts, "5", 5, "2", 2, 1},
			{EnvMQBatchSize, DefaultMQBatchSize, "8", 8, "6", 6, 2},
			{EnvMQFlakyRetries, DefaultMQFlakyRetries, "3", 3, "2", 2, 1},
			{EnvWatchdogMaxResets, DefaultWatchdogMaxResets, "5", 5, "2", 2, 1},
			{EnvLedgerCompactEvery, DefaultLedgerCompactEvery, "1000", 1000, "250", 250, 100},
			{EnvResetBriefingMaxBytes, DefaultResetBriefingMaxBytes, "12000", 12000, "10000", 10000, 8000},
			{EnvPortRangeStart, DefaultPortRangeStart, "30000", 30000, "25000", 25000, 21000},
			{EnvPortStride, DefaultPortStride, "20", 20, "16", 16, 8},
			{EnvPortMaxSlots, DefaultPortMaxSlots, "200", 200, "50", 50, 10},
			{EnvIssuesLimit, DefaultIssuesLimit, "120", 120, "80", 80, 25},
		}
		for _, tc := range cases {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte(tc.key+"="+tc.fileVal+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			env := map[string]string{tc.key: tc.envVal}
			getenv := func(k string) string { return env[k] }
			if got := ResolveInt64Config(tc.explicit, dir, tc.key, tc.def, getenv); got != tc.explicit {
				t.Errorf("%s explicit: got %d, want %d", tc.key, got, tc.explicit)
			}
			if got := ResolveInt64Config(0, dir, tc.key, tc.def, getenv); got != tc.envInt {
				t.Errorf("%s env: got %d, want %d", tc.key, got, tc.envInt)
			}
			env[tc.key] = "bad"
			if got := ResolveInt64Config(0, dir, tc.key, tc.def, getenv); got != tc.fileInt {
				t.Errorf("%s file fallthrough: got %d, want %d", tc.key, got, tc.fileInt)
			}
			if got := ResolveInt64Config(0, t.TempDir(), tc.key, tc.def, getenv); got != tc.def {
				t.Errorf("%s default: got %d, want %d", tc.key, got, tc.def)
			}
		}
	})

	t.Run("bools", func(t *testing.T) {
		cases := []struct {
			key string
			def bool
		}{
			{EnvStrictPolicy, DefaultStrictPolicy},
			{EnvCriticEnabled, DefaultCriticEnabled},
			{EnvCriticRevertCheck, DefaultCriticRevertCheck},
			{EnvAllowWildcardBind, DefaultAllowWildcardBind},
		}
		for _, tc := range cases {
			dir := t.TempDir()
			flipped := !tc.def
			fileStr := "false"
			if flipped {
				fileStr = "true"
			}
			if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte(tc.key+"="+fileStr+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			env := map[string]string{tc.key: fileStr}
			getenv := func(k string) string { return env[k] }
			if got := ResolveBoolConfig(&tc.def, dir, tc.key, tc.def, getenv); got != tc.def {
				t.Errorf("%s explicit: got %v, want %v", tc.key, got, tc.def)
			}
			if got := ResolveBoolConfig(nil, dir, tc.key, tc.def, getenv); got != flipped {
				t.Errorf("%s env: got %v, want %v", tc.key, got, flipped)
			}
			env[tc.key] = "invalid"
			if got := ResolveBoolConfig(nil, dir, tc.key, tc.def, getenv); got != flipped {
				t.Errorf("%s file fallthrough: got %v, want %v", tc.key, got, flipped)
			}
			if got := ResolveBoolConfig(nil, t.TempDir(), tc.key, tc.def, getenv); got != tc.def {
				t.Errorf("%s default: got %v, want %v", tc.key, got, tc.def)
			}
		}
	})

	t.Run("strings", func(t *testing.T) {
		cases := []struct {
			key      string
			def      string
			envVal   string
			fileVal  string
			explicit string
		}{
			{EnvGrantKeyPath, DefaultGrantKeyPath(nil), "/tmp/env.key", "/tmp/file.key", "/tmp/flag.key"},
			{EnvCriticBackend, DefaultCriticBackend, "claude", "agy", "custom"},
			{EnvCriticModel, DefaultCriticModel, "opus", "sonnet", "haiku"},
			{EnvCriticEffort, DefaultCriticEffort, "medium", "low", "max"},
			{EnvCriticRubric, DefaultCriticRubric, "/tmp/env-rubric.md", "/tmp/file-rubric.md", "/tmp/flag-rubric.md"},
			{EnvMQMergeMethod, DefaultMQMergeMethod, "rebase", "merge", "squash"},
			{EnvWatchdogActiveProcs, DefaultWatchdogActiveProcs, "go,cargo", "go", "make"},
			{EnvLedgerFsync, DefaultLedgerFsync, "interval", "none", "always"},
			{EnvScratchRoot, DefaultScratchRoot(nil), "/tmp/env-scratch", "/tmp/file-scratch", "/tmp/flag-scratch"},
		}
		for _, tc := range cases {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte(tc.key+"="+tc.fileVal+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			env := map[string]string{tc.key: tc.envVal}
			getenv := func(k string) string { return env[k] }
			if got := ResolveStringConfig(tc.explicit, dir, tc.key, tc.def, getenv); got != tc.explicit {
				t.Errorf("%s explicit: got %q, want %q", tc.key, got, tc.explicit)
			}
			if got := ResolveStringConfig("", dir, tc.key, tc.def, getenv); got != tc.envVal {
				t.Errorf("%s env: got %q, want %q", tc.key, got, tc.envVal)
			}
			env[tc.key] = ""
			if got := ResolveStringConfig("", dir, tc.key, tc.def, getenv); got != tc.fileVal {
				t.Errorf("%s file fallthrough: got %q, want %q", tc.key, got, tc.fileVal)
			}
			if got := ResolveStringConfig("", t.TempDir(), tc.key, tc.def, getenv); got != tc.def {
				t.Errorf("%s default: got %q, want %q", tc.key, got, tc.def)
			}
		}
	})
}

func TestWebConfigKeys(t *testing.T) {
	t.Run("durations_precedence_and_invalid", func(t *testing.T) {
		cases := []struct {
			key      string
			def      time.Duration
			envVal   string
			envDur   time.Duration
			fileVal  string
			fileDur  time.Duration
			explicit time.Duration
		}{
			{EnvWebPollInterval, DefaultWebPollInterval, "5s", 5 * time.Second, "3s", 3 * time.Second, 1 * time.Second},
			{EnvWebPushDelay, DefaultWebPushDelay, "2500ms", 2500 * time.Millisecond, "1800ms", 1800 * time.Millisecond, 500 * time.Millisecond},
			{EnvWebPushTTL, DefaultWebPushTTL, "2h", 2 * time.Hour, "30m", 30 * time.Minute, 10 * time.Minute},
		}
		for _, tc := range cases {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte(tc.key+"="+tc.fileVal+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			env := map[string]string{tc.key: tc.envVal}
			getenv := func(k string) string { return env[k] }

			if got := ResolveDurationConfig(&tc.explicit, dir, tc.key, tc.def, false, getenv); got != tc.explicit {
				t.Errorf("%s explicit: got %s, want %s", tc.key, got, tc.explicit)
			}
			if got := ResolveDurationConfig(nil, dir, tc.key, tc.def, false, getenv); got != tc.envDur {
				t.Errorf("%s env: got %s, want %s", tc.key, got, tc.envDur)
			}
			for _, bad := range []string{"not-a-duration", "0s", "-5s"} {
				env[tc.key] = bad
				if got := ResolveDurationConfig(nil, dir, tc.key, tc.def, false, getenv); got != tc.fileDur {
					t.Errorf("%s invalid env %q: got %s, want file %s", tc.key, bad, got, tc.fileDur)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte(tc.key+"=0s\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if got := ResolveDurationConfig(nil, dir, tc.key, tc.def, false, getenv); got != tc.def {
				t.Errorf("%s invalid env+file: got %s, want default %s", tc.key, got, tc.def)
			}
		}
	})

	t.Run("strings_precedence", func(t *testing.T) {
		cases := []struct {
			key      string
			def      string
			envVal   string
			fileVal  string
			explicit string
		}{
			{EnvWebListenAddr, DefaultWebListenAddr, "127.0.0.1:19510", "127.0.0.1:19520", "127.0.0.1:19530"},
			{EnvWebPublicOrigin, DefaultWebPublicOrigin, "https://env.ts.net", "https://file.ts.net", "https://flag.ts.net"},
			{EnvWebBasePath, DefaultWebBasePath, "/env-path", "/file-path", "/flag-path"},
			{EnvWebVAPIDSubject, DefaultWebVAPIDSubject, "mailto:env@example.com", "mailto:file@example.com", "https://example.com"},
			{EnvWebBiometric, DefaultWebBiometric, "approvals", "destructive", "approvals"},
		}
		for _, tc := range cases {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte(tc.key+"="+tc.fileVal+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			env := map[string]string{tc.key: tc.envVal}
			getenv := func(k string) string { return env[k] }

			if got := ResolveStringConfig(tc.explicit, dir, tc.key, tc.def, getenv); got != tc.explicit {
				t.Errorf("%s explicit: got %q, want %q", tc.key, got, tc.explicit)
			}
			if got := ResolveStringConfig("", dir, tc.key, tc.def, getenv); got != tc.envVal {
				t.Errorf("%s env: got %q, want %q", tc.key, got, tc.envVal)
			}
			env[tc.key] = "   "
			if got := ResolveStringConfig("", dir, tc.key, tc.def, getenv); got != tc.fileVal {
				t.Errorf("%s blank env fallthrough: got %q, want %q", tc.key, got, tc.fileVal)
			}
			if got := ResolveStringConfig("", t.TempDir(), tc.key, tc.def, getenv); got != tc.def {
				t.Errorf("%s default: got %q, want %q", tc.key, got, tc.def)
			}
		}
	})

	t.Run("resolve_web_config_origin_autodiscovery", func(t *testing.T) {
		dir := t.TempDir()
		emptyEnv := func(string) string { return "" }

		discovered := ResolveWebConfig(dir, WebConfig{}, emptyEnv, func() string {
			return "https://box.tail123.ts.net"
		})
		if discovered.PublicOrigin != "https://box.tail123.ts.net" {
			t.Fatalf("autodiscovered origin: got %q, want https://box.tail123.ts.net", discovered.PublicOrigin)
		}
		if discovered.ListenAddr != DefaultWebListenAddr ||
			discovered.BasePath != DefaultWebBasePath ||
			discovered.PollInterval != DefaultWebPollInterval ||
			discovered.PushDelay != DefaultWebPushDelay ||
			discovered.PushTTL != DefaultWebPushTTL ||
			discovered.VAPIDSubject != DefaultWebVAPIDSubject ||
			discovered.Biometric != DefaultWebBiometric {
			t.Fatalf("unexpected defaults: %+v", discovered)
		}

		for _, valid := range []string{"off", "approvals", "destructive", "  DESTRUCTIVE "} {
			if got, err := ValidateWebBiometric(valid); err != nil || got == "" {
				t.Fatalf("ValidateWebBiometric(%q) unexpected err=%v got=%q", valid, err, got)
			}
		}
		if _, err := ValidateWebBiometric("invalid-mode"); err == nil {
			t.Fatal("expected ValidateWebBiometric(\"invalid-mode\") to fail")
		}

		// Explicit/env origin skips discovery.
		called := false
		explicit := ResolveWebConfig(dir, WebConfig{PublicOrigin: "https://custom.ts.net"}, emptyEnv, func() string {
			called = true
			return "https://should-not-use.ts.net"
		})
		if called || explicit.PublicOrigin != "https://custom.ts.net" {
			t.Fatalf("expected explicit origin without discovery, got %q (called=%v)", explicit.PublicOrigin, called)
		}
	})
}

func TestDiscoverTailscaleOrigin(t *testing.T) {
	// Self.DNSName wins over stale CertDomains[0], and trailing dot is stripped.
	preferred := DiscoverTailscaleOrigin(func(name string, args ...string) ([]byte, error) {
		if name != "tailscale" || len(args) != 2 || args[0] != "status" || args[1] != "--json" {
			t.Fatalf("unexpected command: %s %v", name, args)
		}
		return []byte(`{"Self":{"DNSName":"daves-macbook-pro.tail58a04f.ts.net."},"CertDomains":["daves-macbook-pro.tapir-draco.ts.net"]}`), nil
	})
	if preferred != "https://daves-macbook-pro.tail58a04f.ts.net" {
		t.Fatalf("got %q, want https://daves-macbook-pro.tail58a04f.ts.net", preferred)
	}

	// Falls back to CertDomains[0] when Self.DNSName is empty.
	got := DiscoverTailscaleOrigin(func(name string, args ...string) ([]byte, error) {
		return []byte(`{"Self":{"DNSName":""},"CertDomains":["pi.tailnet-abc.ts.net."]}`), nil
	})
	if got != "https://pi.tailnet-abc.ts.net" {
		t.Fatalf("got %q, want https://pi.tailnet-abc.ts.net", got)
	}

	// Rejects non-*.ts.net and invalid hosts.
	for _, payload := range []string{
		`{"Self":{"DNSName":"evil.example.com"},"CertDomains":["also-bad.com"]}`,
		`{"Self":{"DNSName":"bad host.ts.net"},"CertDomains":["ts.net"]}`,
		`{"Self":{"DNSName":"..ts.net"},"CertDomains":["bad/path.ts.net"]}`,
		`{"CertDomains":[]}`,
	} {
		if bad := DiscoverTailscaleOrigin(func(string, ...string) ([]byte, error) {
			return []byte(payload), nil
		}); bad != "" {
			t.Fatalf("expected empty for payload %s, got %q", payload, bad)
		}
	}

	if empty := DiscoverTailscaleOrigin(func(string, ...string) ([]byte, error) {
		return nil, os.ErrNotExist
	}); empty != "" {
		t.Fatalf("expected empty on error, got %q", empty)
	}
}

func TestNormalizeWebBasePath(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"", "/bsq"},
		{"/", "/"},
		{"bsq", "/bsq"},
		{"/bsq", "/bsq"},
		{"/bsq/", "/bsq"},
		{"flightdeck", "/flightdeck"},
		{"/flightdeck", "/flightdeck"},
		{"/flightdeck/", "/flightdeck"},
		{"/custom/nested/", "/custom/nested"},
		{"custom/nested", "/custom/nested"},
	}
	for _, tc := range valid {
		got, err := NormalizeWebBasePath(tc.in)
		if err != nil {
			t.Fatalf("NormalizeWebBasePath(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeWebBasePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"..",
		"/..",
		"/flightdeck/../other",
		"/flightdeck/.",
		"/flight deck",
		" /flightdeck",
		"/flightdeck?foo=1",
		"/flightdeck#frag",
		"/flightdeck//sub",
		`/flightdeck\sub`,
	}
	for _, raw := range invalid {
		if got, err := NormalizeWebBasePath(raw); err == nil {
			t.Fatalf("NormalizeWebBasePath(%q) expected error, got %q", raw, got)
		}
	}
}

func TestConfigPrecedence(t *testing.T) {
	dir := t.TempDir()
	dotBsqEnv := filepath.Join(dir, ".bsq.env")
	bsqEnv := filepath.Join(dir, "bsq.env")

	if err := os.WriteFile(dotBsqEnv, []byte("BSQ_PROJECT=dotbsq-key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ResolveStringConfig("", dir, "BSQ_PROJECT", "default-proj", func(string) string { return "" }); got != "dotbsq-key" {
		t.Fatalf(".bsq.env BSQ_*: got %q", got)
	}

	if err := os.WriteFile(bsqEnv, []byte("BSQ_PROJECT=bsq-file-key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ResolveStringConfig("", dir, "BSQ_PROJECT", "default-proj", func(string) string { return "" }); got != "bsq-file-key" {
		t.Fatalf("bsq.env BSQ_*: got %q", got)
	}

	env := map[string]string{"BSQ_PROJECT": "env-bsq-key"}
	getenv := func(k string) string { return env[k] }
	if got := ResolveStringConfig("", dir, "BSQ_PROJECT", "default-proj", getenv); got != "env-bsq-key" {
		t.Fatalf("BSQ_* env: got %q", got)
	}

	if got := ResolveStringConfig("explicit-proj", dir, "BSQ_PROJECT", "default-proj", getenv); got != "explicit-proj" {
		t.Fatalf("explicit: got %q", got)
	}

	// Also verify bool, int64, and duration precedence.
	if err := os.WriteFile(dotBsqEnv, []byte("BSQ_STRICT_POLICY=false\nBSQ_MQ_BATCH_SIZE=7\nBSQ_TEST_TIMEOUT=9m\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ResolveBoolConfig(nil, dir, EnvStrictPolicy, true, func(string) string { return "" }); got {
		t.Fatal("expected BSQ_STRICT_POLICY=false from .bsq.env")
	}
	if got := ResolveInt64Config(0, dir, EnvMQBatchSize, 4, func(string) string { return "" }); got != 7 {
		t.Fatalf("expected BSQ_MQ_BATCH_SIZE=7 from .bsq.env, got %d", got)
	}
	if got := ResolveDurationConfig(nil, dir, EnvTestTimeout, 3*time.Minute, false, func(string) string { return "" }); got != 9*time.Minute {
		t.Fatalf("expected BSQ_TEST_TIMEOUT=9m from .bsq.env, got %v", got)
	}
}

func TestResolveStateFileAndRepoStatePath(t *testing.T) {
	xdgRoot := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_STATE_HOME" {
			return xdgRoot
		}
		return ""
	}

	// 1. Fresh install defaults to $XDG_STATE_HOME/bsq/<file>.
	wantFresh := filepath.Join(xdgRoot, "bsq", "grant.key")
	if got := ResolveStateFile(getenv, "grant.key"); got != wantFresh {
		t.Fatalf("fresh state file = %q, want %q", got, wantFresh)
	}

	// 2. Always resolves to $XDG_STATE_HOME/bsq/<file> even if legacy flightdeck exists.
	legacyFile := filepath.Join(xdgRoot, "flightdeck", "grant.key")
	if err := os.MkdirAll(filepath.Dir(legacyFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyFile, []byte("legacy-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ResolveStateFile(getenv, "grant.key"); got != wantFresh {
		t.Fatalf("expected bsq path %q, got %q", wantFresh, got)
	}

	// Repo-local state always resolves to .bsq/.
	repo := t.TempDir()
	wantRepoFresh := filepath.Join(repo, ".bsq", "mq", "queue.json")
	if got := ResolveRepoStatePath(repo, "mq", "queue.json"); got != wantRepoFresh {
		t.Fatalf("fresh repo state = %q, want %q", got, wantRepoFresh)
	}
}

func TestResolveLedgerDirAndRepoPaths(t *testing.T) {
	repo := t.TempDir()

	// Fresh repo defaults to .bsq.
	if got, want := ResolveLedgerDir(repo), filepath.Join(repo, ".bsq"); got != want {
		t.Fatalf("fresh ResolveLedgerDir = %q, want %q", got, want)
	}

	// Legacy .flightdeck/ledger.jsonl is ignored; ResolveLedgerDir always returns .bsq.
	if err := os.MkdirAll(filepath.Join(repo, ".flightdeck"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".flightdeck", "ledger.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, want := ResolveLedgerDir(repo), filepath.Join(repo, ".bsq"); got != want {
		t.Fatalf("ResolveLedgerDir = %q, want %q", got, want)
	}

	// Once .bsq/ledger.jsonl exists, .bsq is still returned.
	if err := os.MkdirAll(filepath.Join(repo, ".bsq"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".bsq", "ledger.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, want := ResolveLedgerDir(repo), filepath.Join(repo, ".bsq"); got != want {
		t.Fatalf("bsq ledger preferred: ResolveLedgerDir = %q, want %q", got, want)
	}
}

func TestResolveCoSWarnCtxAndVerifyLandMaxBounces(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".bsq.env"), []byte("BSQ_COS_WARN_CTX=170000\nBSQ_VERIFY_LAND_MAX_BOUNCES=5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nilEnv := func(string) string { return "" }
	if got := ResolveCoSWarnCtx(0, t.TempDir(), nilEnv); got != DefaultCoSWarnCtx {
		t.Fatalf("default ResolveCoSWarnCtx = %d, want %d", got, DefaultCoSWarnCtx)
	}
	if got := ResolveVerifyLandMaxBounces(0, t.TempDir(), nilEnv); got != DefaultVerifyLandMaxBounces {
		t.Fatalf("default ResolveVerifyLandMaxBounces = %d, want %d", got, DefaultVerifyLandMaxBounces)
	}

	if got := ResolveCoSWarnCtx(0, dir, nilEnv); got != 170_000 {
		t.Fatalf(".bsq.env ResolveCoSWarnCtx = %d, want 170000", got)
	}
	if got := ResolveVerifyLandMaxBounces(0, dir, nilEnv); got != 5 {
		t.Fatalf(".bsq.env ResolveVerifyLandMaxBounces = %d, want 5", got)
	}

	if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("BSQ_COS_WARN_CTX=160000\nBSQ_VERIFY_LAND_MAX_BOUNCES=4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ResolveCoSWarnCtx(0, dir, nilEnv); got != 160_000 {
		t.Fatalf("bsq.env ResolveCoSWarnCtx = %d, want 160000", got)
	}
	if got := ResolveVerifyLandMaxBounces(0, dir, nilEnv); got != 4 {
		t.Fatalf("bsq.env ResolveVerifyLandMaxBounces = %d, want 4", got)
	}

	env := testEnvMap(map[string]string{
		"BSQ_COS_WARN_CTX":            "190000",
		"BSQ_VERIFY_LAND_MAX_BOUNCES": "6",
	})
	if got := ResolveCoSWarnCtx(0, dir, env); got != 190_000 {
		t.Fatalf("BSQ_ env ResolveCoSWarnCtx = %d, want 190000", got)
	}
	if got := ResolveVerifyLandMaxBounces(0, dir, env); got != 6 {
		t.Fatalf("BSQ_ env ResolveVerifyLandMaxBounces = %d, want 6", got)
	}
	if got := ResolveCoSWarnCtx(125_000, dir, env); got != 125_000 {
		t.Fatalf("explicit ResolveCoSWarnCtx = %d, want 125000", got)
	}
	if got := ResolveVerifyLandMaxBounces(2, dir, env); got != 2 {
		t.Fatalf("explicit ResolveVerifyLandMaxBounces = %d, want 2", got)
	}
}

func TestStateWorktreesDir(t *testing.T) {
	xdg := t.TempDir()
	got := StateWorktreesDir(testEnvMap(map[string]string{"XDG_STATE_HOME": xdg}))
	want := filepath.Join(xdg, "bsq", "worktrees")
	if got != want {
		t.Fatalf("StateWorktreesDir(XDG) = %q, want %q", got, want)
	}

	home := t.TempDir()
	gotHome := StateWorktreesDir(testEnvMap(map[string]string{"HOME": home}))
	wantHome := filepath.Join(home, ".local", "state", "bsq", "worktrees")
	if gotHome != wantHome {
		t.Fatalf("StateWorktreesDir(HOME) = %q, want %q", gotHome, wantHome)
	}
}

func TestResolveOrgPackDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".bsq.env"), []byte("BSQ_ORG_PACK_DIR=/from-dotbsq\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("BSQ_ORG_PACK_DIR=/from-bsq-file\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := ResolveOrgPackDir("", t.TempDir(), func(string) string { return "" }); got != "" {
		t.Fatalf("expected empty default, got %q", got)
	}
	if got := ResolveOrgPackDir("", dir, func(string) string { return "" }); got != "/from-bsq-file" {
		t.Fatalf("expected bsq.env precedence, got %q", got)
	}
	env := testEnvMap(map[string]string{
		"BSQ_ORG_PACK_DIR": "/from-bsq-env",
	})
	if got := ResolveOrgPackDir("", dir, env); got != "/from-bsq-env" {
		t.Fatalf("expected BSQ_ORG_PACK_DIR env precedence, got %q", got)
	}
	if got := ResolveOrgPackDir("/from-flag", dir, env); got != "/from-flag" {
		t.Fatalf("expected explicit flag precedence, got %q", got)
	}
}

func TestEnvGHAppConstantsAndDualKeys(t *testing.T) {
	cases := []struct {
		got  string
		want string
	}{
		{EnvGHAppID, "BSQ_GH_APP_ID"},
		{EnvGHAppInstallationID, "BSQ_GH_APP_INSTALLATION_ID"},
		{EnvGHAppPrivateKeyPath, "BSQ_GH_APP_PRIVATE_KEY_PATH"},
		{EnvGHAppConfigDir, "BSQ_GH_APP_CONFIG_DIR"},
		{EnvGHAppAPIBaseURL, "BSQ_GH_APP_API_BASE_URL"},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Fatalf("constant = %q, want %q", tc.got, tc.want)
		}
	}
}

func TestResolveWatchConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".bsq.env"), []byte(
		"BSQ_WATCH_REPOS=org/legacy1, org/legacy2\n"+
			"BSQ_WATCH_INTERVAL=45s\n"+
			"BSQ_WATCH_LABEL=legacy:ready\n"+
			"BSQ_WATCH_MAX_CONCURRENT=3\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte(
		"BSQ_WATCH_REPOS=org/bsq1, org/bsq2\n"+
			"BSQ_WATCH_INTERVAL=30s\n"+
			"BSQ_WATCH_LABEL=bsq:go\n"+
			"BSQ_WATCH_MAX_CONCURRENT=4\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	nilEnv := func(string) string { return "" }
	def := ResolveWatchConfig(t.TempDir(), WatchConfig{}, nilEnv)
	if def.Interval != DefaultWatchInterval || def.Label != DefaultWatchLabel || def.MaxConcurrent != DefaultWatchMaxConcurrent {
		t.Fatalf("unexpected defaults: %+v", def)
	}

	fromFile := ResolveWatchConfig(dir, WatchConfig{}, nilEnv)
	if len(fromFile.Repos) != 2 || fromFile.Repos[0] != "org/bsq1" || fromFile.Repos[1] != "org/bsq2" {
		t.Fatalf("expected bsq.env repos, got %+v", fromFile.Repos)
	}
	if fromFile.Interval != 30*time.Second || fromFile.Label != "bsq:go" || fromFile.MaxConcurrent != 4 {
		t.Fatalf("expected bsq.env watch config, got %+v", fromFile)
	}

	env := testEnvMap(map[string]string{
		"BSQ_WATCH_REPOS":          "org/env1, org/env2, org/env1",
		"BSQ_WATCH_INTERVAL":       "90s",
		"BSQ_WATCH_LABEL":          "env:ready",
		"BSQ_WATCH_MAX_CONCURRENT": "5",
	})
	fromEnv := ResolveWatchConfig(dir, WatchConfig{}, env)
	if len(fromEnv.Repos) != 2 || fromEnv.Repos[0] != "org/env1" || fromEnv.Repos[1] != "org/env2" {
		t.Fatalf("expected deduplicated env repos, got %+v", fromEnv.Repos)
	}
	if fromEnv.Interval != 90*time.Second || fromEnv.Label != "env:ready" || fromEnv.MaxConcurrent != 5 {
		t.Fatalf("expected env watch config, got %+v", fromEnv)
	}

	explicit := ResolveWatchConfig(dir, WatchConfig{
		Repos:         []string{"org/explicit"},
		Interval:      15 * time.Second,
		Label:         "explicit:ready",
		MaxConcurrent: 1,
	}, env)
	if len(explicit.Repos) != 1 || explicit.Repos[0] != "org/explicit" || explicit.Interval != 15*time.Second || explicit.Label != "explicit:ready" || explicit.MaxConcurrent != 1 {
		t.Fatalf("expected explicit precedence, got %+v", explicit)
	}
}

func TestResolveAcorn(t *testing.T) {
	dir := t.TempDir()
	nilEnv := func(string) string { return "" }

	if got := ResolveAcorn("", t.TempDir(), nilEnv); got != "" {
		t.Fatalf("expected empty default, got %q", got)
	}

	if err := os.WriteFile(filepath.Join(dir, ".bsq.env"), []byte("BSQ_ACORN=from-dotbsq-file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ResolveAcorn("", dir, nilEnv); got != "from-dotbsq-file" {
		t.Fatalf("expected .bsq.env precedence, got %q", got)
	}

	if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("BSQ_ACORN=from-bsq-file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ResolveAcorn("", dir, nilEnv); got != "from-bsq-file" {
		t.Fatalf("expected bsq.env precedence, got %q", got)
	}

	bsqEnv := testEnvMap(map[string]string{
		"BSQ_ACORN": "from-bsq-env",
	})
	if got := ResolveAcorn("", dir, bsqEnv); got != "from-bsq-env" {
		t.Fatalf("expected BSQ_ACORN env precedence, got %q", got)
	}

	if got := ResolveAcorn("from-explicit", dir, bsqEnv); got != "from-explicit" {
		t.Fatalf("expected explicit precedence, got %q", got)
	}
}

func TestResolveTrustedActors_SixTierPrecedence(t *testing.T) {
	dir := t.TempDir()
	nilEnv := func(string) string { return "" }

	if got := ResolveTrustedActors(nil, t.TempDir(), nilEnv); len(got) != 0 {
		t.Fatalf("expected empty default, got %v", got)
	}

	if err := os.WriteFile(filepath.Join(dir, ".bsq.env"), []byte("BSQ_TRUSTED_ACTORS= Alice , bob \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ResolveTrustedActors(nil, dir, nilEnv); len(got) != 2 || got[0] != "alice" || got[1] != "bob" {
		t.Fatalf("expected .bsq.env precedence, got %v", got)
	}

	if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("BSQ_TRUSTED_ACTORS=Carol, carol, Dave\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ResolveTrustedActors(nil, dir, nilEnv); len(got) != 2 || got[0] != "carol" || got[1] != "dave" {
		t.Fatalf("expected bsq.env precedence with dedup/lowercase, got %v", got)
	}

	bsqEnv := testEnvMap(map[string]string{
		"BSQ_TRUSTED_ACTORS": "Frank, frank",
	})
	if got := ResolveTrustedActors(nil, dir, bsqEnv); len(got) != 1 || got[0] != "frank" {
		t.Fatalf("expected BSQ_TRUSTED_ACTORS env precedence, got %v", got)
	}

	if got := ResolveTrustedActors([]string{"Grace, Heidi"}, dir, bsqEnv); len(got) != 2 || got[0] != "grace" || got[1] != "heidi" {
		t.Fatalf("expected explicit precedence, got %v", got)
	}
}

func TestIsTrustedActor_FailClosedAndBotRejection(t *testing.T) {
	allowlist := []string{"trusted-dev", "dependabot[bot]", "app/github-actions"}

	cases := []struct {
		name        string
		login       string
		actorType   string
		assoc       string
		repoOwner   string
		allowlist   []string
		wantTrusted bool
	}{
		{name: "empty login fails closed", login: "", assoc: "OWNER", repoOwner: "owner", allowlist: allowlist, wantTrusted: false},
		{name: "whitespace login fails closed", login: "   ", assoc: "OWNER", repoOwner: "owner", allowlist: allowlist, wantTrusted: false},
		{name: "bot type rejected even with OWNER and allowlist", login: "trusted-dev", actorType: "Bot", assoc: "OWNER", repoOwner: "trusted-dev", allowlist: allowlist, wantTrusted: false},
		{name: "dependabot[bot] rejected even if allowlisted", login: "dependabot[bot]", actorType: "User", assoc: "OWNER", allowlist: allowlist, wantTrusted: false},
		{name: "app/dependabot rejected", login: "app/dependabot", actorType: "User", assoc: "COLLABORATOR", allowlist: allowlist, wantTrusted: false},
		{name: "github-actions[bot] rejected", login: "github-actions[bot]", actorType: "Bot", assoc: "NONE", allowlist: allowlist, wantTrusted: false},
		{name: "OWNER association allowed for human", login: "maintainer", actorType: "User", assoc: "OWNER", repoOwner: "org", allowlist: nil, wantTrusted: true},
		{name: "repo owner match allowed case-insensitive", login: "OrgOwner", actorType: "User", assoc: "NONE", repoOwner: "orgowner", allowlist: nil, wantTrusted: true},
		{name: "allowlist match allowed case-insensitive", login: "Trusted-Dev", actorType: "User", assoc: "CONTRIBUTOR", repoOwner: "org", allowlist: allowlist, wantTrusted: true},
		{name: "untrusted external user rejected", login: "external-attacker", actorType: "User", assoc: "NONE", repoOwner: "org", allowlist: allowlist, wantTrusted: false},
		{name: "collaborator not in allowlist rejected", login: "random-collab", actorType: "User", assoc: "COLLABORATOR", repoOwner: "org", allowlist: allowlist, wantTrusted: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := IsTrustedActor(tc.login, tc.actorType, tc.assoc, tc.repoOwner, tc.allowlist)
			if got != tc.wantTrusted {
				t.Fatalf("IsTrustedActor(%q, %q, %q, %q) = %v, want %v", tc.login, tc.actorType, tc.assoc, tc.repoOwner, got, tc.wantTrusted)
			}
		})
	}
}

func TestRepoEnvFileNames_DefensiveCopy(t *testing.T) {
	names := RepoEnvFileNames()
	if len(names) != 2 || names[0] != PrimaryEnvFileName || names[1] != ".bsq.env" {
		t.Fatalf("unexpected RepoEnvFileNames: %v", names)
	}
	names[0] = "mutated.env"
	if again := RepoEnvFileNames(); again[0] != PrimaryEnvFileName {
		t.Fatalf("RepoEnvFileNames was mutated: %v", again)
	}
}

func TestRepoEnvFilePrecedence_BsqEnvOverDotBsqEnv(t *testing.T) {
	emptyEnv := func(string) string { return "" }

	t.Run("bsq.env beats .bsq.env", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".bsq.env"), []byte("BSQ_PROJECT=from-dotbsq\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := ReadRepoEnvKey(dir, "BSQ_PROJECT"); got != "from-dotbsq" {
			t.Fatalf("ReadRepoEnvKey = %q, want from-dotbsq", got)
		}
		if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("BSQ_PROJECT=from-bsq\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := ReadRepoEnvKey(dir, "BSQ_PROJECT"); got != "from-bsq" {
			t.Fatalf("ReadRepoEnvKey = %q, want from-bsq", got)
		}
		if got := ResolveStringConfig("", dir, "BSQ_PROJECT", "fallback", emptyEnv); got != "from-bsq" {
			t.Fatalf("ResolveStringConfig = %q, want from-bsq", got)
		}
	})
}

func TestReadEnvFileKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.env")
	if err := os.WriteFile(path, []byte("BSQ_ACORN=canonical-acorn\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ReadEnvFileKey(path, "BSQ_ACORN"); got != "canonical-acorn" {
		t.Fatalf("ReadEnvFileKey = %q, want canonical-acorn", got)
	}
	if got := ReadEnvFileKey(path, "MISSING_KEY"); got != "" {
		t.Fatalf("ReadEnvFileKey(MISSING_KEY) = %q, want empty", got)
	}
	if got := ReadEnvFileKey("", "BSQ_ACORN"); got != "" {
		t.Fatalf("ReadEnvFileKey(empty path) = %q, want empty", got)
	}
}

func TestResolveProjectEnvPath(t *testing.T) {
	t.Run("XDG_CONFIG_HOME overrides homeDir", func(t *testing.T) {
		got := ResolveProjectEnvPath("alpha", "/ignored/home", testEnvMap(map[string]string{
			"XDG_CONFIG_HOME": "/tmp/xdg-cfg",
		}))
		want := filepath.Join("/tmp/xdg-cfg", "bsq", "projects", "alpha.env")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("uses homeDir when XDG_CONFIG_HOME is unset", func(t *testing.T) {
		got := ResolveProjectEnvPath("alpha", "/Users/example", func(string) string { return "" })
		want := filepath.Join("/Users/example", ".config", "bsq", "projects", "alpha.env")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("falls back to HOME or os.UserHomeDir when homeDir is empty", func(t *testing.T) {
		got := ResolveProjectEnvPath("alpha", "", testEnvMap(map[string]string{
			"HOME": "/tmp/fake-home",
		}))
		want := filepath.Join("/tmp/fake-home", ".config", "bsq", "projects", "alpha.env")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}

		sysHome, err := os.UserHomeDir()
		if err == nil && sysHome != "" {
			gotSys := ResolveProjectEnvPath("alpha", "", func(string) string { return "" })
			wantSys := filepath.Join(sysHome, ".config", "bsq", "projects", "alpha.env")
			if gotSys != wantSys {
				t.Fatalf("got %q, want %q", gotSys, wantSys)
			}
		}
	})

	t.Run("empty or invalid project returns empty string", func(t *testing.T) {
		if got := ResolveProjectEnvPath("", "/Users/example", func(string) string { return "" }); got != "" {
			t.Fatalf("empty project: got %q, want empty", got)
		}
		if got := ResolveProjectEnvPath("../bad", "/Users/example", func(string) string { return "" }); got != "" {
			t.Fatalf("invalid project: got %q, want empty", got)
		}
	})
}

func TestResolveMaxParallelBuilders(t *testing.T) {
	emptyEnv := func(string) string { return "" }

	t.Run("non-YOLO default is 2", func(t *testing.T) {
		if got := ResolveMaxParallelBuilders(0, t.TempDir(), false, emptyEnv); got != 2 {
			t.Fatalf("got %d, want 2", got)
		}
	})

	t.Run("YOLO default is 6", func(t *testing.T) {
		if got := ResolveMaxParallelBuilders(0, t.TempDir(), true, emptyEnv); got != 6 {
			t.Fatalf("got %d, want 6", got)
		}
	})

	t.Run("explicit override beats YOLO default", func(t *testing.T) {
		if got := ResolveMaxParallelBuilders(4, t.TempDir(), true, emptyEnv); got != 4 {
			t.Fatalf("got %d, want 4", got)
		}
	})

	t.Run("env override beats bsq.env and YOLO default", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("BSQ_MAX_PARALLEL_BUILDERS=3\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		env := func(k string) string {
			if k == "BSQ_MAX_PARALLEL_BUILDERS" {
				return "5"
			}
			return ""
		}
		if got := ResolveMaxParallelBuilders(0, dir, true, env); got != 5 {
			t.Fatalf("got %d, want 5", got)
		}
	})

	t.Run("bsq.env override beats YOLO default", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("BSQ_MAX_PARALLEL_BUILDERS=3\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := ResolveMaxParallelBuilders(0, dir, true, emptyEnv); got != 3 {
			t.Fatalf("got %d, want 3", got)
		}
	})
}

func TestResolveRuntimeConfig(t *testing.T) {
	emptyEnv := func(string) string { return "" }

	t.Run("defaults to rex", func(t *testing.T) {
		got, err := ResolveRuntimeConfig("", t.TempDir(), emptyEnv)
		if err != nil {
			t.Fatalf("ResolveRuntimeConfig: %v", err)
		}
		if got != RuntimeRex {
			t.Fatalf("got %q, want %q", got, RuntimeRex)
		}
	})

	t.Run("reads bsq.env when env unset", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("BSQ_RUNTIME=tmux\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := ResolveRuntimeConfig("", dir, emptyEnv)
		if err != nil {
			t.Fatalf("ResolveRuntimeConfig: %v", err)
		}
		if got != RuntimeTmux {
			t.Fatalf("got %q, want %q", got, RuntimeTmux)
		}
	})

	t.Run("env overrides bsq.env and explicit overrides env", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("BSQ_RUNTIME=tmux\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		env := func(k string) string {
			if k == EnvRuntime {
				return "headless"
			}
			return ""
		}
		got, err := ResolveRuntimeConfig("", dir, env)
		if err != nil {
			t.Fatalf("ResolveRuntimeConfig env: %v", err)
		}
		if got != RuntimeHeadless {
			t.Fatalf("got %q, want %q", got, RuntimeHeadless)
		}

		gotExplicit, err := ResolveRuntimeConfig(" TMUX ", dir, env)
		if err != nil {
			t.Fatalf("ResolveRuntimeConfig explicit: %v", err)
		}
		if gotExplicit != RuntimeTmux {
			t.Fatalf("got %q, want %q", gotExplicit, RuntimeTmux)
		}
	})

	t.Run("invalid runtime returns error", func(t *testing.T) {
		if _, err := ResolveRuntime("zellij"); err == nil {
			t.Fatal("expected error for invalid runtime")
		}
	})
}
