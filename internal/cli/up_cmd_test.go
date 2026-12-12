package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseUpFlags_Matrix(t *testing.T) {
	emptyEnv := func(string) string { return "" }

	t.Run("default bsq up enables PM mode", func(t *testing.T) {
		got, err := parseUpFlags(nil, emptyEnv)
		if err != nil {
			t.Fatalf("parseUpFlags: %v", err)
		}
		if !got.PM || got.Standalone {
			t.Fatalf("got PM=%v Standalone=%v, want PM=true Standalone=false", got.PM, got.Standalone)
		}
		if got.Refresh || got.Member != "" {
			t.Fatalf("got Refresh=%v Member=%q, want false and empty", got.Refresh, got.Member)
		}
	})

	t.Run("standalone opts out of PM mode", func(t *testing.T) {
		got, err := parseUpFlags([]string{"--standalone"}, emptyEnv)
		if err != nil {
			t.Fatalf("parseUpFlags: %v", err)
		}
		if got.PM || !got.Standalone {
			t.Fatalf("got PM=%v Standalone=%v, want PM=false Standalone=true", got.PM, got.Standalone)
		}
	})

	t.Run("pm=false opts out of PM mode and defaults to standalone", func(t *testing.T) {
		got, err := parseUpFlags([]string{"--pm=false"}, emptyEnv)
		if err != nil {
			t.Fatalf("parseUpFlags: %v", err)
		}
		if got.PM || !got.Standalone {
			t.Fatalf("got PM=%v Standalone=%v, want PM=false Standalone=true", got.PM, got.Standalone)
		}
	})

	t.Run("pm=false standalone=false preserves tab-attach opt-in", func(t *testing.T) {
		got, err := parseUpFlags([]string{"--pm=false", "--standalone=false"}, emptyEnv)
		if err != nil {
			t.Fatalf("parseUpFlags: %v", err)
		}
		if got.PM || got.Standalone {
			t.Fatalf("got PM=%v Standalone=%v, want PM=false Standalone=false", got.PM, got.Standalone)
		}
	})

	t.Run("pm=true and standalone returns clear error", func(t *testing.T) {
		_, err := parseUpFlags([]string{"--pm=true", "--standalone"}, emptyEnv)
		if err == nil || !strings.Contains(err.Error(), "cannot combine --pm=true and --standalone") {
			t.Fatalf("got err=%v, want conflict error", err)
		}
	})

	t.Run("member with standalone returns clear error", func(t *testing.T) {
		_, err := parseUpFlags([]string{"--member", "architect", "--standalone"}, emptyEnv)
		if err == nil || !strings.Contains(err.Error(), "cannot combine --member with --standalone") {
			t.Fatalf("got err=%v, want conflict error", err)
		}
	})

	t.Run("member with pm=false returns clear error", func(t *testing.T) {
		_, err := parseUpFlags([]string{"--member", "architect", "--pm=false"}, emptyEnv)
		if err == nil || !strings.Contains(err.Error(), "cannot combine --member with --pm=false") {
			t.Fatalf("got err=%v, want conflict error", err)
		}
	})

	t.Run("member and refresh flags parse cleanly", func(t *testing.T) {
		got, err := parseUpFlags([]string{"--member", " security ", "--refresh"}, emptyEnv)
		if err != nil {
			t.Fatalf("parseUpFlags: %v", err)
		}
		if !got.PM || got.Standalone || got.Member != "security" || !got.Refresh {
			t.Fatalf("unexpected parsed flags: %+v", got)
		}
	})

	t.Run("BSQ_UP_STANDALONE=true from env opts out unless --pm or --member", func(t *testing.T) {
		standaloneEnv := func(k string) string {
			if k == "BSQ_UP_STANDALONE" {
				return "true"
			}
			return ""
		}

		gotDefault, err := parseUpFlags(nil, standaloneEnv)
		if err != nil {
			t.Fatalf("parseUpFlags default: %v", err)
		}
		if gotDefault.PM || !gotDefault.Standalone {
			t.Fatalf("got PM=%v Standalone=%v, want PM=false Standalone=true", gotDefault.PM, gotDefault.Standalone)
		}

		gotPM, err := parseUpFlags([]string{"--pm=true"}, standaloneEnv)
		if err != nil {
			t.Fatalf("parseUpFlags --pm=true: %v", err)
		}
		if !gotPM.PM || gotPM.Standalone {
			t.Fatalf("explicit --pm=true should override BSQ_UP_STANDALONE, got %+v", gotPM)
		}

		gotMember, err := parseUpFlags([]string{"--member", "docs"}, standaloneEnv)
		if err != nil {
			t.Fatalf("parseUpFlags --member: %v", err)
		}
		if !gotMember.PM || gotMember.Standalone || gotMember.Member != "docs" {
			t.Fatalf("--member should override BSQ_UP_STANDALONE, got %+v", gotMember)
		}
	})

	t.Run("BSQ_UP_STANDALONE=true from bsq.env opts out", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "bsq.env"), []byte("BSQ_UP_STANDALONE=true\n"), 0o600); err != nil {
			t.Fatalf("write bsq.env: %v", err)
		}
		got, err := parseUpFlags([]string{dir}, emptyEnv)
		if err != nil {
			t.Fatalf("parseUpFlags: %v", err)
		}
		if got.PM || !got.Standalone {
			t.Fatalf("got PM=%v Standalone=%v, want PM=false Standalone=true", got.PM, got.Standalone)
		}
	})

	t.Run("unset model CLI flags do not capture global BSQ_*_MODEL env", func(t *testing.T) {
		modelEnv := func(k string) string {
			switch k {
			case "BSQ_COS_MODEL":
				return "global-cos"
			case "BSQ_CTO_MODEL":
				return "global-cto"
			case "BSQ_WORKER_MODEL":
				return "global-worker"
			}
			return ""
		}
		got, err := parseUpFlags([]string{"--acorn", "threat-model"}, modelEnv)
		if err != nil {
			t.Fatalf("parseUpFlags: %v", err)
		}
		if got.CosModel != "" || got.CtoModel != "" || got.WorkerModel != "" {
			t.Fatalf("expected unset CLI model flags to remain empty, got cos=%q cto=%q worker=%q", got.CosModel, got.CtoModel, got.WorkerModel)
		}

		explicit, err := parseUpFlags([]string{"--worker-model", "cli-worker"}, modelEnv)
		if err != nil {
			t.Fatalf("parseUpFlags explicit: %v", err)
		}
		if explicit.WorkerModel != "cli-worker" || explicit.CosModel != "" || explicit.CtoModel != "" || explicit.CriticModel != "" {
			t.Fatalf("unexpected explicit model flags: %+v", explicit)
		}

		criticExplicit, err := parseUpFlags([]string{"--critic-model", "cli-critic"}, modelEnv)
		if err != nil {
			t.Fatalf("parseUpFlags --critic-model: %v", err)
		}
		if criticExplicit.CriticModel != "cli-critic" {
			t.Fatalf("CriticModel = %q, want cli-critic", criticExplicit.CriticModel)
		}
	})

	t.Run("runtime flag and BSQ_RUNTIME resolve cleanly", func(t *testing.T) {
		gotDefault, err := parseUpFlags(nil, emptyEnv)
		if err != nil {
			t.Fatalf("parseUpFlags default: %v", err)
		}
		if gotDefault.Runtime != "rex" {
			t.Fatalf("default Runtime = %q, want %q", gotDefault.Runtime, "rex")
		}

		gotTmux, err := parseUpFlags([]string{"--runtime", "tmux"}, emptyEnv)
		if err != nil {
			t.Fatalf("parseUpFlags --runtime tmux: %v", err)
		}
		if gotTmux.Runtime != "tmux" {
			t.Fatalf("Runtime = %q, want %q", gotTmux.Runtime, "tmux")
		}

		headlessEnv := func(k string) string {
			if k == "BSQ_RUNTIME" {
				return "headless"
			}
			return ""
		}
		gotEnv, err := parseUpFlags(nil, headlessEnv)
		if err != nil {
			t.Fatalf("parseUpFlags BSQ_RUNTIME=headless: %v", err)
		}
		if gotEnv.Runtime != "headless" {
			t.Fatalf("Runtime = %q, want %q", gotEnv.Runtime, "headless")
		}

		if _, err := parseUpFlags([]string{"--runtime", "invalid"}, emptyEnv); err == nil {
			t.Fatal("expected error for invalid --runtime")
		}
	})
}
