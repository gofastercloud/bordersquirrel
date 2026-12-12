//go:build darwin

package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/gofastercloud/bordersquirrel/internal/policy"
)

const seatbeltBin = "/usr/bin/sandbox-exec"

func hostCapabilities() HostCapabilities {
	caps := HostCapabilities{
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
		Backend: "seatbelt",
	}
	path := seatbeltBin
	if _, err := os.Stat(path); err != nil {
		if looked, err2 := exec.LookPath("sandbox-exec"); err2 == nil {
			path = looked
		} else {
			caps.Detail = "sandbox-exec not found"
			caps.Warnings = append(caps.Warnings, "macOS Seatbelt binary /usr/bin/sandbox-exec is missing")
			return caps
		}
	}
	caps.Available = true
	caps.SeatbeltAvailable = true
	caps.Detail = fmt.Sprintf("macOS Seatbelt (%s)", path)
	return caps
}

func sandboxCommand(ctx context.Context, p Profile, name string, args ...string) (*exec.Cmd, error) {
	sbpl, err := CompileSeatbeltProfile(p)
	if err != nil {
		return nil, err
	}
	bin := seatbeltBin
	if _, statErr := os.Stat(bin); statErr != nil {
		looked, lookErr := exec.LookPath("sandbox-exec")
		if lookErr != nil {
			return nil, fmt.Errorf("%w: sandbox-exec not found: %v", ErrUnsupported, lookErr)
		}
		bin = looked
	}
	cmdArgs := make([]string, 0, 3+len(args))
	cmdArgs = append(cmdArgs, "-p", sbpl, name)
	cmdArgs = append(cmdArgs, args...)
	if ctx == nil {
		return exec.Command(bin, cmdArgs...), nil
	}
	return exec.CommandContext(ctx, bin, cmdArgs...), nil
}

func applyCurrentProcess(_ Profile) error {
	return fmt.Errorf("%w: darwin Seatbelt must be applied at exec via Command()", ErrUnsupported)
}

// CompileSeatbeltProfile compiles Profile into an Apple Seatbelt (SBPL) policy string.
func CompileSeatbeltProfile(p Profile) (string, error) {
	if strings.TrimSpace(p.WorktreeRoot) == "" {
		return "", fmt.Errorf("sandbox: WorktreeRoot is required for Seatbelt profile")
	}
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")
	b.WriteString("(allow process-fork)\n")
	b.WriteString("(allow signal (target same-sandbox))\n")
	b.WriteString("(allow sysctl-read)\n")
	b.WriteString("(allow mach-lookup)\n")
	b.WriteString("(allow ipc-posix-shm*)\n")
	b.WriteString("(allow file-read-metadata)\n")

	// Allow general reads (needed for dyld, system libraries, and worktree),
	// then explicitly deny credential paths and sensitive key/env patterns.
	b.WriteString("(allow file-read*)\n")
	for _, dp := range p.DeniedReadPaths {
		if strings.TrimSpace(dp) == "" {
			continue
		}
		fmt.Fprintf(&b, "(deny file-read* (subpath %s))\n", sbplQuote(dp))
	}
	b.WriteString("(deny file-read* (regex #\"\\.pem$\") (regex #\"\\.key$\") (regex #\"/\\.env(\\..*)?$\"))\n")

	// Restrict writes to active worktree, scratch dir, tool caches, and safe /dev nodes.
	b.WriteString("(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\") (regex #\"^/dev/fd/\"))\n")
	fmt.Fprintf(&b, "(allow file-write* (subpath %s))\n", sbplQuote(p.WorktreeRoot))
	if strings.TrimSpace(p.ScratchDir) != "" {
		fmt.Fprintf(&b, "(allow file-write* (subpath %s))\n", sbplQuote(p.ScratchDir))
	}
	for _, cacheDir := range p.ToolCacheDirs {
		if strings.TrimSpace(cacheDir) != "" {
			fmt.Fprintf(&b, "(allow file-write* (subpath %s))\n", sbplQuote(cacheDir))
		}
	}

	// Hard write-locks on control-plane paths even inside the active worktree.
	for _, prot := range p.ProtectedWritePaths {
		if strings.TrimSpace(prot) != "" {
			fmt.Fprintf(&b, "(deny file-write* (subpath %s))\n", sbplQuote(prot))
		}
	}

	// Binary execution allowlist.
	if len(p.AllowedBinaries) == 0 {
		b.WriteString("(allow process-exec)\n")
	} else {
		for _, bin := range p.AllowedBinaries {
			bin = strings.TrimSpace(bin)
			if bin == "" {
				continue
			}
			if filepath.IsAbs(bin) {
				fmt.Fprintf(&b, "(allow process-exec (literal %s))\n", sbplQuote(bin))
				if resolved, err := filepath.EvalSymlinks(bin); err == nil && resolved != bin {
					fmt.Fprintf(&b, "(allow process-exec (literal %s))\n", sbplQuote(resolved))
				}
				continue
			}
			if resolved, err := exec.LookPath(bin); err == nil {
				fmt.Fprintf(&b, "(allow process-exec (literal %s))\n", sbplQuote(resolved))
				if realPath, err2 := filepath.EvalSymlinks(resolved); err2 == nil && realPath != resolved {
					fmt.Fprintf(&b, "(allow process-exec (literal %s))\n", sbplQuote(realPath))
				}
			}
			fmt.Fprintf(&b, "(allow process-exec (regex #%s))\n", sbplRegexQuote("^.*/"+regexp.QuoteMeta(bin)+"$"))
		}
	}

	// Network egress policy.
	switch strings.TrimSpace(p.NetworkPolicy) {
	case policy.NetworkPolicyNone:
		// Denied by (deny default); also explicitly block mDNSResponder socket/file access.
		writeSeatbeltMDNSResponderDeny(&b)
	case policy.NetworkPolicyAllowlist:
		writeSeatbeltLoopback(&b)
		for _, ep := range p.EgressAllowlist {
			ep = strings.TrimSpace(ep)
			if ep != "" {
				fmt.Fprintf(&b, "(allow network-outbound (remote ip %s))\n", sbplQuote(ep))
			}
		}
	default: // loopback
		writeSeatbeltLoopback(&b)
		writeSeatbeltMDNSResponderDeny(&b)
	}

	return b.String(), nil
}

func writeSeatbeltLoopback(b *strings.Builder) {
	b.WriteString("(allow system-socket)\n")
	b.WriteString("(allow network* (local unix-socket))\n")
	b.WriteString("(allow network* (local ip \"localhost:*\"))\n")
	b.WriteString("(allow network* (remote ip \"localhost:*\"))\n")
}

func writeSeatbeltMDNSResponderDeny(b *strings.Builder) {
	for _, sockPath := range []string{"/var/run/mDNSResponder", "/private/var/run/mDNSResponder"} {
		q := sbplQuote(sockPath)
		fmt.Fprintf(b, "(deny network-outbound (remote unix-socket (path-literal %s)))\n", q)
		fmt.Fprintf(b, "(deny file-read* file-write* (literal %s))\n", q)
	}
}

func sbplQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func sbplRegexQuote(pattern string) string {
	// SBPL regex literals (#"...") pass backslashes directly to the regex engine,
	// so only embedded double quotes need escaping.
	return `"` + strings.ReplaceAll(pattern, `"`, `\"`) + `"`
}
