package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/gofastercloud/bordersquirrel/internal/bsq"
	"github.com/gofastercloud/bordersquirrel/internal/session"
)

func downUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: bsq down [--project <X> | --session <S>] [--runtime <rex|tmux|headless>] [--dry-run] [--force]

Flags:
  --project <X>   Shut down BS-PM-<X> (and all member tabs) plus standalone BS-* sessions for project X
  --session <S>   Shut down a single BorderSquirrel session or member tab (defaults to BSQ_SESSION / current repo)
  --runtime <R>   Session runtime: rex, tmux, or headless (defaults to BSQ_RUNTIME or rex)
  --dry-run       Show which Rex sessions/tabs and transient leases would be shut down without executing
  --force         Proceed even if agents or builders are currently working`)
}

func runDownCmd(args []string, stdout, stderr io.Writer) int {
	return runDownCmdWithRunner(args, stdout, stderr, session.RunDown)
}

func runDownCmdWithRunner(
	args []string,
	stdout, stderr io.Writer,
	runner func(session.DownOptions) (session.DownResult, error),
) int {
	stdout, stderr = defaultStdio(stdout, stderr)
	if runner == nil {
		runner = session.RunDown
	}

	fs := newFlagSet("down", stderr)
	projectFlag := fs.String("project", "", "target project name")
	sessionFlag := fs.String("session", "", "target Rex session name")
	runtimeFlag := fs.String("runtime", bsq.LookupEnv(nil, bsq.EnvRuntime), "session runtime: rex, tmux, or headless")
	dryRunFlag := fs.Bool("dry-run", false, "preview shutdown without executing")
	forceFlag := fs.Bool("force", false, "proceed even if agents/builders are working")
	fs.Usage = func() { downUsage(stderr) }

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "bsq down: unexpected argument %q\n", fs.Arg(0))
		downUsage(stderr)
		return 2
	}

	project := strings.TrimSpace(*projectFlag)
	sessionName := strings.TrimSpace(*sessionFlag)
	if project != "" && sessionName != "" {
		fmt.Fprintln(stderr, "bsq down: --project and --session are mutually exclusive")
		return 2
	}

	rt, err := bsq.ResolveRuntime(*runtimeFlag)
	if err != nil {
		fmt.Fprintf(stderr, "bsq down: %v\n", err)
		return 2
	}

	res, err := runner(session.DownOptions{
		Project: project,
		Session: sessionName,
		Runtime: rt,
		DryRun:  *dryRunFlag,
		Force:   *forceFlag,
		Getenv:  os.Getenv,
	})
	if err != nil {
		fmt.Fprintf(stderr, "bsq down: %v\n", err)
		return 1
	}
	fmt.Fprint(stdout, session.RenderDownSummary(res))
	return 0
}
