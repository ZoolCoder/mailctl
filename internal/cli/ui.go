package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/zoolcoder/mailctl/internal/audit"
	"github.com/zoolcoder/mailctl/internal/config"
	"github.com/zoolcoder/mailctl/internal/dns"
	"github.com/zoolcoder/mailctl/internal/plan"
	"github.com/zoolcoder/mailctl/internal/ui"
	"github.com/zoolcoder/toolshell/activity"
	"github.com/zoolcoder/toolshell/guard"
)

// uiOptions is what the ui command takes from its flags.
type uiOptions struct {
	addr        string
	dataDir     string
	configPath  string
	openBrowser bool
}

// serveUI runs the local admin page until the context is cancelled. It is a
// foreground server on purpose: mailctl has no daemon, because the live
// provider APIs are the state. The only thing it writes is the activity log,
// under the data directory.
func serveUI(ctx context.Context, runner ui.Planner, opts uiOptions, stdout io.Writer) error {
	if err := guard.LoopbackAddr(opts.addr); err != nil {
		return err
	}
	dataDir := opts.dataDir
	if dataDir == "" {
		dataDir = activity.DataDir("mailctl")
	}

	// Port 0 lets the kernel choose, so two instances cannot collide and the
	// port is not guessable by something scanning a fixed one.
	listener, err := net.Listen("tcp", opts.addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", opts.addr, err)
	}
	defer func() { _ = listener.Close() }()

	host := listener.Addr().String()
	handler, err := ui.New(ui.Deps{
		Planner:    runner,
		Audit:      liveAudit,
		Activity:   &activity.Log{Path: filepath.Join(dataDir, "activity.jsonl")},
		ConfigPath: opts.configPath,
		DataDir:    dataDir,
		Host:       host,
		Getenv:     getenv,
		Now:        time.Now,
	})
	if err != nil {
		return err
	}

	url := "http://" + host + "/"
	fmt.Fprintf(stdout, "mailctl ui on %s — this machine only; Ctrl-C to stop\n", url)

	if opts.openBrowser {
		// A browser that will not open is not a reason to fail: the URL is
		// already printed above.
		_ = browse(url)
	}

	// A plan or audit waits on every provider, so writes get minutes, not
	// seconds.
	return guard.Serve(ctx, guard.Server(handler, 3*time.Minute), listener)
}

// liveAudit is the real auditor: a real resolver and a real HTTP fetcher.
func liveAudit(ctx context.Context, d config.Domain, desired []dns.Record) audit.Report {
	return audit.Run(ctx, d, desired, audit.NetResolver(), audit.HTTPFetcher())
}

func browse(url string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}

// unconfiguredPlanner is the ui's Planner when no Cloudflare token is set:
// it lists the config's domains so every page renders, and every call that
// would reach a provider returns the one error that explains the fix.
type unconfiguredPlanner struct {
	cfg     config.Config
	domains domainList
	err     error
}

func (u unconfiguredPlanner) Domains() ([]config.Domain, error) {
	var out []config.Domain
	for _, d := range u.cfg.Domains {
		if len(u.domains) == 0 || slices.Contains(u.domains, d.Name) {
			out = append(out, d)
		}
	}
	return out, nil
}

func (u unconfiguredPlanner) Plan(context.Context) (plan.Plan, error) { return plan.Plan{}, u.err }

func (u unconfiguredPlanner) Desired(context.Context, config.Domain) ([]dns.Record, error) {
	return nil, u.err
}
