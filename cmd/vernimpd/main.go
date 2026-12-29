// Command vernimpd is the VERNIMP server: HTTPS API, console and scheduler.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"os/user"
	"strings"
	"syscall"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/builtin"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/acmedns"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/azuredns"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/challtestsrv"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/cloudflare"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/recordapi"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/rfc2136"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/route53"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/windowsdns"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The package build sets these with -ldflags, independently of Go VCS stamping.
var version, commit = "dev", "unknown"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "tenant-console":
		err = runConsoleOrder(ctx, os.Args[2])
	case len(os.Args) > 1 && os.Args[1] == "tenant-prepare":
		err = runTenantSetup(ctx, os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "tenant-recover-stop":
		err = recoverTenantStop(ctx, os.Args[2:])
	case len(os.Args) > 1 && (os.Args[1] == "tenant-upgrade-stage" || os.Args[1] == "tenant-upgrade-commit" ||
		os.Args[1] == "tenant-upgrade-rollback" || os.Args[1] == "tenant-upgrade-confirm" ||
		os.Args[1] == "tenant-upgrade-forward-only" || os.Args[1] == "tenant-upgrade-cancel"):
		err = runTenantUpgrade(ctx, os.Args[1:])
	case len(os.Args) > 1 && (os.Args[1] == "tenant-export-stop" || os.Args[1] == "tenant-repair-stop"):
		err = runTenantCopy(ctx, os.Args[1:])
	case len(os.Args) > 1 && os.Args[1] == "tenant-convert":
		if len(os.Args) != 6 || os.Args[2] != "-config" || os.Args[4] != "-authority" {
			err = errTenantChild
		} else {
			err = runTenantConversion(ctx, os.Args[3], os.Args[5], os.Stdin, os.Stdout)
		}
	case len(os.Args) > 1 && os.Args[1] == "tenant-check-start":
		if len(os.Args) != 6 || os.Args[2] != "-config" || os.Args[4] != "-authority" {
			err = errTenantChild
		} else {
			err = checkTenantStart(ctx, os.Args[3], os.Args[5])
		}
	case len(os.Args) > 1 && os.Args[1] == "tenant-finalize-stop":
		if len(os.Args) != 6 || os.Args[2] != "-config" || os.Args[4] != "-authority" {
			err = errTenantChild
		} else {
			err = finalizeTenantStop(ctx, os.Args[3], os.Args[5])
		}
	case len(os.Args) > 1 && os.Args[1] == "tenant-supervisor":
		if len(os.Args) != 6 || os.Args[2] != "-config" || os.Args[4] != "-authority" {
			err = errTenantChild
		} else {
			err = superviseTenants(ctx, os.Args[3], os.Args[5], supervisedProcess())
		}
	case len(os.Args) > 1 && os.Args[1] == "tenant-writer":
		if len(os.Args) != 4 || os.Args[2] != "-config" {
			err = errTenantChild
		} else {
			err = runTenantWriter(ctx, os.Args[3], os.Stdin, os.Stdout, clock.Real())
		}
	case len(os.Args) > 1 && os.Args[1] == "tenant-service":
		if len(os.Args) != 4 || os.Args[2] != "-config" {
			err = errTenantChild
		} else {
			err = runTenantChild(ctx, os.Args[3], os.Stdin, os.Stdout, os.Stderr, net.Listen)
		}
	case len(os.Args) == 2 && (os.Args[1] == "-version" || os.Args[1] == "--version"):
		_, err = fmt.Fprintf(os.Stdout, "vernimpd %s (commit %s)\n", version, commit)
	case len(os.Args) > 1 && os.Args[1] == "backup":
		err = runBackup(ctx, os.Args[2:], os.Stdout, os.Stderr, clock.Real())
	case len(os.Args) > 1 && os.Args[1] == "compare-trust":
		err = runCompareTrust(os.Args[2:], os.Stdout)
	case len(os.Args) > 1 && os.Args[1] == "restore":
		err = runRestore(ctx, os.Args[2:], os.Stdout, os.Stderr, clock.Real())
	case len(os.Args) > 1 && os.Args[1] == "rehearse-restore":
		err = runRehearsal(ctx, os.Args[2:], os.Stdout, clock.Real())
	case len(os.Args) > 1 && os.Args[1] == "init":
		err = runInit(ctx, os.Args[2:], os.Stdout, os.Stderr)
	case len(os.Args) > 2 && os.Args[1] == "audit" && os.Args[2] == "accept-head":
		err = runAcceptHead(ctx, os.Args[3:], os.Stdout, os.Stderr)
	case len(os.Args) > 2 && os.Args[1] == "admin" && os.Args[2] == "recover":
		err = runAdminRecover(os.Args[3:], os.Stdout, os.Stderr, clock.Real())
	case len(os.Args) > 1 && os.Args[1] == "settings":
		err = runSettings(ctx, os.Args[2:], os.Stdout, os.Stderr, clock.Real())
	default:
		err = run(ctx, os.Args[1:], os.Stderr, nil)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vernimpd:", err)
		os.Exit(1)
	}
}

// runInit is `vernimpd init`: what a first start needs, made once. What the
// operator must note goes to stdout, the terminal; the log goes to logs.
func runInit(ctx context.Context, args []string, stdout, logs io.Writer) error {
	flags := flag.NewFlagSet("vernimpd init", flag.ContinueOnError)
	flags.SetOutput(logs)
	path := flags.String("config", "", "path of the configuration file (JSON)")
	public := flags.Bool("allow-public-listen", false, "accept a listen address that is not private or loopback")
	newToken := flags.Bool("new-token", false, "issue another first-administrator token (while there is no administrator)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" || flags.NArg() > 0 {
		return fmt.Errorf("usage: vernimpd init -config FILE [-allow-public-listen] [-new-token]")
	}
	cfg, err := app.LoadConfig(*path)
	if err != nil {
		return err
	}
	return app.Init(ctx, cfg, app.InitOptions{Stdout: stdout, Log: logging.New(logs, slog.LevelInfo), Clock: clock.Real(),
		AllowPublicListen: *public || cfg.AllowPublicListen, NewToken: *newToken, Version: version})
}

// runAcceptHead is `vernimpd audit accept-head`: with the server stopped, keep
// the audit chain as it is and store its head as the new anchor, after the
// audit-chain alert has been looked into.
func runAcceptHead(ctx context.Context, args []string, stdout, logs io.Writer) error {
	flags := flag.NewFlagSet("vernimpd audit accept-head", flag.ContinueOnError)
	flags.SetOutput(logs)
	path := flags.String("config", "", "path of the configuration file (JSON)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" || flags.NArg() > 0 {
		return fmt.Errorf("usage: vernimpd audit accept-head -config FILE")
	}
	cfg, err := app.LoadConfig(*path)
	if err != nil {
		return err
	}
	// The service is stopped for this, so the key is read where the unit's
	// LoadCredential reads it, and whatever this run touches as root goes back
	// to the service user.
	cfg = app.OfflineConfig(cfg)
	opt := options(logging.New(logs, slog.LevelInfo))
	opt.Offline = true
	a, err := app.New(ctx, cfg, opt)
	if err != nil {
		return err
	}
	err = errors.Join(a.AcceptHead(ctx, cliActor()), a.Close(), app.HandOverToService(cfg))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, "The audit chain was accepted as it is: its head is stored as the new anchor and the alert is closed. The decision is in the audit log.")
	return err
}

// runAdminRecover is `vernimpd admin recover`: a person with root access gets a
// one-use code with which a local administrator can set a new password on the
// console's sign-in page. The service keeps running.
func runAdminRecover(args []string, stdout, logs io.Writer, clk clock.Clock) error {
	flags := flag.NewFlagSet("vernimpd admin recover", flag.ContinueOnError)
	flags.SetOutput(logs)
	path := flags.String("config", "", "path of the configuration file (JSON)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" || flags.NArg() > 0 {
		return fmt.Errorf("usage: vernimpd admin recover -config FILE")
	}
	if os.Geteuid() > 0 {
		return errors.New("run this command as root")
	}
	cfg, err := app.LoadConfig(*path)
	if err != nil {
		return err
	}
	return app.IssueAdminRecovery(cfg, clk, cliActor(), stdout)
}

// cliActor names who ran a command on the host, for the audit log: the account,
// and the account that called sudo when there is one. Only characters of
// account names are kept, since an environment variable is text from outside.
func cliActor() string {
	clean := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
				b.WriteRune(r)
			default:
				b.WriteByte('_')
			}
			if b.Len() >= 64 {
				break
			}
		}
		return b.String()
	}
	name := "unknown"
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = clean(u.Username)
	}
	if sudo := os.Getenv("SUDO_USER"); sudo != "" {
		name = clean(sudo) + "-as-" + name
	}
	return "cli:" + name
}

func options(log *slog.Logger) app.Options {
	return app.Options{
		Clock:              clock.Real(),
		Adapters:           builtin.Registry(),
		PersistentAdapters: builtin.Persistent(),
		WorkerAdapter:      builtin.WorkerAdapterType,
		WorkerHold:         workerchan.AgentHold,
		SCEPWait:           scep.AnswerWait,
		// Every DNS provider this binary is built with. The lab provider is
		// marked lab only and is refused for anything else; "" is Cloudflare's
		// own API address, which only code can choose.
		DNS: dnsprovider.NewRegistry(
			challtestsrv.Definition(),
			cloudflare.Definition(""),
			recordapi.DigitalOcean(),
			recordapi.DNSimple(),
			recordapi.Vultr(),
			recordapi.GoogleCloud(),
			recordapi.Hetzner(),
			recordapi.IONOS(),
			recordapi.OVH(),
			recordapi.Gandi(),
			recordapi.GoDaddy(),
			recordapi.DeSEC(),
			recordapi.Infomaniak(),
			recordapi.Linode(),
			recordapi.Scaleway(),
			recordapi.PowerDNS(),
			recordapi.Technitium(),
			recordapi.Infoblox(),
			recordapi.Webhook(),
			recordapi.Netcup(),
			recordapi.INWX(),
			recordapi.Porkbun(),
			recordapi.NameCom(),
			recordapi.TransIP(),
			recordapi.DNSMadeEasy(),
			recordapi.DNSPod(),
			recordapi.EasyDNS(),
			recordapi.Domeneshop(),
			recordapi.Hostinger(),
			recordapi.Simply(),
			recordapi.Bunny(),
			recordapi.Akamai(),
			recordapi.NS1(),
			recordapi.Oracle(),
			recordapi.ClouDNS(),
			recordapi.Alibaba(),
			rfc2136.Definition(),
			acmedns.Definition(),
			azuredns.Definition(),
			route53.Definition(),
			windowsdns.Definition(nil),
		),
		WorkerDNS: windowsdns.ForChannel,
		Log:       log,
		Version:   version,
	}
}

// run starts the server. ready, if not nil, receives each listening address.
func run(ctx context.Context, args []string, logs io.Writer, ready func(net.Addr)) error {
	return runWithListener(ctx, args, logs, ready, net.Listen)
}

type listenFunc func(network, address string) (net.Listener, error)

func runWithListener(ctx context.Context, args []string, logs io.Writer, ready func(net.Addr), listen listenFunc) error {
	flags := flag.NewFlagSet("vernimpd", flag.ContinueOnError)
	managedUpdates := flags.Bool("managed-updates", false, "use the installer-owned platform update directory and hold")
	flags.SetOutput(logs)
	path := flags.String("config", "", "path of the configuration file (JSON)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" || flags.NArg() > 0 {
		return fmt.Errorf("usage: vernimpd -config FILE | vernimpd init -config FILE | vernimpd audit accept-head -config FILE | vernimpd settings show -config FILE | vernimpd settings reset -config FILE SETTING")
	}
	cfg, err := app.LoadConfig(*path)
	if err != nil {
		return err
	}
	// Check the configured listen policy before opening or migrating the database.
	if err := app.CheckListenAddress(cfg.Listen, cfg.AllowPublicListen); err != nil {
		return err
	}
	log := logging.New(logs, slog.LevelInfo)
	// Every round starts from the file. The settings saved in the console are
	// in the database and are read again there.
	for ctx.Err() == nil {
		opt := options(log)
		opt.ManagedUpdates = *managedUpdates
		reload, err := serve(ctx, cfg, opt, ready, listen)
		if err != nil || !reload {
			return err
		}
		log.Info("restarting with the saved server settings")
	}
	return nil
}

func serve(ctx context.Context, cfg app.Config, opt app.Options, ready func(net.Addr), listen listenFunc) (reload bool, err error) {
	a, err := app.New(ctx, cfg, opt)
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return false, nil
		}
		return false, err
	}
	defer func() { err = errors.Join(err, a.Close()) }()
	// Split cells already own their enrollment servers. The platform only routes requests.
	if !opt.Split {
		a.API.Enrollment = a.Service.EnableEnrollment(a.API.PublicURL, a.Config.ACMEValidationResolvers, a.Config.ACMEGrantWarningDays)
		if err := a.Service.EnableSCEP(a.API.PublicURL, a.Config.ACMEGrantWarningDays, nil, nil); err != nil {
			return false, err
		}
		a.API.SCEP = a.Service.SCEP
	}
	l, err := listen("tcp", a.Config.Listen)
	if err != nil {
		return false, err
	}
	defer l.Close()
	opt.Log.Info("listening", "address", l.Addr().String(), "version", version)
	if ready != nil {
		ready(l.Addr())
	}
	return a.RunUntilReload(ctx, l)
}
