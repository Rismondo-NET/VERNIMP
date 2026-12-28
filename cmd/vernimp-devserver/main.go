// Command vernimp-devserver runs the real VERNIMP application against in-process
// doubles of the CA, the DNS server and a FortiGate, on loopback, for developing
// the console and for its behaviour check. It is not a deployment: it generates
// every key and token at start, keeps nothing, and removes its files at exit.
//
//	vernimp-devserver -static web/static -brand web/brand
//
// It prints one JSON line with the addresses (see devserver.Info) and runs until
// interrupted or until POST /shutdown on its control port.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/builtin"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/devserver"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/acmedns"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/challtestsrv"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/rfc2136"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
)

// productionStandInID is the provider a production-labelled DNS profile uses in
// the development server. It exists in this binary only.
const productionStandInID = "challtestsrv-production-standin"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "vernimp-devserver:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out, logs io.Writer) error {
	flags := flag.NewFlagSet("vernimp-devserver", flag.ContinueOnError)
	flags.SetOutput(logs)
	static := flags.String("static", "web/static", "directory of the console files")
	brand := flags.String("brand", "web/brand", "directory of the brand files")
	listen := flags.String("listen", "127.0.0.1:0", "loopback address of the console (host:port, IP literal)")
	control := flags.String("control", "127.0.0.1:0", "loopback address of the control port")
	burst := flags.Int("signin-burst", 0, "failed sign-ins a source may make at once (0: the server default)")
	every := flags.Duration("signin-every", 0, "time to regain one sign-in attempt (0: the server default)")
	newDatabase := flags.String("new-database", "", "make the empty database of this vernimpd configuration file and end")
	verbose := flags.Bool("log", false, "write the server's log to standard error")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if *newDatabase != "" {
		cfg, err := app.LoadConfig(*newDatabase)
		if err != nil {
			return err
		}
		a, err := app.New(ctx, cfg, app.Options{Create: true, Clock: clock.Real(), Adapters: builtin.Registry(), DNS: dnsprovider.NewRegistry()})
		if err != nil {
			return err
		}
		if err := a.EnsureInternalCA(ctx); err != nil {
			_ = a.Close()
			return err
		}
		return a.Close()
	}
	var log io.Writer
	if *verbose {
		log = logs
	}
	srv, err := devserver.Start(ctx, devserver.Options{
		Adapters:           builtin.Registry(),
		PersistentAdapters: builtin.Persistent(),
		WorkerAdapter:      builtin.WorkerAdapterType,
		DNSFixtures:        true,
		DNS: dnsprovider.NewRegistry(challtestsrv.Definition(),
			devserver.LoopbackDNSFixture(rfc2136.Definition()), devserver.LoopbackDNSFixture(acmedns.Definition()),
			devserver.ProductionStandIn(challtestsrv.Definition(), productionStandInID, "Lab DNS server standing in for a production provider (development server only)")),
		AdapterType:   builtin.FortiOSAdapterType,
		DNSProviderID: challtestsrv.ID,

		ProductionDNSProviderID: productionStandInID,
		StaticDir:               *static,
		BrandDir:                *brand,
		Listen:                  *listen,
		ControlListen:           *control,
		Limits:                  httpapi.Limits{SignInBurst: *burst, SignInEvery: *every},
		Log:                     log,
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	line, err := json.Marshal(srv.Info)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, string(line))
	select {
	case <-ctx.Done():
	case <-srv.Done():
	}
	return nil
}
