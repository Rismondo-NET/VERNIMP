package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// runSettings is `vernimpd settings show` and `vernimpd settings reset`: the
// way back for a person with root access when the console cannot be reached.
// The service keeps running. It carries out the reset itself.
func runSettings(ctx context.Context, args []string, stdout, logs io.Writer, clk clock.Clock) error {
	usage := errors.New("usage: vernimpd settings show -config FILE | vernimpd settings reset -config FILE SETTING")
	if len(args) == 0 || args[0] != "show" && args[0] != "reset" {
		return usage
	}
	flags := flag.NewFlagSet("vernimpd settings "+args[0], flag.ContinueOnError)
	flags.SetOutput(logs)
	path := flags.String("config", "", "path of the configuration file (JSON)")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	want := 0
	if args[0] == "reset" {
		want = 1
	}
	if *path == "" || flags.NArg() != want {
		return usage
	}
	if os.Geteuid() > 0 {
		return errors.New("run this command as root")
	}
	cfg, err := app.LoadConfig(*path)
	if err != nil {
		return err
	}
	if args[0] == "show" {
		return app.ShowSettings(ctx, cfg, clk, stdout)
	}
	if err := app.ResetSetting(ctx, cfg, clk, cliActor(), flags.Arg(0), stdout); err != nil {
		return fmt.Errorf("reset: %w", err)
	}
	return nil
}
