//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	vernimp "github.com/Rismondo-NET/VERNIMP"
	"github.com/Rismondo-NET/VERNIMP/internal/agent"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

var version = "0.0.0-dev"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "licenses" {
		if vernimp.WriteLicenses(os.Stdout, version) != nil {
			os.Exit(1)
		}
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := agent.LinuxMain(ctx, clock.Real(), version, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
