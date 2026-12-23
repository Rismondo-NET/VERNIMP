package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/installer"
)

// Stamped by the release packager. The inspected release can be a different build.
var version = "dev"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("vernimp-installer", version)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := installer.Run(ctx, os.Args[1:], os.Stdin, os.Stdout, clock.Real()); err != nil {
		fmt.Fprintln(os.Stderr, "vernimp-installer:", err)
		os.Exit(1)
	}
}
