//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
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
	setup := len(os.Args) > 1 && (os.Args[1] == "install" || os.Args[1] == "enroll" || os.Args[1] == "enrol")
	if err := agent.LinuxMain(ctx, clock.Real(), version, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if setup && !errors.Is(err, agent.ErrInstallCancelled) && !unattended(os.Args[2:]) {
			if os.Geteuid() != 0 {
				fmt.Fprintln(os.Stderr, "Run the same command with sudo or sign in as root. Nothing was changed.")
			} else {
				if ctx.Err() != nil {
					fmt.Fprintln(os.Stderr, "Interrupted. Keep the agent files. Check Systems > Agents for a pending request before repeating setup.")
				}
				fmt.Fprintf(os.Stderr, "Support: Linux agent %s, %s. Service log if installed: sudo journalctl -u vernimp-agent.service -n 20\nShare only the version, failed step and error. Keep codes, keys and tokens private.\n", version, os.Args[1])
			}
		}
		os.Exit(1)
	}
}

func unattended(args []string) bool {
	for _, arg := range args {
		flag, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if flag == "silent" || flag == "code-file" || flag == "adopt" {
			return true
		}
	}
	return false
}
