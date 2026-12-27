//go:build windows

// Command vernimp-agent runs and manages the VERNIMP Windows service.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	vernimp "github.com/Rismondo-NET/VERNIMP"
	"github.com/Rismondo-NET/VERNIMP/internal/agent"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

var version = "0.0.0-dev"

const usage = "usage: vernimp-agent.exe service|tray|install|uninstall|uninstall-interactive|status|diagnostics|request|licenses"

func main() {
	// Installed apps runs this. It reports in dialogs and by exit code only.
	if len(os.Args) == 2 && os.Args[1] == "uninstall-interactive" {
		os.Exit(agent.UninstallInteractive(clock.Real()))
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, agent.ErrStartRefused) {
			os.Exit(5) // the code that Windows has for it. Install-SetupService in Steps.ps1 reads it.
		}
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 2 && args[0] == "diagnostics-window" {
		selection, err := agent.DiagnosticsWindow(clock.Real(), args[1])
		if err == nil && selection != 0 {
			os.Exit(int(selection))
		}
		return err
	}
	if len(args) != 1 {
		return errors.New(usage)
	}
	c := clock.Real()
	switch args[0] {
	case "licenses":
		return vernimp.WriteLicenses(os.Stdout, version)
	case "service":
		return agent.RunService(version, c)
	case "watchdog":
		return agent.RunWatchdog(c)
	case "tray":
		return agent.RunTray(c, version)
	case "adcs-window":
		return agent.ADCSWindow()
	case "install":
		if err := agent.Install(c, version); err != nil {
			return err
		}
		fmt.Println("VERNIMP Agent installed and running. The identity of this computer and the journal were kept.")
		return nil
	case "uninstall":
		if warning := strings.TrimSpace(agent.UninstallNotice()); warning != "" {
			fmt.Fprintln(os.Stderr, warning)
		}
		result, err := agent.Uninstall(c)
		if err != nil {
			return err
		}
		fmt.Println("VERNIMP Agent removed. The identity of this computer and the journal were kept.")
		if result.RestartPending {
			fmt.Println("Windows removes the remaining agent files at the next restart.")
		}
		return nil
	case "diagnostics-window":
		_, err := agent.DiagnosticsWindow(c, "")
		return err
	case "diagnostics":
		return agent.LocalDiagnostics(os.Stdout, c)
	case "status", "request":
		status, err := agent.ReadStatus(context.Background(), c)
		if err != nil {
			return err
		}
		if args[0] == "request" {
			link, err := agent.RequestURL(status)
			if err != nil {
				return err
			}
			fmt.Println(link)
			return nil
		}
		fmt.Println(string(status.JSON()))
		return nil
	default:
		return errors.New(usage)
	}
}
