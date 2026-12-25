// Command vernimp-updater applies a platform release on a managed Linux host.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"github.com/Rismondo-NET/VERNIMP/internal/updater"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch {
	case len(os.Args) == 1:
		err = updater.Run(ctx, clock.Real())
	case len(os.Args) == 2 && (os.Args[1] == "backup" || os.Args[1] == "restore"):
		err = updater.RunHelper(ctx, clock.Real(), os.Args[1])
	case len(os.Args) >= 2 && os.Args[1] == "recover":
		// An operator command, run by root in a terminal. Its report is the output.
		// A dropped ssh session must not stop it half way: the steps are
		// journalled, but they run best in one go. SIGHUP is ignored, and so is
		// SIGPIPE (a write to the gone terminal then fails and is ignored).
		signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)
		if err = updater.RunRecover(ctx, clock.Real(), os.Stdin, os.Stdout, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "vernimp-updater recover:", err)
			os.Exit(1)
		}
	default:
		err = errors.New("invalid updater invocation")
	}
	if err != nil {
		// Underlying filesystem/network errors can refer to untrusted names or
		// signed URLs. The phase and operator cause are in the root status file.
		fmt.Fprintln(os.Stderr, failure(err))
		os.Exit(1)
	}
}

// failure is what the journal of the unit gets. Only a cause whose whole text is
// this program's own is repeated.
func failure(err error) string {
	if errors.Is(err, installer.ErrNamesUnfinished) {
		return "vernimp-updater: " + installer.ErrNamesUnfinished.Error()
	}
	return "vernimp-updater: operation did not complete; as root, run /opt/vernimp/vernimp-updater recover status, and see the runbook"
}
