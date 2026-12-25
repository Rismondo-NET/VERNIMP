package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/windows"
)

// LocalDiagnostics runs only at the administrator's request. The public tray
// pipe never carries machine inventory, names or service settings.
func LocalDiagnostics(w io.Writer, c clock.Clock) error {
	return readDiagnostics(w, c, nil)
}

func readDiagnostics(w io.Writer, c clock.Clock, view *inventoryView) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("run diagnostics in an administrator terminal on this host")
	}
	if status, err := ReadStatus(context.Background(), c); err == nil {
		if view != nil {
			view.status = status
		}
		fmt.Fprintln(w, describeTray(status, "", c.Now()).detail)
	} else {
		fmt.Fprintln(w, "Agent status unavailable. Reading the local installation.")
	}
	paths, err := windowsPaths()
	if err != nil || checkState(paths) != nil {
		return errors.New("cannot verify the installed agent's protected directory")
	}
	if _, err = codeEntries(paths); err != nil || verifyWorkerFiles(paths.code()) != nil {
		return errors.New("cannot verify the installed inspection scripts. Use the installed version of the agent")
	}
	cmd, err := newBridgeCommand(paths.code())
	if err != nil {
		return errors.New("cannot prepare the local inspection")
	}
	cmd.Args = append(cmd.Args, "-Diagnostics")
	var output diagnosticBuffer
	cmd.Stdout = &output
	job, err := startContainedBridge(cmd, ownBridgeJob)
	if err != nil {
		return errors.New("cannot start the local inspection")
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	ctx, cancel := clock.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	select {
	case err = <-done:
		windows.CloseHandle(job)
		if err != nil {
			return errors.New("local inspection failed. Check the installation and Windows PowerShell policy")
		}
	case <-ctx.Done():
		windows.CloseHandle(job) // KILL_ON_JOB_CLOSE, only this inspection
		<-done
		return errors.New("the local inspection timed out")
	}
	inventory, err := decodeInventory(output.buf.Bytes())
	if err != nil {
		return err
	}
	if view != nil {
		view.inventory = inventory
		// Inspection can outlive a poll. Refuse a changed enrollment, a
		// withdrawn offer or an unavailable service without losing the report.
		status, err := ReadStatus(context.Background(), c)
		view.status.RequestStatus = ""
		if err == nil && status.Hostname == view.status.Hostname && status.Server == view.status.Server && status.RequestScope == view.status.RequestScope {
			view.status = status
			view.choices = inventory.requestChoices(status, c.Now())
		}
	}
	_, err = io.WriteString(w, inventory.report())
	return err
}
