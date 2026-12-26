package agent

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// stopReason is why the Windows service ended by itself. Its number is the exit
// code of the service: Windows keeps it, shows it to every user of the computer
// and writes it to its System log, so the tray needs no access to the protected
// directory. Windows has no text of its own for these numbers and would show
// another one for small numbers. A number never changes its meaning.
type stopReason struct{ cause, step string }

const (
	stopUnnamed uint32 = 20000
	stopRecords uint32 = 20001
	stopJournal uint32 = 20002
	stopRuntime uint32 = 20003
	stopScripts uint32 = 20004
	stopFolder  uint32 = 20005
	stopFiles   uint32 = 20006
	stopLocked  uint32 = 20007
)

func stopReasonOf(exit uint32) (stopReason, bool) {
	switch exit {
	case stopRecords:
		return stopReason{"it could not use its identity or its records on this computer",
			"An administrator restores them from a backup of this computer. Do not delete anything by hand."}, true
	case stopJournal:
		return stopReason{"its record of certificate changes can’t be read",
			"An administrator restores the record from a backup of this computer. Do not delete it: it can name an unfinished change."}, true
	case stopRuntime:
		return stopReason{"Windows does not meet its requirements",
			"It needs 64-bit Windows Server 2019 or later, .NET Framework 4.8 and Windows PowerShell without Constrained Language Mode."}, true
	case stopScripts:
		return stopReason{"Windows PowerShell did not run its scripts",
			"An administrator checks whether an execution policy, AppLocker or the virus scanner blocks them."}, true
	case stopFolder:
		return stopReason{"its protected folder has contents or permissions that it does not accept",
			"An administrator checks what was changed in the folder VERNIMP-Worker in ProgramData. Do not delete anything by hand."}, true
	case stopFiles:
		return stopReason{"it could not write its scripts",
			"An administrator checks free disk space and whether a virus scanner blocks the folder agent-code."}, true
	case stopLocked:
		return stopReason{"another program keeps its records open",
			"An administrator closes a running VERNIMP script or setup on this computer."}, true
	}
	return stopReason{}, false
}

// serviceStop is an error with its reason. The code comes from a fixed
// vocabulary, never from an exception, a path or an answer.
type serviceStop struct {
	exit uint32
	code string
}

func (e serviceStop) Error() string { return "VERNIMP agent stopped (" + e.code + ")" }

// workerStop turns the failure code of the operation process into the reason.
func workerStop(failure string) error {
	switch failure {
	case "operation_state":
		return serviceStop{stopRecords, failure}
	case "journal_invalid", "journal_incomplete":
		return serviceStop{stopJournal, failure}
	case "worker_runtime_unsupported":
		return serviceStop{stopRuntime, failure}
	case "worker_operation_lock_busy", "worker_operation_lock_failed", "worker_instance_lock_busy", "worker_instance_lock_failed":
		return serviceStop{stopLocked, failure}
	}
	return errors.New("the operation process of the agent answered with a failure it does not name")
}

func stopExit(err error) uint32 {
	var stop serviceStop
	if errors.As(err, &stop) {
		return stop.exit
	}
	return stopUnnamed
}

// recordStop writes the reason to agent-install.log. Windows starts the service
// again and again, so a line that is already the last one is repeated at most
// once an hour.
func recordStop(dir string, at time.Time, err error) error {
	line := "unknown_failure: The agent stopped and can’t name the reason."
	var stop serviceStop
	if errors.As(err, &stop) {
		reason, _ := stopReasonOf(stop.exit)
		line = stop.code + ": The agent stopped because " + reason.cause + ". " + reason.step
	}
	if last, when := lastOutcome(dir); last == "service_stop "+line && !at.Before(when) && at.Sub(when) < time.Hour {
		return nil
	}
	return appendTaskOutcome(dir, at, "service_stop", line)
}

// lastOutcome is the last line of agent-install.log without its time.
func lastOutcome(dir string) (string, time.Time) {
	f, err := os.Open(filepath.Join(dir, "agent-install.log"))
	if err != nil {
		return "", time.Time{}
	}
	defer f.Close()
	const tail = 2048
	if info, err := f.Stat(); err != nil {
		return "", time.Time{}
	} else if info.Size() > tail {
		if _, err := f.Seek(-tail, io.SeekEnd); err != nil {
			return "", time.Time{}
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, tail))
	if err != nil {
		return "", time.Time{}
	}
	text := strings.TrimRight(string(raw), "\n")
	stamp, rest, _ := strings.Cut(text[strings.LastIndexByte(text, '\n')+1:], " ")
	when, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return "", time.Time{}
	}
	return rest, when
}
