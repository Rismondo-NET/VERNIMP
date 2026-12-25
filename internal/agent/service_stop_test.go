package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Every reason has its own number and says what to do, in the log and in the
// tray. The number is a contract with older trays, so it is written out here.
func TestServiceStopNamesTheReason(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 25, 4, 19, 0, 0, time.UTC)
	for failure, want := range map[string]struct {
		exit uint32
		text string
	}{
		"operation_state":            {20001, "its identity or its records"},
		"journal_invalid":            {20002, "its record of certificate changes"},
		"journal_incomplete":         {20002, "its record of certificate changes"},
		"worker_runtime_unsupported": {20003, ".NET Framework 4.8"},
		"worker_instance_lock_busy":  {20007, "another program keeps"},
	} {
		dir := t.TempDir()
		err := workerStop(failure)
		if got := stopExit(err); got != want.exit {
			t.Errorf("%s ends with %d, want %d", failure, got, want.exit)
		}
		if err := recordStop(dir, at, err); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(filepath.Join(dir, "agent-install.log"))
		if !strings.HasPrefix(string(raw), "2026-12-25T04:19:00Z service_stop "+failure+": ") || !strings.Contains(string(raw), want.text) {
			t.Errorf("%s: log %q", failure, raw)
		}
		v := describeTray(Status{Condition: conditionStopped, StopExit: want.exit}, "", at)
		if v.state != "Service stopped" || v.tone != toneRefused || v.way != wayNone ||
			!strings.Contains(v.summary, want.text) || !strings.Contains(v.summary, "Certificates stay in use") {
			t.Errorf("%s: tray %q", failure, v.summary)
		}
	}
	for exit := stopRecords; exit <= stopLocked; exit++ {
		if r, ok := stopReasonOf(exit); !ok || r.cause == "" || r.step == "" {
			t.Errorf("reason %d says too little", exit)
		}
	}
	if _, ok := stopReasonOf(stopUnnamed); ok {
		t.Error("the number without a reason has one")
	}
}

// An error text can hold a path or a secret. It reaches neither the log nor
// the exit code, and the tray then offers the services of Windows as before.
func TestServiceStopKeepsUnknownErrorsOut(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	at := time.Date(2026, 12, 25, 4, 19, 0, 0, time.UTC)
	for _, err := range []error{errors.New(`C:\private\VernimpWorker-key receipt`), workerStop("arbitrary receipt text")} {
		if stopExit(err) != stopUnnamed {
			t.Error("an unknown error has a named exit code")
		}
		if err := recordStop(dir, at, err); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(err.Error(), "arbitrary") {
			t.Error("the error repeats the unknown failure")
		}
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "agent-install.log"))
	if strings.Contains(string(raw), "receipt") || strings.Contains(string(raw), "private") || !strings.Contains(string(raw), "service_stop unknown_failure") {
		t.Fatalf("log %q", raw)
	}
	for _, exit := range []uint32{0, 1, stopUnnamed, 29999} {
		if v := describeTray(Status{Condition: conditionStopped, StopExit: exit}, "", at); v.way != wayServices {
			t.Errorf("exit %d: %q", exit, v.summary)
		}
	}
}

// Windows starts the service again every few seconds.
func TestServiceStopDoesNotFillTheLog(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	at := time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC)
	lines := func() int {
		raw, _ := os.ReadFile(filepath.Join(dir, "agent-install.log"))
		return strings.Count(string(raw), "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "agent-install.log"), []byte(strings.Repeat("x", 5000)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 200 { // 50 minutes
		if err := recordStop(dir, at.Add(time.Duration(i)*15*time.Second), workerStop("operation_state")); err != nil {
			t.Fatal(err)
		}
	}
	if lines() != 2 {
		t.Fatalf("%d lines for one reason", lines()-1)
	}
	for i, step := range []struct {
		after   time.Duration
		failure string
	}{{50 * time.Minute, "journal_invalid"}, {51 * time.Minute, "operation_state"}, {3 * time.Hour, "operation_state"}} {
		if err := recordStop(dir, at.Add(step.after), workerStop(step.failure)); err != nil {
			t.Fatal(err)
		}
		if lines() != 3+i {
			t.Fatalf("step %d left %d lines", i, lines())
		}
	}
}
