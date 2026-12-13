package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Retirement is the commit boundary. If the task scheduler's result is
// unknown, keep the service gated and reconcile task state on the next install.
type takeover struct {
	prepare, ready, automatic, retire, activate, rollback func() error
}

func (t takeover) run() error {
	for _, step := range []func() error{t.prepare, t.ready, t.automatic} {
		if err := step(); err != nil {
			return errors.Join(err, t.rollback())
		}
	}
	if err := t.retire(); err != nil {
		return err
	}
	return t.activate()
}

// Keep diagnostics within a fixed vocabulary even if the child returns an
// unexpected string in a response. Never log an exception or response body.
func legacyTaskOutcome(action string, reply Reply) string {
	switch reply.Failure {
	case "":
		switch action {
		case "prepare":
			return "prepared"
		case "check_task":
			return "checked"
		case "retire_task":
			return "retired_or_absent"
		case "restore_task":
			switch reply.Status {
			case 200:
				return "restored_running"
			case 204:
				return "no_suspension_to_restore"
			}
		}
	case "control_invalid", "control_size", "control_object", "control_action", "control_state", "control_budget",
		"operation_state", "worker_runtime_unsupported", "worker_legacy_admin_required",
		"worker_legacy_task_query_failed", "worker_task_not_owned", "worker_task_disappeared", "worker_task_still_running",
		"worker_legacy_compile_failed", "worker_legacy_identity_invalid", "worker_legacy_journal_invalid",
		"worker_legacy_task_suspend_failed", "worker_legacy_task_retire_failed",
		"worker_legacy_upgrade_pending", "worker_legacy_operation_pending", "worker_report_may_be_pending",
		"worker_operation_lock_busy", "worker_operation_lock_failed", "worker_instance_lock_busy", "worker_instance_lock_failed",
		"journal_invalid", "journal_incomplete", "worker_legacy_task_active", "worker_legacy_cleanup_failed",
		"worker_legacy_task_restore_unconfirmed", "worker_legacy_restore_marker_failed":
		return reply.Failure
	}
	return "worker_bridge_invalid_failure"
}

func appendTaskOutcome(dir string, at time.Time, action, code string) error {
	f, err := os.OpenFile(filepath.Join(dir, "agent-install.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintf(f, "%s %s %s\n", at.UTC().Format(time.RFC3339), action, code)
	return errors.Join(writeErr, f.Sync(), f.Close())
}
