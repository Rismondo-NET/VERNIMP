package agent

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestTakeoverKeepsLegacyTaskUntilServiceIsReady(t *testing.T) {
	t.Parallel()
	var actions []string
	stage := func(name string) func() error {
		return func() error { actions = append(actions, name); return nil }
	}
	ops := takeover{
		prepare: stage("prepare"), ready: stage("ready"), automatic: stage("automatic"),
		retire: stage("retire"), activate: stage("activate"), rollback: stage("rollback"),
	}
	if err := ops.run(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"prepare", "ready", "automatic", "retire", "activate"}; !reflect.DeepEqual(actions, want) {
		t.Fatalf("takeover = %v, want %v", actions, want)
	}
}

func TestTakeoverRollsBackBeforeRetirement(t *testing.T) {
	t.Parallel()
	startup := errors.New("SCM could not start service")
	restored, retired := false, false
	ops := takeover{
		prepare:   func() error { return nil },
		ready:     func() error { return startup },
		automatic: func() error { return nil },
		retire:    func() error { retired = true; return nil },
		activate:  func() error { return nil },
		rollback:  func() error { restored = true; return nil },
	}
	if err := ops.run(); !errors.Is(err, startup) || !restored || retired {
		t.Fatalf("startup failure = %v, restored=%t, retired=%t", err, restored, retired)
	}
}

func TestTakeoverKeepsServiceWhenTaskRetirementIsUnknown(t *testing.T) {
	t.Parallel()
	lostReply := errors.New("task retirement outcome unknown")
	restored, active := false, false
	ops := takeover{
		prepare: func() error { return nil }, ready: func() error { return nil },
		automatic: func() error { return nil },
		retire:    func() error { return lostReply },
		activate:  func() error { active = true; return nil },
		rollback:  func() error { restored = true; return nil },
	}
	if err := ops.run(); !errors.Is(err, lostReply) || restored || active {
		t.Fatalf("unknown retirement = %v, restored=%t, active=%t", err, restored, active)
	}
}

func TestTaskOutcomeCodesAndProtectedLog(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	for _, step := range []struct {
		action string
		reply  Reply
		want   string
	}{
		{"prepare", Reply{Failure: "worker_instance_lock_busy"}, "worker_instance_lock_busy"},
		{"restore_task", Reply{Status: 200}, "restored_running"},
		{"restore_task", Reply{Failure: "arbitrary untrusted text"}, "worker_bridge_invalid_failure"},
	} {
		code := legacyTaskOutcome(step.action, step.reply)
		if code != step.want {
			t.Fatalf("%s reported %q, want %q", step.action, code, step.want)
		}
		if err := appendTaskOutcome(dir, at, step.action, code); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "agent-install.log"))
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"2026-12-10T10:00:00Z prepare worker_instance_lock_busy",
		"2026-12-10T10:00:00Z restore_task restored_running",
		"2026-12-10T10:00:00Z restore_task worker_bridge_invalid_failure", "",
	}, "\n")
	if string(raw) != want {
		t.Fatalf("diagnostic log = %q", raw)
	}
}
