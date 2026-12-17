package logging

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestForTenant(t *testing.T) {
	var buf bytes.Buffer
	root := New(&buf, slog.LevelInfo)
	a, b := ForTenant(root, "combined"), ForTenant(root, "other")
	a.Info("job finished")
	b.Error("scheduler failed")
	root.Info("process")
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], `"tenant_id":"combined"`) || !strings.Contains(lines[1], `"tenant_id":"other"`) || strings.Contains(lines[2], "tenant_id") {
		t.Fatal("incorrect tenant attribution")
	}
}

func TestForTenantRejectsSecret(t *testing.T) {
	var buf bytes.Buffer
	log := ForTenant(New(&buf, slog.LevelInfo), "combined")
	const marker = "synthetic-tenant-log-marker"
	log.Info("drop this message", "payload", vault.SecretString(marker), "other", "drop this too")
	out := buf.String()
	if strings.Contains(out, marker) || strings.Contains(out, "drop this") || strings.Contains(out, `"payload"`) {
		t.Fatal("rejected tenant record retained its message or attributes")
	}
	if strings.Count(out, rejected) != 1 || strings.Count(out, `"tenant_id":"combined"`) != 1 {
		t.Fatal("missing tenant-scoped rejection")
	}
}

func TestLoggerRejectsSecrets(t *testing.T) {
	const canary = "CANARY-log-71ac"
	s := vault.SecretString(canary)
	var buf bytes.Buffer
	log := New(&buf, slog.LevelDebug)
	log.Info("plain", "token", s, "other", "visible-attr")
	log.Info("nested", "m", map[string]any{"k": s})
	log.Info("grouped", slog.Group("g", slog.Any("k", s)))
	log.With("token", s).Info("with")
	log.WithGroup("x").Info("group", "k", &s)
	out := buf.String()
	if strings.Contains(out, canary) {
		t.Fatalf("canary leaked: %s", out)
	}
	if got := strings.Count(out, rejected); got != 5 {
		t.Fatalf("want 5 rejected records, got %d: %s", got, out)
	}
	if strings.Contains(out, "visible-attr") {
		t.Fatal("a rejected record must drop all its attributes")
	}
	buf.Reset()
	log.Info("fine", "k", "v")
	if !strings.Contains(buf.String(), `"msg":"fine"`) {
		t.Fatalf("ordinary records pass: %s", buf.String())
	}
}
