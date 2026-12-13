package logging

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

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
