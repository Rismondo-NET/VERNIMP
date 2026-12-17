// Package logging builds the structured logger. A record that carries a
// vault.Secret is rejected: it is replaced by an error record without any of
// its attributes.
package logging

import (
	"context"
	"errors"
	"io"
	"log/slog"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// ErrSecretInLog is returned by the handler when it rejects a record.
var ErrSecretInLog = errors.New("logging: record carries a Secret")

const rejected = "log record rejected: it carried a secret"

// New returns a JSON logger writing to w that rejects secrets.
func New(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(Guard(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})))
}

// ForTenant binds the opaque construction-time ID, never a name or request field.
func ForTenant(log *slog.Logger, id string) *slog.Logger {
	if log == nil {
		return nil
	}
	return log.With("tenant_id", id)
}

// Guard wraps a handler with the secret check.
func Guard(next slog.Handler) slog.Handler { return &guard{next: next} }

type guard struct {
	next    slog.Handler
	tainted bool // WithAttrs was given a secret
}

func (g *guard) Enabled(ctx context.Context, l slog.Level) bool { return g.next.Enabled(ctx, l) }

func (g *guard) Handle(ctx context.Context, r slog.Record) error {
	bad := g.tainted
	r.Attrs(func(a slog.Attr) bool {
		if vault.ContainsSecret(a.Value) {
			bad = true
		}
		return !bad
	})
	if !bad {
		return g.next.Handle(ctx, r)
	}
	if err := g.next.Handle(ctx, slog.NewRecord(r.Time, slog.LevelError, rejected, r.PC)); err != nil {
		return err
	}
	return ErrSecretInLog
}

func (g *guard) WithAttrs(attrs []slog.Attr) slog.Handler {
	for _, a := range attrs {
		if vault.ContainsSecret(a.Value) {
			return &guard{next: g.next, tainted: true}
		}
	}
	return &guard{next: g.next.WithAttrs(attrs), tainted: g.tainted}
}

func (g *guard) WithGroup(name string) slog.Handler {
	return &guard{next: g.next.WithGroup(name), tainted: g.tainted}
}
