package approval

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

type splitConfirmationFixture struct {
	tx                     *sql.Tx
	plan                   splitrecovery.Plan
	actor, purpose, digest string
	proof                  authn.Confirmation
	now                    time.Time
	session                func(context.Context, store.Querier) (string, error)
}

func (f splitConfirmationFixture) bind(ctx context.Context) context.Context {
	return WithSplitConfirmation(ctx, f.proof, f.actor, f.purpose, f.digest, f.session)
}

func (f splitConfirmationFixture) check(ctx context.Context) error {
	return CheckSplitConfirmation(ctx, f.tx, f.actor, f.plan, f.now)
}

func newSplitConfirmationFixture(t *testing.T) splitConfirmationFixture {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "combined.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	version, err := store.LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	p := splitrecovery.Plan{
		IntentRef:      splitrecovery.IntentRef{AttemptID: store.NewID("split"), InstallationID: store.NewID("inst"), ApprovalID: store.NewID("apv")},
		CellInstanceID: store.NewID("inst"), TenantID: store.NewID("tenant"), TenantName: "Example", AdminID: store.NewID("usr"),
		ServerVersion: "0.1.37", SchemaVersion: version, H0: audit.Head{Seq: 1, Rows: 1, Hash: strings.Repeat("a", 64)},
		ProjectionSHA256: strings.Repeat("b", 64), PreviewMS: now.Add(-3 * time.Minute).UnixMilli(), DeadlineMS: now.Add(time.Minute).UnixMilli(),
	}
	if store.CreateInstance(ctx, db.SQL(), p.InstallationID, now) != nil {
		t.Fatal("could not seed combined instance")
	}
	// Shape-only synthetic local account, as in store's split users fixture.
	// No password or verifier leaves the private test database.
	_, err = db.SQL().ExecContext(ctx, `INSERT INTO users(id,username,password_hash,role,disabled,created_ms)
		VALUES(?,'example','$argon2id$v=19$m=65536,t=2,p=4$'||hex(randomblob(11))||'$'||substr(hex(randomblob(22)),1,43),'admin',0,1)`, p.AdminID)
	if err != nil {
		t.Fatal("could not seed synthetic local admin")
	}
	tx, err := db.SQL().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback() })
	d, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return splitConfirmationFixture{
		tx: tx, plan: p, actor: p.AdminID, purpose: PurposeSplitConfirmation, digest: d,
		proof: authn.Confirmation{Method: "password", At: now}, now: now,
		session: func(context.Context, store.Querier) (string, error) { return p.AdminID, nil },
	}
}

func TestSplitConfirmationTransaction(t *testing.T) {
	f := newSplitConfirmationFixture(t)
	changes := func() int {
		var n int
		if err := f.tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := changes()
	calls := 0
	f.session = func(ctx context.Context, q store.Querier) (string, error) {
		calls++
		if q != f.tx || ctx.Value(confirmationKey{}) != nil {
			t.Fatal("wrong session transaction or exposed generic proof")
		}
		var id string
		err := q.QueryRowContext(ctx, `SELECT id FROM main.users WHERE username='example'`).Scan(&id)
		return id, err
	}
	for _, at := range []time.Time{f.now, f.now.Add(-InitializeConfirmationMaxAge)} {
		f.proof.At = at
		ctx := f.bind(t.Context())
		if CheckFreshConfirmation(ctx, f.tx, f.now) == nil {
			t.Fatal("split context usable as a generic proof")
		}
		if f.check(ctx) != nil || f.check(ctx) != ErrInvalid {
			t.Fatal("expected exactly one successful check")
		}
	}
	if calls != 2 || changes() != before {
		t.Fatal("unexpected rechecks or database changes")
	}
}

func TestSplitConfirmationBindings(t *testing.T) {
	f := newSplitConfirmationFixture(t)
	f.session = func(context.Context, store.Querier) (string, error) {
		t.Error("invalid binding reached session callback")
		return "", ErrInvalid
	}
	for name, change := range map[string]func(*splitConfirmationFixture){
		"empty actor":         func(b *splitConfirmationFixture) { b.actor = "" },
		"different actor":     func(b *splitConfirmationFixture) { b.actor = store.NewID("usr") },
		"no purpose":          func(b *splitConfirmationFixture) { b.purpose = "" },
		"generic approval":    func(b *splitConfirmationFixture) { b.purpose = authn.PurposeApproval },
		"other purpose":       func(b *splitConfirmationFixture) { b.purpose = authn.PurposeUpdateInstall },
		"no digest":           func(b *splitConfirmationFixture) { b.digest = "" },
		"different digest":    func(b *splitConfirmationFixture) { b.digest = strings.Repeat("f", 64) },
		"noncanonical digest": func(b *splitConfirmationFixture) { b.digest += " " },
		"no session":          func(b *splitConfirmationFixture) { b.session = nil },
		"reused":              func(b *splitConfirmationFixture) { b.proof.Reused = true },
		"missing time":        func(b *splitConfirmationFixture) { b.proof.At = time.Time{} },
		"future":              func(b *splitConfirmationFixture) { b.proof.At = b.now.Add(time.Nanosecond) },
		"stale": func(b *splitConfirmationFixture) {
			b.proof.At = b.now.Add(-InitializeConfirmationMaxAge - time.Nanosecond)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := f
			change(&b)
			if f.check(b.bind(t.Context())) != ErrInvalid {
				t.Fatal("wrong or stale evidence accepted")
			}
		})
	}
	for _, method := range []string{"", "ldap", "directory", "session_login", "Password", "password "} {
		b := f
		b.proof.Method = method
		if f.check(b.bind(t.Context())) != ErrInvalid {
			t.Fatal("non-local confirmation method accepted")
		}
	}
	for name, change := range map[string]func(*splitConfirmationFixture){
		"nil transaction":         func(b *splitConfirmationFixture) { b.tx = nil },
		"different current actor": func(b *splitConfirmationFixture) { b.actor = store.NewID("usr") },
		"different plan":          func(b *splitConfirmationFixture) { b.plan.AttemptID = store.NewID("split") },
		"changed projection":      func(b *splitConfirmationFixture) { b.plan.ProjectionSHA256 = strings.Repeat("c", 64) },
		"deadline":                func(b *splitConfirmationFixture) { b.now = time.UnixMilli(b.plan.DeadlineMS) },
	} {
		t.Run(name, func(t *testing.T) {
			b := f
			change(&b)
			if b.check(f.bind(t.Context())) != ErrInvalid {
				t.Fatal("wrong issuer inputs accepted")
			}
		})
	}
	f.plan.PreviewMS = f.now.UnixMilli()
	f.proof.At = f.now.Add(-time.Nanosecond)
	digest, err := f.plan.Digest()
	if err != nil {
		t.Fatal(err)
	}
	f.digest = digest
	if f.check(f.bind(t.Context())) != ErrInvalid {
		t.Fatal("proof predating the preview accepted")
	}
}

func TestSplitConfirmationContextIsolation(t *testing.T) {
	f := newSplitConfirmationFixture(t)
	ctx := t.Context()
	generic := func(parent context.Context) context.Context {
		return WithConfirmation(parent, f.proof, func(context.Context, store.Querier) error { return nil })
	}
	cancelled, cancel := context.WithCancel(f.bind(ctx))
	cancel()
	for name, bound := range map[string]context.Context{
		"missing": ctx, "generic only": generic(ctx), "generic overlay": generic(f.bind(ctx)),
		"generic parent": f.bind(generic(ctx)), "split overlay": f.bind(f.bind(ctx)),
		"MCP":    WithMCPToken(f.bind(ctx), "fixture", "admin"),
		"portal": WithPortalGrant(f.bind(ctx), "request", f.plan.ApprovalID), "cancelled": cancelled,
	} {
		t.Run(name, func(t *testing.T) {
			if f.check(bound) != ErrInvalid {
				t.Fatal("wrong confirmation context accepted")
			}
		})
	}
}

func TestSplitConfirmationSingleCheck(t *testing.T) {
	f := newSplitConfirmationFixture(t)
	failed := f.bind(t.Context())
	if CheckSplitConfirmation(failed, f.tx, "", f.plan, f.now) != ErrInvalid || f.check(failed) != ErrInvalid {
		t.Fatal("failed confirmation could be reused")
	}
	ctx := f.bind(t.Context())
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- f.check(ctx) }()
	}
	first, second := <-results, <-results
	if !(first == nil && second == ErrInvalid || first == ErrInvalid && second == nil) {
		t.Fatal("expected exactly one successful concurrent check")
	}
}

func TestSplitConfirmationRechecksSessionAndSource(t *testing.T) {
	f := newSplitConfirmationFixture(t)
	for _, id := range []string{"", store.NewID("usr"), f.actor} {
		b := f
		b.session = func(context.Context, store.Querier) (string, error) {
			if id == f.actor {
				return id, errors.New("private fixture failure")
			}
			return id, nil
		}
		if f.check(b.bind(t.Context())) != ErrInvalid {
			t.Fatal("wrong session accepted or callback error exposed")
		}
	}
	other := f
	other.plan.InstallationID = store.NewID("inst")
	digest, err := other.plan.Digest()
	if err != nil {
		t.Fatal(err)
	}
	other.digest = digest
	if other.check(other.bind(t.Context())) != ErrInvalid {
		t.Fatal("wrong combined installation accepted")
	}
	bound := f.bind(t.Context())
	// Only the test fixture changes the account, after the password proof.
	if _, err := f.tx.ExecContext(t.Context(), `UPDATE main.users SET disabled=1 WHERE id=?`, f.actor); err != nil {
		t.Fatal("could not change fixture account")
	}
	if f.check(bound) != ErrInvalid {
		t.Fatal("disabled account accepted")
	}
	if _, err := f.tx.ExecContext(t.Context(), `UPDATE main.users SET disabled=0,idp_login='external' WHERE id=?`, f.actor); err != nil {
		t.Fatal("could not change fixture source")
	}
	if f.check(f.bind(t.Context())) != ErrInvalid {
		t.Fatal("password method alone accepted for nonlocal account")
	}
	if err := f.tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if f.check(f.bind(t.Context())) != ErrInvalid {
		t.Fatal("finished transaction accepted")
	}
}
