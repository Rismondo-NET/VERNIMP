package app

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The offline supervisor supplies the installation and administrator from
// the authenticated handoff. Never select a wider profile after a refusal.
type splitLocalReview struct {
	directory                                bool
	database, keyFile, installation, version string
	admin, name                              string
	clock                                    clock.Clock
	since                                    audit.Head // optional: this head must be part of the history
}

// review owns the source lock through the operator interaction. No database
// transaction spans that interaction. Only the plan may be displayed. A
// successful review is advisory and cannot be replayed as an approval.
func (r splitLocalReview) review(ctx context.Context, token string, deadline time.Time, present func(splitrecovery.Plan) error) (err error) {
	return r.withReview(ctx, token, deadline, present, nil)
}

// The optional continuation runs only after both readers are closed and the
// same source, anchor, key and exclusive lock have been observed again.
type splitReviewContinuation func(splitrecovery.Plan, vault.Secret, *splitAnchorPin, func() bool) error

func (r splitLocalReview) withReview(ctx context.Context, token string, deadline time.Time, present func(splitrecovery.Plan) error, proceed splitReviewContinuation) (err error) {
	if ctx == nil || ctx.Err() != nil || r.clock == nil || token == "" || present == nil || approval.IsMCP(ctx) ||
		r.installation == "" || r.admin == "" || r.version == "" || !deadline.After(r.clock.Now()) {
		return tenancy.ErrUnavailable
	}
	if _, limited := authz.ReadableTeams(ctx); limited {
		return tenancy.ErrUnavailable
	}
	var pins [3]splitFlipPath
	for i, path := range []string{r.database, r.keyFile, r.database + ".audit-anchor"} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || !pins[i].pinFile(path) || pins[i].file.Size() == 0 {
			return tenancy.ErrUnavailable
		}
	}
	lock, err := instancelock.AcquireOffline(r.database+".lock", nil)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer func() {
		if lock.Release() != nil || ctx.Err() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	current := func() bool {
		for _, p := range pins {
			info, err := os.Lstat(p.path)
			if err != nil || !os.SameFile(info, p.file) {
				return false
			}
		}
		return ctx.Err() == nil && deadline.After(r.clock.Now()) && lock.MatchesOffline(r.database+".lock")
	}
	var plan splitrecovery.Plan
	var proof vault.Secret
	defer func() { proof.Zero() }()
	var anchor splitAnchorPin
	var slowest time.Duration
	for pass := range 2 {
		if !current() {
			return tenancy.ErrUnavailable
		}
		began := r.clock.Now()
		err = r.read(ctx, token, func(s splitPreviewSource, tx *sql.Tx) error {
			if pass == 0 {
				var e error
				plan, proof, e = s.preview(ctx, tx, r.admin, r.name, deadline)
				if e != nil {
					return e
				}
			} else if s.check(ctx, tx, plan, r.admin, proof) != nil {
				return tenancy.ErrUnavailable
			}
			pin, e := pinSplitAnchor(ctx, tx, r.database)
			if e != nil || !os.SameFile(pin.file, pins[2].file) || pin.seq != plan.H0.Seq || pin.hash != plan.H0.Hash ||
				pass == 1 && !pin.same(anchor) {
				return tenancy.ErrUnavailable
			}
			anchor = pin
			return nil
		})
		if err != nil || !current() || plan.CheckWindow(r.clock.Now()) != nil {
			return tenancy.ErrUnavailable
		}
		slowest = max(slowest, r.clock.Now().Sub(began))
		if pass == 0 && present(plan) != nil {
			return tenancy.ErrUnavailable
		}
	}
	if proceed != nil {
		if !splitWindowFits(slowest, pins[0].file.Size(), deadline.Sub(r.clock.Now())) {
			return tenancy.ErrUnavailable
		}
		// Without space for the backup and its rehearsal the service would stay
		// stopped after the admission.
		if short, err := splitSpaceShort(r.database, freeBytes); err != nil || len(short) != 0 {
			return tenancy.ErrUnavailable
		}
		return proceed(plan, proof, &anchor, current)
	}
	return nil
}

// Reopen both inputs for each observation. The session check must not
// refresh last_seen or write an audit event during offline inspection.
func (r splitLocalReview) readSource(ctx context.Context, visit func(splitPreviewSource, *sql.Tx) error) (err error) {
	key, err := vault.Load(r.keyFile, 1)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer key.Zero()
	db, err := store.OpenReadOnly(ctx, r.database)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer func() {
		if db.Close() != nil {
			err = tenancy.ErrUnavailable
		}
	}()
	source := splitPreviewSource{path: r.database, installation: r.installation, version: r.version,
		keys: &keystore.Keystore{Vault: key, Clock: r.clock}, directory: r.directory}
	return db.Tx(ctx, func(tx *sql.Tx) error {
		return visit(source, tx)
	})
}

func (r splitLocalReview) read(ctx context.Context, token string, visit func(splitPreviewSource, *sql.Tx) error) error {
	auth := &authn.Service{Clock: r.clock}
	return r.readSource(ctx, func(source splitPreviewSource, tx *sql.Tx) error {
		user, e := store.GetUser(ctx, tx, r.admin)
		if e != nil || user.Disabled || user.Retired || user.Role != string(authz.Admin) ||
			!source.matchesConversionSource(user) || auth.CheckAccountSession(ctx, tx, user, token) != nil {
			return tenancy.ErrUnavailable
		}
		if ok, e := auth.ConfirmationSessionValid(ctx, tx, token, user); e != nil || !ok {
			return tenancy.ErrUnavailable
		}
		if r.since != (audit.Head{}) && audit.CheckSnapshot(ctx, tx, r.since.Seq, r.since.Hash) != nil {
			return tenancy.ErrUnavailable
		}
		return visit(source, tx)
	})
}

// Only an authenticated console order can select directory confirmation.
// The terminal path always requires a local administrator and password.
func (s splitPreviewSource) matchesConversionSource(user store.User) bool {
	if s.directory {
		return authn.UserSource(user) == authn.SourceDirectory
	}
	return authn.UserSource(user) == authn.SourceLocal
}
