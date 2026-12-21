package app

import (
	"context"
	"database/sql"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// PrepareTenantSource performs one ordinary local login and saves the stopped
// source under the same lock. No server, worker or scheduler is started.
// It consumes the password. The caller must zero the session immediately
// after use. Failure can leave a login or a partial copy. Never retry blindly.
func PrepareTenantSource(ctx context.Context, cfg Config, clk clock.Clock, cold, username string, used bool, password vault.Secret) (string, string, vault.Secret, error) {
	defer password.Zero()
	refused := func() (string, string, vault.Secret, error) { return "", "", vault.Secret{}, tenancy.ErrUnavailable }
	if ctx == nil || ctx.Err() != nil || clk == nil || username == "" || len(username) > 64 || password.IsZero() || password.Len() > 1024 ||
		cfg.KEKVersion > 1 || approval.IsMCP(ctx) || CheckListenAddress(cfg.Listen, cfg.AllowPublicListen) != nil {
		return refused()
	}
	if _, limited := authz.ReadableTeams(ctx); limited {
		return refused()
	}
	r := splitLocalReview{database: cfg.Database, keyFile: cfg.KEKFile, usedLocal: used, clock: clk, anchors: cfg.IssuingCAAnchors}
	var session vault.Secret
	err := copyStoppedTenantSource(ctx, cfg, cold, func(current func() bool) error {
		var pin splitAnchorPin
		err := r.readSource(ctx, func(s splitPreviewSource, tx *sql.Tx) error {
			snap := inspectSplitDatabase(ctx, tx, s.path, s.keys)
			if !snap.Verified || snap.Role != (store.DatabaseRole{Role: "combined"}) || store.CheckNoSplitAttempt(ctx, tx, false) != nil ||
				!splitDestinationVacant(filepath.Dir(s.path)) {
				return tenancy.ErrUnavailable
			}
			blockers, e := combinedBlockers(ctx, tx, s.path, s.keys)
			if e != nil || len(blockers) != 0 || !s.certificatesOK(ctx, tx) {
				return tenancy.ErrUnavailable
			}
			u, e := store.GetUserByName(ctx, tx, username)
			if e != nil || store.CheckSplitAdministrator(ctx, tx, snap.InstanceID, u.ID) != nil {
				return tenancy.ErrUnavailable
			}
			h, e := splitSnapshotHead(ctx, tx)
			if e != nil || !s.anchorAt(ctx, tx, h) || !used && h.Seq != 5 || used && h.Seq < 7 {
				return tenancy.ErrUnavailable
			}
			var empty bool
			if tx.QueryRowContext(ctx, "SELECT NOT EXISTS(SELECT 1 FROM main.sessions)").Scan(&empty) != nil || !empty {
				return tenancy.ErrUnavailable
			}
			pin, e = pinSplitAnchor(ctx, tx, s.path)
			if e != nil || pin.seq != h.Seq || pin.hash != h.Hash {
				return tenancy.ErrUnavailable
			}
			r.installation, r.admin = snap.InstanceID, u.ID
			return nil
		})
		if err != nil || !current() {
			return tenancy.ErrUnavailable
		}
		var login authn.Session
		var denied error
		err = r.withWriter(ctx, current, func(db *store.DB) error {
			aud := audit.New(db, clk)
			auth := authn.New(db, clk, aud)
			if !current() {
				return tenancy.ErrUnavailable
			}
			login, denied = auth.Login(ctx, username, password, "127.0.0.1")
			password.Zero()
			return aud.Flush(ctx, true)
		})
		if err != nil || !current() {
			return tenancy.ErrUnavailable
		}
		// Observe the committed event independently, including a denial. Never
		// manufacture a session from a login record or drop a failed attempt.
		err = r.readSource(ctx, func(s splitPreviewSource, tx *sql.Tx) error {
			h, e := splitSnapshotHead(ctx, tx)
			if e != nil || h.Seq != pin.seq+1 || !current() {
				return tenancy.ErrUnavailable
			}
			return pin.advance(ctx, tx, splitBackupAttempt{path: s.path, keys: s.keys}, h)
		})
		if err != nil || denied != nil || login.User.ID != r.admin || login.Token == "" || !current() {
			return tenancy.ErrUnavailable
		}
		err = r.read(ctx, login.Token, func(s splitPreviewSource, tx *sql.Tx) error {
			return s.localHistory(ctx, tx, r.admin)
		})
		if err != nil || !current() {
			return tenancy.ErrUnavailable
		}
		session = vault.SecretString(login.Token)
		return nil
	})
	if err != nil || session.IsZero() {
		session.Zero()
		return refused()
	}
	return r.installation, r.admin, session, nil
}
