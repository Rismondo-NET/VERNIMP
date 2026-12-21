package app

import (
	"context"
	"database/sql"
	"errors"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The live service owns the file locks throughout the exchange. Hold each
// generation against suspension and reload, without closing admission:
// LoginTenant and SessionEntry must still resolve the actual live writers.
func (a *App) signInPlatformSAML(parent context.Context, in authn.Callback) (authn.Arrival, error) {
	var none authn.Arrival
	if a.initialPair == nil || a.Platform == nil || a.chainAlert.Load() || len(a.splitCells) == 0 || a.API.SignIn == nil || a.API.SignIn.Service != a.Platform.Auth {
		return none, store.ErrConflict
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	pinned := func(db *store.DB) bool {
		file, err := os.Lstat(db.Path())
		return err == nil && file.Mode().IsRegular() && a.initialPair.matches(db.Path(), file)
	}
	if !pinned(a.Platform.DB) {
		return none, store.ErrConflict
	}
	cells := make(map[string]*App, len(a.splitCells))
	for _, c := range a.splitCells {
		if c == nil || c.Cell == nil || c.Platform != a.Platform || cells[string(c.ID)] != nil || !c.stateChange.TryLock() {
			return none, store.ErrConflict
		}
		defer c.stateChange.Unlock()
		if !c.admission.enter() {
			return none, store.ErrConflict
		}
		defer c.admission.leave()
		cells[string(c.ID)] = c
	}
	if a.writeAnchor(ctx) != nil {
		return none, store.ErrConflict
	}
	head, err := a.Platform.Audit.Head(ctx)
	if err != nil || !stoppedAnchor(ctx, a.Platform.DB.SQL(), a.Platform.DB.Path(), head) {
		return none, store.ErrConflict
	}
	observed := make(map[string]audit.Head, len(cells))
	plan := authn.SplitSAMLSignInPlan{PlatformHead: head}
	plan.Check = func(request context.Context, pt *sql.Tx, target authn.SAMLRevocationTarget, u store.User) error {
		c := cells[target.TenantID]
		if c == nil || !authn.IsSplitSAMLUser(u) || c.Approvals == nil || c.Approvals.DB != c.DB || c.Engine.Running() != 0 || c.chainAlert.Load() ||
			!pinned(a.Platform.DB) || !pinned(c.DB) || !a.Platform.Audit.MatchesTenant(request, pt, target.TenantID, c.DB, c.Audit) ||
			!splitPlatformReady(request, pt, a.initialPair.activationHash) {
			return store.ErrConflict
		}
		expected, err := c.Audit.Head(request)
		if err != nil {
			return store.ErrConflict
		}
		pin, err := os.Lstat(c.DB.Path())
		if err != nil {
			return store.ErrConflict
		}
		r, err := openGuestReader(request, c.DB.Path(), pin, func() bool {
			return pinned(c.DB) && c.admission.open() && !c.chainAlert.Load() && !a.chainAlert.Load()
		})
		if err != nil {
			return store.ErrConflict
		}
		err = r.Tx(request, func(tx *sql.Tx) error {
			instance, _, err := store.GetInstance(request, tx)
			if err != nil {
				return store.ErrConflict
			}
			b := store.SplitCellDirectoryBinding{CellInstanceID: instance, PlatformInstanceID: target.PlatformInstanceID, TenantID: target.TenantID, UserID: u.ID, Source: authn.SourceDirectory, IDPTenant: u.IDPTenant, IDPSubject: u.IDPSubject}
			actual, err := splitSnapshotHead(request, tx)
			// A viewer never takes ownership of a scheduled job. Check its
			// journal in the same snapshot as the identity and audit head.
			// Running work and unresolved effects still prevent sign-in.
			// CheckSplitCellDirectoryAbsent includes the approval actors and
			// confirmedBy references. A reconcile check would require an
			// existing directory account in the cell, which is forbidden here.
			var conflict bool
			if err != nil || actual != expected || audit.CheckSnapshot(request, tx, actual.Seq, actual.Hash) != nil ||
				a.checkDirectoryGeneration(request, pt, tx, target, b, true) != nil ||
				!handoffWorkSafe(request, tx, true) ||
				tx.QueryRowContext(request, "SELECT EXISTS(SELECT 1 FROM main.users WHERE CAST(username AS TEXT)=? COLLATE NOCASE)", u.Username).Scan(&conflict) != nil || conflict ||
				store.CheckSplitCellDirectoryAbsent(request, tx, b, authn.SourceDirectory) != nil || !pinned(c.DB) || c.Engine.Running() != 0 {
				return store.ErrConflict
			}
			return nil
		})
		if err = errors.Join(err, r.Close()); err == nil {
			observed[target.TenantID] = expected
		}
		return err
	}
	out, err := a.API.SignIn.SignInSplitSAML(ctx, in, plan)
	if err != nil {
		return none, store.ErrConflict
	}
	if out.Session == nil {
		return out, nil
	}
	// Withhold the cookie on any ambiguous commit. Check the exact matching
	// intent on the live generation independently of the platform writer.
	session := out.Session
	id := session.ActiveTenantID
	child := cells[id]
	before, ok := observed[id]
	if child == nil || !ok || !pinned(a.Platform.DB) || !pinned(child.DB) || a.chainAlert.Load() || child.chainAlert.Load() {
		return none, store.ErrConflict
	}
	const event = "SELECT json_extract(detail,'$.correlationId') FROM main.audit_log WHERE action='session.tenant_entered' AND actor=? AND object_id=? AND object_type='tenant' AND seq"
	var pair, intent string
	if a.Platform.DB.SQL().QueryRowContext(ctx, event+" IN (?+1,?+2) AND outcome='ok' AND seq=(SELECT max(seq)-1 FROM main.audit_log)", session.User.ID, id, head.Seq, head.Seq).Scan(&pair) != nil ||
		pair == "" || child.DB.SQL().QueryRowContext(ctx, event+"=?+1 AND outcome='intended' AND json_extract(detail,'$.direction')='enter'", session.User.ID, id, before.Seq).Scan(&intent) != nil || intent != pair ||
		child.writeAnchor(ctx) != nil || a.writeAnchor(ctx) != nil || ctx.Err() != nil {
		return none, store.ErrConflict
	}
	return out, nil
}
