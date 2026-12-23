package app

import (
	"context"
	"database/sql"
	"errors"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The live service owns the file locks throughout the exchange. Hold each
// generation against suspension and reload, without closing admission:
// LoginTenant and SessionEntry must still resolve the actual live writers.
func (a *App) signInPlatformSAML(parent context.Context, in authn.Callback) (authn.Arrival, error) {
	return a.signInDirectory(parent, in, false)
}

func (a *App) signInConverted(parent context.Context, in authn.Callback) (authn.Arrival, error) {
	return a.signInDirectory(parent, in, true)
}

func (a *App) signInDirectory(parent context.Context, in authn.Callback, converted bool) (authn.Arrival, error) {
	var none authn.Arrival
	if a.initialPair == nil || a.Platform == nil || a.chainAlert.Load() || len(a.cells()) == 0 || a.API.SignIn == nil || a.API.SignIn.Service != a.Platform.Auth {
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
	cells := make(map[string]*App, len(a.cells()))
	var held []*App
	defer func() {
		for i := len(held) - 1; i >= 0; i-- {
			held[i].admission.leave()
			held[i].stateChange.Unlock()
		}
	}()
	hold := func(c *App) bool {
		if !c.stateChange.TryLock() {
			return false
		}
		if !c.admission.enter() {
			c.stateChange.Unlock()
			return false
		}
		held = append(held, c)
		return true
	}
	for _, c := range a.cells() {
		// Converted sign-in holds only reached cells after the provider
		// exchange. Guest sign-in still checks every cell for absence.
		if c == nil || c.Cell == nil || c.Platform != a.Platform || cells[string(c.ID)] != nil || (!converted && !hold(c)) {
			return none, store.ErrConflict
		}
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
	plan.Check = func(request context.Context, pt *sql.Tx, target authn.SAMLRevocationTarget, u store.User, authorized string) error {
		c := cells[target.TenantID]
		// Work only matters in a cell the verified grant reaches: the session
		// enters it at the next audit row. A platform-wide grant reaches every
		// cell. Identity, binding, approval and audit evidence is required from
		// every cell regardless.
		reached := authorized == store.PlatformTarget || authorized == target.TenantID
		if authorized == "" || c == nil || authn.IsSplitSAMLUser(u) == converted || c.Approvals == nil || c.Approvals.DB != c.DB || (reached && c.Engine.Running() != 0) || c.chainAlert.Load() ||
			!pinned(a.Platform.DB) || !pinned(c.DB) || !a.Platform.Audit.MatchesTenant(request, pt, target.TenantID, c.DB, c.Audit) ||
			!splitPlatformReady(request, pt, a.initialPair.activationHash) {
			return store.ErrConflict
		}
		// The platform's write lock is held here. Tail keeps the time short,
		// however long the history of the tenant is.
		expected, err := c.Audit.Tail(request, c.DB.SQL())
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
		var actual audit.Head
		err = r.Tx(request, func(tx *sql.Tx) error {
			instance, _, err := store.GetInstance(request, tx)
			if err != nil {
				return store.ErrConflict
			}
			b := store.SplitCellDirectoryBinding{CellInstanceID: instance, PlatformInstanceID: target.PlatformInstanceID, TenantID: target.TenantID, UserID: u.ID, Source: authn.SourceDirectory, IDPTenant: u.IDPTenant, IDPSubject: u.IDPSubject}
			actual, err = c.Audit.Tail(request, tx)
			// A viewer never takes ownership of a scheduled job. Check the
			// journal of each reached cell in the same snapshot as the identity
			// and audit head: running work and unresolved effects prevent entry.
			// CheckSplitCellDirectoryAbsent includes the approval actors and
			// confirmedBy references. A reconcile check would require an
			// existing directory account in the cell, which is forbidden here.
			var conflict bool
			if err != nil || !cellSnapshotHead(request, tx, expected, actual, reached) ||
				a.checkDirectoryGeneration(request, pt, tx, target, b, true) != nil ||
				!pinned(c.DB) || (reached && !handoffWorkSafe(request, tx, true)) {
				return store.ErrConflict
			}
			if converted && target.Default {
				// Only the original tenant carries the migrated identity.
				account, err := store.GetUser(request, tx, u.ID)
				if err != nil || account.Disabled || account.Retired || account.IDPTenant != u.IDPTenant || account.IDPSubject != u.IDPSubject ||
					account.Username != u.Username || account.Role != u.Role || account.PasswordHash != "" || account.IDPLogin != "" || !pinned(c.DB) || c.Engine.Running() != 0 {
					return store.ErrConflict
				}
				return nil
			}
			check := store.CheckSplitCellDirectoryAbsent
			if converted {
				check = store.CheckConvertedCellDirectory
			}
			if tx.QueryRowContext(request, "SELECT EXISTS(SELECT 1 FROM main.users WHERE CAST(username AS TEXT)=? COLLATE NOCASE AND NOT(? AND CAST(id AS TEXT)=?))", u.Username, converted, u.ID).Scan(&conflict) != nil || conflict ||
				check(request, tx, b, authn.SourceDirectory) != nil || !pinned(c.DB) || (reached && c.Engine.Running() != 0) {
				return store.ErrConflict
			}
			return nil
		})
		if err = errors.Join(err, r.Close()); err != nil {
			return store.ErrConflict
		}
		// An unreached cell keeps working and may have appended since. Its live
		// chain must still contain the snapshot that proved absence.
		if !reached && (!liveChainContains(request, c, actual) || !pinned(c.DB) || c.chainAlert.Load()) {
			return store.ErrConflict
		}
		if reached {
			observed[target.TenantID] = expected
		}
		return nil
	}
	var out authn.Arrival
	if converted {
		check := func(request context.Context, pt *sql.Tx, u store.User, g authn.ConvertedAccess) error {
			instance, _, err := store.GetInstance(request, pt)
			if err != nil {
				return store.ErrConflict
			}
			anchored := head
			// Other platform events can commit during OIDC redemption. The
			// verified chain must extend the anchor, and the session must
			// follow the actual head of this writer.
			head, err = a.Platform.Audit.Tail(request, pt)
			if err != nil || !audit.Contains(request, pt, anchored) || a.chainAlert.Load() || !pinned(a.Platform.DB) {
				return store.ErrConflict
			}
			for id, role := range g.Tenants {
				t, err := store.GetTenant(request, pt, id)
				if err != nil || t.State != "active" || t.Default != (id == g.DefaultTenant) || (t.Default && string(role) != u.Role) {
					return store.ErrConflict
				}
				c := cells[id]
				if c == nil && !t.Default && t.Generation == 1 && t.Created.Equal(t.StateSince) {
					// A newly prepared tenant has no journal until restart.
					// LoginTenant cannot select it and dispatch cannot reach it.
					path, err := cellpath.CellPath(a.splitBase, t)
					blocked, readErr := tenantChainHeld(request, pt, id)
					if err == nil && readErr == nil && !blocked && a.initialPair.pins()[path] == nil {
						continue
					}
				}
				if c == nil || !hold(c) {
					return store.ErrConflict
				}
				target := authn.SAMLRevocationTarget{SAMLCellGeneration: authn.SAMLCellGeneration{PlatformInstanceID: instance, TenantID: id, Generation: t.Generation}, State: authn.SAMLTargetActive, Default: t.Default, SchemaVersion: t.SchemaVersion, StateSince: t.StateSince}
				if plan.Check(request, pt, target, u, id) != nil {
					return store.ErrConflict
				}
			}
			if len(observed) == 0 {
				return store.ErrConflict
			}
			return nil
		}
		out, err = a.API.SignIn.SignInConverted(ctx, in, authn.ConvertedSignInPlan{Check: check})
	} else {
		out, err = a.API.SignIn.SignInSplitSAML(ctx, in, plan)
	}
	if err != nil {
		return none, store.ErrConflict
	}
	if out.Session == nil {
		return out, nil
	}
	// Withhold the cookie on any ambiguous commit. The platform's own row is
	// the proof. The tenant copies it when its file can be written.
	session := out.Session
	id := session.ActiveTenantID
	child := cells[id]
	_, ok := observed[id]
	if child == nil || !ok || !pinned(a.Platform.DB) || !pinned(child.DB) || a.chainAlert.Load() || child.chainAlert.Load() {
		return none, store.ErrConflict
	}
	const event = "SELECT json_extract(detail,'$.correlationId') FROM main.audit_log WHERE action='session.tenant_entered' AND actor=? AND object_id=? AND object_type='tenant' AND seq"
	var pair string
	receipt := event + " IN (?+1,?+2) AND outcome='ok' AND seq=(SELECT max(seq)-1 FROM main.audit_log)"
	if converted {
		// The platform may advance again after commit. Verify this exact
		// pair and sign-in instead of depending on the current tip.
		receipt = event + `=?+1 AND outcome='ok' AND EXISTS(SELECT 1 FROM main.audit_log
			WHERE seq=?+2 AND action='session.sign_in' AND actor=?1 AND object_id=?1 AND object_type='user' AND outcome='ok')`
	}
	if a.Platform.DB.SQL().QueryRowContext(ctx, receipt, session.User.ID, id, head.Seq, head.Seq).Scan(&pair) != nil ||
		pair == "" || a.writeAnchor(ctx) != nil || ctx.Err() != nil {
		return none, store.ErrConflict
	}
	return out, nil
}

// A reached cell must not have moved since the live head was read: the session
// intent follows it directly. An unreached cell may have appended meanwhile;
// its snapshot must still extend the live head read before it. Either way the
// snapshot chain up to actual has been verified in this transaction.
func cellSnapshotHead(ctx context.Context, tx *sql.Tx, expected, actual audit.Head, reached bool) bool {
	if expected.Seq < 1 || actual.Seq < expected.Seq || (reached && actual != expected) {
		return false
	}
	return audit.Contains(ctx, tx, expected)
}

func liveChainContains(ctx context.Context, c *App, h audit.Head) bool {
	live, err := c.Audit.Tail(ctx, c.DB.SQL())
	return err == nil && live.Seq >= h.Seq && audit.Contains(ctx, c.DB.SQL(), h)
}
