package app

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// A point is meaningful only on the original guarded handle. The platform
// journal proves what was captured. The guard proves no newer commit was lost.
type tenantRecoveryPoint struct {
	ID         string
	Instance   string
	Generation int
	Head       audit.Head
	Digest     [32]byte
	Anchor     [32]byte
	anchorFile os.FileInfo
}

func (p *tenantRecoveryPoint) anchorMatches(c *App) bool {
	sum, err := splitClosedHash(c.anchorPath(), p.anchorFile)
	return err == nil && sum == p.Anchor
}

func (p tenantRecoveryPoint) event(actor, action, id string) audit.Event {
	return audit.Event{Actor: actor, Action: action, ObjectType: "tenant", ObjectID: id, Detail: map[string]any{
		"pointId": p.ID, "instanceId": p.Instance, "generation": p.Generation, "headSeq": p.Head.Seq, "headHash": p.Head.Hash, "digest": hex.EncodeToString(p.Digest[:]), "anchorDigest": hex.EncodeToString(p.Anchor[:]),
	}}
}

func (p tenantRecoveryPoint) recorded(ctx context.Context, tx *sql.Tx, id, action string) bool {
	var got, detail string
	want, err := json.Marshal(p.event("", action, id).Detail)
	return err == nil && tx.QueryRowContext(ctx, `SELECT action,detail FROM main.audit_log
 WHERE object_type='tenant' AND object_id=? AND outcome='ok'
 AND action IN ('tenant.restore_checkpoint','tenant.restore_intent','tenant.restored')
 ORDER BY seq DESC LIMIT 1`, id).Scan(&got, &detail) == nil && action == got && detail == string(want)
}

func (a *App) recoveryFiles(c *App) bool {
	for _, db := range []*store.DB{a.Platform.DB, c.DB} {
		info, err := os.Lstat(db.Path())
		if err != nil || !info.Mode().IsRegular() || !a.initialPair.matches(db.Path(), info) {
			return false
		}
	}
	return true
}

// Admission is closed. Verify the cell independently before retaining an
// image and again after restoring it, before advancing either journal.
func (a *App) recoveryCell(ctx context.Context, c *App, p *tenantRecoveryPoint) bool {
	q := c.DB.SQL()
	role, err := store.GetDatabaseRole(ctx, q)
	if err != nil || role != (store.DatabaseRole{Role: "tenant", TenantID: string(c.ID), PlatformInstanceID: a.initialPair.origin.Installation}) {
		return false
	}
	instance, _, err := store.GetInstance(ctx, q)
	if err != nil || instance == "" || instance != p.Instance {
		return false
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		return false
	}
	schema, err := store.SchemaVersion(ctx, q)
	if err != nil || schema != latest {
		return false
	}
	if ok, err := c.Keys.ProveKEK(ctx, q); err != nil || !ok {
		return false
	}
	if held, err := backup.Quarantined(ctx, q); err != nil || held {
		return false
	}
	var integrity string
	var broken bool
	if q.QueryRowContext(ctx, "PRAGMA main.integrity_check").Scan(&integrity) != nil || integrity != "ok" ||
		q.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)").Scan(&broken) != nil || broken {
		return false
	}
	head, err := c.Audit.Head(ctx)
	return err == nil && head == p.Head && stoppedAnchor(ctx, q, c.DB.Path(), head) &&
		audit.CheckTenantHead(ctx, a.Platform.DB.SQL(), string(c.ID), q) == nil && c.Engine.Running() == 0 && handoffWorkSafe(ctx, q, false) && a.recoveryFiles(c)
}

// anchorRestored stores the head that the catch-up left behind the confirmed
// restored one. The hold still stands, so writeAnchor would not.
func (a *App) anchorRestored(ctx context.Context, restored audit.Head) bool {
	head, err := a.Audit.Head(ctx)
	if err != nil || a.Audit.CheckAnchor(ctx, restored.Seq, restored.Hash) != nil {
		return false
	}
	a.anchorMu.Lock()
	err = a.appendAnchorLocked(head)
	a.anchorMu.Unlock()
	return err == nil && stoppedAnchor(ctx, a.DB.SQL(), a.DB.Path(), head)
}

func (a *App) restoreTenant(ctx context.Context, token, active, id, operation, point string) (string, error) {
	if a.initialPair == nil || a.initialPair.live == nil || a.chainAlert.Load() || id == active || ctx.Err() != nil {
		return "", store.ErrConflict
	}
	var c *App
	for _, child := range a.cells() {
		if string(child.ID) == id {
			c = child
			break
		}
	}
	if c == nil || c.Platform != a.Platform || !c.stateChange.TryLock() {
		return "", store.ErrConflict
	}
	defer c.stateChange.Unlock()
	capture := operation == "checkpoint" && point == ""
	p := c.recovery
	if !capture && (operation != "restore" || p == nil || p.ID != point || p.Generation != c.Generation || !c.DB.HasTenantImage(p.Digest)) {
		return "", store.ErrConflict
	}
	// Do not let a stale grant evict a valid point or drain the cell.
	if err := a.Auth.TenantRecoveryAdmin(ctx, token, active, id, func(tx *sql.Tx, _ string, row store.Tenant) error {
		if row.Generation != c.Generation || row.Default != c.Default {
			return store.ErrConflict
		}
		return nil
	}); err != nil {
		return "", err
	}
	if !a.recoveryFiles(c) || !c.admission.closeWaited(ctx) {
		return "", store.ErrConflict
	}
	restored := false
	defer func() {
		// Its DNS lookups can take seconds, so this runs after the tenant has
		// opened. stateChange still keeps the tenant from closing.
		if restored && c.Service.CheckTenantNetworks(context.WithoutCancel(ctx)) != nil {
			c.Log.Error("the networks of the restored tenant could not be compared with its objects; the next check follows")
		}
	}()
	reopen := true
	defer func() {
		if reopen {
			c.admission.reopen()
		} else {
			c.recovery = nil
			c.DB.DiscardTenantImage()
		}
	}()
	if c.Engine.Running() != 0 || (capture && c.chainAlert.Load()) {
		return "", store.ErrConflict
	}
	if c.chainAlert.Load() && c.writeAnchor(ctx) != nil {
		return "", store.ErrConflict
	}

	// Never hold the platform writer across the image transfer. Each write
	// authenticates the original session and checks the live registry afresh.
	record := func(action string) error {
		if a.writeAnchor(ctx) != nil || a.chainAlert.Load() {
			return store.ErrConflict
		}
		h, err := a.Platform.Audit.Head(ctx)
		if err != nil || !stoppedAnchor(ctx, a.Platform.DB.SQL(), a.Platform.DB.Path(), h) {
			return store.ErrConflict
		}
		return a.Auth.TenantRecoveryAdmin(ctx, token, active, id, func(tx *sql.Tx, actor string, row store.Tenant) error {
			latest, err := store.LatestSchemaVersion()
			if err != nil || row.SchemaVersion != latest || row.Generation != c.Generation || row.Default != c.Default || a.chainAlert.Load() ||
				!a.recoveryFiles(c) || !splitPlatformReady(ctx, tx, a.initialPair.activationHash) || audit.CheckSnapshot(ctx, tx, h.Seq, h.Hash) != nil {
				return store.ErrConflict
			}
			role, err := store.GetDatabaseRole(ctx, tx)
			if err != nil || role != (store.DatabaseRole{Role: "platform"}) {
				return store.ErrConflict
			}
			installation, _, err := store.GetInstance(ctx, tx)
			if err != nil || installation != a.initialPair.origin.Installation {
				return store.ErrConflict
			}
			if held, err := backup.Quarantined(ctx, tx); err != nil || held {
				return store.ErrConflict
			}
			held, err := tenantChainHeld(ctx, tx, id)
			if err != nil {
				return store.ErrConflict
			}
			switch action {
			case "tenant.restore_checkpoint":
				if held || c.chainAlert.Load() || !c.DB.HasTenantImage(p.Digest) {
					return store.ErrConflict
				}
			case "tenant.restore_intent":
				if held != c.chainAlert.Load() || !p.anchorMatches(c) || !c.DB.HasTenantImage(p.Digest) || !p.recorded(ctx, tx, id, "tenant.restore_checkpoint") {
					return store.ErrConflict
				}
				if !held {
					if err := a.Platform.Audit.RaiseAlert(ctx, tx, "tenant", id, ConditionTenantAuditChain, "Tenant recovery in progress."); err != nil {
						return err
					}
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM sign_in_flows WHERE state IN ('pending','exchanging','confirmed') AND session_hash IN (SELECT id_hash FROM sessions WHERE active_tenant_id=?)`, id); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE active_tenant_id=?", id); err != nil {
					return err
				}
			case "tenant.restored":
				if !held || !p.recorded(ctx, tx, id, "tenant.restore_intent") {
					return store.ErrConflict
				}
				if err := a.Platform.Audit.CloseAlert(ctx, tx, "tenant", id, ConditionTenantAuditChain); err != nil {
					return err
				}
			default:
				return store.ErrConflict
			}
			if err := a.Platform.Audit.AppendTx(ctx, tx, p.event(actor, action, id)); err != nil {
				return err
			}
			if action == "tenant.restore_intent" {
				reopen = false
				c.chainAlert.Store(true)
			}
			return nil
		})
	}
	if capture {
		if c.writeAnchor(ctx) != nil {
			return "", store.ErrConflict
		}
		head, err := c.Audit.Head(ctx)
		if err != nil {
			return "", store.ErrConflict
		}
		instance, _, err := store.GetInstance(ctx, c.DB.SQL())
		if err != nil {
			return "", store.ErrConflict
		}
		p = &tenantRecoveryPoint{ID: store.NewID("point"), Instance: instance, Generation: c.Generation, Head: head}
		p.anchorFile, err = os.Lstat(c.anchorPath())
		if err != nil {
			return "", store.ErrConflict
		}
		p.Anchor, err = splitClosedHash(c.anchorPath(), p.anchorFile)
		if err != nil || !a.recoveryCell(ctx, c, p) {
			return "", store.ErrConflict
		}
		c.recovery = nil
		p.Digest, err = c.DB.CaptureTenantImage(ctx)
		if err != nil || record("tenant.restore_checkpoint") != nil || a.writeAnchor(ctx) != nil || !p.anchorMatches(c) || !c.DB.HasTenantImage(p.Digest) {
			c.DB.DiscardTenantImage()
			return "", store.ErrConflict
		}
		c.recovery = p
		return p.ID, nil
	}
	if err := record("tenant.restore_intent"); err != nil {
		if reopen {
			return "", store.ErrConflict
		}
		return "", tenancy.ErrUnavailable
	}
	c.recovery = nil
	// Until both journals and anchors agree, the tenant stays closed even if
	// the client disconnects or SQLite reports an uncertain outcome.
	if a.writeAnchor(ctx) != nil || !a.recoveryFiles(c) || !p.anchorMatches(c) || c.DB.RestoreTenantImage(ctx, p.Digest) != nil || !a.recoveryCell(ctx, c, p) {
		return "", tenancy.ErrUnavailable
	}
	if c.Audit.Append(audit.WithoutActingTeam(ctx), p.event("system", "tenant.restored", id)) != nil {
		return "", tenancy.ErrUnavailable
	}
	end, err := c.Audit.Head(ctx)
	if err != nil || end.Seq != p.Head.Seq+1 || c.Audit.CheckAnchor(ctx, p.Head.Seq, p.Head.Hash) != nil || !p.anchorMatches(c) {
		return "", tenancy.ErrUnavailable
	}
	c.anchorMu.Lock()
	err = c.appendAnchorLocked(end)
	c.anchorMu.Unlock()
	if err != nil || !stoppedAnchor(ctx, c.DB.SQL(), c.DB.Path(), end) || record("tenant.restored") != nil || a.writeAnchor(ctx) != nil || a.chainAlert.Load() {
		return "", tenancy.ErrUnavailable
	}
	// The recovery point is older than what the platform changed since: it
	// must not bring back an account, a token or a network. A tenant that
	// cannot catch up stays closed until the next start, which tries again.
	applied := context.WithoutCancel(ctx)
	if err := a.catchUpTenant(applied, c); err != nil {
		c.Log.Error("the restored tenant could not catch up with the platform; restart the service")
		return "", tenancy.ErrUnavailable
	}
	if !c.anchorRestored(applied, end) {
		return "", tenancy.ErrUnavailable
	}
	c.chainAlert.Store(false)
	reopen, restored = true, true
	return p.ID, nil
}
