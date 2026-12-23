package workerchan

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// BulkCode is safe to list. Neither the enrollment secret nor its digest is metadata.
type BulkCode struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Environment string    `json:"environment"`
	Created     time.Time `json:"createdAt"`
	Expires     time.Time `json:"expiresAt,omitzero"`
	Revoked     time.Time `json:"revokedAt,omitzero"`
	Uses        int64     `json:"uses"`
	// Devices are the hosts that asked to enrol with this code, matched by the
	// code's id. Never nil.
	Devices []BulkCodeDevice `json:"devices"`
}

// BulkCodeDevice names a host enrolled with a bulk code. It carries no address,
// fingerprint or receipt.
type BulkCodeDevice struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	State    string `json:"state"`
}

// BulkCodes lists the codes, newest first. What is left of a deleted code is
// its name at the hosts that used it, never an entry here.
func (c *Channel) BulkCodes(ctx context.Context) ([]BulkCode, error) {
	// Read codes and devices in one snapshot. A concurrent enrollment or
	// deletion must not pair an old count with a new set of devices.
	now := c.Clock.Now()
	rows, err := c.DB.SQL().QueryContext(ctx, `SELECT b.id,b.name,b.environment,b.created_ms,b.expires_ms,b.revoked_ms,b.uses,
		h.id,h.hostname,h.state,h.suspension_reason,h.created_ms,h.expires_ms
		FROM worker_bulk_codes b LEFT JOIN worker_hosts h ON h.bulk_code_id=b.id
		WHERE b.deleted_ms IS NULL ORDER BY b.created_ms DESC,b.id,h.created_ms,h.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []BulkCode{}
	for rows.Next() {
		var item BulkCode
		var created int64
		var expires, revoked, requested, validUntil sql.NullInt64
		var id, hostname, state, suspension sql.NullString
		if err := rows.Scan(&item.ID, &item.Name, &item.Environment, &created, &expires, &revoked, &item.Uses,
			&id, &hostname, &state, &suspension, &requested, &validUntil); err != nil {
			return nil, err
		}
		if len(items) == 0 || items[len(items)-1].ID != item.ID {
			item.Created = store.T(created)
			if expires.Valid {
				item.Expires = store.T(expires.Int64)
			}
			if revoked.Valid {
				item.Revoked = store.T(revoked.Int64)
			}
			item.Devices = []BulkCodeDevice{}
			items = append(items, item)
		}
		if !id.Valid {
			continue
		}
		d := BulkCodeDevice{ID: id.String, Hostname: hostname.String, State: state.String}
		// Match host suspension, identity lifetime and the confirmation deadline.
		// These are display states. Listing a code never changes a host.
		switch {
		case d.State == "active" && suspension.String != "":
			d.State = "suspended"
		case d.State == "active" && !now.Before(store.T(validUntil.Int64)):
			d.State = "expired"
		case d.State == "pending" && !now.Before(store.T(requested.Int64).Add(ClaimValidity)):
			d.State = "request_expired"
		}
		code := &items[len(items)-1]
		code.Devices = append(code.Devices, d)
	}
	return items, rows.Err()
}

func (c *Channel) CreateBulkCode(ctx context.Context, actor, name, environment string, expires *time.Time) (BulkCode, vault.Secret, error) {
	if c.CA == nil {
		return BulkCode{}, vault.Secret{}, ErrUnavailable
	}
	if _, err := c.CA.Load(ctx); err != nil {
		return BulkCode{}, vault.Secret{}, ErrUnavailable
	}
	code, err := secret()
	if err != nil {
		return BulkCode{}, vault.Secret{}, err
	}
	hash, _ := digest(code)
	b := BulkCode{ID: store.NewID("bec"), Name: name, Environment: environment, Devices: []BulkCodeDevice{}}
	err = c.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := c.Clock.Now()
		if _, err := approval.CheckMCPAdmission(ctx, tx, actor, now); err != nil {
			return err
		}
		b.Created = store.T(store.Ms(now))
		var end sql.NullInt64
		if expires != nil {
			b.Expires = store.T(store.Ms(*expires))
			if !b.Expires.After(now) {
				return ErrInvalid
			}
			end = sql.NullInt64{Int64: store.Ms(b.Expires), Valid: true}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO worker_bulk_codes(id,digest,name,environment,created_ms,expires_ms) VALUES(?,?,?,?,?,?)`, b.ID, hash, name, environment, store.Ms(now), end); err != nil {
			return err
		}
		detail := map[string]any{"name": name, "environment": environment}
		if end.Valid {
			detail["expires_ms"] = end.Int64
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.bulk_code_created", ObjectType: "worker_bulk_code", ObjectID: b.ID, Detail: audit.MCPDetail(ctx, detail)})
	})
	if err == nil && c.routes != nil {
		err = c.routes.publish(ctx, key("bulk_code", hash))
	}
	if err != nil {
		code.Zero()
		return BulkCode{}, vault.Secret{}, err
	}
	return b, code, nil
}

func (c *Channel) RevokeBulkCode(ctx context.Context, actor, id string) error {
	return c.DB.Tx(ctx, func(tx *sql.Tx) error {
		var revoked sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT revoked_ms FROM worker_bulk_codes WHERE id=?`, id).Scan(&revoked)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil || revoked.Valid {
			return err
		}
		n, err := revokeBulkCodeTx(ctx, tx, id, c.Clock.Now())
		if err != nil {
			return err
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.bulk_code_revoked", ObjectType: "worker_bulk_code", ObjectID: id, Detail: audit.MCPDetail(ctx, map[string]any{"pending_rejected": n})})
	})
}

// DeleteBulkCode deletes a code for good in one transaction: it revokes the
// code if it is still active, discards its digest and rejects hosts still
// pending with it. The row goes unless a host used the code. Then it stays as
// the host's record of how it enrolled. Confirmed hosts keep working.
func (c *Channel) DeleteBulkCode(ctx context.Context, actor, id string) error {
	return c.DB.Tx(ctx, func(tx *sql.Tx) error {
		var revoked, deleted, expires sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT revoked_ms,deleted_ms,expires_ms FROM worker_bulk_codes WHERE id=?`, id).Scan(&revoked, &deleted, &expires)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if deleted.Valid {
			return store.ErrNotFound
		}
		now := c.Clock.Now()
		// Include expired codes. An earlier request can still be awaiting review.
		wasActive := !revoked.Valid && (!expires.Valid || store.Ms(now) < expires.Int64)
		n, err := revokeBulkCodeTx(ctx, tx, id, now)
		if err != nil {
			return err
		}
		removed, err := tx.ExecContext(ctx, `DELETE FROM worker_bulk_codes WHERE id=? AND NOT EXISTS (SELECT 1 FROM worker_hosts WHERE bulk_code_id=worker_bulk_codes.id)`, id)
		if err != nil {
			return err
		}
		if gone, err := removed.RowsAffected(); err != nil {
			return err
		} else if gone == 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE worker_bulk_codes SET deleted_ms=? WHERE id=?`, store.Ms(now), id); err != nil {
				return err
			}
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.bulk_code_deleted", ObjectType: "worker_bulk_code", ObjectID: id,
			Detail: audit.MCPDetail(ctx, map[string]any{"pending_rejected": n, "was_active": wasActive})})
	})
}

// revokeBulkCodeTx discards the digest, keeps an earlier revocation time and
// rejects pending requests made with the code.
func revokeBulkCodeTx(ctx context.Context, tx *sql.Tx, id string, now time.Time) (int64, error) {
	if _, err := tx.ExecContext(ctx, `UPDATE worker_bulk_codes SET digest=NULL,revoked_ms=COALESCE(revoked_ms,?) WHERE id=?`, store.Ms(now), id); err != nil {
		return 0, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET state='revoked',receipt_digest=NULL,csr=X'' WHERE state='pending' AND bulk_code_id=?`, id)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// All three paths create the same pending identity. For adoption the environment
// is derived from the observed address, never from unauthenticated input. An
// address in no configured environment yields an unassigned request: it is
// stored with the fail-closed placeholder 'production' and an administrator
// chooses its environment when adopting it.
type enrollment struct {
	method, environment, bulkID string
	unassigned                  bool
}

// Outstanding unsolicited requests are bounded so they cannot crowd out
// prepared installations. Unassigned requests have a tighter bound of their own.
const (
	adoptionLimit, adoptionPerAddress     = 512, 32
	unassignedLimit, unassignedPerAddress = 64, 4
)

func (c *Channel) enrollmentFor(ctx context.Context, tx *sql.Tx, hostname, address, hash string, adopt bool, now time.Time) (enrollment, error) {
	var e enrollment
	if adopt {
		policy, err := store.GetAccessPolicy(ctx, tx)
		if err != nil {
			return e, err
		}
		if c.DisableAdoption || policy.AdoptionDisabled {
			return e, ErrAuth
		}
		// Config rejects overlapping networks. Also refuse ambiguous results
		// from any replacement policy at the channel boundary.
		env, err := c.knownEnvironment(address)
		if err != nil {
			return e, err
		}
		e.method, e.environment = "adoption", env
		if e.environment == "" {
			if c.DisableUnassignedAdoption || policy.UnassignedDisabled || !c.unassignedSource(address) {
				return e, ErrSource
			}
			e.method, e.environment, e.unassigned = "adoption", store.EnvProduction, true
		}
		// Rate limiting also covers bootstrap calls. Bound outstanding, unsolicited
		// requests separately so they cannot crowd out prepared installations.
		var total, here, unassigned, unassignedHere int
		if err := tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE address=?),
 count(*) FILTER (WHERE environment_unassigned=1),count(*) FILTER (WHERE environment_unassigned=1 AND address=?) FROM worker_hosts
 WHERE state='pending' AND enrollment_method='adoption' AND created_ms>?`, address, address, store.Ms(now.Add(-ClaimValidity))).Scan(&total, &here, &unassigned, &unassignedHere); err != nil {
			return e, err
		}
		if total >= adoptionLimit || here >= adoptionPerAddress || (e.unassigned && (unassigned >= unassignedLimit || unassignedHere >= unassignedPerAddress)) {
			return e, ErrConflict
		}
		return e, nil
	}
	var expected string
	err := tx.QueryRowContext(ctx, `SELECT address,environment FROM worker_enrolments WHERE digest=? AND hostname=? AND expires_ms>?`, hash, hostname, store.Ms(now)).Scan(&expected, &e.environment)
	if err == nil {
		if address != expected || (c.CheckAddress != nil && c.CheckAddress(e.environment, address) != nil) {
			return e, ErrSource
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM worker_enrolments WHERE digest=?`, hash)
		return e, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return e, err
	}
	err = tx.QueryRowContext(ctx, `SELECT id,environment FROM worker_bulk_codes WHERE digest=? AND revoked_ms IS NULL AND (expires_ms IS NULL OR expires_ms>?)`, hash, store.Ms(now)).Scan(&e.bulkID, &e.environment)
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrAuth
	}
	if err != nil {
		return e, err
	}
	if c.CheckAddress == nil || c.CheckAddress(e.environment, address) != nil {
		return e, ErrSource
	}
	e.method = "bulk"
	_, err = tx.ExecContext(ctx, `UPDATE worker_bulk_codes SET uses=uses+1 WHERE id=?`, e.bulkID)
	return e, err
}
