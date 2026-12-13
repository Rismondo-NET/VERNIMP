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
}

func (c *Channel) BulkCodes(ctx context.Context) ([]BulkCode, error) {
	rows, err := c.DB.SQL().QueryContext(ctx, `SELECT id,name,environment,created_ms,expires_ms,revoked_ms,uses FROM worker_bulk_codes ORDER BY created_ms DESC,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []BulkCode{}
	for rows.Next() {
		var item BulkCode
		var created int64
		var expires, revoked sql.NullInt64
		if err := rows.Scan(&item.ID, &item.Name, &item.Environment, &created, &expires, &revoked, &item.Uses); err != nil {
			return nil, err
		}
		item.Created = store.T(created)
		if expires.Valid {
			item.Expires = store.T(expires.Int64)
		}
		if revoked.Valid {
			item.Revoked = store.T(revoked.Int64)
		}
		items = append(items, item)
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
	b := BulkCode{ID: store.NewID("bec"), Name: name, Environment: environment}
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
		if _, err := tx.ExecContext(ctx, `UPDATE worker_bulk_codes SET digest=NULL,revoked_ms=? WHERE id=?`, store.Ms(c.Clock.Now()), id); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET state='revoked',receipt_digest=NULL,csr=X'' WHERE state='pending' AND bulk_code_id=?`, id)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.bulk_code_revoked", ObjectType: "worker_bulk_code", ObjectID: id, Detail: map[string]any{"pending_rejected": n}})
	})
}

// All three paths create the same pending identity. For adoption the environment
// is derived from the observed address, never from unauthenticated input.
type enrollment struct {
	method, environment, bulkID string
}

func (c *Channel) enrollmentFor(ctx context.Context, tx *sql.Tx, hostname, address, hash string, adopt bool, now time.Time) (enrollment, error) {
	var e enrollment
	if adopt {
		if c.CheckAddress == nil {
			return e, ErrUnavailable
		}
		for _, env := range []string{store.EnvLab, store.EnvStaging, store.EnvProduction} {
			if c.CheckAddress(env, address) == nil {
				// Config rejects overlapping networks. Also refuse ambiguous
				// results from any replacement policy at the channel boundary.
				if e.environment != "" {
					return e, ErrSource
				}
				e.method, e.environment = "adoption", env
			}
		}
		if e.environment == "" {
			return e, ErrSource
		}
		// Rate limiting also covers bootstrap calls. Bound outstanding, unsolicited
		// requests separately so they cannot crowd out prepared installations.
		var total, here int
		if err := tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE address=?) FROM worker_hosts
 WHERE state='pending' AND enrollment_method='adoption' AND created_ms>?`, address, store.Ms(now.Add(-ClaimValidity))).Scan(&total, &here); err != nil {
			return e, err
		}
		if total >= 512 || here >= 32 {
			return e, ErrConflict
		}
		return e, nil
	}
	var expected string
	err := tx.QueryRowContext(ctx, `SELECT address,environment FROM worker_enrolments WHERE digest=? AND hostname=? AND expires_ms>?`, hash, hostname, store.Ms(now)).Scan(&expected, &e.environment)
	if err == nil {
		if address != expected {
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
