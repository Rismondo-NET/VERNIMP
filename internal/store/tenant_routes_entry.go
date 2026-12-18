package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"time"
)

// CellPublication checks the canonical generation and its issuer in the
// same snapshot that decides whether its public bytes are still served.
func CellPublication(ctx context.Context, db *DB, issuer, generation string, crl bool, now time.Time) ([]byte, time.Time, time.Time, error) {
	var der []byte
	var next, until time.Time
	err := db.Tx(ctx, func(tx *sql.Tx) error {
		var owned bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM issuing_ca_generations
			WHERE ca_profile_id=? AND id=? AND id=ca_profile_id||'-g'||generation)`, issuer, generation).Scan(&owned); err != nil || !owned {
			return ErrNotFound
		}
		var err error
		der, next, until, err = IssuingCAPublication(ctx, tx, generation, crl, now)
		return err
	})
	return der, next, until, err
}

// CellMCPRead authenticates against the cell, not the platform index. Read
// settings, credential and team ceiling in the same snapshot. The digest is
// only a lookup key until compared with the credential selected by token ID.
func CellMCPRead(ctx context.Context, db *DB, digest [32]byte, now time.Time) (MCPIdentity, error) {
	var identity MCPIdentity
	err := db.Tx(ctx, func(tx *sql.Tx) error {
		settings, err := GetMCPSettings(ctx, tx)
		if err != nil || !settings.Enabled {
			return ErrNotFound
		}
		identity, err = ActiveMCPToken(ctx, tx, digest, now)
		if err != nil {
			return err
		}
		var stored []byte
		err = tx.QueryRowContext(ctx, `SELECT t.token_hash FROM mcp_tokens t JOIN users u ON u.id=t.user_id
			WHERE t.id=? AND u.retired=0`, identity.TokenID).Scan(&stored)
		if err != nil || subtle.ConstantTimeCompare(stored, digest[:]) != 1 {
			return ErrNotFound
		}
		return nil
	})
	return identity, err
}
