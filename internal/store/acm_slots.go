package store

import (
	"context"
	"database/sql"
	"errors"
)

// ACMSlots stores the first-import intent and assigned ARN of each ACM slot.
// The association survives job retries, process restarts and remote tag edits.
type ACMSlots struct{ DB *DB }

// ACMInstanceID returns the instance that owns the tag of a slot. The first
// tenant of a converted installation keeps slots it recorded before: they carry
// the installation's ID, which is the platform ID of its role from then on.
func (s ACMSlots) ACMInstanceID(ctx context.Context, connection, slot string) (string, error) {
	role, err := GetDatabaseRole(ctx, s.DB.SQL())
	if err != nil {
		return "", err
	}
	if tag, _, _, err := s.ACMSlot(ctx, connection, slot); err != nil {
		return "", err
	} else if role.PlatformInstanceID != "" && tag == role.PlatformInstanceID+"/"+connection+"/"+slot {
		return role.PlatformInstanceID, nil
	}
	id, _, err := GetInstance(ctx, s.DB.SQL())
	return id, err
}

func (s ACMSlots) ACMSlot(ctx context.Context, connection, slot string) (tag, arn, pendingFingerprint string, err error) {
	err = s.DB.SQL().QueryRowContext(ctx, `SELECT tag,COALESCE(arn,''),pending_fingerprint
		FROM acm_slots WHERE connection_id=? AND slot=?`, connection, slot).Scan(&tag, &arn, &pendingFingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return
}

func (s ACMSlots) ACMSlotByARN(ctx context.Context, connection, arn string) (string, error) {
	var slot string
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT slot FROM acm_slots WHERE connection_id=? AND arn=?`, connection, arn).Scan(&slot)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return slot, err
}

// ACMSlotHasFingerprint checks the history of the certificate paired to this
// place. A version from another pairing cannot prove ownership of a tagged ARN.
func (s ACMSlots) ACMSlotHasFingerprint(ctx context.Context, connection, kind string, params map[string]string, fingerprint string) (bool, error) {
	var known bool
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM bindings b JOIN versions v ON v.certificate_id=b.certificate_id
		WHERE b.connection_profile_id=? AND b.kind=? AND b.params=? AND v.fingerprint=?)`,
		connection, kind, jsonString(params), fingerprint).Scan(&known)
	return known, err
}

// AdoptACMSlot records an ARN recovered after a restore without changing any
// import intent or replacing a different recorded ARN.
func (s ACMSlots) AdoptACMSlot(ctx context.Context, connection, slot, tag, arn string) error {
	res, err := s.DB.SQL().ExecContext(ctx, `INSERT INTO acm_slots(connection_id,slot,tag,arn)
		VALUES(?,?,?,?) ON CONFLICT(connection_id,slot) DO UPDATE SET arn=excluded.arn
		WHERE acm_slots.tag=excluded.tag AND acm_slots.pending_fingerprint=''
		AND (acm_slots.arn IS NULL OR acm_slots.arn=excluded.arn)`, connection, slot, tag, arn)
	return acmSlotChanged(res, err)
}

func (s ACMSlots) BeginACMSlot(ctx context.Context, connection, slot, tag, fingerprint string) (bool, error) {
	res, err := s.DB.SQL().ExecContext(ctx, `INSERT INTO acm_slots(connection_id,slot,tag,pending_fingerprint)
		VALUES(?,?,?,?) ON CONFLICT(connection_id,slot) DO UPDATE SET pending_fingerprint=excluded.pending_fingerprint
		WHERE acm_slots.tag=excluded.tag AND acm_slots.arn IS NULL AND acm_slots.pending_fingerprint=''`, connection, slot, tag, fingerprint)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s ACMSlots) RejectACMSlot(ctx context.Context, connection, slot, tag string) error {
	res, err := s.DB.SQL().ExecContext(ctx, `UPDATE acm_slots SET pending_fingerprint=''
		WHERE connection_id=? AND slot=? AND tag=? AND arn IS NULL`, connection, slot, tag)
	return acmSlotChanged(res, err)
}

func (s ACMSlots) ResolveACMSlot(ctx context.Context, connection, slot, tag, arn string) error {
	res, err := s.DB.SQL().ExecContext(ctx, `UPDATE acm_slots SET arn=?,pending_fingerprint=''
		WHERE connection_id=? AND slot=? AND tag=? AND (arn=? OR (arn IS NULL AND pending_fingerprint<>''))`, arn, connection, slot, tag, arn)
	return acmSlotChanged(res, err)
}

func acmSlotChanged(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrConflict
	}
	return nil
}
