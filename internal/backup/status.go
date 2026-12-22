package backup

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	ConditionRestored     = "restored"
	ConditionNotContacted = "not_contacted_since_restore"
	ConditionStale        = "backup_stale"
	restoreID             = "restore"
	backupID              = "backup"
	MaxAgeDays            = 3650
)

// Status distinguishes no recorded backup from a backup with age zero.
type Status struct {
	LastBackup                       *Record    `json:"lastBackup"`
	AgeSeconds                       *int64     `json:"ageSeconds"`
	RestoredBackupAt                 *time.Time `json:"restoredBackupAt,omitempty"`
	HookAvailable                    bool       `json:"hookAvailable"`
	RevocationReconciliationRequired bool       `json:"revocationReconciliationRequired"`
}

// ExternalHookAvailable checks the active release without executing the hook.
func ExternalHookAvailable() bool {
	return hookAvailable("/opt/vernimp/current/deploy/backup-hook.sh")
}

func hookAvailable(name string) bool {
	info, err := os.Stat(name)
	return err == nil && info.Mode().IsRegular()
}

// ReadStatus reports backup metadata and the restore acknowledgement requirements.
func ReadStatus(ctx context.Context, q store.Querier, clk clock.Clock) (Status, error) {
	var out Status
	held, err := Quarantined(ctx, q)
	if err != nil {
		return out, err
	}
	if held {
		out.RevocationReconciliationRequired, err = hasIssuingGenerations(ctx, q)
		if err != nil {
			return out, err
		}
	}
	var restored sql.NullString
	err = q.QueryRowContext(ctx, `SELECT json_extract(detail,'$.backup_created_at') FROM audit_log
		WHERE action='backup.restored' AND object_type='instance' AND object_id=(SELECT instance_id FROM instance WHERE id=1)
		ORDER BY seq DESC LIMIT 1`).Scan(&restored)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	if restored.Valid {
		at, err := time.Parse(time.RFC3339Nano, restored.String)
		if err != nil {
			return out, errors.New("the restored backup creation time is invalid")
		}
		out.RestoredBackupAt = &at
	}
	var created string
	var rec Record
	err = q.QueryRowContext(ctx, `SELECT json_extract(detail,'$.created_at'),json_extract(detail,'$.name'),json_extract(detail,'$.size_bytes'),
		json_extract(detail,'$.head_seq'),json_extract(detail,'$.head_hash'),json_extract(detail,'$.head_rows'),
		COALESCE(json_extract(detail,'$.authenticated'),0)
		FROM audit_log WHERE action='backup.created' AND object_type='instance' AND object_id=(SELECT instance_id FROM instance WHERE id=1)
		ORDER BY seq DESC LIMIT 1`).Scan(&created, &rec.Name, &rec.SizeBytes, &rec.ChainHead.Seq, &rec.ChainHead.Hash, &rec.ChainHead.Rows, &rec.Authenticated)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	rec.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return out, errors.New("the recorded backup creation time is invalid")
	}
	age := max(0, int64(clk.Now().Sub(rec.CreatedAt)/time.Second))
	out.LastBackup, out.AgeSeconds = &rec, &age
	return out, nil
}

// CheckStaleness only writes when the open/closed state must change.
func CheckStaleness(ctx context.Context, db *store.DB, aud *audit.Writer, clk clock.Clock, limit int) error {
	desired := func(q store.Querier) (string, error) {
		if limit == 0 {
			return "", nil
		}
		status, err := ReadStatus(ctx, q, clk)
		if err != nil {
			return "", err
		}
		if status.LastBackup != nil {
			if clk.Now().Sub(status.LastBackup.CreatedAt) > time.Duration(limit)*24*time.Hour {
				return "The last verified backup is older than the backup policy allows.", nil
			}
			return "", nil
		}
		var issued bool
		err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM versions)`).Scan(&issued)
		if issued {
			return "A certificate has been issued, but this instance has not recorded a verified backup.", err
		}
		return "", err
	}
	return settleStale(ctx, db, aud, desired)
}

// settleStale brings the alert in line with the message that desired returns.
func settleStale(ctx context.Context, db *store.DB, aud *audit.Writer, desired func(store.Querier) (string, error)) error {
	msg, err := desired(db.SQL())
	if err != nil {
		return err
	}
	open, err := alertOpen(ctx, db.SQL(), backupID, ConditionStale)
	if err != nil || open == (msg != "") {
		return err
	}
	return db.Tx(ctx, func(tx *sql.Tx) error {
		// The backup command can append its success between the read above and
		// this transaction. Recheck with writers serialized before changing state.
		msg, err := desired(tx)
		if err != nil {
			return err
		}
		if msg == "" {
			return aud.CloseAlert(ctx, tx, "system", backupID, ConditionStale)
		}
		open, err := alertOpen(ctx, tx, backupID, ConditionStale)
		if err != nil || open {
			return err
		}
		return aud.RaiseAlert(ctx, tx, "system", backupID, ConditionStale, msg)
	})
}

func alertOpen(ctx context.Context, q store.Querier, id, condition string) (bool, error) {
	var open bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type='system' AND object_id=? AND condition=? AND state='open')`, id, condition).Scan(&open)
	return open, err
}

// NotContactedProfiles returns the restored profiles that have not answered yet.
func NotContactedProfiles(ctx context.Context, q store.Querier) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT object_id FROM alerts WHERE object_type='connection_profile' AND condition=? AND state='open'`, ConditionNotContacted)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// MarkContacted closes the profile's restore marker only after the target
// answered and its device identity was checked. Existing identity/pins are
// never reset to manufacture a successful first contact.
func MarkContacted(ctx context.Context, db *store.DB, aud *audit.Writer, id string) error {
	var open bool
	err := db.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type='connection_profile' AND object_id=? AND condition=? AND state='open')`, id, ConditionNotContacted).Scan(&open)
	if err != nil || !open {
		return err
	}
	return aud.CloseAlert(ctx, db.SQL(), "connection_profile", id, ConditionNotContacted)
}

// Quarantined is true until the administrator's acknowledgement commits.
func Quarantined(ctx context.Context, q store.Querier) (bool, error) {
	return alertOpen(ctx, q, restoreID, ConditionRestored)
}

var ErrRevocationsNotReconciled = errors.New("confirm that all issuing CA revocations since the backup have been reconciled before releasing restore quarantine")

func hasIssuingGenerations(ctx context.Context, q store.Querier) (bool, error) {
	var present bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM issuing_ca_generations)`).Scan(&present)
	return present, err
}

// Acknowledge closes the quarantine and audits the administrator's attestation
// atomically. The entry point performs role and confirmation checks.
func Acknowledge(ctx context.Context, db *store.DB, aud *audit.Writer, actor string, revocationsReconciled bool) error {
	return db.Tx(ctx, func(tx *sql.Tx) error {
		open, err := Quarantined(ctx, tx)
		if err != nil || !open {
			return err
		} // safe retry after an uncertain response
		required, err := hasIssuingGenerations(ctx, tx)
		if err != nil {
			return err
		}
		if required && !revocationsReconciled {
			return ErrRevocationsNotReconciled
		}
		if err := aud.CloseAlert(ctx, tx, "system", restoreID, ConditionRestored); err != nil {
			return err
		}
		// The warning about keys deleted after the backup says that this
		// acknowledgement closes it.
		erasures, err := alertOpen(ctx, tx, erasure.AlertObjectID, ConditionErasuresUnknown)
		if err != nil {
			return err
		}
		if erasures {
			if err := aud.CloseAlertWithReason(ctx, tx, erasure.AlertObjectType, erasure.AlertObjectID, ConditionErasuresUnknown, "restore acknowledged"); err != nil {
				return err
			}
		}
		return aud.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "backup.restore_acknowledged", ObjectType: "system", ObjectID: restoreID,
			Detail: map[string]any{"inventory_reviewed": true, "revocations_reconciled": required && revocationsReconciled, "erasures_unknown_acknowledged": erasures}})
	})
}

// QuarantineError explains why an action cannot go ahead before acknowledgement.
func QuarantineError() error {
	return wrap(ConditionRestored, cause.Sentence(cause.Cause{Code: ConditionRestored}, false), nil)
}
