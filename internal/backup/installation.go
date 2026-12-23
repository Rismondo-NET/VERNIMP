package backup

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// In tenant mode the only backup of the whole installation is the copy that
// vernimpd makes while the service is stopped. The service learns of it at its
// next start and keeps the time in the platform's audit history.

const (
	copyRecorded     = "installation.backup_copied"
	copyLimitChanged = "installation.backup_limit_changed"
)

// Installation is what the platform database knows of these copies.
type Installation struct {
	// Converted is zero when the installation has no tenants. The conversion
	// checked a complete backup, so the age counts from there at first.
	Converted time.Time
	// LastCopy is zero before the first copy.
	LastCopy time.Time
	// MaxAgeDays is the limit of the alert. Zero turns it off.
	MaxAgeDays int
	// limitKnown is false until the limit was decided once in this database.
	limitKnown bool
}

// ReadInstallation reads the platform database.
func ReadInstallation(ctx context.Context, q store.Querier) (Installation, error) {
	var out Installation
	var converted, copied sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT
		(SELECT max(ts_ms) FROM audit_log WHERE action='platform.activated'),
		(SELECT max(json_extract(detail,'$.copied_ms')) FROM audit_log WHERE action=?),
		(SELECT backup_max_age_days FROM policy WHERE id=1),
		EXISTS(SELECT 1 FROM audit_log WHERE action=?)`, copyRecorded, copyLimitChanged).Scan(&converted, &copied, &out.MaxAgeDays, &out.limitKnown)
	if err != nil {
		return out, err
	}
	if converted.Valid {
		out.Converted = store.T(converted.Int64)
	}
	if copied.Valid {
		out.LastCopy = store.T(copied.Int64)
	}
	return out, nil
}

// RecordCopy adds a copy that the export confirmed. Repeating it, or an older
// copy, changes nothing. A time after now counts as now, so that a wrong clock
// during the export cannot silence the alert. The recorded time is kept as well:
// the next start reads the same record and must not count it as a new copy.
func RecordCopy(ctx context.Context, db *store.DB, aud *audit.Writer, clk clock.Clock, at time.Time) error {
	recorded := store.Ms(at)
	if now := clk.Now(); at.After(now) {
		at = now
	}
	known := func(q store.Querier) (bool, error) {
		var seen bool
		if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE action=? AND json_extract(detail,'$.recorded_ms')=?)`,
			copyRecorded, recorded).Scan(&seen); seen || err != nil {
			return true, err
		}
		have, err := ReadInstallation(ctx, q)
		return err != nil || !store.T(store.Ms(at)).After(have.LastCopy), err
	}
	if done, err := known(db.SQL()); done || err != nil {
		return err
	}
	return db.Tx(ctx, func(tx *sql.Tx) error {
		if done, err := known(tx); done || err != nil {
			return err
		}
		return aud.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: copyRecorded, ObjectType: "system", ObjectID: backupID,
			Detail: map[string]any{"copied_ms": store.Ms(at), "recorded_ms": recorded}})
	})
}

// SetInstallationLimit changes after how many days without a copy the alert opens.
func SetInstallationLimit(ctx context.Context, db *store.DB, aud *audit.Writer, actor string, days int) error {
	return db.Tx(ctx, func(tx *sql.Tx) error {
		have, err := ReadInstallation(ctx, tx)
		if err != nil || have.limitKnown && have.MaxAgeDays == days {
			return err
		}
		if err := store.SetBackupMaxAge(ctx, tx, days); err != nil {
			return err
		}
		return aud.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: copyLimitChanged, ObjectType: "system", ObjectID: backupID,
			Detail: map[string]any{"from_days": have.MaxAgeDays, "to_days": days}})
	})
}

// AdoptInstallationLimit keeps the limit that applied before the conversion. The
// conversion leaves it in the database of the first tenant. It runs once: later
// changes in that tenant have no effect on the installation.
func AdoptInstallationLimit(ctx context.Context, db *store.DB, aud *audit.Writer, before store.Querier) error {
	have, err := ReadInstallation(ctx, db.SQL())
	if err != nil || have.limitKnown || have.Converted.IsZero() {
		return err
	}
	old, err := store.GetPolicy(ctx, before)
	if err != nil {
		return err
	}
	return SetInstallationLimit(ctx, db, aud, "system", old.BackupMaxAgeDays)
}

// CheckInstallation opens or closes the alert about the age of these copies. It
// writes only when that state has to change.
func CheckInstallation(ctx context.Context, db *store.DB, aud *audit.Writer, clk clock.Clock) error {
	desired := func(q store.Querier) (string, error) {
		have, err := ReadInstallation(ctx, q)
		if err != nil || have.MaxAgeDays == 0 || have.Converted.IsZero() {
			return "", err
		}
		last, what := have.LastCopy, "The last copy was made on "
		if last.Before(have.Converted) {
			last, what = have.Converted, "No copy was made since the conversion to tenants on "
		}
		if clk.Now().Sub(last) <= time.Duration(have.MaxAgeDays)*24*time.Hour {
			return "", nil
		}
		return fmt.Sprintf("%s%s. The limit is %d days.", what, last.UTC().Format("2006-01-02"), have.MaxAgeDays), nil
	}
	return settleStale(ctx, db, aud, desired)
}
