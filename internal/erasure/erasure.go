package erasure

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Alerts about the ledger are about the installation, not one certificate.
const (
	AlertObjectType = "system"
	AlertObjectID   = "erasures"
	// ConditionInvalid: the ledger cannot be trusted (ErrLedger).
	ConditionInvalid = cause.ErasureLedgerInvalid
	// ConditionWALUnconfirmed: a deletion committed, but emptying SQLite's
	// write-ahead log afterwards could not be confirmed.
	ConditionWALUnconfirmed = cause.ErasureWALUnconfirmed
)

// Audit actions. Each names the secret (object type "secret").
const (
	// ActionErased is written by the deletion itself, in its transaction.
	ActionErased = "key.erased"
	// ActionReapplied: a key recorded in the ledger was found and deleted
	// again, at start, at the end of a restore, or before a later deletion.
	ActionReapplied = "key.erasure_reapplied"
	// ActionPreserved: the ledger's last key was already absent. The row keeps
	// the database's own record of how long the ledger is.
	ActionPreserved = "key.erasure_preserved"
	// ActionAdopted: the default tenant of a converted installation took the
	// ledger over. It names no key and witnesses no deletion.
	ActionAdopted = "key.erasures_adopted"
	systemActor   = "system:erasure"
)

const witnessed = `('key.erased','key.erasure_reapplied','key.erasure_preserved')`

// checkHistory refuses a ledger that misses a deletion the database records.
// The audit log is a lower bound, never the authority to delete: no deletion
// is ever taken from the database.
func (l ledger) checkHistory(ctx context.Context, q store.Querier) error {
	rows, err := q.QueryContext(ctx, `SELECT object_id FROM audit_log WHERE action IN `+witnessed)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if !l.seen[id] {
			return ErrLedger
		}
	}
	return rows.Err()
}

var errRollbackCandidate = errors.New("cannot verify the current database for update rollback")

// checkCandidate runs only in an update rollback, under the updater's offline
// lock: the live database about to be replaced must not record a deletion the
// chosen ledger lacks. A missing candidate or a standalone non-database can
// require restoration. An inaccessible database or ambiguous WAL is no proof
// that the installation lacks a deletion or a recorded conversion.
func (l ledger) checkCandidate(ctx context.Context, path, instance string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !st.Mode().IsRegular() {
		return ErrLedger
	}
	// Do not create sidecars during a partly completed move. If the WAL is
	// still there, read its committed rows too.
	open := store.OpenReadOnly
	wal, statErr := os.Lstat(path + "-wal")
	standalone := errors.Is(statErr, os.ErrNotExist)
	if standalone {
		open = store.OpenSnapshot
	} else if statErr != nil || !wal.Mode().IsRegular() {
		return errRollbackCandidate
	}
	// SQLite can report a non-database at open, begin or first read.
	// Once the schema has been read, every refusal must be conclusive.
	schemaRead := false
	refuse := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var sqliteErr interface{ Code() int }
		if standalone && !schemaRead && errors.As(err, &sqliteErr) && sqliteErr.Code() == 26 { // SQLITE_NOTADB
			return nil
		}
		if errors.Is(err, store.ErrConflict) {
			return store.ErrConflict
		}
		if errors.Is(err, ErrLedger) {
			return ErrLedger
		}
		return errRollbackCandidate
	}
	candidate, err := open(ctx, path)
	if err != nil {
		return refuse(err)
	}
	defer candidate.Close()
	// A readable conversion must never be replaced by an ordinary rollback,
	// even if the instance row has been damaged or removed.
	if err := candidate.Tx(ctx, func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM main.sqlite_schema").Scan(&count); err != nil {
			return err
		}
		schemaRead = true
		if err := store.CheckNoSplitAttempt(ctx, tx, true); err != nil {
			return err
		}
		// Read all evidence from the same snapshot. Only an identified
		// different installation has an unrelated deletion history.
		id, _, err := store.GetInstance(ctx, tx)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err == nil && strings.TrimSpace(id) != "" && id != instance {
			return ctx.Err()
		}
		return l.checkHistory(ctx, tx)
	}); err != nil {
		return refuse(err)
	}
	return ctx.Err()
}

// errAlertNotRecorded joins ErrLedger when its alert could not be written:
// then nobody would learn that the installation runs degraded.
var errAlertNotRecorded = errors.New("erasure: the alert about the untrusted record of deleted keys could not be written")

// As in backup.failure, expose only a fixed message, not the underlying
// filesystem or database error. Keep the chain for matching and diagnostics.
type ledgerFailure struct{ inner error }

func (e ledgerFailure) Unwrap() error { return e.inner }
func (e ledgerFailure) Error() string {
	if errors.Is(e.inner, errAlertNotRecorded) {
		return errAlertNotRecorded.Error()
	}
	return ErrLedger.Error()
}

// Report opens, or updates in place, the one alert about an untrusted ledger
// when err is ErrLedger. Callers can match both the error and the alert cause.
func Report(ctx context.Context, db *store.DB, aud *audit.Writer, err error) error {
	if !errors.Is(err, ErrLedger) {
		return err
	}
	const msg = "VERNIMP could not verify the record of deleted certificate keys. Permanent deletion and backups are paused. " +
		"Renewals and deliveries continue. Restore an intact copy as described in the runbook under Certificate key erasure."
	if aerr := aud.RaiseAlert(ctx, db.SQL(), AlertObjectType, AlertObjectID, ConditionInvalid, msg); aerr != nil {
		err = errors.Join(err, errAlertNotRecorded, aerr)
	}
	return cause.With(ledgerFailure{err}, ConditionInvalid, nil)
}

// Record writes the intent to delete keys, inside the caller's write
// transaction on the live database at path database. The transaction holds
// SQLite's write lock, so nobody else appends meanwhile. Record verifies the
// ledger and its history, completes earlier intents that never committed,
// and appends and syncs an entry for each key that has none yet. From then on
// the intent stands, whatever happens to the transaction: the next start, or
// the next deletion, completes it. The caller deletes each key in the same
// transaction afterwards and appends ErasedEvent for it.
//
// Call it after everything that can refuse the deletion has been checked.
func Record(ctx context.Context, tx *sql.Tx, database string, keys *keystore.Keystore, aud *audit.Writer, erase []Key) error {
	for _, k := range erase {
		if !k.valid() {
			return errors.New("erasure: a key to delete has an invalid identifier or fingerprint")
		}
	}
	instance, _, err := store.GetInstance(ctx, tx)
	if err != nil {
		return fmt.Errorf("erasure: the installation has no identity: %w", err)
	}
	// Never authenticate an entry with a key the stored secrets do not prove.
	if ok, err := keys.ProveKEK(ctx, tx); err != nil {
		return err
	} else if !ok {
		return errors.New("erasure: the key-encryption key could not be proved against the stored secrets")
	}
	path := database + Suffix
	l, err := read(path, instance, keys.Vault)
	if err != nil {
		return err
	}
	if err := l.checkHistory(ctx, tx); err != nil {
		return err
	}
	if err := l.flush(path); err != nil {
		return err
	}
	// The ledger verifies again: an alert about it is out of date.
	if err := aud.CloseAlert(ctx, tx, AlertObjectType, AlertObjectID, ConditionInvalid); err != nil {
		return err
	}
	requested := map[string]bool{}
	var fresh []Key
	for _, k := range erase {
		if requested[k.SecretID] {
			continue
		}
		requested[k.SecretID] = true
		if exists, err := certificateKey(ctx, tx, k.SecretID); err != nil {
			return err
		} else if !exists {
			return errors.New("erasure: a key to delete is not in the vault")
		}
		if !l.seen[k.SecretID] {
			fresh = append(fresh, k)
		}
	}
	var pending []Key
	for _, k := range l.keys {
		if !requested[k.SecretID] {
			pending = append(pending, k)
		}
	}
	if err := apply(ctx, tx, aud, pending); err != nil {
		return err
	}
	if len(fresh) == 0 {
		if l.incomplete() {
			return l.writeTail(path, nil)
		}
		return nil
	}
	return l.appendIntents(path, instance, keys.Vault, fresh, keys.Clock.Now().UnixMilli())
}

// ErasedEvent is the audit row the deletion writes for each key, next to its
// own event about the certificate.
func ErasedEvent(actor, certificateID string, k Key) audit.Event {
	return audit.Event{Actor: actor, Action: ActionErased, ObjectType: "secret", ObjectID: k.SecretID,
		Detail: map[string]any{"certificate": certificateID, "version_id": k.VersionID, "fingerprint": k.Fingerprint}}
}

// Replay completes every recorded deletion on the live database: at start,
// before the engine or anything else can use a key. An untrusted ledger
// refuses, deletes nothing and opens one alert. Emptying the WAL afterwards
// is retried here; if it cannot be confirmed, the alert says so and the start
// goes on.
func Replay(ctx context.Context, db *store.DB, keys *keystore.Keystore, aud *audit.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx)
	var entries int
	err := db.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		entries, err = ReplayIn(ctx, tx, db.Path(), keys, aud)
		return err
	})
	if err != nil {
		return Report(ctx, db, aud, err)
	}
	open, err := alertOpen(ctx, db.SQL(), ConditionWALUnconfirmed)
	if err != nil {
		return err
	}
	if entries > 0 || open {
		// The start goes on: the alert carries the cause.
		_ = Truncate(ctx, db, aud)
	}
	return nil
}

// ReplayIn checks and applies the live ledger in a caller's write transaction,
// including for a permanent deletion that has no new keys to record. The caller
// reports ErrLedger after rollback and checkpoints after commit if entries > 0.
func ReplayIn(ctx context.Context, tx *sql.Tx, database string, keys *keystore.Keystore, aud *audit.Writer) (entries int, err error) {
	entries, err = replayIn(ctx, tx, keys.Vault, aud, database, false)
	if err != nil {
		return 0, err
	}
	return entries, aud.CloseAlert(ctx, tx, AlertObjectType, AlertObjectID, ConditionInvalid)
}

// Start is Replay at the start of the server. A ledger that cannot be
// trusted does not stop the start (product rule 2: renewals and deliveries
// must go on): its alert is open, nothing is deleted, and permanent deletion
// and backups refuse until it verifies again. Start then reports degraded.
// Every other failure stops the start: a database error, a recorded secret
// that is not a certificate key, or a deletion that does not hold are not a
// damaged file but a state the server must not run on. So does an untrusted
// ledger whose alert could not be written.
func Start(ctx context.Context, db *store.DB, keys *keystore.Keystore, aud *audit.Writer) (degraded bool, err error) {
	err = Replay(ctx, db, keys, aud)
	if errors.Is(err, ErrLedger) && !errors.Is(err, errAlertNotRecorded) && ctx.Err() == nil {
		return true, nil
	}
	return false, err
}

// ResumeRollback checks the live ledger again when the offline updater
// resumes a rollback it had already staged at path db, and applies it.
// live is the live database the staged one will replace.
func ResumeRollback(ctx context.Context, db *store.DB, keys *keystore.Keystore, aud *audit.Writer, live string) error {
	ctx = context.WithoutCancel(ctx)
	var entries int
	err := db.Tx(ctx, func(tx *sql.Tx) error {
		n, err := replayIn(ctx, tx, keys.Vault, aud, live, true)
		entries = n
		return err
	})
	if err != nil || entries == 0 {
		return err
	}
	return checkpoint(ctx, db)
}

// replayIn applies the ledger of database in tx. rollback means tx is a staged
// database that will replace database: then database itself must not record
// a deletion the ledger lacks.
func replayIn(ctx context.Context, tx *sql.Tx, v *vault.Vault, aud *audit.Writer, database string, rollback bool) (int, error) {
	instance, _, err := store.GetInstance(ctx, tx)
	if errors.Is(err, store.ErrNotFound) {
		instance, err = "", nil // a database not initialized yet: only an empty ledger parses
	}
	if err != nil {
		return 0, err
	}
	path := database + Suffix
	l, err := read(path, instance, v)
	if err != nil {
		return 0, err
	}
	if err := l.checkHistory(ctx, tx); err != nil {
		return 0, err
	}
	if rollback {
		if l.incomplete() {
			return 0, ErrLedger
		}
		if err := l.checkCandidate(ctx, database, instance); err != nil {
			return 0, err
		}
	}
	if l.incomplete() {
		// Live only, after checkHistory. Sync the repair even if this was
		// the very first append and there is no complete entry to replay.
		if err := l.writeTail(path, nil); err != nil {
			return 0, err
		}
	} else if len(l.keys) > 0 {
		if err := l.flush(path); err != nil {
			return 0, err
		}
	}
	if len(l.keys) == 0 {
		return 0, nil
	}
	if err := apply(ctx, tx, aud, l.keys); err != nil {
		return 0, err
	}
	return len(l.keys), witnessLast(ctx, tx, aud, l)
}

func certificateKey(ctx context.Context, q store.Querier, id string) (bool, error) {
	var purpose string
	err := q.QueryRowContext(ctx, `SELECT purpose FROM secrets WHERE id=?`, id).Scan(&purpose)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if purpose != keystore.PurposeCertificateKey {
		return false, errors.New("erasure: refused, the recorded secret is not a certificate key")
	}
	return true, nil
}

func event(k Key, action string) audit.Event {
	return audit.Event{Actor: systemActor, Action: action, ObjectType: "secret", ObjectID: k.SecretID,
		Detail: map[string]any{"version_id": k.VersionID, "fingerprint": k.Fingerprint}}
}

// apply deletes each recorded key that is still there. The records that stay
// (versions, orders, requests) give up their reference to exactly this key
// first, so no foreign key stands in the way.
func apply(ctx context.Context, tx *sql.Tx, aud *audit.Writer, keys []Key) error {
	for _, k := range keys {
		exists, err := certificateKey(ctx, tx, k.SecretID)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		if err := store.ReleaseKey(ctx, tx, k.SecretID); err != nil {
			return err
		}
		if err := store.DeleteSecret(ctx, tx, k.SecretID); err != nil {
			return err
		}
		if _, err := store.GetSecret(ctx, tx, k.SecretID); !errors.Is(err, store.ErrNotFound) {
			return errors.Join(errors.New("erasure: a recorded key is still in the vault"), err)
		}
		if err := aud.AppendTx(ctx, tx, event(k, ActionReapplied)); err != nil {
			return err
		}
	}
	return nil
}

// witnessLast makes the database record the ledger's last entry, so that a
// ledger that later loses its whole tail is recognised. A snapshot can predate
// the last key; then the row records that without claiming a deletion.
func witnessLast(ctx context.Context, tx *sql.Tx, aud *audit.Writer, l ledger) error {
	last := l.keys[len(l.keys)-1]
	var seen bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE object_id=? AND action IN `+witnessed+`)`, last.SecretID).Scan(&seen); err != nil {
		return err
	}
	if seen {
		return nil
	}
	return aud.AppendTx(ctx, tx, event(last, ActionPreserved))
}

func alertOpen(ctx context.Context, q store.Querier, condition string) (bool, error) {
	var open bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type=? AND object_id=? AND condition=? AND state='open')`,
		AlertObjectType, AlertObjectID, condition).Scan(&open)
	return open, err
}

// errWALUnconfirmed is the cause when SQLite did not empty its log.
var errWALUnconfirmed = errors.New("another connection was still reading the database")

// checkpoint empties SQLite's write-ahead log, which can still hold pages of a
// deleted key. A busy result comes in the row, not always as an error.
func checkpoint(ctx context.Context, db *store.DB) error {
	var busy, frames, copied int
	if err := db.SQL().QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &copied); err != nil {
		return fmt.Errorf("the database did not answer the request to clear it: %w", err)
	}
	// A database that is not in WAL mode answers -1,-1.
	if busy != 0 || frames > 0 || copied > 0 {
		return errWALUnconfirmed
	}
	return nil
}

// Truncate empties the WAL after a deletion committed and keeps the alert
// about it current: closed once emptying is confirmed, open with the cause
// otherwise. The deletion stays done either way; the error is for the log.
func Truncate(ctx context.Context, db *store.DB, aud *audit.Writer) error {
	ctx = context.WithoutCancel(ctx)
	err := checkpoint(ctx, db)
	if err == nil {
		return aud.CloseAlert(ctx, db.SQL(), AlertObjectType, AlertObjectID, ConditionWALUnconfirmed)
	}
	return errors.Join(err, aud.RaiseAlert(ctx, db.SQL(), AlertObjectType, AlertObjectID, ConditionWALUnconfirmed, checkpointMessage(err)))
}

// Only a known cause can contribute text to the public alert. The original
// checkpoint error is returned to the caller for logging, not for display.
func checkpointMessage(err error) string {
	msg := "VERNIMP deleted the certificate key, but the database's temporary log may still contain an encrypted copy. "
	if errors.Is(err, errWALUnconfirmed) {
		msg += "Another connection was still reading the database. "
	}
	return msg + "VERNIMP tries to clear the log again at the next permanent deletion and at the next start."
}

// Snapshot returns the ledger to put into a backup of snapshot, read after
// the snapshot was taken. It refuses a snapshot that still holds a recorded
// key: that is a deletion in progress, or one that has not been completed yet.
func Snapshot(ctx context.Context, snapshot *store.DB, livePath string, v *vault.Vault) ([]byte, error) {
	instance, _, err := store.GetInstance(ctx, snapshot.SQL())
	if err != nil {
		return nil, err
	}
	l, err := read(livePath+Suffix, instance, v)
	if err != nil {
		return nil, err
	}
	if l.incomplete() {
		return nil, ErrLedger
	}
	if err = l.checkHistory(ctx, snapshot.SQL()); err != nil {
		return nil, err
	}
	for _, k := range l.keys {
		var present bool
		if err = snapshot.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM secrets WHERE id=?)`, k.SecretID).Scan(&present); err != nil {
			return nil, err
		}
		if present {
			return nil, errors.New("the backup snapshot still holds a certificate key whose deletion is not complete; restart VERNIMP or delete the certificate again, then repeat the backup")
		}
	}
	return l.raw, nil
}

// CheckPublication compares the ledger in a verified backup with the live one
// under the live database's write lock, so that no deletion can be recorded
// between the comparison and the publication of the backup.
func CheckPublication(ctx context.Context, tx *sql.Tx, path string, v *vault.Vault, raw []byte) error {
	instance, _, err := store.GetInstance(ctx, tx)
	if err != nil {
		return err
	}
	l, err := read(path+Suffix, instance, v)
	if err != nil {
		return err
	}
	if err := l.checkHistory(ctx, tx); err != nil {
		return err
	}
	if l.incomplete() {
		return ErrLedger
	}
	if !bytes.Equal(l.raw, raw) {
		return errors.New("a certificate key was deleted while the backup was made; repeat the backup")
	}
	// A readable record that cannot be synced is still untrusted at startup.
	return l.flush(path + Suffix)
}

// Restore applies erasures to a restored database before it is published, at
// path db (staged, offline). incoming is the authenticated ledger from the
// archive (nil for an archive older than the ledger). destination is where
// the database will be published; a ledger already there is used if it is the
// same history, and the longer of the two wins. rollback marks an update
// rollback, where destination is the live database being replaced. Restore
// says whether the destination supplied a strictly longer history.
func Restore(ctx context.Context, db *store.DB, v *vault.Vault, aud *audit.Writer, incoming []byte, destination string, rollback bool, own func(*os.File) error) (bool, error) {
	instance, _, err := store.GetInstance(ctx, db.SQL())
	if err != nil {
		return false, err
	}
	if incoming == nil {
		incoming = []byte(header)
	}
	archive, err := parse(incoming, instance, v)
	if err != nil {
		return false, err
	}
	if int64(len(incoming)) != archive.valid {
		return false, ErrLedger // an archive holds only complete entries
	}
	if err = archive.checkHistory(ctx, db.SQL()); err != nil {
		return false, err
	}
	path := destination + Suffix
	local, err := read(path, instance, v)
	if err != nil {
		return false, err
	}
	if local.incomplete() {
		return false, ErrLedger // an offline copy must be complete, even if shorter
	}
	chosen := archive
	newer := len(local.raw) > len(archive.raw)
	if newer {
		chosen = local
	}
	if !bytes.HasPrefix(chosen.raw, archive.raw) || !bytes.HasPrefix(chosen.raw, local.raw) {
		return false, ErrLedger
	}
	if rollback {
		if err = chosen.checkCandidate(ctx, destination, instance); err != nil {
			return false, err
		}
	}
	if len(chosen.keys) == 0 {
		return newer, nil
	}
	if newer {
		if err := local.flush(path); err != nil {
			return false, err
		}
	}
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		if err := apply(ctx, tx, aud, chosen.keys); err != nil {
			return err
		}
		return witnessLast(ctx, tx, aud, chosen)
	})
	if err != nil {
		return false, err
	}
	if err = checkpoint(ctx, db); err != nil {
		return false, err
	}
	if len(chosen.raw) > len(local.raw) {
		if err = install(path, chosen.raw, own); err != nil {
			return false, ErrLedger
		}
	}
	return newer, nil
}
