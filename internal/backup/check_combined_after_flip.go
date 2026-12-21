package backup

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CheckCombinedAfterFlip checks the historical Combined backup at exactly F.
// The caller holds the offline locks, supplies a fresh verified query_only cell
// snapshot and independently retains the pre-flip path and both full digests.
// It must separately verify the cell identity, plan, B and F against the witness.
// Only the disposable rehearsal copy is restored; nothing is republished.
func CheckCombinedAfterFlip(ctx context.Context, tx *sql.Tx, opt CombinedReceiptOptions, expected CombinedEvidence) error {
	if ctx == nil {
		return errCombinedReceipt
	}
	refuse := func() error { return receiptResult(ctx, errCombinedReceipt) }
	if ctx.Err() != nil || tx == nil || !opt.valid() || expected.ArchivePath == "" ||
		expected.ReceiptSHA256 == ([sha256.Size]byte{}) || expected.ArchiveSHA256 == ([sha256.Size]byte{}) {
		return refuse()
	}
	b := opt.Expected
	version, err := store.LatestSchemaVersion()
	if err != nil || !flippedSource(ctx, tx, b, version) {
		return refuse()
	}
	pair := opt.pinCombinedPair()
	if pair == nil || pair.evidence != expected {
		return refuse()
	}
	pub := pair.publication
	if audit.CheckSnapshot(ctx, tx, b.ChainHead.Seq, b.ChainHead.Hash) != nil ||
		pub.checkFlipTail(ctx, tx, b.AttemptID) != nil || pub.checkArchive(ctx, version) != nil || !pair.unchanged() {
		return refuse()
	}
	// The archive is still the installation's Combined snapshot at H. Never
	// substitute the new cell instance, cell vault or later journal head.
	if RehearseCombined(ctx, RehearseCombinedOptions{From: expected.ArchivePath, InstanceID: b.InstanceID,
		ServerVersion: b.ServerVersion, ChainHead: b.ChainHead, ArchiveSHA256: pub.ArchiveSHA256,
		Installation: opt.Installation, Clock: opt.Clock}) != nil || !pair.confirm(ctx) || !flippedSource(ctx, tx, b, version) {
		return refuse()
	}
	return ctx.Err()
}

func flippedSource(ctx context.Context, tx *sql.Tx, b CombinedReceiptBinding, version int) bool {
	var readOnly, temporary int
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 1 ||
		tx.QueryRowContext(ctx, `SELECT count(*) FROM temp.sqlite_schema`).Scan(&temporary) != nil || temporary != 0 {
		return false
	}
	role, err := store.GetDatabaseRole(ctx, tx)
	if err != nil || role != (store.DatabaseRole{Role: "tenant", TenantID: b.TenantID, PlatformInstanceID: b.InstanceID}) {
		return false
	}
	cell, _, err := store.GetInstance(ctx, tx)
	if err != nil || !instancePattern.MatchString(cell) || cell == b.InstanceID {
		return false
	}
	actual, err := store.SchemaVersion(ctx, tx)
	if err != nil || actual != version {
		return false
	}
	held, err := Quarantined(ctx, tx)
	return err == nil && !held
}

// CheckSnapshot has already verified the links, so F.prev_hash is the observed
// B hash. Check its use in the canonical event, not the authority of the plan.
func (opt CheckCombinedOptions) checkFlipTail(ctx context.Context, tx *sql.Tx, attempt string) error {
	rows, err := tx.QueryContext(ctx, combinedTail, opt.ChainHead.Seq, 4)
	if err != nil {
		return err
	}
	defer rows.Close()
	if opt.checkPublicationRows(rows) != nil || !rows.Next() {
		return store.ErrConflict
	}
	var seq int64
	var actor, action, kind, id, outcome, raw, prev string
	if rows.Scan(&seq, &actor, &action, &kind, &id, &outcome, &raw, &prev) != nil || seq-opt.ChainHead.Seq != 3 ||
		actor != "system:migration" || action != "migration.flipped" || kind != "split_attempt" || id != attempt ||
		outcome != audit.OutcomeOK || rows.Next() || rows.Err() != nil {
		return store.ErrConflict
	}
	var detail struct {
		Plan string `json:"plan_sha256"`
	}
	if json.Unmarshal([]byte(raw), &detail) != nil || !digestPattern.MatchString(detail.Plan) || detail.Plan == audit.GenesisHash ||
		raw != store.JSONString(map[string]any{"version": 1, "plan_sha256": detail.Plan, "backup_seq": seq - 1, "backup_hash": prev}) {
		return store.ErrConflict
	}
	return ctx.Err()
}
