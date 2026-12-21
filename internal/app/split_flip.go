package app

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"errors"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// These pins come from the verified, still-open combined and staged snapshots
// under both offline locks. The installation key owns the authenticated order.
type splitFlipInput struct {
	prepared splitrecovery.Prepared
	before   splitProgress
	evidence backup.CombinedEvidence
	ref      approval.SplitOrderRef

	keyDigest, combined, references, cellRefs, users, platformMAC [32]byte
}

// flipTx changes only the original. The caller must roll back on every error,
// keep the precommit witness, and independently inspect the committed state.
// Neither the witness nor the commit result authorizes activation or a retry.
func (a splitBackupAttempt) flipTx(ctx context.Context, writer *store.DB, tx, source, target *sql.Tx, in splitFlipInput, retain func(splitrecovery.FlipWitness) error) error {
	p, before, ref := in.prepared, in.before, in.ref
	intent := p.Intent
	if ctx == nil || ctx.Err() != nil || retain == nil || a.keys == nil || a.keys.Clock == nil || a.keys.Vault == nil ||
		writer == nil || writer.Path() != a.path ||
		tx == nil || source == nil || target == nil || tx == source || source == target || tx == target ||
		intent.IntentRef != a.ref || ref.IntentRef != a.ref || before.order.Intent != intent ||
		!ownsPlatformTx(ctx, source, a.path) || !ownsPlatformTx(ctx, target, filepath.Join(filepath.Dir(a.path), splitStageDir, "platform.db")) {
		return tenancy.ErrUnavailable
	}
	s := splitPreviewSource{path: a.path, installation: intent.InstallationID, version: intent.ServerVersion, keys: a.keys}
	combined, references, cellRefs, users, platformMAC := in.combined, in.references, in.cellRefs, in.users, in.platformMAC
	keyPath := filepath.Join(a.dir, "cell.key")
	if got, err := splitrecovery.PlatformInventoryMAC(ctx, target, a.keys.Vault, p); err != nil || !hmac.Equal(got[:], platformMAC[:]) {
		return tenancy.ErrUnavailable
	}
	box, keyDigest, err := splitrecovery.ReadRedundantKey(ctx, a.dir, keyPath, a.keys.Vault, p)
	clear(box.Ciphertext)
	clear(box.WrappedDEK)
	if err != nil || keyDigest != in.keyDigest {
		return tenancy.ErrUnavailable
	}
	// Derive the target ring again inside the transaction from the exact
	// prepared envelope. A caller-supplied ring cannot attest its own origin.
	ring, err := a.keys.LoadPreparedTenantVault(ctx, target, intent.TenantID, p.CellEnvelopeSHA256)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer ring.Zero()
	cell := &keystore.Keystore{Vault: ring, Clock: a.keys.Clock}
	if !ownsPlatformTx(ctx, tx, a.path) || s.verifySplitWriter(ctx, tx) != nil {
		return errors.New("wrong source writer")
	}
	if store.CheckSplitInactive(ctx, tx, store.DatabaseRole{Role: "combined"}, intent.InstallationID, intent.AttemptID, intent.ApprovalID) != nil {
		return errors.New("inactive writer profile mismatch")
	}
	if got, err := splitrecovery.CombinedProjectionMAC(ctx, tx, a.keys.Vault, p); err != nil || !hmac.Equal(got[:], combined[:]) {
		return errors.New("combined inventory mismatch")
	}
	if row, err := s.progress(ctx, tx, ref, "staging_started", p.CombinedHead); err != nil || row != before {
		return errors.New("writer drift")
	}
	if err := transferSplitSecrets(ctx, source, tx, intent.InstallationID, a.keys.Vault, ring); err != nil {
		return err
	}
	retained, err := captureRetainedSplitSecrets(ctx, source, tx, ring)
	if err != nil || retained.check(ctx, tx, ring) == nil {
		return errors.New("retained inventory did not distinguish pending platform rows")
	}
	digest, err := retained.digest()
	if err != nil {
		return err
	}
	count := int64(len(retained))
	if _, err := captureRetainedSplitSecrets(ctx, source, tx, a.keys.Vault); err == nil {
		return errors.New("retained inventory accepted installation key")
	}
	if ok, err := cell.ProveKEK(ctx, tx); err != nil || !ok {
		return errors.New("cell probe unavailable")
	}
	if ok, err := a.keys.ProveKEK(ctx, tx); ok || !errors.Is(err, keystore.ErrWrongKEK) {
		return errors.New("installation still owns the probe")
	}
	if err := store.DiscardSplitTransient(ctx, tx, intent.InstallationID); err != nil {
		return err
	}
	if err := store.ProjectSplitUsers(ctx, tx, target, intent.InstallationID, intent.TenantID, intent.AdminID); err != nil {
		return err
	}
	if splitrecovery.CheckMigratedCellInventory(ctx, tx) == nil {
		return errors.New("uncleared platform passed inventory")
	}
	if err := store.ClearSplitPlatform(ctx, tx, source, target, intent.InstallationID); err != nil {
		return errors.New("platform cleanup failed")
	}
	if splitrecovery.CheckMigratedCellInventory(ctx, tx) != nil || retained.check(ctx, tx, ring) != nil {
		return errors.New("remaining cell inventory mismatch")
	}
	if got, err := store.SplitRetainedReferencesSHA256(ctx, tx); !errors.Is(err, store.ErrConflict) || got != ([32]byte{}) {
		return errors.New("unlinked intermediate inventory accepted")
	}
	if err := assignSplitIdentity(ctx, source, tx, before.order, ref, retained, ring); err != nil {
		return errors.New("cell identity change failed")
	}
	if got, err := store.SplitRetainedReferencesSHA256(ctx, tx); err != nil || got != references {
		return errors.New("tenant ownership graph mismatch")
	}
	if checkRetainedSplitDigest(ctx, tx, ring, count, digest) != nil {
		return errors.New("retained digest readback mismatch")
	}
	if got, err := splitCellUsersMAC(ctx, tx, a.keys.Vault, p, true); err != nil || got != users {
		return errors.New("projected user commitment mismatch")
	}
	var intact bool
	if tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM main.users WHERE typeof(password_hash)<>'text' OR password_hash<>'')
		AND EXISTS(SELECT 1 FROM main.users WHERE id=?)
		AND EXISTS(SELECT 1 FROM main.split_attempts WHERE attempt_id=? AND approval_id=? AND phase='staging_started' AND revision=3)`,
		intent.AdminID, intent.AttemptID, intent.ApprovalID).Scan(&intact) != nil || !intact {
		return errors.New("projected users or register mismatch")
	}
	if target.QueryRowContext(ctx, `SELECT (length(password_hash)>0)=(idp_subject='')
        AND EXISTS(SELECT 1 FROM main.users WHERE idp_subject='' AND role='admin' AND disabled=0 AND retired=0 AND length(password_hash)>0)
        FROM main.users WHERE id=?`, intent.AdminID).Scan(&intact) != nil || !intact {
		return errors.New("platform verifier missing")
	}
	if err := approval.CheckSplitHistory(ctx, tx, before.order.Spent, before.order.AuthenticatedMS); err != nil {
		return err
	}
	plan := before.order.Spent.Plan
	instant := splitEventInstant{a.keys.Clock, a.keys.Clock.Now()}
	if err := plan.CheckWindow(instant.at); err != nil {
		return err
	}
	if err := audit.New(writer, instant).AppendTx(audit.WithoutActingTeam(ctx), tx, splitFlipEvent(p, ref.Digest)); err != nil {
		return err
	}
	flip, err := a.flipRef(before, p, in.evidence, keyPath, keyDigest)
	if err != nil || flip.Digest != ref.Digest || flip.ArchiveSHA256 != in.evidence.ArchiveSHA256 {
		return errors.New("flip reference mismatch")
	}
	f, ms, err := readSplitFlipHead(ctx, tx, p, plan, ref.Digest, before.phase.ChangedMS)
	if err != nil || f.Seq != p.CombinedHead.Seq+1 || ms != instant.at.UnixMilli() {
		return errors.New("flip audit boundary mismatch")
	}
	if got, err := store.SplitCellReferencesMAC(ctx, tx, a.keys.Vault, intent.AttemptID); err != nil || !hmac.Equal(got[:], cellRefs[:]) {
		return errors.New("cell references changed during transfer")
	}
	if store.CheckSplitInactive(ctx, tx, store.DatabaseRole{Role: "tenant", TenantID: intent.TenantID, PlatformInstanceID: intent.InstallationID}, intent.InstallationID, intent.AttemptID, intent.ApprovalID) != nil {
		return errors.New("inactive cell profile mismatch")
	}
	if splitrecovery.CheckRetainedTenantTables(ctx, source, tx) != nil {
		return errors.New("retained tenant data changed during transfer")
	}
	inventory, err := splitrecovery.CellInventoryMAC(ctx, tx, a.keys.Vault, p)
	if err != nil {
		return err
	}
	witness := splitrecovery.FlipWitness{
		CellInventoryMAC: inventory,
		Ref:              flip, Generation: 1, Phase: before.phase.Phase, Revision: before.phase.Revision,
		AdmittedMS: before.phase.AdmittedMS, ChangedMS: before.phase.ChangedMS, FlipHead: f, FlipMS: ms,
		RetainedSHA256: digest, RetainedCount: count, RetainedReferencesSHA256: references,
		CombinedProjectionMAC: combined, CellUsersMAC: users, CellReferencesMAC: cellRefs, PlatformInventoryMAC: platformMAC,
	}
	if err := splitrecovery.WriteFlipWitness(ctx, a.dir, a.keys.Vault, witness); err != nil {
		return err
	}
	saved, err := splitrecovery.ReadFlipWitness(ctx, a.dir, a.keys.Vault, flip)
	if err != nil || saved != witness {
		return tenancy.ErrUnavailable
	}
	if err := retain(witness); err != nil {
		return err
	}
	if got, err := splitrecovery.CellInventoryMAC(ctx, tx, a.keys.Vault, p); err != nil || !hmac.Equal(got[:], inventory[:]) {
		return tenancy.ErrUnavailable
	}
	now := a.keys.Clock.Now()
	if now.Before(instant.at) || plan.CheckWindow(now) != nil || ctx.Err() != nil {
		return tenancy.ErrUnavailable
	}
	return nil
}
