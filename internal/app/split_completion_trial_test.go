package app

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// Test only. A nil publisher always forces rollback, including nested trials.
func runSplitCompletion(ctx context.Context, a splitBackupAttempt, w splitrecovery.FlipWitness, active audit.Head, committed func(), publish func(audit.Head, [32]byte, int64) error) error {
	p := w.Ref.Prepared
	writer, err := store.OpenExisting(ctx, a.path)
	if err != nil {
		return err
	}
	stop := errors.New("rollback completion")
	err = writer.Tx(ctx, func(tx *sql.Tx) error {
		if !errors.Is(a.completeSplitTx(ctx, writer, tx, w, active, nil), tenancy.ErrUnavailable) {
			return errors.New("completion without a publisher was not refused")
		}
		changed := w
		changed.PlatformInventoryMAC[0] ^= 1
		unexpected := func(audit.Head, [32]byte, int64) error {
			return errors.New("unexpected completion publication")
		}
		if !errors.Is(a.completeSplitTx(ctx, writer, tx, changed, active, unexpected), tenancy.ErrUnavailable) {
			return errors.New("completion with a different platform witness was not refused")
		}
		boundary := publish
		if boundary == nil {
			boundary = func(audit.Head, [32]byte, int64) error { return stop }
		}
		return a.completeSplitTx(ctx, writer, tx, w, active, boundary)
	})
	if err == nil && committed != nil {
		committed()
	}
	closeErr := writer.Close()
	if publish != nil {
		return errors.Join(err, closeErr)
	}
	if err != stop {
		return errors.Join(errors.New("completion did not roll back"), err, closeErr)
	}
	if closeErr != nil {
		return closeErr
	}
	reader, err := store.OpenReadOnly(ctx, a.path)
	if err != nil {
		return err
	}
	err = reader.Tx(ctx, func(tx *sql.Tx) error {
		mac, err := splitrecovery.CellInventoryMAC(ctx, tx, a.keys.Vault, p)
		if err != nil || !ownsPlatformTx(ctx, tx, a.path) || !hmac.Equal(mac[:], w.CellInventoryMAC[:]) {
			return errors.New("completion rollback changed F")
		}
		return nil
	})
	return errors.Join(err, reader.Close())
}
