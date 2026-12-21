package app

import (
	"crypto/hmac"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// Both synthetic runs use the same guarded writer. The callback either
// forces rollback or publishes the independent expectation before commit.
func runPlatformWriter(t *testing.T, a splitBackupAttempt, path string, w splitrecovery.FlipWitness, committed func(), finish func(audit.Head, [32]byte, int64) error) error {
	t.Helper()
	if path != filepath.Join(filepath.Dir(a.path), "platform.db") {
		t.Fatal("activation trial outside canonical path")
	}
	ctx := t.Context()
	p := w.Ref.Prepared
	writer, err := store.OpenExisting(ctx, path)
	splitCheck(t, err)
	if finish == nil {
		t.Fatal("missing activation boundary")
	}
	err = writer.Tx(ctx, func(tx *sql.Tx) error {
		if !errors.Is(a.activateSplitTx(ctx, writer, tx, w, nil), tenancy.ErrUnavailable) {
			return errors.New("activation without a publisher was not refused")
		}
		changed := w
		changed.CellInventoryMAC[0] ^= 1
		unexpected := func(audit.Head, [32]byte, int64) error {
			return errors.New("unexpected activation publication")
		}
		if !errors.Is(a.activateSplitTx(ctx, writer, tx, changed, unexpected), tenancy.ErrUnavailable) {
			return errors.New("activation with a different cell witness was not refused")
		}
		return a.activateSplitTx(ctx, writer, tx, w, func(head audit.Head, active [32]byte, ms int64) error {
			wrong := w.FlipHead
			wrong.Hash = p.CombinedHead.Hash
			if _, err := splitrecovery.ActivePlatformInventoryMAC(ctx, tx, a.keys.Vault, p, wrong); err == nil {
				return errors.New("activation accepted another flip")
			}
			return finish(head, active, ms)
		})
	})
	if err == nil && committed != nil {
		committed()
	}
	splitCheck(t, writer.Close())
	return err
}

// A stationary fixture clock masks separate reads for the register and audit.
type splitTickClock struct{ *clock.Fake }

func (c splitTickClock) Now() time.Time {
	c.Advance(time.Millisecond)
	return c.Fake.Now()
}

func testPlatformRollback(t *testing.T, a splitBackupAttempt, path string, w splitrecovery.FlipWitness) {
	t.Helper()
	ctx, p := t.Context(), w.Ref.Prepared
	stop := errors.New("rollback synthetic platform activation")
	err := runPlatformWriter(t, a, path, w, nil, func(head audit.Head, _ [32]byte, _ int64) error {
		keys := *a.keys
		keys.Clock = splitTickClock{clock.NewFake(keys.Clock.Now())}
		a.keys = &keys
		if err := runSplitCompletion(ctx, a, w, head, nil, nil); err != nil {
			return err
		}
		return stop
	})
	if err != stop {
		t.Fatalf("activation rehearsal did not reach rollback: %v", err)
	}
	db, err := store.OpenReadOnly(ctx, path)
	splitCheck(t, err)
	defer func() { splitCheck(t, db.Close()) }()
	splitCheck(t, db.Tx(ctx, func(tx *sql.Tx) error {
		got, err := splitrecovery.PlatformInventoryMAC(ctx, tx, a.keys.Vault, p)
		if err != nil || !hmac.Equal(got[:], w.PlatformInventoryMAC[:]) {
			return errors.New("activation rollback changed platform")
		}
		return nil
	}))
}
