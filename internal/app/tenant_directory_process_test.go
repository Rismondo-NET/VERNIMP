package app

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The synthetic supervisor retains the pins; this is not durable storage.
type directoryReaderInput struct {
	Platform, Cell string
	Head, Current  audit.Head
	Receipt        authn.SAMLRevocationReceipt
	Prior          store.SplitCellDirectoryBinding
	NowMS          int64
}

func (in directoryReaderInput) checkProcess(t *testing.T, want string) {
	t.Helper()
	runSplitChild(t, "TestDirectoryCacheGeneration", "directory-reader", in, 89, func(result string) bool { return result == want })
}

func directoryReaderProcess(t *testing.T) bool {
	if n := len(os.Args); n < 3 || os.Args[n-2] != "--" || os.Args[n-1] != "directory-reader" {
		return false
	}
	dec := json.NewDecoder(os.Stdin)
	var in directoryReaderInput
	splitCheck(t, dec.Decode(&in))
	ctx := t.Context()
	p, err := store.OpenReadOnly(ctx, in.Platform)
	splitCheck(t, err)
	var result string
	splitCheck(t, errors.Join(p.Tx(ctx, func(tx *sql.Tx) error {
		rows, err := authn.ReadSAMLRevocationReceiptsTx(ctx, tx, in.Prior.PlatformInstanceID, in.Head)
		if errors.Is(err, store.ErrConflict) {
			result = "history conflict"
			return nil
		}
		if err != nil || len(rows) != 1 || !rows[0].Observed || rows[0].CellInstanceID != in.Prior.CellInstanceID {
			return store.ErrConflict
		}
		r := rows[0]
		r.Work.Target.StateSince = r.Work.Target.StateSince.UTC()
		in.Receipt.Work.Target.StateSince = in.Receipt.Work.Target.StateSince.UTC()
		if r != in.Receipt {
			return store.ErrConflict
		}
		i := r.Work.Intent
		c, err := store.OpenReadOnly(ctx, in.Cell)
		if err != nil {
			return err
		}
		return errors.Join(c.Tx(ctx, func(cell *sql.Tx) error {
			order := audit.DirectoryWithdrawalOrder{UserID: i.UserID, CorrelationID: i.CorrelationID, Generation: i.Generation, PlatformSeq: i.Seq, PlatformHash: i.Hash}
			var evidenceErr error
			if in.Current == r.CellHead {
				evidenceErr = audit.CheckDirectoryWithdrawalTx(ctx, cell, in.Current, order)
			} else {
				evidenceErr = audit.CheckDirectoryWithdrawalHistoryTx(ctx, cell, in.Current, r.CellHead, order)
			}
			if errors.Is(evidenceErr, store.ErrConflict) {
				result = "cell conflict"
				return nil
			}
			if evidenceErr != nil {
				return evidenceErr
			}
			if err := store.CheckSplitCellDirectoryWithdrawal(ctx, cell, in.Prior, authn.SourceDirectory); err != nil {
				return err
			}
			verifier := approval.Service{Clock: clock.NewFake(time.UnixMilli(in.NowMS))}
			err := verifier.CheckDirectoryApprovalsTx(ctx, cell, i.UserID)
			switch {
			case err == nil:
				result = "consistent"
			case errors.Is(err, store.ErrConflict):
				result = "approval conflict"
			default:
				return err
			}
			return nil
		}), c.Close())
	}), p.Close()))
	splitCheck(t, json.NewEncoder(os.Stdout).Encode(result))
	var ack bool
	if dec.Decode(&ack) != nil || !ack {
		t.Fatal("missing supervisor acknowledgement")
	}
	os.Exit(89)
	return true
}
