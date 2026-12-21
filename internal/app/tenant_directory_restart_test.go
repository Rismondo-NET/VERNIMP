package app

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Only the synthetic supervisor survives. Its in-memory expectations are not
// durable recovery authority and must not be used to enable startup.
type batchRestart struct {
	Base, PlatformID string
	Head             audit.Head
	Heads            [2]audit.Head
	Work             []authn.SAMLRevocationWork
	Bindings         []store.SplitCellDirectoryBinding
	Now              int64
}

func exitDirectoryBatch(t *testing.T, pin batchRestart) {
	splitCheck(t, json.NewEncoder(os.Stdout).Encode(pin))
	var ack bool
	if json.NewDecoder(os.Stdin).Decode(&ack) != nil || !ack {
		t.Fatal("missing batch acknowledgement")
	}
	os.Exit(90) // no App.Close, no deferred lock releases
}

func (pin batchRestart) recovery() directoryRecovery {
	d := directoryRecovery{base: pin.Base, platformID: pin.PlatformID, platformHead: pin.Head, work: pin.Work, bindings: pin.Bindings, heads: map[authn.SAMLCellGeneration]audit.Head{}}
	for n, w := range pin.Work {
		d.work[n].Target.StateSince = store.T(w.Target.StateSince.UnixMilli())
		d.heads[w.Intent.SAMLCellGeneration] = pin.Heads[n]
	}
	return d
}

func TestDirectoryBatchRestart(t *testing.T) {
	const test = "TestDirectoryBatchRestart"
	if n := len(os.Args); n >= 3 && os.Args[n-2] == "--" && os.Args[n-1] == "batch-writer" {
		var point string
		splitCheck(t, json.NewDecoder(os.Stdin).Decode(&point))
		testDirectoryBatch(t, point)
		t.Fatal("missed batch exit")
	}
	if n := len(os.Args); n >= 3 && os.Args[n-2] == "--" && os.Args[n-1] == "batch-reader" {
		var pin batchRestart
		dec := json.NewDecoder(os.Stdin)
		splitCheck(t, dec.Decode(&pin))
		d := pin.recovery()
		err := d.inspect(t.Context(), clock.NewFake(time.UnixMilli(pin.Now)))
		if err != nil && !errors.Is(err, store.ErrConflict) {
			t.Fatal("offline inspection failed")
		}
		splitCheck(t, json.NewEncoder(os.Stdout).Encode(err == nil))
		var ack bool
		if dec.Decode(&ack) != nil || !ack {
			t.Fatal("missing read acknowledgement")
		}
		os.Exit(91)
	}
	t.Parallel()
	for count, point := range []string{"cells", "partial", "both"} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			pin := runSplitChild(t, test, "batch-writer", point, 90, func(in batchRestart) bool {
				return len(in.Work) == 2 && len(in.Bindings) == 2 && in.Head.Seq == in.Work[1].Intent.Seq+int64(count)
			})
			runSplitChild(t, test, "batch-reader", pin, 91, func(ok bool) bool { return ok == (count == 2) })
			ctx := t.Context()
			platform := filepath.Join(filepath.Dir(pin.Base), "platform.db")
			read := func(path string, fn func(*sql.Tx) error) error {
				lock, err := instancelock.AcquireOffline(path+".lock", nil)
				splitCheck(t, err)
				defer func() { splitCheck(t, lock.Release()) }()
				db, err := store.OpenReadOnly(ctx, path)
				splitCheck(t, err)
				defer func() { splitCheck(t, db.Close()) }()
				return db.Tx(ctx, fn)
			}
			splitCheck(t, read(platform, func(pt *sql.Tx) error {
				receipts, err := authn.ReadSAMLRevocationReceiptsTx(ctx, pt, pin.PlatformID, pin.Head)
				if err != nil || len(receipts) != 2 || receipts[0].Observed != (count >= 1) || receipts[1].Observed != (count == 2) {
					return errors.New("wrong recovered receipt boundary")
				}
				cells := map[authn.SAMLCellGeneration]directorySnapshot{}
				var visit func(int) error
				visit = func(n int) error {
					if n == 2 {
						err := checkDirectoryBatch(ctx, pin.Base, pin.PlatformID, clock.NewFake(time.UnixMilli(pin.Now)), directorySnapshot{pt, pin.Head}, cells, pin.Work, pin.Bindings)
						if count < 2 {
							if !errors.Is(err, store.ErrConflict) {
								return errors.New("incomplete receipt set not blocked")
							}
							return nil
						}
						return err
					}
					w := &pin.Work[n]
					w.Target.StateSince = store.T(w.Target.StateSince.UnixMilli())
					if receipts[n].Work != *w {
						return errors.New("changed work after exit")
					}
					row, err := store.GetTenant(ctx, pt, w.Intent.TenantID)
					if err != nil {
						return err
					}
					path, err := cellpath.CellPath(pin.Base, row)
					if err != nil {
						return err
					}
					return read(path, func(ct *sql.Tx) error {
						h, err := splitSnapshotHead(ctx, ct)
						if err != nil || h != pin.Heads[n] {
							return errors.New("lost cell commit")
						}
						cells[w.Intent.SAMLCellGeneration] = directorySnapshot{ct, h}
						return visit(n + 1)
					})
				}
				return visit(0)
			}))
			clk := clock.NewFake(time.UnixMilli(pin.Now))
			d := pin.recovery()
			if count < 2 {
				if !errors.Is(d.inspect(ctx, clk), store.ErrConflict) {
					t.Fatal("offline reader accepted partial history")
				}
				return
			}
			busy, err := instancelock.AcquireOffline(pin.Base+".lock", nil)
			splitCheck(t, err)
			err = d.inspect(ctx, clk)
			splitCheck(t, busy.Release())
			if !errors.Is(err, instancelock.ErrHeld) {
				t.Fatalf("expected busy cell: %v", err)
			}
			splitCheck(t, d.inspect(ctx, clk))
			d.heads[pin.Work[1].Intent.SAMLCellGeneration] = pin.Heads[0]
			if !errors.Is(d.inspect(ctx, clk), store.ErrConflict) {
				t.Fatal("wrong cell head accepted")
			}
		})
	}
}
