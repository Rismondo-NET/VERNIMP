package erasure

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// State names the exact bytes of a ledger. The zero value means that there is
// no ledger. It proves nothing by itself: Check and CheckInterrupted compare a
// ledger with its database first.
type State struct {
	Size int64
	Hash [sha256.Size]byte
}

func (l ledger) state() State {
	if l.info == nil {
		return State{}
	}
	return State{Size: int64(len(l.raw)), Hash: sha256.Sum256(l.raw)}
}

func verified(ctx context.Context, q store.Querier, database string, v *vault.Vault) (ledger, error) {
	instance, _, err := store.GetInstance(ctx, q)
	if err != nil {
		return ledger{}, err
	}
	l, err := read(database+Suffix, instance, v)
	if err != nil {
		return ledger{}, err
	}
	return l, l.checkHistory(ctx, q)
}

// Check verifies the ledger next to database against q, the same database,
// and returns its state. It changes nothing. A recorded key can still be in
// the database: the next start deletes it. An unfinished entry is refused.
func Check(ctx context.Context, q store.Querier, database string, v *vault.Vault) (State, error) {
	l, err := verified(ctx, q, database, v)
	if err == nil && l.incomplete() {
		err = ErrLedger
	}
	if err != nil {
		return State{}, err
	}
	return l.state(), nil
}

// CheckInterrupted verifies a ledger that a crash left. It must begin with
// last, the state recorded before. Only authenticated entries can follow,
// because the intent is on disk before its deletion commits, and then at most
// one unfinished entry. The result is the state without the unfinished one.
func CheckInterrupted(ctx context.Context, q store.Querier, database string, v *vault.Vault, last State) (State, error) {
	l, err := verified(ctx, q, database, v)
	if err != nil {
		return State{}, err
	}
	if last != (State{}) && (l.info == nil || last.Size > int64(len(l.raw)) || sha256.Sum256(l.raw[:last.Size]) != last.Hash) {
		return State{}, ErrLedger
	}
	return l.state(), nil
}

// Settle cuts off the unfinished entry that CheckInterrupted found and syncs
// the ledger. want is what CheckInterrupted returned. The caller excludes
// every other writer. Settle can be repeated after an interruption.
func Settle(database string, want State) error {
	path := database + Suffix
	raw, info, err := load(path)
	if err != nil {
		return err
	}
	if info == nil || want == (State{}) {
		if info == nil && want == (State{}) {
			return nil
		}
		return ErrLedger
	}
	l := ledger{raw: []byte(header), size: int64(len(raw)), info: info}
	if len(raw) >= len(header) {
		if want.Size < int64(len(header)) || want.Size > l.size {
			return ErrLedger
		}
		l.raw, l.valid = raw[:want.Size], want.Size
	} else if !bytes.HasPrefix(l.raw, raw) {
		return ErrLedger
	}
	if l.state() != want {
		return ErrLedger
	}
	if l.incomplete() {
		return l.writeTail(path, nil)
	}
	return l.flush(path)
}

// Missing says that there is no ledger next to database.
func Missing(database string) bool {
	_, err := os.Lstat(database + Suffix)
	return errors.Is(err, os.ErrNotExist)
}
