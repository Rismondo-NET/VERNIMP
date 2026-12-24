package store

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// A callback that panics must not keep the write lock: whoever recovers goes on
// under a context that nobody ends.
func TestPanicInAWriteReleasesTheDatabase(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	for name, write := range map[string]func(func()) error{
		"Tx":     func(f func()) error { return db.Tx(ctx, func(*sql.Tx) error { f(); return nil }) },
		"TxSoon": func(f func()) error { return db.TxSoon(ctx, func(*sql.Tx) error { f(); return nil }) },
		"withImmediate": func(f func()) error {
			return db.withImmediate(ctx, func(*sql.Conn) error { f(); return nil })
		},
	} {
		released := make(chan struct{})
		go func() {
			defer close(released)
			defer func() { _ = recover() }()
			_ = write(func() { panic("test") })
		}()
		select {
		case <-released:
		case <-clock.Real().After(5 * time.Second):
			t.Errorf("%s: the panic does not return", name)
			continue
		}
		if err := db.TxSoon(ctx, func(tx *sql.Tx) error { _, err := tx.Exec(`UPDATE jobs SET state=state`); return err }); err != nil {
			t.Errorf("%s: the next write: %v", name, err)
		}
	}
}
