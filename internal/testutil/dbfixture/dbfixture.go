// Package dbfixture gives tests independent copies of an empty current schema.
// Tests of installation or schema upgrades should create their own databases.
package dbfixture

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Build once per test binary, before any application code creates keys, users
// or instance state. Closing the only connection checkpoints the WAL.
var empty = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "vernimp-schema-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "empty.db")
	db, err := store.Open(context.Background(), path)
	if err != nil {
		return nil, err
	}
	if err := db.Close(); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
})

// Seed writes a new file in the caller's private test directory. Open it via
// the normal application path so connection options and restart checks apply.
func Seed(t testing.TB, path string) {
	t.Helper()
	if err := seed(path); err != nil {
		t.Fatal(err)
	}
}

func seed(path string) error {
	data, err := empty()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}
