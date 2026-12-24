package app

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func diskAlert(t *testing.T, a *App) (open bool, message string, occurrences int) {
	t.Helper()
	alerts, err := store.ListAlertsByState(context.Background(), a.DB.SQL(), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, al := range alerts {
		if al.Condition == cause.DiskSpace {
			return al.State == "open", al.Message, al.Occurrences
		}
	}
	return false, "", 0
}

// The alert opens while there is still room to write it, and closes by itself.
func TestDiskSpaceAlert(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	defer a.Close()
	free := int64(diskReserve)
	fail := false
	a.diskFree = func(dir string) (int64, error) {
		if dir != filepath.Dir(s.cfg.Database) {
			t.Errorf("asked about %s", dir)
		}
		if fail {
			return 0, errors.New("no answer")
		}
		return free, nil
	}
	var w diskWatch
	for i, step := range []struct {
		free int64
		open bool
	}{
		{diskReserve, false},
		{diskReserve - 1, true},
		{diskReserve + 1, true}, // still inside the margin
		{diskReserve - 100<<20, true},
		{diskReserve + diskReserve/4, false},
		{0, true},
	} {
		free = step.free
		if err := w.check(t.Context(), a); err != nil {
			t.Fatal(err)
		}
		open, message, _ := diskAlert(t, a)
		if open != step.open {
			t.Fatalf("step %d: open=%v with %d bytes free", i, open, step.free)
		}
		if open && (!strings.Contains(message, filepath.Dir(s.cfg.Database)) || !strings.Contains(message, "The alert threshold is 1024 MiB.")) {
			t.Fatalf("step %d: message %q", i, message)
		}
	}
	// A lasting shortage writes nothing.
	before := auditRows(t, a)
	for range 3 {
		if err := w.check(t.Context(), a); err != nil {
			t.Fatal(err)
		}
	}
	if after := auditRows(t, a); after != before {
		t.Fatalf("%d audit rows became %d", before, after)
	}
	fail = true
	if err := w.check(t.Context(), a); err == nil {
		t.Fatal("an unknown amount of free space was accepted")
	}
	if open, _, _ := diskAlert(t, a); !open {
		t.Fatal("a failed check closed the alert")
	}
	// After a restart the first check settles an alert of the previous run.
	fail, free = false, 4*diskReserve
	if err := new(diskWatch).check(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if open, _, _ := diskAlert(t, a); open {
		t.Fatal("the alert of the previous run stayed open")
	}
}

func auditRows(t *testing.T, a *App) (n int) {
	t.Helper()
	if err := a.DB.SQL().QueryRow(`SELECT count(*) FROM audit_log`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The threshold keeps room for the databases once more, and the running
// service checks without being asked.
func TestDiskSpaceWatched(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	var free atomic.Int64
	free.Store(1 << 20)
	a.diskFree = func(string) (int64, error) { return free.Load(), nil }
	if have, err := freeSpace(s.dir); err != nil || have <= 0 {
		t.Fatalf("the operating system reports %d, %v", have, err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, l) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		a.Close()
	}()
	for _, want := range []bool{true, false} {
		eventually(t, "the disk space alert changes", func() bool {
			s.clk.Advance(10 * time.Second)
			open, _, _ := diskAlert(t, a)
			return open == want
		})
		free.Store(8 << 30)
	}
}

// A tenant service watches the start records as well, in the platform only.
func TestDiskSpaceTenants(t *testing.T) {
	t.Parallel()
	c := convertCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	defer a.Close()
	needs := a.diskNeeds()
	if len(needs) != 2 || needs[0].directory != filepath.Dir(c.cfg.Database) || needs[1].bytes != diskRecords {
		t.Fatalf("%+v", needs)
	}
	a.diskFree = func(dir string) (int64, error) {
		if dir == needs[1].directory {
			return diskRecords - 1, nil
		}
		return 64 << 30, nil
	}
	if err := new(diskWatch).check(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if open, message, _ := diskAlert(t, a); !open || !strings.Contains(message, needs[1].directory) || strings.Contains(message, needs[0].directory+" ") {
		t.Fatalf("open=%v %q", open, message)
	}
	if _, message, _ := diskAlert(t, a); strings.Contains(message, "Largest tenants") {
		t.Fatalf("tenants are named for a volume that they do not use: %q", message)
	}
	a.diskFree = func(string) (int64, error) { return 1 << 20, nil }
	if err := new(diskWatch).check(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	rows, err := store.ListTenants(t.Context(), a.DB.SQL())
	splitCheck(t, err)
	if _, message, _ := diskAlert(t, a); !strings.Contains(message, "Largest tenants: ") || !strings.Contains(message, rows[0].Name+" (database ") {
		t.Fatalf("the largest tenants are not named: %q", message)
	}
	for _, child := range a.splitCells {
		if open, _, _ := diskAlert(t, child); open {
			t.Fatal("a tenant shows the server's disk space")
		}
	}
}
