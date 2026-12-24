package app

import (
	"context"
	"crypto/x509"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

// start runs the server on a loopback listener until stop is called.
func start(t *testing.T, s *site) (a *App, stop func()) {
	t.Helper()
	a = s.open()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, l) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
		a.Close()
	}
	t.Cleanup(stop)
	roots := x509.NewCertPool()
	roots.AddCert(a.CA.Certificate())
	eventually(t, "the console serves TLS", func() bool {
		_, err := s.dial(l.Addr().String(), "console.lab.test", roots)
		return err == nil
	})
	return a, stop
}

func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := clock.Real().Now().Add(10 * time.Second)
	for !done() {
		if !clock.Real().Now().Before(deadline) {
			t.Fatalf("not in time: %s", what)
		}
		_ = clock.Real().Sleep(context.Background(), 10*time.Millisecond)
	}
}

// A name covered only by a managed certificate has a certificate from the first
// moment of a start: console_names does not open and close again.
func TestARestartDoesNotReopenTheConsoleNamesAlert(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	// The internal CA of this installation may not sign this name.
	s.cfg.AllowedHosts = append(s.cfg.AllowedHosts, "console.example.org")
	history := func(a *App) (rows, occurrences, open int) {
		t.Helper()
		if err := a.DB.SQL().QueryRowContext(context.Background(), `SELECT count(*), coalesce(sum(occurrences),0), coalesce(sum(state='open'),0) FROM alerts WHERE condition=?`,
			ConditionConsoleNames).Scan(&rows, &occurrences, &open); err != nil {
			t.Fatal(err)
		}
		return rows, occurrences, open
	}

	a, stop := start(t, s)
	eventually(t, "the name without a certificate is reported", func() bool { _, _, open := history(a); return open == 1 })
	now := s.clk.Now()
	fp := seedVersion(t, a, newTestCA(t, now), []string{"console.example.org"}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	if err := (consoleHost{a: a, cell: a}).Select(context.Background(), "console.example.org", fp); err != nil {
		t.Fatal(err)
	}
	rows, occurrences, open := history(a)
	if open != 0 {
		t.Fatalf("still open after pairing: %d", open)
	}
	stop()

	for range 2 {
		a, stop = start(t, s)
		if r, o, open := history(a); r != rows || o != occurrences || open != 0 {
			t.Fatalf("the restart changed the alert: rows %d->%d, occurrences %d->%d, open %d", rows, r, occurrences, o, open)
		}
		stop()
	}
}

// The running server notices the backup another process records, as the backup
// unit does, and closes backup_stale.
func TestARecordedBackupClosesTheStaleAlert(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a, _ := start(t, s)
	stale := func(want bool) {
		t.Helper()
		eventually(t, "backup_stale open="+map[bool]string{true: "yes", false: "no"}[want], func() bool {
			s.clk.Advance(3 * time.Second) // the scheduler's next round
			var open bool
			if err := a.DB.SQL().QueryRowContext(context.Background(), `SELECT EXISTS(SELECT 1 FROM alerts WHERE condition=? AND state='open')`, backup.ConditionStale).Scan(&open); err != nil {
				t.Fatal(err)
			}
			return open == want
		})
	}
	record := func() {
		t.Helper()
		cli := (&lifecycle.Service{}).As(lifecycle.Actor{ID: "cli", Role: authz.Admin})
		if _, err := cli.BackUp(context.Background(), backup.CreateOptions{Database: s.cfg.Database, Out: filepath.Join(s.dir, "backups"), Clock: s.clk, ServerVersion: "test", KEKFile: s.cfg.KEKFile}); err != nil {
			t.Fatal(err)
		}
	}
	now := s.clk.Now()
	seedVersion(t, a, newTestCA(t, now), []string{"leaf.example.org"}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	stale(true) // issued, never backed up
	record()
	stale(false)
	s.clk.Advance(8 * 24 * time.Hour)
	stale(true) // the last one is too old
	record()
	stale(false)
}
