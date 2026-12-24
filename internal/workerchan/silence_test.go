package workerchan

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func openHostAlerts(t *testing.T, c *Channel, condition string) int {
	t.Helper()
	var n int
	if err := c.DB.SQL().QueryRowContext(t.Context(), `SELECT count(*) FROM alerts WHERE object_type='worker_host' AND condition=? AND state='open'`, condition).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// No agent can report while the server is down, so the time before the start
// says nothing about the agents.
func TestSilenceCountsFromTheServerStart(t *testing.T) {
	c, clk, _ := newTestChannel(t)
	sweep := func() int {
		t.Helper()
		if err := c.Sweep(t.Context()); err != nil {
			t.Fatal(err)
		}
		return openHostAlerts(t, c, SilentCondition)
	}
	if _, err := c.DB.SQL().ExecContext(t.Context(), `UPDATE worker_hosts SET state='active',last_seen_ms=?,expires_ms=?`,
		store.Ms(clk.Now()), store.Ms(clk.Now().Add(28*24*time.Hour))); err != nil {
		t.Fatal(err)
	}
	clk.Advance(3 * time.Hour)
	c.Started = clk.Now()
	if n := sweep(); n != 0 {
		t.Fatalf("%d hosts are silent right after the start", n)
	}
	clk.Advance(SilentAfter - time.Second)
	if n := sweep(); n != 0 {
		t.Fatalf("%d hosts are silent before they had time to report", n)
	}
	clk.Advance(time.Second)
	if n := sweep(); n != 1 {
		t.Fatalf("%d silent hosts, want 1", n)
	}
}

// A host whose network was removed keeps asking and is refused. The alert says
// so instead of calling it silent.
func TestSilenceNamesARefusedAddress(t *testing.T) {
	c, clk, _ := newTestChannel(t)
	if _, err := c.DB.SQL().ExecContext(t.Context(), `UPDATE worker_hosts SET state='active',last_seen_ms=?,expires_ms=?`,
		store.Ms(clk.Now()), store.Ms(clk.Now().Add(28*24*time.Hour))); err != nil {
		t.Fatal(err)
	}
	c.CheckSource = func(string, string, string) error { return ErrSource }
	clk.Advance(SilentAfter + time.Second)
	if err := c.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	var message string
	if err := c.DB.SQL().QueryRowContext(t.Context(), `SELECT message FROM alerts WHERE condition=? AND state='open'`, SilentCondition).Scan(&message); err != nil || !strings.Contains(message, "is in no network that is allowed") {
		t.Fatalf("%q %v", message, err)
	}
	// What many silent computers have in common is read from this.
	refused := func() (n int) {
		if err := c.DB.SQL().QueryRowContext(t.Context(), `SELECT count(*) FROM alerts WHERE condition=? AND json_extract(renewal_evidence,'$.address')<>''`, SilentCondition).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if refused() != 1 {
		t.Fatal("the alert does not keep the refused address")
	}
	c.CheckSource = nil
	if err := c.Sweep(t.Context()); err != nil || refused() != 0 {
		t.Fatalf("the address is allowed again, and %d alerts still say it is refused: %v", refused(), err)
	}
}
