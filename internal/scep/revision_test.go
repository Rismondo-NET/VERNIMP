package scep

import (
	"database/sql"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestProfileStaleSave(t *testing.T) {
	w := newWorld(t, store.EnvProduction, nil)
	p, _ := w.profile("Production", AuthStatic, nil)
	w.approveGrant(p.ID)
	p, err := w.s.Grant(w.ctx, "admin", p.ID, 30)
	w.ok(err)
	var edit ProfileInput
	data, err := json.Marshal(p)
	w.ok(err)
	w.ok(json.Unmarshal(data, &edit))
	first := edit
	first.Name = "Renamed"
	_, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, first)
	w.ok(err)
	w.ok(w.s.ca.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		return w.s.ca.Audit.RaiseAlert(w.ctx, tx, "scep_profile", p.ID, intuneCondition, "Check connection")
	}))
	audit := w.count("SELECT count(*) FROM audit_log")
	var credential string
	w.ok(w.s.db().QueryRowContext(w.ctx, "SELECT secret_id FROM scep_credentials WHERE profile_id=? AND kind='challenge' AND retired_ms IS NULL", p.ID).Scan(&credential))
	edit.Authorization = AuthOneTime
	edit.ValidityDays = 25
	_, _, err = w.s.UpdateProfile(w.ctx, "second", p.ID, edit)
	got, readErr := w.s.Profile(w.ctx, p.ID)
	w.ok(readErr)
	if err == nil {
		t.Fatalf("stale save succeeded: name=%q, days=%d, grant=%s", got.Name, got.ValidityDays, got.GrantState)
	}

	if !errors.Is(err, ErrProfileChanged) || got.Name != first.Name || got.ValidityDays != p.ValidityDays || got.GrantID != p.GrantID || got.GrantState != p.GrantState || got.Revision == p.Revision {
		t.Fatalf("stale edit: %v, name=%q grant=%s", err, got.Name, got.GrantState)
	}
	if w.count("SELECT count(*) FROM audit_log") != audit || w.count("SELECT count(*) FROM alerts WHERE object_id=? AND condition=? AND state='open'", p.ID, intuneCondition) != 1 || w.count("SELECT count(*) FROM scep_credentials WHERE profile_id=? AND secret_id=? AND retired_ms IS NULL", p.ID, credential) != 1 {
		t.Fatal("stale edit changed audit, alert or credentials")
	}
}

// Both editors have read the revision when scanProfile checks the RA expiry.
// Neither can start its write until the other has the same snapshot.
type profileReadBarrier struct {
	clock.Clock
	reads atomic.Int32
	ready chan struct{}
}

func (c *profileReadBarrier) Now() time.Time {
	switch c.reads.Add(1) {
	case 1:
		<-c.ready
	case 2:
		close(c.ready)
	}
	return c.Clock.Now()
}

func TestProfileConcurrentSave(t *testing.T) {
	w := newWorld(t, store.EnvLab, nil)
	p, _ := w.profile("Lab", AuthStatic, nil)
	audit := w.count("SELECT count(*) FROM audit_log")
	w.s.ca.Clock = &profileReadBarrier{Clock: w.clk, ready: make(chan struct{})}
	results := make(chan error, 2)
	for _, name := range []string{"East", "West"} {
		go func() {
			_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, ProfileInput{Name: name, Settings: p.Settings, Revision: &p.Revision})
			results <- err
		}()
	}
	a, b := <-results, <-results
	if a == nil {
		a, b = b, a
	}
	if !errors.Is(a, ErrProfileChanged) || b != nil {
		t.Fatalf("concurrent saves: %v, %v", a, b)
	}
	if w.count("SELECT count(*) FROM audit_log") != audit+1 {
		t.Fatal("expected exactly one audit event")
	}
}
