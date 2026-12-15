package workerchan

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func newTestChannel(t *testing.T) (*Channel, *clock.Fake, Peer) {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "worker.sqlite")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	clk := clock.NewFake(clock.Real().Now().Truncate(time.Second))
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	v, err := vault.New(1, key)
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('con_test','test','test','host.test',443,'lab',0)`,
		`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca_test','test','','lab',0)`,
		`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES('crt_test','test','[]','ca_test','{}','lab',0)`,
		`INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms) VALUES('cn_test','test','test','con_test','lab',0)`,
		`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES('ver_test','crt_test','ord_test','','','','',0,1,'',0)`,
		`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,created_ms,updated_ms) VALUES('dep_test','ver_test','cn_test','crt_test',0,0)`,
		`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('job_test','deploy','test','deployment','dep_test','running',0,0,0)`,
	} {
		if _, err := db.SQL().ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	p := Peer{id: "wrk_test", serial: "1", fingerprint: strings.Repeat("a", 64), address: "127.0.0.1", expires: clk.Now().Add(time.Hour)}
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,serial,expires_ms,connection_id,mode) VALUES(?,'host.test',?,'lab',?,'active',?,X'',?,?,'con_test','deliver')`, p.id, p.address, p.fingerprint, store.Ms(clk.Now()), p.serial, store.Ms(p.expires)); err != nil {
		t.Fatal(err)
	}
	return &Channel{DB: db, Clock: clk, Audit: audit.New(db, clk), Keys: &keystore.Keystore{Vault: v, Clock: clk}}, clk, p
}

func seedLease(t *testing.T, c *Channel, o Operation, expiry time.Time) (vault.Secret, string) {
	t.Helper()
	token, err := secret()
	if err != nil {
		t.Fatal(err)
	}
	td, _ := digest(token)
	var sid string
	err = c.DB.Tx(t.Context(), func(tx *sql.Tx) error {
		pw, err := secret()
		if err != nil {
			return err
		}
		defer pw.Zero()
		sid, err = c.Keys.Put(t.Context(), tx, "op_test", passwordPurpose, pw)
		if err != nil {
			return err
		}
		raw, _ := json.Marshal(o)
		_, err = tx.ExecContext(t.Context(), `INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms,artifact_digest,password_secret_id) VALUES('op_test','key','wrk_test','job_test','dep_test','leased',?,0,'lease_test',?,?,?)`, string(raw), store.Ms(expiry), td, sid)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return token, sid
}

func assertErased(t *testing.T, c *Channel, sid, state string) {
	t.Helper()
	r, err := scanOp(c.DB.SQL().QueryRow(`SELECT ` + opCols + ` FROM worker_operations WHERE id='op_test'`))
	if err != nil || r.state != state || r.password.Valid || r.artifact.Valid {
		t.Fatalf("operation state=%s, password=%t token=%t: %v", r.state, r.password.Valid, r.artifact.Valid, err)
	}
	var exists bool
	if err := c.DB.SQL().QueryRow(`SELECT EXISTS(SELECT 1 FROM secrets WHERE id=?)`, sid).Scan(&exists); err != nil || exists {
		t.Fatalf("sealed password still present: %t (%v)", exists, err)
	}
}

func TestWorkerLeaseExpiryErasesCredentials(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	token, sid := seedLease(t, c, Operation{Kind: ImportPFX, Fingerprint: p.fingerprint}, clk.Now().Add(LeaseDuration))
	defer token.Zero()
	clk.Advance(LeaseDuration)
	if _, err := c.Artifact(t.Context(), p, "op_test", "lease_test", token); !errors.Is(err, ErrLease) {
		t.Fatalf("expired fetch: %v", err)
	}
	if err := c.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertErased(t, c, sid, "unknown")
}

func TestWorkerAlreadyInstalledReportDoesNotNeedFetchAndErasesCredentials(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	token, sid := seedLease(t, c, Operation{Kind: ImportPFX, Fingerprint: p.fingerprint}, clk.Now().Add(LeaseDuration))
	defer token.Zero()
	r := Report{ID: "op_test", Lease: "lease_test", Status: "ok", Result: json.RawMessage(`{}`)}
	for range 2 {
		if err := c.Report(t.Context(), p, r); err != nil {
			t.Fatal(err)
		}
	}
	assertErased(t, c, sid, "reported")
	if _, err := c.Artifact(t.Context(), p, r.ID, r.Lease, token); !errors.Is(err, ErrLease) {
		t.Fatalf("artifact after no-fetch completion: %v", err)
	}
}

func TestInspectModeDeniesStaleWriteAtChannelBoundaries(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{ImportPFX, Bind} {
		t.Run(kind, func(t *testing.T) {
			c, clk, p := newTestChannel(t)
			o := Operation{Kind: kind, Fingerprint: p.fingerprint}
			if kind == Bind {
				previous := ""
				o.Binding, o.Previous = &Binding{Kind: "rdgw", Params: map[string]string{}}, &previous
			}
			token, sid := seedLease(t, c, o, clk.Now().Add(LeaseDuration))
			defer token.Zero()
			// Simulate a write record whose credentials survived the mode change:
			// the request checks must deny it independently of invalidation.
			if _, err := c.DB.SQL().Exec(`UPDATE worker_hosts SET mode='inspect'`); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Artifact(t.Context(), p, "op_test", "lease_test", token); !errors.Is(err, ErrLease) {
				t.Fatalf("artifact refused with %v, want lease refusal", err)
			}
			r := Report{ID: "op_test", Lease: "lease_test", Status: "ok", Result: json.RawMessage(`{}`)}
			if err := c.Report(t.Context(), p, r); !errors.Is(err, ErrLease) {
				t.Fatalf("report refused with %v, want lease refusal", err)
			}
			if _, err := c.DB.SQL().Exec(`UPDATE worker_operations SET state='offered',lease=''`); err != nil {
				t.Fatal(err)
			}
			if lease, err := c.Poll(t.Context(), p, "1"); err != nil || lease.ID != "" {
				t.Fatalf("inspect poll returned lease %q: %v", lease.ID, err)
			}
			assertErased(t, c, sid, "unknown")
		})
	}
}

func TestWorkerRemoveOldCannotBeOfferedOrReported(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	previous := ""
	o := Operation{Kind: RemoveOld, Binding: &Binding{Kind: "rdgw", Params: map[string]string{}}, Fingerprint: p.fingerprint, Current: strings.Repeat("b", 64), Previous: &previous}
	if _, err := c.Call(t.Context(), "con_test", o); remote.KindOf(err) != remote.Terminal || !strings.Contains(err.Error(), "removal is not enabled") {
		t.Fatalf("remove_old did not hit the removal guard: %v", err)
	}
	var n int
	if err := c.DB.SQL().QueryRow(`SELECT count(*) FROM worker_operations`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("removal left %d operations: %v", n, err)
	}
	token, sid := seedLease(t, c, o, clk.Now().Add(LeaseDuration))
	defer token.Zero()
	if _, err := c.DB.SQL().Exec(`UPDATE worker_operations SET state='offered'`); err != nil {
		t.Fatal(err)
	}
	if l, err := c.Poll(t.Context(), p, "1"); err != nil || l.ID != "" {
		t.Fatalf("poll leased a disabled operation: %v", err)
	}
	assertErased(t, c, sid, "unknown")
	if _, err := c.DB.SQL().Exec(`UPDATE worker_operations SET state='leased'`); err != nil {
		t.Fatal(err)
	}
	if err := c.Report(t.Context(), p, Report{ID: "op_test", Lease: "lease_test", Status: "ok", Result: json.RawMessage(`{}`)}); !errors.Is(err, ErrLease) {
		t.Fatalf("disabled removal report was not refused: %v", err)
	}
}

type workerRecoveryFixture struct {
	engine.Handler
	step engine.Step
}

func (h workerRecoveryFixture) Steps(engine.Job) []engine.Step               { return []engine.Step{h.step} }
func (workerRecoveryFixture) Gate(context.Context, engine.Job, string) error { return nil }

func TestRecoveryOffersReadUnderOriginalAttemptAndReconcileKey(t *testing.T) {
	t.Parallel()
	c, clk, _ := newTestChannel(t)
	ctx := t.Context()
	e := engine.New(c.DB, clk, c.Audit, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.Concurrency = 1
	h := workerRecoveryFixture{step: engine.Step{
		Name: "bind",
		Do: func(context.Context, engine.Job) error {
			t.Error("new write ran while waiting for read-back")
			return nil
		},
		Reconcile: func(ctx context.Context, _ engine.Job) (bool, error) {
			_, err := c.Call(ctx, "con_test", Operation{Kind: ReadBinding, Binding: &Binding{
				Kind: "rdp_listener", Params: map[string]string{},
			}})
			return false, err
		},
	}}
	e.Register("deploy", h)
	e.Crash = func(_, _ string, point engine.CrashPoint) bool { return point == engine.AfterIntent }
	if err := e.RunDue(ctx); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("want an open bind intent, got %v", err)
	}
	e.Crash = nil
	if err := e.RunDue(ctx); err != nil {
		t.Fatal(err)
	}
	var key string
	if err := c.DB.SQL().QueryRowContext(ctx, `SELECT call_key FROM worker_operations WHERE job_id='job_test'`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(key, "job_test/0/bind/1/true/1/") {
		t.Fatalf("read-back call key %q did not preserve the attempt and reconciliation flag", key)
	}
}
