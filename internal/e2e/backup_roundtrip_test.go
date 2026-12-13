package e2e_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func backupOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (w *world) copyBackup() (backup.Record, string) {
	w.t.Helper()
	out := filepath.Join(w.dir, "backup-files")
	rec, err := w.app.Service.As(lifecycle.Actor{ID: "cli", Role: authz.Admin}).BackUp(w.ctx, backup.CreateOptions{
		Database: w.cfg.Database, Out: out, Clock: w.clk, ServerVersion: "test", KEKFile: w.cfg.KEKFile,
	})
	backupOK(w.t, err)
	return rec, filepath.Join(out, rec.Name)
}

// restoreFrom destroys this test's source database and restores the archive
// into a fresh directory with a copy of the same key file, then opens it.
func (w *world) restoreFrom(archive string) {
	w.t.Helper()
	w.close()
	backupOK(w.t, os.Remove(w.cfg.Database))
	key, err := os.ReadFile(w.cfg.KEKFile)
	backupOK(w.t, err)
	newDir := w.t.TempDir()
	w.cfg.Database = filepath.Join(newDir, "restored.sqlite")
	w.cfg.KEKFile = filepath.Join(newDir, "key")
	backupOK(w.t, os.WriteFile(w.cfg.KEKFile, key, 0o600))
	_, err = (&lifecycle.Service{}).As(lifecycle.Actor{ID: "cli", Role: authz.Admin}).Restore(w.ctx, backup.RestoreOptions{Database: w.cfg.Database, KEKFile: w.cfg.KEKFile, From: archive, Clock: w.clk})
	backupOK(w.t, err)
	w.open()
}

func TestBackupRoundTripAndRestoreQuarantine(t *testing.T) {
	w := newWorld(t)
	// Provision the real stored console listener certificate, with bootstrap
	// output excluded from the backup command and runtime logger entirely.
	w.close()
	cfg := w.cfg
	cfg.Listen = "127.0.0.1:0"
	backupOK(t, app.Init(w.ctx, cfg, app.InitOptions{Stdout: io.Discard, Log: logging.New(w.logs, slog.LevelDebug), Clock: w.clk, Version: "test", Euid: func() int { return 1000 }}))
	w.open()
	w.configure(options{})
	w.issue()
	w.drive()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	versions, err := store.ListVersions(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	if len(versions) != 2 {
		t.Fatalf("want two distinct versions, got %d", len(versions))
	}
	bindings, err := store.ListBindings(w.ctx, w.app.DB.SQL(), w.consumerID, w.certID)
	backupOK(t, err)
	conn, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), w.connID)
	backupOK(t, err)
	if conn.DeviceIdentity == "" {
		t.Fatal("source device identity was never learned")
	}
	standing := w.approve(w.admin(), map[string]any{"kind": "standing", "certificateId": w.certID, "bindingIds": []string{w.bindingID}, "actions": []string{"renew", "deliver"}, "reason": "test before recovery"})
	standingID := standing["id"].(string)
	originalApproval, err := w.app.Approvals.Get(w.ctx, w.app.DB.SQL(), standingID)
	backupOK(t, err)
	console, err := store.GetConsoleCertificate(w.ctx, w.app.DB.SQL())
	backupOK(t, err)
	caFingerprint, instance := w.app.CA.Fingerprint(), w.app.InstanceID(w.ctx)
	baseOrders, baseWrites := w.ca.Requests(pebbletest.PathNewOrder), len(w.dev.Writes())
	baseFinalize := w.ca.Requests(pebbletest.PathFinalize)

	// The archive includes runnable issuance and delivery work. Leaving only
	// renew/schedule disabled would not keep these queued jobs from starting.
	c := w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	rec, archive := w.copyBackup()
	before, err := w.app.Audit.Rows(w.ctx, 0, int(rec.ChainHead.Seq))
	backupOK(t, err)
	if len(before) != rec.ChainHead.Rows {
		t.Fatal("source audit comparison is incomplete")
	}
	sealedRows := map[string]store.SecretRow{}
	for _, v := range versions {
		row, err := store.GetSecret(w.ctx, w.app.DB.SQL(), v.KeySecretID)
		backupOK(t, err)
		sealedRows[v.KeySecretID] = row
	}
	// Destroy only this test's source database, then recover in a new directory.
	w.restoreFrom(archive)
	var sessions int
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM sessions`).Scan(&sessions))
	if sessions != 0 {
		t.Fatal("a session from before restore could still be used")
	}
	if w.app.InstanceID(w.ctx) != instance || w.app.CA.Fingerprint() != caFingerprint {
		t.Fatal("restore changed the instance identity or internal CA")
	}
	if got, err := store.GetConsoleCertificate(w.ctx, w.app.DB.SQL()); err != nil || !reflect.DeepEqual(got, console) {
		t.Fatalf("console certificate was not restored: %v", err)
	}
	assertRestoredConsoleServes(t, w, console.Fingerprint)
	gotVersions, err := store.ListVersions(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	gotBindings, err := store.ListBindings(w.ctx, w.app.DB.SQL(), w.consumerID, w.certID)
	backupOK(t, err)
	if !reflect.DeepEqual(gotVersions, versions) || !reflect.DeepEqual(gotBindings, bindings) {
		t.Fatal("restore changed issued versions or bindings")
	}
	for _, v := range gotVersions {
		row, err := store.GetSecret(w.ctx, w.app.DB.SQL(), v.KeySecretID)
		backupOK(t, err)
		if !reflect.DeepEqual(row, sealedRows[v.KeySecretID]) {
			t.Fatal("restore changed the sealed key")
		}
		sec, err := w.app.Keys.Get(w.ctx, w.app.DB.SQL(), v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
		backupOK(t, err)
		signer, err := pki.ParsePKCS8(sec)
		backupOK(t, err)
		leaf, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
		backupOK(t, err)
		pub, err := x509.MarshalPKIXPublicKey(signer.Public())
		backupOK(t, err)
		if len(leaf) != 1 || !bytes.Equal(pub, leaf[0].RawSubjectPublicKeyInfo) {
			t.Fatal("restored private key does not match the leaf certificate")
		}
		der, err := x509.MarshalPKCS8PrivateKey(signer)
		backupOK(t, err)
		blob, err := os.ReadFile(archive)
		backupOK(t, err)
		if bytes.Contains(blob, der) || bytes.Contains(blob, sec.Reveal()) || strings.Contains(w.logs.String(), string(sec.Reveal())) {
			t.Fatal("private key escaped sealing")
		}
	}
	gotAudit, err := w.app.Audit.Rows(w.ctx, 0, len(before)+10)
	backupOK(t, err)
	if len(gotAudit) <= len(before) || !reflect.DeepEqual(gotAudit[:len(before)], before) || gotAudit[len(before)].Action != "backup.restored" {
		t.Fatal("restore did not keep the audit prefix and append a fork marker")
	}
	backupOK(t, w.app.Audit.CheckAnchor(w.ctx, rec.ChainHead.Seq, rec.ChainHead.Hash))
	ended, err := w.app.Approvals.Get(w.ctx, w.app.DB.SQL(), standingID)
	backupOK(t, err)
	if ended.State != "revoked" || ended.RevokedBy != "system:restore" {
		t.Fatalf("standing approval survived: %s", ended.State)
	}
	ended.State, ended.RevokedBy, ended.Revoked = originalApproval.State, originalApproval.RevokedBy, originalApproval.Revoked
	if !reflect.DeepEqual(ended, originalApproval) {
		t.Fatal("restore changed approval evidence other than revocation")
	}

	c = w.admin()
	c.must(201, "POST", "/api/v1/users", confirmed(map[string]any{"username": "backup-viewer", "password": userPassword, "role": "viewer"}))
	viewer := w.newClient()
	viewer.signIn("backup-viewer", userPassword)
	viewer.must(403, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	c.must(400, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": false})
	c.must(409, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	c.must(409, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": false})
	alerts := objects(c.must(200, "GET", "/api/v1/alerts", nil)["alerts"])
	for _, code := range []string{backup.ConditionRestored, backup.ConditionNotContacted} {
		if !slices.ContainsFunc(alerts, func(a map[string]any) bool {
			v, _ := a["cause"].(map[string]any)
			return a["condition"] == code && a["state"] == "open" && v["code"] == code
		}) {
			t.Fatalf("missing open alert and cause for %s", code)
		}
	}
	for range 3 {
		n, err := w.step()
		backupOK(t, err)
		if n != 0 {
			t.Fatalf("restore dispatched %d queued job(s) while quarantined", n)
		}
	}
	if len(w.dev.Writes()) != baseWrites || w.ca.Requests(pebbletest.PathNewOrder) != baseOrders {
		t.Fatal("restore contacted CA or wrote the device before acknowledgement")
	}
	profileMarked := func() bool {
		all := objects(viewer.must(200, "GET", "/api/v1/connection-profiles", nil)["connectionProfiles"])
		return slices.ContainsFunc(all, func(p map[string]any) bool {
			return p["id"] == w.connID && p["notContactedSinceRestore"] == true
		})
	}
	if !profileMarked() {
		t.Fatal("restored profile was not marked as uncontacted")
	}
	c.must(200, "POST", "/api/v1/consumers/"+w.consumerID+"/preview", map[string]any{"bindingId": w.bindingID})
	if profileMarked() {
		t.Fatal("successful device identity check did not clear the profile marker")
	}
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	if paused, err := backup.Quarantined(w.ctx, w.app.DB.SQL()); err != nil || paused {
		t.Fatalf("quarantine did not close: %v", err)
	}
	if dev, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), w.connID); err != nil || dev.DeviceIdentity != conn.DeviceIdentity {
		t.Fatalf("restore or preview reset target identity: %v", err)
	}
	consumer, err := store.GetConsumer(w.ctx, w.app.DB.SQL(), w.consumerID)
	backupOK(t, err)
	if !consumer.Paused {
		t.Fatal("global acknowledgement silently resumed a restored device")
	}
	// After acknowledgement, the preserved issuance job resumes and finishes
	// exactly once. Device jobs stay individually paused, even with engine
	// dispatch enabled, and later scheduler passes start no second issuance.
	// The paused delivery never settles, so drive until the version exists.
	backupOK(t, w.driveUntil(func() bool { return w.versionCount() > len(versions) }))
	settled := func(stage string) {
		t.Helper()
		if n := w.ca.Requests(pebbletest.PathNewOrder) - baseOrders; n != 1 {
			t.Fatalf("%s: %d new orders after acknowledgement, want 1", stage, n)
		}
		if n := w.ca.Requests(pebbletest.PathFinalize) - baseFinalize; n != 1 {
			t.Fatalf("%s: %d finalize request(s) after acknowledgement, want 1\n%s", stage, n, w.jobs())
		}
		got, err := store.ListVersions(w.ctx, w.app.DB.SQL(), w.certID)
		backupOK(t, err)
		if len(got) != len(versions)+1 {
			t.Fatalf("%s: %d version(s), want %d", stage, len(got), len(versions)+1)
		}
		for _, v := range versions {
			if !slices.ContainsFunc(got, func(g store.Version) bool { return reflect.DeepEqual(g, v) }) {
				t.Fatalf("%s: restored version %s changed", stage, v.ID)
			}
		}
		if len(w.dev.Writes()) != baseWrites {
			t.Fatalf("%s: a paused device was written", stage)
		}
	}
	settled("after the resumed job")
	for range 3 {
		_, err := w.step()
		backupOK(t, err)
	}
	w.clk.Advance(time.Hour)
	for range 3 {
		_, err := w.step()
		backupOK(t, err)
	}
	settled("after further scheduler passes")
}

func assertRestoredConsoleServes(t *testing.T, w *world, fingerprint string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	backupOK(t, err)
	ctx, cancel := context.WithCancel(w.ctx)
	done := make(chan error, 1)
	go func() { done <- w.app.Run(ctx, l) }()
	defer func() { cancel(); backupOK(t, <-done) }()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(w.app.CA.CertificatePEM()) {
		t.Fatal("restored CA could not be loaded into the client trust store")
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", l.Addr().String(), &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, Time: w.clk.Now})
	backupOK(t, err)
	defer conn.Close()
	if pki.Fingerprint(conn.ConnectionState().PeerCertificates[0]) != fingerprint {
		t.Fatal("real listener did not serve the restored console certificate")
	}
}

func TestBackupStatusAndStalenessOnFakeClock(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.newClient().must(401, "GET", "/api/v1/backup-status", nil)
	c := w.admin()
	if row := c.must(200, "GET", "/api/v1/backup-status", nil); row["lastBackup"] != nil || row["ageSeconds"] != nil {
		t.Fatal("new instance has backup history")
	}
	assertStale := func(want bool) {
		t.Helper()
		backupOK(t, w.app.Service.Schedule(w.ctx))
		rows, err := store.ListAlerts(w.ctx, w.app.DB.SQL())
		backupOK(t, err)
		open := slices.ContainsFunc(rows, func(a store.Alert) bool { return a.Condition == backup.ConditionStale && a.State == "open" })
		if want != open {
			t.Fatalf("backup_stale open=%v, want %v", open, want)
		}
	}
	assertStale(false)
	w.issue()
	w.drive()
	assertStale(true)
	rec, _ := w.copyBackup()
	assertStale(false)
	w.clk.Advance(7 * 24 * time.Hour)
	assertStale(false)
	w.clk.Advance(time.Second)
	assertStale(true)
	c = w.admin()
	c.must(201, "POST", "/api/v1/users", confirmed(map[string]any{"username": "backup-viewer", "password": userPassword, "role": "viewer"}))
	viewer := w.newClient()
	viewer.signIn("backup-viewer", userPassword)
	m := viewer.must(200, "GET", "/api/v1/backup-status", nil)
	last, ok := m["lastBackup"].(map[string]any)
	if !ok || last["name"] != rec.Name || last["authenticated"] != true || last["sizeBytes"] != float64(rec.SizeBytes) || m["ageSeconds"] != float64(7*24*3600+1) {
		t.Fatalf("backup status: %v", m)
	}
	policy := map[string]any{"autoRollback": true, "renewalAttempts": 5, "renewalSpacingMinutes": 720, "backupMaxAgeDays": -1}
	c.must(400, "PUT", "/api/v1/policy", policy)
	policy["backupMaxAgeDays"] = 0
	c.must(204, "PUT", "/api/v1/policy", policy)
	assertStale(false)
	delete(policy, "backupMaxAgeDays")
	c.must(204, "PUT", "/api/v1/policy", policy)
	assertStale(false)
}

func TestBackupWhileAnEngineJobIsInFlight(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	entered, release := make(chan struct{}), make(chan struct{})
	w.app.Engine.Crash = func(_ string, _ string, at engine.CrashPoint) bool {
		if at == engine.AfterIntent {
			close(entered)
			<-release
			return true
		}
		return false
	}
	finished := make(chan error, 1)
	go func() { _, err := w.app.Engine.Tick(w.ctx); finished <- err }()
	select {
	case <-entered:
	case err := <-finished:
		t.Fatalf("job did not reach its intent boundary: %v", err)
	}
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
			<-finished
		}
	})
	rec, archive := w.copyBackup()
	close(release)
	if err := <-finished; !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("want controlled crash, got %v", err)
	}
	if rec.ChainHead.Seq == 0 || w.dev.Calls(fortiosdouble.CallBind) != 0 {
		t.Fatal("snapshot did not verify before any device write")
	}

	// Recover from that snapshot: the job it holds stopped after recording its
	// intent. Once quarantine is acknowledged it must resume from the restored
	// journal and issue exactly one version, never a second one on later passes.
	baseOrders, baseFinalize := w.ca.Requests(pebbletest.PathNewOrder), w.ca.Requests(pebbletest.PathFinalize)
	w.restoreFrom(archive)
	snapshot, err := w.app.Engine.Jobs(w.ctx)
	backupOK(t, err)
	var snapshotJob string
	for _, j := range snapshot {
		if j.Kind == "issue" {
			snapshotJob = j.ID
		}
	}
	if snapshotJob == "" {
		t.Fatal("restored snapshot does not hold the interrupted issue job")
	}
	if n := w.versionCount(); n != 0 {
		t.Fatalf("restored snapshot already holds %d version(s)", n)
	}
	for range 2 {
		n, err := w.step()
		backupOK(t, err)
		if n != 0 {
			t.Fatalf("restore dispatched %d job(s) while quarantined", n)
		}
	}
	w.admin().must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	w.drive()
	check := func(stage string) {
		t.Helper()
		if n := w.ca.Requests(pebbletest.PathFinalize) - baseFinalize; n != 1 {
			t.Fatalf("%s: %d finalize request(s), want 1\n%s", stage, n, w.jobs())
		}
		if n := w.versionCount(); n != 1 {
			t.Fatalf("%s: %d version(s), want 1\n%s", stage, n, w.jobs())
		}
		if n := w.ca.Requests(pebbletest.PathNewOrder) - baseOrders; n != 1 {
			t.Fatalf("%s: %d new orders after restore, want 1", stage, n)
		}
		if w.dev.Calls(fortiosdouble.CallBind) != 0 {
			t.Fatalf("%s: restored paused device was bound", stage)
		}
		jobs, err := w.app.Engine.Jobs(w.ctx)
		backupOK(t, err)
		issues := slices.DeleteFunc(slices.Clone(jobs), func(j engine.Job) bool { return j.Kind != "issue" })
		if len(issues) != 1 || issues[0].ID != snapshotJob || issues[0].State != "succeeded" {
			t.Fatalf("%s: want the snapshot's issue job %s to succeed alone\n%s", stage, snapshotJob, w.jobs())
		}
	}
	check("after resume")
	for range 3 {
		_, err := w.step()
		backupOK(t, err)
	}
	w.clk.Advance(time.Hour)
	for range 3 {
		_, err := w.step()
		backupOK(t, err)
	}
	check("after further scheduler passes")
}
