package e2e_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/challtestsrv"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// rehearsalDigest is the SHA-256 of a file, to prove a refusal left it alone.
func rehearsalDigest(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	backupOK(t, err)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// rehearsalCopy copies one file into a directory that did not hold it.
func rehearsalCopy(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	backupOK(t, err)
	backupOK(t, os.MkdirAll(filepath.Dir(to), 0o700))
	f, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	backupOK(t, err)
	_, err = f.Write(b)
	backupOK(t, errors.Join(err, f.Close()))
}

// rehearsalRestore runs the operator's offline restore and returns its progress.
func rehearsalRestore(w *world, db, kek, archive string) ([]string, error) {
	var progress []string
	_, err := (&lifecycle.Service{}).As(lifecycle.Actor{ID: "cli", Role: authz.Admin}).Restore(w.ctx, backup.RestoreOptions{
		Database: db, KEKFile: kek, From: archive, Clock: w.clk,
		Progress: func(m string) { progress = append(progress, m) },
	})
	return progress, err
}

// Check the servers before configuration and the stored destinations before
// either scheduler runs. Lab labels alone cannot attest to isolation.
func requireRehearsalLoopback(w *world) {
	t := w.t
	t.Helper()
	if w.wired.loopback || !slices.Equal(w.cfg.LabNetworks, []string{"127.0.0.1/32"}) ||
		len(w.cfg.DeviceAllowCIDRs)+len(w.cfg.StagingDeviceNetworks)+len(w.cfg.ScanAllowCIDRs) != 0 ||
		len(w.wired.hostResolvers)+len(w.cfg.DNSResolvers)+len(w.cfg.DNSZoneServers) != 0 || w.cfg.WorkerListen != "" {
		t.Fatal("unexpected network access in the lab configuration")
	}
	for _, raw := range []string{w.srv.URL, w.ca.DirectoryURL, w.ca.ManagementURL} {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil {
			t.Fatal("expected an in-process lab listener")
		}
	}
	host, _, err := net.SplitHostPort(w.ca.DNSAddress)
	if err != nil || host != "127.0.0.1" || w.dev.Host != "127.0.0.1" {
		t.Fatal("DNS or device outside the lab")
	}
}

func requireRehearsalInventory(w *world) {
	t := w.t
	t.Helper()
	requireRehearsalLoopback(w)
	q := w.app.DB.SQL()
	var exact bool
	backupOK(t, q.QueryRowContext(w.ctx, `SELECT
		(SELECT count(*) FROM ca_profiles)=1 AND (SELECT count(*) FROM dns_profiles)=1 AND
		(SELECT count(*) FROM certificates)=1 AND (SELECT count(*) FROM connection_profiles)=1 AND
		(SELECT count(*) FROM consumers)=1 AND (SELECT count(*) FROM bindings)=1 AND
		NOT EXISTS (SELECT 1 FROM worker_hosts)`).Scan(&exact))
	if !exact {
		t.Fatal("unexpected lab inventory")
	}
	ca, err := store.GetCAProfile(w.ctx, q, w.caID)
	backupOK(t, err)
	if ca.Environment != "lab" || !ca.AllowLoopback || ca.DirectoryURL != w.ca.DirectoryURL ||
		ca.TLSRootsPEM != w.ca.TLSRootsPEM || ca.IssuerRootsPEM != w.ca.IssuerRootPEM {
		t.Fatal("unexpected issuer or trust roots")
	}
	dns, err := store.GetDNSProfile(w.ctx, q, w.dnsID)
	backupOK(t, err)
	if dns.Environment != "lab" || !dns.AllowLoopback || dns.Provider != challtestsrv.ID ||
		!slices.Equal(dns.Zones, []string{"example.test"}) {
		t.Fatal("unexpected DNS profile")
	}
	secret, err := w.app.Keys.Get(w.ctx, q, dns.CredentialSecretID, dns.ID, keystore.PurposeDNSCredential)
	backupOK(t, err)
	defer secret.Zero()
	var cred challtestsrv.Credential
	if json.Unmarshal(secret.Reveal(), &cred) != nil || cred.ManagementURL != w.ca.ManagementURL || cred.DNSAddress != w.ca.DNSAddress {
		t.Fatal("DNS profile does not refer to this run's lab server")
	}
	cert, err := store.GetCertificate(w.ctx, q, w.certID)
	backupOK(t, err)
	slices.Sort(cert.Names)
	if cert.Environment != "lab" || cert.CAProfileID != ca.ID || !slices.Equal(cert.DNSProfileIDs, []string{dns.ID}) ||
		!slices.Equal(cert.Names, []string{"*.lab.example.test", "lab.example.test"}) {
		t.Fatal("unexpected lab certificate or profile selection")
	}
	conn, err := store.GetConnectionProfile(w.ctx, q, w.connID)
	backupOK(t, err)
	consumer, err := store.GetConsumer(w.ctx, q, w.consumerID)
	backupOK(t, err)
	if conn.Environment != "lab" || !conn.AllowLoopback || conn.Host != w.dev.Host || conn.Port != w.dev.Port ||
		consumer.Environment != "lab" || consumer.ConnectionProfileID != conn.ID {
		t.Fatal("unexpected lab device")
	}
	binding, err := store.GetBinding(w.ctx, q, w.bindingID)
	backupOK(t, err)
	want := []store.Endpoint{
		{Host: w.dev.Host, Port: w.dev.Port, SNI: "fw.lab.example.test"},
		{Host: w.dev.Host, Port: w.dev.ServicePort, SNI: "vpn.lab.example.test"},
	}
	if binding.ConsumerID != consumer.ID || binding.CertificateID != cert.ID || binding.ConnectionProfileID != conn.ID ||
		len(binding.Endpoints) != 2 || !slices.Contains(binding.Endpoints, want[0]) || !slices.Contains(binding.Endpoints, want[1]) {
		t.Fatal("unexpected lab binding or probe destinations")
	}
}

func requireRehearsalDelivery(w *world, dnsStart int) {
	w.t.Helper()
	const challenge = "_acme-challenge.lab.example.test."
	log := w.ca.TXTLog()
	if len(log) <= dnsStart || !slices.Contains(log[dnsStart:], "set "+challenge) ||
		log[len(log)-1] != "clear "+challenge || len(w.ca.TXT(challenge)) != 0 {
		w.t.Fatal("missing DNS-01 publication or cleanup")
	}
	fp := w.fingerprint()
	dep := w.deployment()
	w.expect(dep, "state", "succeeded")
	w.expect(dep, "stage", "verified")
	w.expect(dep, "versionFingerprint", fp)
	for _, port := range []int{w.dev.Port, w.dev.ServicePort} {
		endpoint := w.endpointOn(dep, port)
		w.expect(endpoint, "servedFingerprint", fp)
		w.expect(endpoint, "fingerprintMatch", true)
		w.expect(endpoint, "chainResult", "trusted")
		w.expect(endpoint, "nameMatch", true)
	}
}

// TestRestoreRehearsalInIsolatedDestination rehearses a full disaster recovery:
// the backup and a separately kept key-encryption key are copied into a clean
// destination, the original installation is gone, a missing or wrong key is
// refused without leaving anything behind, and the correct key yields an
// installation that reads its sealed records, stays in quarantine across a
// restart, resumes only after an explicit acknowledgement and never issues
// the same work twice.
func TestRestoreRehearsalInIsolatedDestination(t *testing.T) {
	w := newWorldWith(t, worldOptions{labNetworks: []string{"127.0.0.1/32"}})
	requireRehearsalLoopback(w)
	// Even the negative control stays on loopback. A lab label and explicit
	// loopback permission must not admit a second address outside the /32.
	refusal := w.admin().must(403, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "outside lab", "adapter": fortios.Type, "environment": "lab",
		"host": "127.0.0.2", "port": w.dev.Port, "allowLoopback": true,
		"pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token,
	})
	w.expectCause(refusal["cause"], cause.DeviceAddressOutsideEnvironment, "warning")
	w.configure(options{})
	requireRehearsalInventory(w)
	w.issue()
	w.drive()
	if w.versionCount() != 1 || len(w.dev.Writes()) == 0 {
		t.Fatalf("source did not issue and deliver one version\n%s", w.jobs())
	}
	requireRehearsalDelivery(w, 0)
	baseOrders, baseFinalize := w.ca.Requests(pebbletest.PathNewOrder), w.ca.Requests(pebbletest.PathFinalize)
	if baseOrders != 1 || baseFinalize != 1 {
		t.Fatal("expected exactly one initial order and finalization")
	}
	baseDNS, baseCA := len(w.ca.TXTLog()), w.ca.Requests("")
	baseWrites := len(w.dev.Writes())
	t.Log("lab boundary checked, first DNS-01 order verified on both listeners")

	// Runnable issuance work is in the snapshot: resuming it is the only
	// issuance the restored installation may perform.
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)

	versions, err := store.ListVersions(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	conn, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), w.connID)
	backupOK(t, err)
	sourceJobs, err := w.app.Engine.Jobs(w.ctx)
	backupOK(t, err)
	sourceJobIDs := map[string]bool{}
	for _, j := range sourceJobs {
		sourceJobIDs[j.ID] = true
	}
	caFingerprint, instance := w.app.CA.Fingerprint(), w.app.InstanceID(w.ctx)
	kek, err := os.ReadFile(w.cfg.KEKFile)
	backupOK(t, err)

	rec, archive := w.copyBackup()
	if !rec.Authenticated || rec.SizeBytes <= 0 {
		t.Fatal("missing authenticated backup")
	}
	before, err := w.app.Audit.Rows(w.ctx, 0, int(rec.ChainHead.Seq))
	backupOK(t, err)

	// The key-encryption key is kept apart from the backups. The archive is
	// sealed with it but never contains it.
	escrow := filepath.Join(t.TempDir(), "escrow", "kek")
	rehearsalCopy(t, w.cfg.KEKFile, escrow)
	blob, err := os.ReadFile(archive)
	backupOK(t, err)
	if bytes.Contains(blob, kek) || bytes.Contains(blob, []byte(hex.EncodeToString(kek))) {
		t.Fatal("the archive carries the key-encryption key")
	}

	// Transport the archive to a clean destination, then lose the original
	// installation entirely: database, key, bootstrap token and backup folder.
	root := t.TempDir()
	incoming := filepath.Join(root, "incoming", rec.Name)
	rehearsalCopy(t, archive, incoming)
	if rehearsalDigest(t, incoming) != rehearsalDigest(t, archive) {
		t.Fatal("transport changed the verified archive")
	}
	w.close()
	backupOK(t, os.RemoveAll(w.dir))
	if _, err := os.Stat(w.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("original installation state is still present")
	}
	archiveDigest := rehearsalDigest(t, incoming)
	destDir := filepath.Join(root, "data")
	dest := filepath.Join(destDir, "vernimp.db")
	keyPath := filepath.Join(root, "secrets", "kek")

	refused := func(stage, keyFile, code string) {
		t.Helper()
		progress, err := rehearsalRestore(w, dest, keyFile, incoming)
		if got := cause.Of(err).Code; got != code {
			t.Fatalf("%s: want %s, got %s (%v)", stage, code, got, err)
		}
		if _, err := os.Stat(destDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: refused restore created the destination", stage)
		}
		if rehearsalDigest(t, incoming) != archiveDigest {
			t.Fatalf("%s: refused restore changed the archive", stage)
		}
		text := err.Error() + strings.Join(progress, "\n")
		for _, leak := range []string{root, keyFile, incoming, hex.EncodeToString(kek)} {
			if strings.Contains(text, leak) {
				t.Fatalf("%s: refusal exposed a path or the key", stage)
			}
		}
		if slices.ContainsFunc(progress, func(m string) bool { return strings.Contains(m, "quarantine") }) {
			t.Fatalf("%s: refusal reported progress past key verification: %v", stage, progress)
		}
	}
	// The key has not been retrieved yet.
	refused("missing key", keyPath, "restore_key_unavailable")
	// A key file that is not a key at all.
	malformed := filepath.Join(root, "wrong", "short")
	backupOK(t, os.MkdirAll(filepath.Dir(malformed), 0o700))
	backupOK(t, os.WriteFile(malformed, []byte("not a key"), 0o600))
	refused("malformed key", malformed, "restore_key_unavailable")
	// A well-formed key that is not the one the archive was sealed with.
	wrong := filepath.Join(root, "wrong", "kek")
	other := make([]byte, 32)
	_, err = rand.Read(other)
	backupOK(t, err)
	backupOK(t, os.WriteFile(wrong, other, 0o600))
	refused("wrong key", wrong, "backup_archive_authentication_failed")

	// Retrieve the separate key and restore with it.
	rehearsalCopy(t, escrow, keyPath)
	progress, err := rehearsalRestore(w, dest, keyPath, incoming)
	backupOK(t, err)
	if !slices.ContainsFunc(progress, func(m string) bool { return strings.Contains(m, "Restore quarantine is active") }) {
		t.Fatalf("restore did not report quarantine: %v", progress)
	}
	if rehearsalDigest(t, incoming) != archiveDigest {
		t.Fatal("restore changed the archive")
	}

	// The restored database refuses to open without the right key, and the
	// refusal changes neither the database nor its audit anchor.
	dbDigest, anchorDigest := rehearsalDigest(t, dest), rehearsalDigest(t, dest+".audit-anchor")
	openWith := func(keyFile string) error {
		a, err := app.New(w.ctx, app.Config{Database: dest, KEKFile: keyFile, AllowedHosts: []string{"127.0.0.1"}},
			app.Options{Clock: w.clk, Log: logging.New(io.Discard, slog.LevelDebug), Version: "test"})
		if err == nil {
			_ = a.Close()
			return errors.New("opened")
		}
		return err
	}
	if err := openWith(wrong); !errors.Is(err, keystore.ErrWrongKEK) {
		t.Fatalf("restored database opened with a wrong key: %v", err)
	}
	if err := openWith(filepath.Join(root, "secrets", "absent")); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restored database opened without its key file: %v", err)
	}
	if rehearsalDigest(t, dest) != dbDigest || rehearsalDigest(t, dest+".audit-anchor") != anchorDigest {
		t.Fatal("a refused open changed the restored database or anchor")
	}

	// Open the restored installation with only destination state.
	w.cfg.Database, w.cfg.KEKFile, w.cfg.BootstrapTokenFile = dest, keyPath, ""
	w.open()
	requireRehearsalInventory(w)
	if w.app.InstanceID(w.ctx) != instance || w.app.CA.Fingerprint() != caFingerprint {
		t.Fatal("restore changed the instance identity or internal CA")
	}
	gotAudit, err := w.app.Audit.Rows(w.ctx, 0, len(before)+10)
	backupOK(t, err)
	if len(gotAudit) <= len(before) || !reflect.DeepEqual(gotAudit[:len(before)], before) || gotAudit[len(before)].Action != "backup.restored" {
		t.Fatal("restore did not keep the audit prefix and append a fork marker")
	}
	backupOK(t, w.app.Audit.CheckAnchor(w.ctx, rec.ChainHead.Seq, rec.ChainHead.Hash))

	// Protected records are readable, not merely present.
	gotVersions, err := store.ListVersions(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	if !reflect.DeepEqual(gotVersions, versions) {
		t.Fatal("restore changed issued versions")
	}
	checkLogs := func(value []byte) {
		t.Helper()
		if bytes.Contains([]byte(w.logs.String()), value) || strings.Contains(w.logs.String(), hex.EncodeToString(value)) ||
			strings.Contains(w.logs.String(), base64.StdEncoding.EncodeToString(value)) || strings.Contains(w.logs.String(), "PRIVATE KEY") {
			t.Fatal("protected restore material reached the application log")
		}
	}
	defer checkLogs(kek)
	for _, v := range gotVersions {
		sec, err := w.app.Keys.Get(w.ctx, w.app.DB.SQL(), v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
		backupOK(t, err)
		defer sec.Zero()
		defer checkLogs(sec.Reveal())
		signer, err := pki.ParsePKCS8(sec)
		backupOK(t, err)
		leaf, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
		backupOK(t, err)
		pub, err := x509.MarshalPKIXPublicKey(signer.Public())
		backupOK(t, err)
		if len(leaf) != 1 || !bytes.Equal(pub, leaf[0].RawSubjectPublicKeyInfo) {
			t.Fatal("restored private key does not match its certificate")
		}
	}
	gotConn, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), w.connID)
	backupOK(t, err)
	token, err := w.app.Keys.Get(w.ctx, w.app.DB.SQL(), gotConn.AuthSecretID, gotConn.ID, keystore.PurposeDeviceToken)
	backupOK(t, err)
	defer token.Zero()
	defer checkLogs(token.Reveal())
	if string(token.Reveal()) != w.dev.Token || gotConn.DeviceIdentity != conn.DeviceIdentity {
		t.Fatal("restored device credential or identity differs from the source")
	}
	if strings.Contains(w.logs.String(), w.dev.Token) {
		t.Fatal("device credential reached the log")
	}

	// Quarantine holds across passes, time and a restart.
	quarantined := func(stage string) {
		t.Helper()
		if on, err := backup.Quarantined(w.ctx, w.app.DB.SQL()); err != nil || !on {
			t.Fatalf("%s: quarantine is not active: %v", stage, err)
		}
		for range 3 {
			n, err := w.step()
			backupOK(t, err)
			if n != 0 {
				t.Fatalf("%s: %d job(s) dispatched in quarantine", stage, n)
			}
		}
		if w.ca.Requests("") != baseCA || len(w.ca.TXTLog()) != baseDNS || len(w.dev.Writes()) != baseWrites {
			t.Fatalf("%s: CA request, TXT change or device write in quarantine", stage)
		}
	}
	quarantined("after open")
	w.clk.Advance(time.Hour)
	quarantined("after an hour")
	w.restart()
	quarantined("after restart")
	c := w.admin()
	c.must(409, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	c.must(409, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": false})

	// A read-only identity check with the restored credential is allowed and
	// writes nothing.
	c.must(200, "POST", "/api/v1/consumers/"+w.consumerID+"/preview", map[string]any{"bindingId": w.bindingID})
	quarantined("after preview")

	// Acknowledgement is explicit and administrator-only.
	c.must(201, "POST", "/api/v1/users", confirmed(map[string]any{"username": "rehearsal-viewer", "password": userPassword, "role": "viewer"}))
	viewer := w.newClient()
	viewer.signIn("rehearsal-viewer", userPassword)
	viewer.must(403, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	c.must(400, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": false})
	quarantined("after refused acknowledgements")
	requireRehearsalInventory(w)
	t.Log("wrong key refused, authenticated restore and quarantine verified across restart")
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	if on, err := backup.Quarantined(w.ctx, w.app.DB.SQL()); err != nil || on {
		t.Fatalf("quarantine did not close: %v", err)
	}
	consumer, err := store.GetConsumer(w.ctx, w.app.DB.SQL(), w.consumerID)
	backupOK(t, err)
	if !consumer.Paused {
		t.Fatal("acknowledgement resumed a restored device without its own decision")
	}

	// The snapshot's issuance resumes exactly once; the device stays untouched.
	backupOK(t, w.driveUntil(func() bool { return w.versionCount() > len(versions) }))
	once := func(stage string) {
		t.Helper()
		if n := w.ca.Requests(pebbletest.PathNewOrder) - baseOrders; n != 1 {
			t.Fatalf("%s: %d new order(s), want 1\n%s", stage, n, w.jobs())
		}
		if n := w.ca.Requests(pebbletest.PathFinalize) - baseFinalize; n != 1 {
			t.Fatalf("%s: %d finalize request(s), want 1\n%s", stage, n, w.jobs())
		}
		if n := w.versionCount(); n != len(versions)+1 {
			t.Fatalf("%s: %d version(s), want %d", stage, n, len(versions)+1)
		}
		jobs, err := w.app.Engine.Jobs(w.ctx)
		backupOK(t, err)
		for _, j := range jobs {
			if j.Kind == "issue" && !sourceJobIDs[j.ID] {
				t.Fatalf("%s: a new issue job %s was created\n%s", stage, j.ID, w.jobs())
			}
		}
	}
	once("after resumed issuance")
	if len(w.dev.Writes()) != baseWrites {
		t.Fatal("the paused device was written before it was resumed")
	}

	// Resuming the device is its own explicit step; it delivers the version
	// the resumed job issued, observed on the wire, without issuing again.
	c = w.admin()
	c.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": false})
	w.drive()
	if len(w.dev.Writes()) == baseWrites {
		t.Fatalf("resumed device received nothing\n%s", w.jobs())
	}
	newest := w.fingerprint()
	if slices.ContainsFunc(versions, func(v store.Version) bool { return v.Fingerprint == newest }) {
		t.Fatal("the newest version is one the snapshot already held")
	}
	if got := w.probe(w.dev.Port); got.ServedLeafFingerprint != newest {
		t.Fatalf("device does not serve the resumed version: %q", got.Error)
	}
	once("after device resume")
	requireRehearsalDelivery(w, baseDNS)
	for range 3 {
		_, err := w.step()
		backupOK(t, err)
	}
	w.clk.Advance(time.Hour)
	for range 3 {
		_, err := w.step()
		backupOK(t, err)
	}
	once("after further scheduler passes")
	t.Log("queued renewal ran once, both listeners verified after explicit device resume")
}
