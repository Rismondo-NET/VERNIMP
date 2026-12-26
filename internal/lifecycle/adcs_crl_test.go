package lifecycle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/retention"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/windowscrl"
)

type listWorld struct {
	*initFixture
	ca         *x509.Certificate
	key        *ecdsa.PrivateKey
	url        string
	body       atomic.Value
	delta      atomic.Value
	calls      atomic.Int32
	duringRead atomic.Pointer[func() error]
}

func newListWorld(t *testing.T) *listWorld {
	t.Helper()
	f := newInitFixture(t)
	f.s.Engine.Concurrency = 1
	f.s.Engine.Log = slog.New(slog.DiscardHandler)
	w := &listWorld{initFixture: f}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.calls.Add(1)
		if hook := w.duringRead.Swap(nil); hook != nil {
			if err := (*hook)(); err != nil {
				t.Errorf("while reading: %v", err)
			}
		}
		if r.URL.Path == "/changes.crl" && w.delta.Load() != nil {
			_, _ = rw.Write(w.delta.Load().([]byte))
			return
		}
		if r.URL.Path != "/list.crl" {
			t.Errorf("unapproved request %s", r.URL.Path)
			rw.WriteHeader(404)
			return
		}
		body := w.body.Load().([]byte)
		if len(body) == 0 {
			http.Redirect(rw, r, "/other", 302)
			return
		}
		_, _ = rw.Write(body)
	}))
	t.Cleanup(srv.Close)
	w.url = srv.URL + "/list.crl"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.must(err)
	w.key = key
	c := &x509.Certificate{SerialNumber: big.NewInt(500), Subject: pkix.Name{CommonName: "Example CA"}, BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, NotBefore: f.clk.Now().Add(-24 * time.Hour), NotAfter: f.clk.Now().Add(60 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	f.must(err)
	w.ca, err = x509.ParseCertificate(der)
	f.must(err)
	f.exec(`UPDATE ca_profiles SET source='adcs-agent',issuer_roots_pem=? WHERE id='ca'`, string(pki.EncodeCertificatesPEM(w.ca)))
	f.exec(`INSERT INTO adcs_profiles(ca_profile_id,host_id,ca_config,template,allowed_names,allowed_suffixes,renewal_days)
 VALUES('ca','host','ca.example.test','Example','[]','[]',1)`)
	f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
 VALUES('order_ver_new','issue','sample','certificate','cert','succeeded',0,0,0)`)
	f.exec(`INSERT INTO adcs_requests(job_id,ca_profile_id,key_secret_id,csr_der,state,deadline_ms,submitted_ms)
 VALUES('order_ver_new','ca','',X'00','issued',0,0)`)
	w.issue(false)
	devices, err := netguard.ParseAddressList([]string{"127.0.0.1"})
	f.must(err)
	f.s.Environments = authz.Environments{LabDevices: devices, LoopbackForTests: true}
	f.s.RegisterADCSListReader()
	return w
}

func (w *listWorld) issue(requested bool, extensions ...pkix.Extension) *x509.Certificate {
	w.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w.must(err)
	req := &x509.CertificateRequest{DNSNames: []string{"one.example.test"}}
	if requested {
		req.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 31}, Value: []byte{48, 0}}}
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, req, key)
	w.must(err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(171), DNSNames: req.DNSNames, NotBefore: w.clk.Now().Add(-time.Hour),
		NotAfter: w.clk.Now().Add(10 * 24 * time.Hour), CRLDistributionPoints: []string{"ldap:///CN=Example", w.url}, ExtraExtensions: extensions}
	der, err := x509.CreateCertificate(rand.Reader, leaf, w.ca, &key.PublicKey, w.key)
	w.must(err)
	parsed, err := x509.ParseCertificate(der)
	w.must(err)
	w.exec(`UPDATE versions SET leaf_pem=?,chain_pem='',serial='ab' WHERE id='ver_new'`, string(pki.EncodeCertificatesPEM(parsed)))
	w.exec(`UPDATE adcs_requests SET csr_der=?`, csr)
	return parsed
}

func (w *listWorld) publish(number int64, hold bool) {
	now := w.clk.Now()
	list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(6 * time.Hour)}
	if hold {
		list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: big.NewInt(171), RevocationTime: now.Add(-2 * time.Hour), ReasonCode: 6}}
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, w.ca, w.key)
	w.must(err)
	w.body.Store(der)
}

func (w *listWorld) view() ADCSRevocationList {
	v, err := w.as("admin", authz.Admin).ADCSRevocationList(w.t.Context(), "ca", 0)
	w.must(err)
	return v
}

func (w *listWorld) drive(calls int32) {
	w.t.Helper()
	ctx := w.t.Context()
	w.must(w.s.scheduleADCSLists(ctx))
	w.must(w.s.scheduleADCSLists(ctx))
	w.must(w.s.Engine.RunDue(ctx))
	if got := w.calls.Load(); got != calls {
		w.t.Fatalf("%d reads, want %d, status %+v", got, calls, w.view())
	}
}

func (w *listWorld) expect(state string) {
	w.t.Helper()
	reader := windowscrl.Reader{Clock: w.clk}
	v, err := reader.Revoked(w.t.Context(), w.db.SQL(), "ca", "00AB")
	w.must(err)
	if v.State != state || (state == windowscrl.Proven && !v.Held) {
		w.t.Fatalf("got %+v, want %s, view %+v", v, state, w.view())
	}
	view := w.view()
	if state == windowscrl.Unknown {
		if len(view.Certificates) != 1 || view.Certificates[0].State != windowscrl.Unknown || view.Enabled && view.UnknownSince == nil {
			w.t.Fatalf("stale certificate status %+v", view)
		}
		return
	}
	if len(view.Certificates) != 1 || view.More {
		w.t.Fatalf("missing certificate %+v", view)
	}
	cert := view.Certificates[0]
	if cert.Serial != "ab" || cert.Name == "" || cert.State != v.State || cert.Held != v.Held || cert.Since == nil || !cert.Since.Equal(*v.Since) {
		w.t.Fatalf("inconsistent evidence %+v vs %+v", cert, v)
	}
}

func TestADCSListSchedule(t *testing.T) {
	w := newListWorld(t)
	ctx := t.Context()
	admin := w.as("admin", authz.Admin)
	w.publish(4, true)
	first := w.view()
	if first.Enabled || first.Base != w.url || first.Review == "" || len(first.Unread) != 1 || first.Unread[0] != "ldap:///CN=Example" {
		t.Fatalf("review %+v", first)
	}
	w.drive(0)
	w.expect(windowscrl.Unknown)
	if err := w.as("user", authz.Viewer).SetADCSRevocationList(ctx, "ca", ADCSListChange{Enabled: true, Review: first.Review}); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("viewer: %v", err)
	}
	if err := admin.SetADCSRevocationList(ctx, "ca", ADCSListChange{Enabled: true, Review: w.url}); !errors.Is(err, ErrConflict) {
		t.Fatalf("arbitrary address: %v", err)
	}
	w.must(admin.SetADCSRevocationList(ctx, "ca", ADCSListChange{Enabled: true, Review: first.Review}))
	w.drive(1)
	w.expect(windowscrl.Proven)
	w.drive(1)
	w.clk.Advance(70 * time.Minute)
	w.body.Store([]byte{})
	w.drive(2)
	w.expect(windowscrl.Proven)
	failed := w.view()
	if failed.UnknownSince != nil || failed.FailedSince == nil || !strings.Contains(failed.Problem, "302 redirect") || failed.Number != "4" || failed.Problem == "" {
		t.Fatalf("lost failure %+v", failed)
	}
	w.clk.Advance(15 * time.Minute)
	w.publish(3, false)
	w.drive(3)
	w.expect(windowscrl.Proven)
	again := w.view()
	if again.FailedSince == nil || !again.FailedSince.Equal(*failed.FailedSince) {
		t.Fatal("failure time moved")
	}
	var count int
	w.must(w.db.SQL().QueryRowContext(ctx, `SELECT occurrences FROM alerts WHERE condition=? AND state='open'`, listUnknown).Scan(&count))
	if count != 1 {
		t.Fatalf("alert count %d", count)
	}
	w.clk.Advance(15 * time.Minute)
	w.publish(5, false)
	w.drive(4)
	w.expect(windowscrl.NotListed)
	open, err := store.HasOpenAlert(ctx, w.db.SQL(), listUnknown)
	w.must(err)
	if open {
		t.Fatal("warning still open")
	}
	w.clk.Advance(7 * time.Hour)
	w.expect(windowscrl.Unknown)
	w.must(w.s.scheduleADCSLists(ctx))
	w.must(admin.SetADCSRevocationList(ctx, "ca", ADCSListChange{Enabled: false, Review: ""}))
	w.drive(4)
	w.must(admin.SetADCSRevocationList(ctx, "ca", ADCSListChange{Enabled: true, Review: first.Review}))
	w.publish(4, true)
	w.drive(5)
	w.expect(windowscrl.Unknown)
	if w.view().Problem == "" {
		t.Fatal("lost rollback checkpoint after disable")
	}
}

func TestADCSListSourceAndNetwork(t *testing.T) {
	w := newListWorld(t)
	ctx := t.Context()
	admin := w.as("admin", authz.Admin)
	first := w.view()
	w.issue(true)
	if got := w.view(); got.Review != "" || got.Base != "" {
		t.Fatal("used a request carrying distribution points")
	}
	if err := admin.SetADCSRevocationList(ctx, "ca", ADCSListChange{Enabled: true, Review: first.Review}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale approval: %v", err)
	}
	w.issue(false)
	w.must(admin.SetADCSRevocationList(ctx, "ca", ADCSListChange{Enabled: true, Review: first.Review}))
	w.publish(2, true)
	w.s.Environments.LoopbackForTests = false
	w.drive(0)
	w.expect(windowscrl.Unknown)
	if w.view().Problem == "" {
		t.Fatal("no network refusal")
	}
	w.s.Environments.LoopbackForTests = true
	w.clk.Advance(15 * time.Minute)
	w.drive(1)
	w.expect(windowscrl.Proven)
	w.url = "http://other.example.test/other.crl"
	w.issue(false)
	w.expect(windowscrl.Proven)
	if !w.view().NeedsReview {
		t.Fatal("address change not detected")
	}
	w.clk.Advance(2 * time.Hour)
	w.drive(1)
}

func (w *listWorld) signedList(number int64, until time.Duration, ext []pkix.Extension, entries ...x509.RevocationListEntry) []byte {
	now := w.clk.Now()
	l := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now.Add(-10 * time.Minute), NextUpdate: now.Add(until), ExtraExtensions: ext, RevokedCertificateEntries: entries}
	der, err := x509.CreateRevocationList(rand.Reader, l, w.ca, w.key)
	w.must(err)
	return der
}

func (w *listWorld) change(c ADCSListChange) {
	w.t.Helper()
	w.must(w.as("admin", authz.Admin).SetADCSRevocationList(w.t.Context(), "ca", c))
}

// Use the standard certificate encoder to construct a distribution point
// for the full list's Freshest CRL extension. Leave the issued leaf alone.
func (w *listWorld) freshest(address string) pkix.Extension {
	w.t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(5), NotBefore: w.clk.Now(), NotAfter: w.clk.Now().Add(time.Hour), CRLDistributionPoints: []string{address}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, w.ca, &w.key.PublicKey, w.key)
	w.must(err)
	leaf, err := x509.ParseCertificate(der)
	w.must(err)
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 31}) {
			return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 46}, Value: ext.Value}
		}
	}
	w.t.Fatal("no distribution point")
	return pkix.Extension{}
}

func (w *listWorld) expectReadAlert(want bool) {
	w.t.Helper()
	open, err := store.HasOpenAlert(w.t.Context(), w.db.SQL(), listUnknown)
	w.must(err)
	if open != want {
		w.t.Fatalf("read alert open = %t, want %t", open, want)
	}
}

func TestADCSListLDAPOnlyDelta(t *testing.T) {
	w := newListWorld(t)
	w.change(ADCSListChange{Enabled: true, Review: w.view().Review})
	fresh := w.freshest("ldap:///CN=Example")
	w.body.Store(w.signedList(7, 8*24*time.Hour, []pkix.Extension{fresh}))
	w.drive(1)
	w.expect(windowscrl.NotListed)
	current := w.view()
	if current.Delta != "" || !current.DeltaMissing || current.NeedsReview || current.UnknownSince != nil ||
		current.FailedSince != nil || current.Problem != "" || !current.NextRead.Equal(w.clk.Now().Add(time.Hour)) {
		t.Fatal(current)
	}
	w.expectReadAlert(false)
	w.clk.Advance(15 * time.Minute)
	w.drive(1)
	w.clk.Advance(45 * time.Minute)
	w.drive(2)
	w.expectReadAlert(false)
}

func TestADCSListReviewedDelta(t *testing.T) {
	w := newListWorld(t)
	changes := strings.TrimSuffix(w.url, "list.crl") + "changes.crl"
	fresh := w.freshest(changes)
	first := w.view()
	if first.Delta != "" {
		t.Fatal(first)
	}
	w.change(ADCSListChange{Enabled: true, Review: first.Review})
	now := w.clk.Now()
	entry := x509.RevocationListEntry{SerialNumber: big.NewInt(171), RevocationTime: now.Add(-2 * time.Minute), ReasonCode: 6}
	w.body.Store(w.signedList(7, 8*24*time.Hour, []pkix.Extension{fresh}, entry))
	w.drive(1)
	w.expect(windowscrl.Proven)
	proposed := w.view()
	if proposed.Review == first.Review || !proposed.NeedsReview || proposed.Delta != changes || !proposed.DeltaMissing ||
		proposed.FailedSince != nil || proposed.Problem != "" || !proposed.NextRead.Equal(now.Add(time.Hour)) {
		t.Fatal(proposed)
	}
	w.expectReadAlert(false)
	if err := w.as("admin", authz.Admin).SetADCSRevocationList(t.Context(), "ca", ADCSListChange{Enabled: true, Review: first.Review}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	w.delta.Store([]byte("unavailable"))
	w.change(ADCSListChange{Enabled: true, Review: proposed.Review})
	w.drive(3)
	w.expect(windowscrl.Proven)
	w.expectReadAlert(true)
	if current := w.view(); current.NeedsReview || !current.DeltaMissing || current.UnknownSince != nil || current.FailedSince == nil {
		t.Fatal(current)
	}
	n, err := asn1.Marshal(6)
	w.must(err)
	indicator := []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: n}}
	entry.ReasonCode = 8
	w.delta.Store(w.signedList(7, time.Hour, indicator, entry))
	read := ADCSListChange{Enabled: true, Review: proposed.Review, ReadNow: true}
	w.change(read)
	w.drive(5)
	w.expect(windowscrl.NotListed)
	w.expectReadAlert(false)
	if current := w.view(); current.Number != "7" || current.DeltaMissing || !current.NextUpdate.Equal(now.Add(time.Hour)) {
		t.Fatal(current)
	}
	w.delta.Store([]byte("unavailable"))
	w.change(read)
	w.drive(7)
	w.expect(windowscrl.NotListed)
	w.clk.Advance(70 * time.Minute)
	w.expect(windowscrl.Proven)
	if !w.view().DeltaMissing {
		t.Fatal("no base fallback at expiry")
	}
	// While the CA copies a new pair, an old delta cannot invalidate the new base.
	entry.ReasonCode = 6
	w.body.Store(w.signedList(8, 8*24*time.Hour, []pkix.Extension{fresh}, entry))
	w.delta.Store(w.signedList(7, time.Hour, indicator))
	w.drive(9)
	w.expect(windowscrl.Proven)
	if current := w.view(); current.Number != "8" || !current.DeltaMissing || current.Lower != nil {
		t.Fatal(current)
	}
}

func TestADCSListDuplicateSerialAcrossPages(t *testing.T) {
	w := newListWorld(t)
	ctx := t.Context()
	admin := w.as("admin", authz.Admin)
	w.must(admin.SetADCSRevocationList(ctx, "ca", ADCSListChange{Enabled: true, Review: w.view().Review}))
	w.publish(9, true)
	w.drive(1)
	w.expect(windowscrl.Proven)
	// Issuers may reuse serial numbers after a rollover. Never let a page
	// boundary or the spelling of a serial hide the ambiguity.
	for i := 1; i <= 20; i++ {
		w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
 VALUES('old_'||?,'issue','old_'||?,'certificate','cert','succeeded',0,0,0)`, i, i)
		w.exec(`INSERT INTO adcs_requests(job_id,ca_profile_id,key_secret_id,csr_der,state,deadline_ms,submitted_ms)
 SELECT 'old_'||?,'ca','',csr_der,'issued',0,0 FROM adcs_requests WHERE job_id='order_ver_new'`, i)
		w.exec(`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
 SELECT 'old_'||?,certificate_id,'old_'||?,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,
 CASE WHEN ?=20 THEN serial ELSE printf('%x',?) END,created_ms-? FROM versions WHERE id='ver_new'`, i, i, i, i, i)
	}
	first := w.view()
	next, err := admin.ADCSRevocationList(ctx, "ca", 20)
	w.must(err)
	if len(first.Certificates) != 20 || !first.More || len(next.Certificates) != 1 || next.More {
		t.Fatal("wrong page size or next page flag")
	}
	if first.Total != 21 || first.Listed != 1 || first.Unknown != 20 || first.Certificates[0].State != windowscrl.Proven || next.Certificates[0].State != windowscrl.Unknown {
		t.Fatal("expected proof on the matched version only")
	}
	lookup, err := (windowscrl.Reader{Clock: w.clk}).Revoked(ctx, w.db.SQL(), "ca", "00AB")
	w.must(err)
	if lookup.State != windowscrl.Unknown {
		t.Fatal("ambiguous lookup", lookup)
	}
}

func TestADCSListIgnoresReadAcrossDisable(t *testing.T) {
	w := newListWorld(t)
	ctx := t.Context()
	admin := w.as("admin", authz.Admin)
	review := w.view().Review
	w.must(admin.SetADCSRevocationList(ctx, "ca", ADCSListChange{Enabled: true, Review: review}))
	w.publish(9, true)
	replace := func() error {
		if err := admin.SetADCSRevocationList(ctx, "ca", ADCSListChange{Enabled: false, Review: ""}); err != nil {
			return err
		}
		return admin.SetADCSRevocationList(ctx, "ca", ADCSListChange{Enabled: true, Review: review})
	}
	w.duringRead.Store(&replace)
	w.drive(1)
	w.expect(windowscrl.Unknown)
	if w.view().Read != nil {
		t.Fatal("late response survived reconfiguration")
	}
	w.drive(2)
	w.expect(windowscrl.Proven)
}

func TestADCSListPermanentProofAndHistory(t *testing.T) {
	w := newListWorld(t)
	ctx := t.Context()
	review := w.view().Review
	w.change(ADCSListChange{Enabled: true, Review: review})
	at := w.clk.Now().Add(-time.Minute)
	w.body.Store(w.signedList(5, 8*24*time.Hour, nil,
		x509.RevocationListEntry{SerialNumber: big.NewInt(171), ReasonCode: 1, RevocationTime: at},
		x509.RevocationListEntry{SerialNumber: big.NewInt(177), ReasonCode: 1, RevocationTime: at}))
	w.drive(1)
	check := func(db *store.DB) {
		t.Helper()
		e, err := (windowscrl.Reader{Clock: w.clk}).Revoked(ctx, db.SQL(), "ca", "ab")
		w.must(err)
		if e.State != windowscrl.Proven || e.Held || e.Reason != 1 || e.Number != "5" || !e.Since.Equal(at) {
			t.Fatalf("lost first signed proof %+v", e)
		}
		var count int
		w.must(db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM adcs_revocation_evidence`).Scan(&count))
		if count != 1 {
			t.Fatal("unrelated serial stored", count)
		}
	}
	check(w.db)
	w.clk.Advance(70 * time.Minute)
	w.body.Store([]byte{})
	w.drive(2)
	check(w.db)
	// AD CS drops expired entries. Even a fresh full list cannot undo proof.
	w.clk.Advance(11 * 24 * time.Hour)
	w.publish(6, false)
	w.drive(3)
	if w.view().Number != "6" {
		t.Fatal(w.view())
	}
	check(w.db)
	w.change(ADCSListChange{})
	check(w.db)
	w.change(ADCSListChange{Enabled: true, Review: review})
	w.url += ".new"
	w.issue(false)
	if !w.view().NeedsReview {
		t.Fatal("address change not visible")
	}
	check(w.db)
	w.issue(true)
	check(w.db)
	w.clk.Advance(2 * 24 * time.Hour)
	w.must(w.db.Tx(ctx, func(tx *sql.Tx) error {
		n, _, err := retention.DeleteHistory(ctx, tx, w.clk.Now(), 1, 100)
		if n != 2 {
			t.Errorf("deleted %d jobs, want two older reads", n)
		}
		return err
	}))
	check(w.db)
	// Exercise the real authenticated archive and restore with a generated
	// test-only encryption key. The proof must be readable during quarantine.
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	raw := make([]byte, vault.KeySize)
	_, err := rand.Read(raw)
	w.must(err)
	w.must(os.WriteFile(key, raw, 0o600))
	v, err := vault.Load(key, 1)
	w.must(err)
	defer v.Zero()
	w.must((&keystore.Keystore{Vault: v, Clock: w.clk}).CheckKEK(ctx, w.db))
	w.must(store.CreateInstance(ctx, w.db.SQL(), store.NewID("inst"), w.clk.Now()))
	head, err := w.s.Audit.Head(ctx)
	w.must(err)
	w.must(os.WriteFile(w.db.Path()+".audit-anchor", fmt.Appendf(nil, "%d %s %d\n", head.Seq, head.Hash, w.clk.Now().Unix()), 0o600))
	out := filepath.Join(dir, "backups")
	rec, err := backup.Create(ctx, backup.CreateOptions{Database: w.db.Path(), Out: out, KEKFile: key, Clock: w.clk, ServerVersion: "test"})
	w.must(err)
	snapshot := filepath.Join(t.TempDir(), "restored.db")
	_, err = backup.Restore(ctx, backup.RestoreOptions{Database: snapshot, From: filepath.Join(out, rec.Name), KEKFile: key, Clock: w.clk})
	w.must(err)
	restored, err := store.OpenUpgrading(ctx, snapshot)
	w.must(err)
	defer restored.Close()
	check(restored)
}

func TestADCSListAcceptLower(t *testing.T) {
	w := newListWorld(t)
	ctx := t.Context()
	start := ADCSListChange{Enabled: true, Review: w.view().Review}
	w.change(start)
	w.publish(15, true)
	w.drive(1)
	w.publish(5, false)
	start.ReadNow = true
	w.change(start)
	w.drive(2)
	w.expect(windowscrl.Proven)
	lower := w.view().Lower
	if !strings.HasPrefix(w.view().Problem, "The full list number went backwards.") {
		t.Fatal(w.view().Problem)
	}
	if lower == nil || lower.Kind != "base" || lower.Previous != "15" || lower.Number != "5" || lower.Digest == "" {
		t.Fatal(lower)
	}
	accept := ADCSListChange{Enabled: true, Review: start.Review, AcceptLower: lower.Review}
	if err := w.as("user", authz.Operator).SetADCSRevocationList(ctx, "ca", accept); !errors.Is(err, authz.ErrRole) {
		t.Fatal(err)
	}
	w.change(accept)
	// Even after approval a different publication at the same lower number must be reviewed again.
	w.publish(5, true)
	w.drive(3)
	if w.view().Number != "15" || w.view().Lower == nil {
		t.Fatal("substituted publication accepted")
	}
	if err := w.admin().SetADCSRevocationList(ctx, "ca", accept); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	accept.AcceptLower = w.view().Lower.Review
	w.change(accept)
	w.drive(4)
	if v := w.view(); v.Lower != nil || v.Number != "5" || v.Problem != "" {
		t.Fatal(v)
	}
	var count int
	w.must(w.db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='ca_profile.revocation_list.accept_lower'`).Scan(&count))
	if count != 2 {
		t.Fatal("missing acceptance audit", count)
	}
	w.publish(5, false)
	w.change(start)
	w.drive(5)
	if v := w.view(); v.Lower != nil || v.Problem == "" {
		t.Fatal("reused number must not be overridable", v)
	}
}

func TestADCSListInUse(t *testing.T) {
	w := newListWorld(t)
	w.exec(`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,state,created_ms,updated_ms) VALUES('dep','ver_new','cons','cert','succeeded',0,0)`)
	w.exec(`INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,state) VALUES('dep','k','bind','ldaps','verified')`)
	w.change(ADCSListChange{Enabled: true, Review: w.view().Review})
	w.publish(5, true)
	w.drive(1)
	w.drive(1)
	var n int
	w.must(w.db.SQL().QueryRowContext(t.Context(), `SELECT occurrences FROM alerts WHERE object_type='ca_profile' AND object_id='ca' AND condition=? AND state='open'`, cause.ADCSListInUse).Scan(&n))
	if n != 1 {
		t.Fatal("duplicate episodes", n)
	}
	w.exec(`UPDATE deployment_bindings SET configured_fp=? WHERE deployment_id='dep'`, initServed)
	w.drive(1)
	open, err := store.HasOpenAlert(t.Context(), w.db.SQL(), cause.ADCSListInUse)
	w.must(err)
	if open {
		t.Fatal("alert did not close on replacement")
	}
}

func TestADCSListRenewalKeepsCurrentPublication(t *testing.T) {
	w := newListWorld(t)
	w.change(ADCSListChange{Enabled: true, Review: w.view().Review})
	w.body.Store(w.signedList(5, 6*24*time.Hour, nil))
	w.drive(1)
	w.clk.Advance(24 * time.Hour)
	tmpl := *w.ca
	tmpl.SerialNumber = big.NewInt(501)
	tmpl.NotBefore = w.clk.Now().Add(-10 * time.Minute)
	tmpl.NotAfter = tmpl.NotAfter.Add(24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &w.key.PublicKey, w.key)
	w.must(err)
	renewed, err := x509.ParseCertificate(der)
	w.must(err)
	w.exec(`UPDATE ca_profiles SET issuer_roots_pem=? WHERE id='ca'`, string(pki.EncodeCertificatesPEM(w.ca, renewed)))
	w.change(ADCSListChange{Enabled: true, Review: w.view().Review})
	w.drive(2)
	if v := w.view(); v.Signer != pki.Fingerprint(renewed) || v.Number != "5" || v.FailedSince != nil || v.Read == nil || !v.Read.Equal(w.clk.Now()) {
		t.Fatal(v)
	}
	w.expect(windowscrl.NotListed)
}

func TestADCSListIssuerKeys(t *testing.T) {
	w := newListWorld(t)
	first := w.ca
	tmpl := *w.ca
	tmpl.SerialNumber = big.NewInt(501)
	tmpl.NotAfter = tmpl.NotAfter.Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &w.key.PublicKey, w.key)
	w.must(err)
	renewed, err := x509.ParseCertificate(der)
	w.must(err)
	roots := string(pki.EncodeCertificatesPEM(first, renewed))
	w.exec(`UPDATE ca_profiles SET issuer_roots_pem=? WHERE id='ca'`, roots)
	v := w.view()
	if v.Review == "" || v.Key != windowscrl.KeyID(first) || len(v.OtherSources) != 0 {
		t.Fatal("same key renewal", v)
	}
	// Save another issued version under a separate key with the same subject.
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
 VALUES('old','issue','old','certificate','cert','succeeded',0,0,0)`)
	w.exec(`INSERT INTO adcs_requests(job_id,ca_profile_id,key_secret_id,csr_der,state,deadline_ms,submitted_ms)
 SELECT 'old','ca','',csr_der,'issued',0,0 FROM adcs_requests WHERE job_id='order_ver_new'`)
	w.exec(`UPDATE versions SET leaf_pem=(SELECT leaf_pem FROM versions WHERE id='ver_new'),chain_pem='',serial='ab',order_id='old' WHERE id='ver_served'`)
	oldKey := w.key
	w.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w.must(err)
	tmpl.SubjectKeyId = nil
	tmpl.PublicKey = &w.key.PublicKey
	tmpl.SerialNumber = big.NewInt(502)
	der, err = x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &w.key.PublicKey, w.key)
	w.must(err)
	w.ca, err = x509.ParseCertificate(der)
	w.must(err)
	w.exec(`UPDATE ca_profiles SET issuer_roots_pem=? WHERE id='ca'`, roots+string(pki.EncodeCertificatesPEM(w.ca)))
	w.issue(false)
	two := w.view()
	if len(two.OtherSources) != 1 || two.OtherSources[0].Key != v.Key || two.Key == v.Key {
		t.Fatal(two)
	}
	w.change(ADCSListChange{Enabled: true, Review: two.Review})
	w.publish(5, false)
	w.drive(1)
	w.change(ADCSListChange{Enabled: true, Review: two.OtherSources[0].Review})
	w.ca, w.key = first, oldKey
	w.publish(9, true)
	w.drive(2)
	got := w.view()
	if !got.Enabled || !got.OtherSources[0].Enabled || got.Total != 2 || got.Listed != 1 || got.Certificates[0].Key != v.Key || !got.Certificates[0].Held || got.Certificates[1].State != windowscrl.NotListed {
		t.Fatal(got)
	}
	w.change(ADCSListChange{Key: v.Key})
	if next := w.view(); !next.Enabled || next.OtherSources[0].Enabled || next.Listed != 0 {
		t.Fatal(next)
	}
}

func TestADCSListClockHint(t *testing.T) {
	w := newListWorld(t)
	w.change(ADCSListChange{Enabled: true, Review: w.view().Review})
	w.body.Store(w.signedList(5, 8*24*time.Hour, nil, x509.RevocationListEntry{SerialNumber: big.NewInt(171), ReasonCode: 6, RevocationTime: w.clk.Now().Add(20 * time.Minute)}))
	w.drive(1)
	w.expect(windowscrl.Proven)
	if !w.view().Certificates[0].Future {
		t.Fatal("missing clock hint")
	}
	w.clk.Advance(15 * time.Minute)
	w.expect(windowscrl.Proven)
	if w.view().Certificates[0].Future {
		t.Fatal("date is now within the tolerance")
	}
}
