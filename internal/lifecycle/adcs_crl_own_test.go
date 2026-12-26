package lifecycle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/windowscrl"
)

func (w *listWorld) upload(in ADCSListUpload) (ADCSListUploaded, error) {
	return w.admin().UploadADCSRevocationList(w.t.Context(), "ca", in)
}

func (w *listWorld) refused(delta bool, want string, in ADCSListUpload) {
	w.t.Helper()
	before := w.rows()
	_, err := w.upload(in)
	var file *windowscrl.FileError
	if !errors.As(err, &file) || file.Delta != delta || !strings.Contains(err.Error(), want) {
		w.t.Fatalf("got %v, want delta=%t %q", err, delta, want)
	}
	if after := w.rows(); after != before {
		w.t.Fatalf("a refused file changed something\n%s\n%s", before, after)
	}
}

// rows is all that an upload can change.
func (w *listWorld) rows() string {
	w.t.Helper()
	var out string
	w.must(w.db.SQL().QueryRowContext(w.t.Context(), `SELECT (SELECT json_group_array(json_array(signer,ticket,due_ms,read_ms,checkpoint,uploaded,problem)) FROM adcs_revocation_lists)||
 (SELECT json_group_array(json_array(version_id,reason,base_hold_ms,delta_hold_ms)) FROM adcs_revocation_evidence)||(SELECT count(*) FROM audit_log)`).Scan(&out))
	return out
}

func deltaOf(full int) pkix.Extension {
	n, _ := asn1.Marshal(full)
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: n}
}

func held() x509.RevocationListEntry {
	return x509.RevocationListEntry{SerialNumber: big.NewInt(171), RevocationTime: time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC), ReasonCode: 6}
}

// The rest of the product must not notice that a list was read.
func TestADCSListLeavesRenewalAlone(t *testing.T) {
	w := newListWorld(t)
	state := func() string {
		var out string
		w.must(w.db.SQL().QueryRowContext(t.Context(), `SELECT (SELECT json_group_array(json_array(id,paused,archived)) FROM certificates)||(SELECT json_group_array(json_array(id,not_after_ms)) FROM versions)||
 (SELECT count(*) FROM deployments)||(SELECT count(*) FROM adcs_requests)||(SELECT count(*) FROM approvals)||(SELECT json_group_array(DISTINCT kind) FROM jobs WHERE kind<>'`+adcsListKind+`')`).Scan(&out))
		return out
	}
	before := state()
	w.publish(4, true)
	w.drive(1)
	w.expect(windowscrl.Proven)
	if after := state(); after != before {
		t.Fatalf("before %s\nafter %s", before, after)
	}
}

func TestADCSListRestoreHold(t *testing.T) {
	w := newListWorld(t)
	w.publish(4, true)
	key := w.view().Key
	w.must(w.s.Audit.RaiseAlert(t.Context(), w.db.SQL(), "system", "restore", backup.ConditionRestored, "test"))
	before := w.rows()
	w.drive(0)
	for name, c := range map[string]ADCSListChange{"address": {Key: key, Address: &w.other}, "read now": {Key: key, ReadNow: true}} {
		if err := w.admin().SetADCSRevocationList(t.Context(), "ca", c); !errors.Is(err, ErrConflict) {
			t.Fatal(name, err)
		}
	}
	if _, err := w.upload(ADCSListUpload{Full: w.signedList(5, time.Hour, nil)}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if after := w.rows(); after != before {
		t.Fatalf("written during the restore\n%s\n%s", before, after)
	}
	w.change(ADCSListChange{Enabled: new(false)})
}

// A row that somebody switched off before the update stays off while the CA is on.
func TestADCSListKeyOffFromBefore(t *testing.T) {
	w := newListWorld(t)
	w.publish(4, true)
	w.drive(1)
	w.exec(`UPDATE adcs_revocation_lists SET enabled=0`)
	w.clk.Advance(2 * time.Hour)
	w.newerVersion()
	w.drive(1)
	v := w.view()
	if !v.Automatic || !v.KeyOff || v.Enabled || v.State != windowscrl.StateOff {
		t.Fatal(v)
	}
	if err := w.admin().SetADCSRevocationList(t.Context(), "ca", ADCSListChange{Key: v.Key, ReadNow: true}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	w.change(ADCSListChange{Key: v.Key, Enabled: new(true)})
	w.drive(2)
	if v := w.view(); !v.Enabled || v.State != windowscrl.StateCurrent {
		t.Fatal(v)
	}
}

func TestADCSListOwnAddress(t *testing.T) {
	w := newListWorld(t)
	ctx := t.Context()
	w.publish(8, true)
	w.drive(1)
	key := w.view().Key
	for typed, want := range map[string]string{
		"https://pki.example.test/a.crl": "http://", "pki.example.test/a.crl": "http://", `\\server\share\a.crl`: "Use /", "http://pki.example.test": "path",
		"http://u:p@pki.example.test/a.crl": "user name", "http://pki.example.test/a.crl?x=1": "?", "http://pki.example.test:99999/a.crl": "",
		"http://192.0.2.7/a.crl": "Device addresses", "http://169.254.169.254/a.crl": "never connects",
	} {
		err := w.admin().SetADCSRevocationList(ctx, "ca", ADCSListChange{Key: key, Address: &typed})
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", typed, err)
		}
	}
	w.drive(1)
	if v := w.view(); v.Address != "" || v.Number != "8" {
		t.Fatal("a refused address changed something", v)
	}
	// It starts a read at once. A failure keeps the address and the last result.
	w.body.Store([]byte("not a list"))
	w.change(ADCSListChange{Key: key, Address: &w.other})
	w.drive(2)
	v := w.view()
	if v.Base != w.other || v.Address != w.other || v.Certificate != w.url || v.State != windowscrl.StateFailing || v.Problem == "" || v.Number != "8" {
		t.Fatal(v)
	}
	w.expectReadAlert(true)
	w.expect(windowscrl.Proven)
	// The high-water mark belongs to the key, not to the address.
	w.publish(7, false)
	w.change(ADCSListChange{Key: key, ReadNow: true})
	w.drive(3)
	if v := w.view(); v.Lower == nil || v.Number != "8" {
		t.Fatal(v)
	}
	// A new certificate does not take the administrator's address away.
	before := w.url
	w.url = strings.TrimSuffix(before, "list.crl") + "moved.crl"
	w.issue(false)
	w.newerVersion()
	w.publish(9, false)
	w.change(ADCSListChange{Key: key, ReadNow: true})
	w.drive(4)
	if v := w.view(); v.Base != w.other || v.Number != "9" || v.State != windowscrl.StateCurrent {
		t.Fatal(v)
	}
	w.expectReadAlert(false)
	w.url = before
	w.issue(false)
	w.publish(10, false)
	w.change(ADCSListChange{Key: key, Address: new("")})
	w.drive(5)
	if v := w.view(); v.Base != w.url || v.Address != "" || v.Number != "10" {
		t.Fatal(v)
	}
	var detail string
	w.must(w.db.SQL().QueryRowContext(ctx, `SELECT json_group_array(json_array(detail->>'previous',detail->>'address')) FROM audit_log WHERE action='ca_profile.revocation_list.address'`).Scan(&detail))
	if want := store.JSONString([][]string{{"", w.other}, {w.other, ""}}); detail != want {
		t.Fatalf("audit %s, want %s", detail, want)
	}
}

// A CA that publishes only in the directory is no dead end.
func TestADCSListWithoutHTTPAddress(t *testing.T) {
	w := newListWorld(t)
	good := w.url
	w.url = "ldap:///CN=Other"
	w.issue(false)
	w.publish(3, true)
	w.drive(0)
	v := w.view()
	if v.State != windowscrl.StateNoAddress || v.Base != "" || v.NextRead != nil {
		t.Fatal(v)
	}
	w.expectReadAlert(false)
	if _, err := w.upload(ADCSListUpload{Full: w.body.Load().([]byte)}); err != nil {
		t.Fatal(err)
	}
	w.drive(0)
	if v := w.view(); v.State != windowscrl.StateCurrent || !v.Uploaded || v.Number != "3" {
		t.Fatal(v)
	}
	w.expect(windowscrl.Proven)
	w.clk.Advance(7 * time.Hour)
	w.drive(0)
	if v := w.view(); v.State != windowscrl.StateExpired || v.UnknownSince == nil {
		t.Fatal(v)
	}
	w.publish(4, true)
	w.change(ADCSListChange{Key: v.Key, Address: &good})
	w.drive(1)
	if v := w.view(); v.State != windowscrl.StateCurrent || v.Uploaded || v.Number != "4" {
		t.Fatal(v)
	}
}

func TestADCSListUploadRefusals(t *testing.T) {
	w := newListWorld(t)
	good := w.signedList(5, time.Hour, nil)
	delta := w.signedList(6, time.Hour, []pkix.Extension{deltaOf(5)})
	broken := append([]byte{}, good...)
	broken[len(broken)-1] ^= 1
	block := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: good})
	other := newListWorld(t)
	w.refused(false, "empty", ADCSListUpload{})
	w.refused(false, "16 MiB", ADCSListUpload{Full: make([]byte, windowscrl.MaxBytes+1)})
	w.refused(false, "not a complete", ADCSListUpload{Full: []byte("text")})
	w.refused(false, "not a complete", ADCSListUpload{Full: append(append([]byte{}, good...), 0)})
	w.refused(false, "more than one part", ADCSListUpload{Full: append(append([]byte{}, block...), block...)})
	w.refused(false, "not a revocation list", ADCSListUpload{Full: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: w.ca.Raw})})
	w.refused(false, "", ADCSListUpload{Full: broken})
	w.refused(false, "", ADCSListUpload{Full: other.signedList(5, time.Hour, nil)})
	w.refused(false, "expired on", ADCSListUpload{Full: w.signedList(5, -time.Minute, nil)})
	w.refused(false, "delta list", ADCSListUpload{Full: delta})
	w.refused(true, "", ADCSListUpload{Full: good, Delta: good})
	w.refused(true, "", ADCSListUpload{Full: good, Delta: w.signedList(9, time.Hour, []pkix.Extension{deltaOf(8)})})
	w.refused(true, "empty", ADCSListUpload{Full: good, Delta: []byte{}})
	early, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(5), ThisUpdate: w.clk.Now().Add(time.Hour), NextUpdate: w.clk.Now().Add(2 * time.Hour)}, w.ca, w.key)
	w.must(err)
	w.refused(false, "future", ADCSListUpload{Full: early})
	if _, err := w.as("user", authz.Operator).UploadADCSRevocationList(t.Context(), "ca", ADCSListUpload{Full: good}); !errors.Is(err, authz.ErrRole) {
		t.Fatal(err)
	}
}

func TestADCSListUpload(t *testing.T) {
	w := newListWorld(t)
	ctx := t.Context()
	w.change(ADCSListChange{Enabled: new(false)})
	full := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: w.signedList(12, 48*time.Hour, nil)})
	in := ADCSListUpload{Full: full, Delta: w.signedList(13, 6*time.Hour, []pkix.Extension{deltaOf(12)}, held())}
	got, err := w.upload(in)
	if err != nil || got.Number != "12" || got.DeltaNumber != "13" {
		t.Fatal(got, err)
	}
	// With the checks off it counts, and nothing is read.
	w.drive(0)
	w.expect(windowscrl.Proven)
	v := w.view()
	if v.Automatic || v.Enabled || !v.Uploaded || v.State != windowscrl.StateCurrent || v.Key != got.Key {
		t.Fatal(v)
	}
	var raw string
	w.must(w.db.SQL().QueryRowContext(ctx, `SELECT detail FROM audit_log WHERE action='ca_profile.revocation_list.upload'`).Scan(&raw))
	var detail map[string]string
	w.must(json.Unmarshal([]byte(raw), &detail))
	if len(detail) != 5 || detail["signer"] != got.Key || detail["number"] != "12" || len(detail["digest"]) != 64 || detail["delta_number"] != "13" || len(detail["delta_digest"]) != 64 {
		t.Fatal(raw)
	}
	// The address still has an older file. That is shown and warns nobody.
	w.publish(11, false)
	w.change(ADCSListChange{Enabled: new(true)})
	w.drive(1)
	v = w.view()
	if v.Number != "13" || !v.Uploaded || v.State != windowscrl.StateCurrent || !strings.Contains(v.Problem, "uploaded full list 12 is newer") {
		t.Fatal(v)
	}
	w.expectReadAlert(false)
	w.expect(windowscrl.Proven)
	// A current list there takes over by itself.
	w.publish(14, true)
	w.clk.Advance(2 * time.Hour)
	w.drive(2)
	if v := w.view(); v.Number != "14" || v.Uploaded || v.Problem != "" {
		t.Fatal(v)
	}
	// Nothing at the address when the uploaded one expires: now it warns.
	if _, err := w.upload(ADCSListUpload{Full: w.signedList(15, time.Hour, nil)}); err != nil {
		t.Fatal(err)
	}
	w.body.Store([]byte("gone"))
	w.drive(3)
	w.expectReadAlert(false)
	w.clk.Advance(61 * time.Minute)
	w.drive(4)
	w.expectReadAlert(true)
	if v := w.view(); v.State != windowscrl.StateExpired {
		t.Fatal(v)
	}
}

func TestADCSListUploadLowerNumber(t *testing.T) {
	w := newListWorld(t)
	w.publish(9, true)
	w.drive(1)
	older := ADCSListUpload{Full: w.signedList(4, 8*time.Hour, nil)}
	before := w.rows()
	ask := func(in ADCSListUpload) string {
		t.Helper()
		_, err := w.upload(in)
		var lower *windowscrl.LowerUpload
		if !errors.As(err, &lower) || len(lower.Lower) != 1 || lower.Lower[0].Number != "4" || lower.Review == "" {
			t.Fatal(err)
		}
		return lower.Review
	}
	older.AcceptLower = ask(older)
	// The decision fits exactly these contents.
	ask(ADCSListUpload{Full: w.signedList(4, 7*time.Hour, nil), AcceptLower: older.AcceptLower})
	if after := w.rows(); after != before {
		t.Fatalf("%s\n%s", before, after)
	}
	if _, err := w.upload(older); err != nil {
		t.Fatal(err)
	}
	if v := w.view(); v.Number != "4" || !v.Uploaded {
		t.Fatal(v)
	}
	// The same number with other contents is never accepted.
	w.refused(false, "", ADCSListUpload{Full: w.signedList(4, 6*time.Hour, nil)})
	var n int
	w.must(w.db.SQL().QueryRowContext(t.Context(), `SELECT count(*) FROM audit_log WHERE action='ca_profile.revocation_list.upload' AND detail->>'$.previous.Base.Number'='9'`).Scan(&n))
	if n != 1 {
		t.Fatal("the audit log does not name the replaced number")
	}
}

func TestADCSListUploadAndReadRace(t *testing.T) {
	w := newListWorld(t)
	// An answer that was under way must not replace the newer upload.
	w.publish(5, true)
	newer := ADCSListUpload{Full: w.signedList(6, 4*time.Hour, nil)}
	while := func() error { _, err := w.upload(newer); return err }
	w.duringRead.Store(&while)
	w.drive(1)
	if v := w.view(); v.Number != "6" || !v.Uploaded {
		t.Fatal(v)
	}
	w.expect(windowscrl.NotListed)
	// A read that finishes while the files are checked is not overwritten either.
	checked, err := w.s.checkListUpload(t.Context(), "ca", ADCSListUpload{Full: w.signedList(7, 4*time.Hour, nil)})
	w.must(err)
	w.publish(8, true)
	w.drive(2)
	if _, saved, err := w.s.saveListUpload(t.Context(), "admin", "ca", checked); err != nil || saved {
		t.Fatal(saved, err)
	}
	if v := w.view(); v.Number != "8" || v.Uploaded {
		t.Fatal(v)
	}
	w.expect(windowscrl.Proven)
}

// An upload needs a certificate that shows the CA key.
func TestADCSListUploadNeedsCertificate(t *testing.T) {
	w := newListWorld(t)
	w.exec(`UPDATE adcs_requests SET state='pending'`)
	if v := w.view(); v.State != windowscrl.StateNoCertificate || !strings.Contains(v.Problem, "Issue a certificate") {
		t.Fatal(v)
	}
	if _, err := w.upload(ADCSListUpload{Full: w.signedList(6, time.Hour, nil)}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
}

// second adds another issued version with its own key and addresses.
func (w *listWorld) second(id string, serial int64, points []string, days int) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w.must(err)
	l := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{"one.example.test"}, NotBefore: w.clk.Now().Add(-time.Hour), NotAfter: w.clk.Now().Add(time.Duration(days) * 24 * time.Hour), CRLDistributionPoints: points}
	der, err := x509.CreateCertificate(rand.Reader, l, w.ca, &key.PublicKey, w.key)
	w.must(err)
	c, err := x509.ParseCertificate(der)
	w.must(err)
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES(?1,'issue',?1,'certificate','cert','succeeded',0,0,0)`, "o"+id)
	w.exec(`INSERT INTO adcs_requests(job_id,ca_profile_id,key_secret_id,csr_der,state,deadline_ms,submitted_ms) SELECT ?,'ca','',csr_der,'issued',0,0 FROM adcs_requests WHERE job_id='order_ver_new'`, "o"+id)
	w.exec(`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
 VALUES(?,'cert',?,?,'','',?,?,?,?,?)`, id, "o"+id, string(pki.EncodeCertificatesPEM(c)), "fp"+id, store.Ms(l.NotBefore), store.Ms(l.NotAfter), fmt.Sprintf("%x", serial), store.Ms(w.clk.Now()))
}

// A list worked, then fails for good. The certificate is renewed meanwhile and
// the first one, the only one ever matched to the list, expires.
func TestProofAlertSurvivesRenewal(t *testing.T) {
	w := newListWorld(t)
	w.exec(`UPDATE versions SET not_after_ms=? WHERE id='ver_new'`, store.Ms(w.clk.Now().Add(10*24*time.Hour)))
	w.publish(5, false)
	w.drive(1)
	w.body.Store([]byte("broken"))
	w.clk.Advance(70 * time.Minute)
	w.drive(2)
	w.expectReadAlert(true)
	w.second("v2", 172, []string{w.url}, 40)
	w.drive(2)
	w.expectReadAlert(true)
	w.clk.Advance(10 * 24 * time.Hour)
	w.must(w.s.scheduleADCSLists(t.Context()))
	w.must(w.s.Engine.RunDue(t.Context()))
	w.must(w.s.scheduleADCSLists(t.Context()))
	w.expectReadAlert(true)
	if v := w.view(); v.State != windowscrl.StateExpired || v.Problem == "" {
		t.Fatal(v)
	}
	w.expectSummary(windowscrl.StateExpired)
	// A working list ends both, and covers the new certificate.
	w.publish(6, false)
	w.change(ADCSListChange{Key: w.view().Key, ReadNow: true})
	w.drive(w.calls.Load() + 1)
	w.expectReadAlert(false)
	w.expectSummary(windowscrl.StateCurrent)
	// Once that one has expired too, a list that worked last says nothing.
	w.exec(`UPDATE versions SET not_after_ms=?`, store.Ms(w.clk.Now()))
	w.clk.Advance(time.Minute)
	w.must(w.s.scheduleADCSLists(t.Context()))
	w.expectReadAlert(false)
	w.expectSummary(windowscrl.StateNoCertificate)
}

// The full list works by default, the delta on the same server never did.
func TestProofFirstDefaultPassWithBrokenDelta(t *testing.T) {
	w := newListWorld(t)
	w.body.Store(w.signedList(5, 8*24*time.Hour, []pkix.Extension{w.freshest(strings.TrimSuffix(w.url, "list.crl") + "changes.crl")}))
	w.delta.Store([]byte("404"))
	w.drive(2)
	w.expectReadAlert(false)
	// The valid full list counts, and the missing delta shows at once.
	w.expect(windowscrl.NotListed)
	w.expectSummary(windowscrl.StateFailing)
	first := w.view()
	if !first.DeltaMissing || !strings.HasPrefix(first.Problem, "Delta list: ") || first.UnknownSince != nil || first.FailedSince == nil || first.Number != "5" {
		t.Fatal(first)
	}
	if wait := first.NextRead.Sub(w.clk.Now()); wait < 10*time.Minute || wait > 13*time.Minute {
		t.Fatal("retry after", wait)
	}
	// The retries stay quiet for an hour, then one alert opens.
	calls := int32(2)
	for range 4 {
		w.clk.Advance(13 * time.Minute)
		calls += 2
		w.drive(calls)
		w.expectReadAlert(false)
	}
	for range 3 {
		w.clk.Advance(13 * time.Minute)
		calls += 2
		w.drive(calls)
		w.expectReadAlert(true)
	}
	if v := w.view(); !v.FailedSince.Equal(*first.FailedSince) {
		t.Fatal("failure time moved", v)
	}
	var n int
	w.must(w.db.SQL().QueryRowContext(t.Context(), `SELECT sum(occurrences) FROM alerts WHERE condition=?`, listUnknown).Scan(&n))
	if n != 1 {
		t.Fatal("alerts", n)
	}
	// A delta that worked once is expected to go on working.
	w.delta.Store(w.signedList(6, 4*time.Hour, []pkix.Extension{deltaOf(5)}))
	w.clk.Advance(13 * time.Minute)
	w.drive(calls + 2)
	w.expectReadAlert(false)
	w.expectSummary(windowscrl.StateCurrent)
	w.delta.Store([]byte("404"))
	w.clk.Advance(70 * time.Minute)
	w.drive(calls + 4)
	w.expectReadAlert(true)
}

// The patience with a delta does not cover the full list, which did work.
func TestADCSListFullFailureDuringDeltaRetries(t *testing.T) {
	w := newListWorld(t)
	w.body.Store(w.signedList(5, 8*24*time.Hour, []pkix.Extension{w.freshest(strings.TrimSuffix(w.url, "list.crl") + "changes.crl")}))
	w.delta.Store([]byte("404"))
	w.drive(2)
	w.expectReadAlert(false)
	w.body.Store([]byte("broken"))
	w.clk.Advance(13 * time.Minute)
	w.drive(3)
	w.expectReadAlert(true)
	if v := w.view(); !strings.HasPrefix(v.Problem, "Full list: ") && !strings.HasPrefix(v.Problem, "Invalid DER") {
		t.Fatal(v)
	}
}

// Once the warning about a delta is open, one failed read of the full list
// neither starts the patience again nor moves the time of the failure.
func TestProbePostGraceFullHiccupDoesNotFlapAlert(t *testing.T) {
	for name, chosen := range map[string]bool{"default": false, "chosen": true} {
		t.Run(name, func(t *testing.T) {
			w := newListWorld(t)
			full := w.signedList(5, 8*24*time.Hour, []pkix.Extension{w.freshest(strings.TrimSuffix(w.url, "list.crl") + "changes.crl")})
			w.body.Store(full)
			w.delta.Store([]byte("404"))
			w.drive(2)
			if chosen {
				w.exec(`UPDATE adcs_revocation_lists SET chosen=1`)
			}
			since := *w.view().FailedSince
			calls := int32(2)
			pass := func(reads int32) {
				t.Helper()
				w.clk.Advance(13 * time.Minute)
				calls += reads
				w.drive(calls)
			}
			for range 5 {
				pass(2)
			}
			unchanged := func() {
				t.Helper()
				w.expectReadAlert(true)
				if v := w.view(); v.FailedSince == nil || !v.FailedSince.Equal(since) {
					t.Errorf("failing since %v, want %v", v.FailedSince, since)
				}
				var opened, closed, occurrences int
				w.must(w.db.SQL().QueryRowContext(t.Context(), `SELECT
 (SELECT count(*) FROM audit_log WHERE action='alert.opened' AND detail->>'condition'=?1),
 (SELECT count(*) FROM audit_log WHERE action='alert.closed' AND detail->>'condition'=?1),
 (SELECT sum(occurrences) FROM alerts WHERE condition=?1)`, listUnknown).Scan(&opened, &closed, &occurrences))
				if opened != 1 || closed != 0 || occurrences != 1 {
					t.Errorf("opened %d, closed %d, occurrences %d", opened, closed, occurrences)
				}
			}
			unchanged()
			w.body.Store([]byte("broken"))
			pass(1)
			unchanged()
			w.body.Store(full)
			for range 6 {
				pass(2)
				unchanged()
			}
		})
	}
}

func (w *listWorld) expectSummary(want string) {
	w.t.Helper()
	got, err := windowscrl.Summarize(w.t.Context(), w.db.SQL(), "ca", w.clk.Now())
	w.must(err)
	if got.State != want {
		w.t.Fatalf("the CA list shows %s, want %s", got.State, want)
	}
}

// At an own address a list may name the certificate's address as its scope,
// never the typed one.
func TestProofOwnAddressScope(t *testing.T) {
	w := newListWorld(t)
	idp := func(a string) pkix.Extension {
		var points []asn1.RawValue
		_, err := asn1.Unmarshal(w.freshest(a).Value, &points)
		w.must(err)
		return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: points[0].FullBytes}
	}
	w.publish(3, false)
	w.drive(1)
	k := w.view().Key
	w.body.Store(w.signedList(4, 8*time.Hour, []pkix.Extension{idp(w.other)}))
	w.change(ADCSListChange{Key: k, Address: &w.other})
	w.drive(2)
	if v := w.view(); v.Number != "3" || !strings.Contains(v.Problem, "Scoped") {
		t.Fatal(v)
	}
	w.body.Store(w.signedList(4, 8*time.Hour, []pkix.Extension{idp(w.url)}))
	w.change(ADCSListChange{Key: k, ReadNow: true})
	w.drive(3)
	if v := w.view(); v.Number != "4" || v.Problem != "" {
		t.Fatal(v)
	}
}

// The state that 0169 leaves for a CA that was switched off, then everything
// that could wake it.
func TestProofOptOutStaysOff(t *testing.T) {
	w := newListWorld(t)
	ctx := t.Context()
	w.publish(4, true)
	w.drive(1)
	w.exec(`UPDATE adcs_profiles SET crl_checks=0,crl_seen=''`)
	w.exec(`UPDATE adcs_revocation_lists SET enabled=0,chosen=1,read_ms=NULL,published_ms=NULL,expires_ms=NULL,delta_ms=NULL,delta_expires_ms=NULL,failed_ms=NULL`)
	w.expect(windowscrl.Unknown)
	p, err := store.GetADCSProfile(ctx, w.db.SQL(), "ca")
	w.must(err)
	p.Template = "Other"
	w.must(store.PutADCSProfile(ctx, w.db.SQL(), "ca", p, true))
	w.second("v2", 172, []string{w.other}, 40)
	w.exec(`UPDATE ca_profiles SET issuer_roots_pem=issuer_roots_pem||char(10) WHERE id='ca'`)
	for range 5 {
		w.clk.Advance(3 * time.Hour)
		w.drive(1)
	}
	v := w.view()
	w.change(ADCSListChange{Key: v.Key, Address: &w.other})
	w.drive(1)
	if _, err := w.upload(ADCSListUpload{Full: w.signedList(6, 4*time.Hour, nil)}); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(2 * time.Hour)
	w.drive(1)
	if v := w.view(); v.Automatic || v.Enabled || !v.KeyOff {
		t.Fatal(v)
	}
	w.expectReadAlert(false)
	if v := w.view(); v.Listed != 0 || v.Unknown != 0 || v.Total != 2 {
		t.Fatal(v)
	}
}
