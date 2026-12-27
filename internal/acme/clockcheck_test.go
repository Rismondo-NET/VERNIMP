package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The CA counts what it was asked for, not what the certificate is called now.
func TestOrdersForNamesCountWhatEachOrderAskedFor(t *testing.T) {
	ctx := t.Context()
	s, first := recoveryIssuer(t, store.CAProfile{DirectoryURL: "https://ca.example.test/dir"})
	q, now := s.DB.SQL(), s.Clock.Now()
	const before, after = "renew.example.test", "new.example.test"
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := q.ExecContext(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	order := func(id, job string) {
		t.Helper()
		exec(`INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms,finalize_sent_ms) VALUES(?,'cert',?,'ca','valid','',?,?,?)`,
			id, job, store.Ms(now), store.Ms(now), store.Ms(now))
	}
	issued := func(order, job, name string) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: now, NotAfter: now.Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		if leaf, err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
		if err := store.CreateVersion(ctx, q, store.Version{ID: "v-" + order, CertificateID: "cert", OrderID: order, LeafPEM: string(pki.EncodeCertificatesPEM(leaf)),
			Fingerprint: order, Created: now, NotBefore: now, NotAfter: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE jobs SET state='succeeded' WHERE id=?`, job)
	}
	want := func(when string) {
		t.Helper()
		orders, err := ordersForNames(ctx, q, map[string]int64{"ca": store.Ms(now.Add(time.Hour))}, now.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		var sent []string
		for _, o := range orders {
			sent = append(sent, o.names)
		}
		if slices.Sort(sent); !slices.Equal(sent, []string{after, before}) {
			t.Errorf("%s: orders for %q, want one for each name", when, sent)
		}
	}
	order("first", first.ID)
	issued("first", first.ID, before)
	change, _, err := engine.New(s.DB, s.Clock, s.Audit, s.Log).Submit(ctx, engine.JobSpec{Kind: Kind, SubjectType: "certificate", SubjectID: "cert", IdempotencyKey: "change",
		Params: map[string]string{ParamCertificate: "cert", "action": approval.ActionForceRenew, store.ChangeParam: store.JSONString(store.CertificateChange{Names: []string{after}})}})
	if err != nil {
		t.Fatal(err)
	}
	order("second", change.ID)
	want("while the change is ordered")
	issued("second", change.ID, after)
	want("after the change")
}
