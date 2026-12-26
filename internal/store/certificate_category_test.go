package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func purposeLeaf(t *testing.T, change func(*x509.Certificate), uses ...x509.ExtKeyUsage) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	platformOK(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "server-01.example.test"},
		NotBefore: T(0), NotAfter: T(1000), ExtKeyUsage: uses}
	if change != nil {
		change(leaf)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	platformOK(t, err)
	c, err := x509.ParseCertificate(der)
	platformOK(t, err)
	return string(pki.EncodeCertificatesPEM(c))
}

// Every way a certificate can be there, and the one category it gets. The name
// says server and the leaf ended long ago in every case: neither decides.
func TestCategoryOfACertificate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "category.db"))
	platformOK(t, err)
	defer db.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.SQL().ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	client, server := x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth
	leaves := map[string]string{
		"client": purposeLeaf(t, nil, client),
		"both":   purposeLeaf(t, nil, client, server),
		"server": purposeLeaf(t, nil, server),
		"none":   purposeLeaf(t, nil),
		"any":    purposeLeaf(t, nil, client, x509.ExtKeyUsageAny),
		"ca": purposeLeaf(t, func(c *x509.Certificate) {
			c.IsCA, c.BasicConstraintsValid = true, true
		}, client),
		"signs": purposeLeaf(t, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign }, client),
		"kdc": purposeLeaf(t, func(c *x509.Certificate) {
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 2, 3, 5}}
		}, client),
		"mail":   purposeLeaf(t, nil, x509.ExtKeyUsageEmailProtection),
		"broken": "not a certificate",
	}
	exec(`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms,source) VALUES('ca','CA','','lab',0,'vernimp')`)
	exec(`INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) VALUES
		('phones','Phones','ca','lab','{}','test',0,0),('switches','Switches','ca','lab','{"protocol":"est"}','test',0,0)`)
	exec(`INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('con','c','worker','192.0.2.1',443,'lab',0)`)
	exec(`INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms) VALUES('cn','c','worker','con','lab',0)`)

	add := func(id string) {
		exec(`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES(?1,?1,'[]','ca','{}','lab',0)`, id)
	}
	version := func(id, leaf string, n int) string {
		v := fmt.Sprintf("%s.v%d", id, n)
		platformOK(t, CreateVersion(ctx, db.SQL(), Version{ID: v, CertificateID: id, OrderID: v, LeafPEM: leaves[leaf], Fingerprint: "fp." + v, NotBefore: T(0), NotAfter: T(1000), Created: T(int64(n))}))
		return v
	}
	request := func(id, profile, v string) {
		state, stored := "issued", any(v)
		if v == "" {
			state, stored = "refused", nil
		}
		exec(`INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,certificate_id,version_id,created_ms,updated_ms)
			VALUES(?1,?2,?1,'19',?1,?1,'{}','ec',?3,?4,?5,0,0)`, "r."+id+"."+v, profile, state, id, stored)
	}
	enrolled := func(profile string, leaf ...string) func(string) {
		return func(id string) {
			for i, l := range leaf {
				request(id, profile, version(id, l, i+1))
			}
		}
	}
	withheld := func(id string) {
		v := version(id, "client", 9)
		exec(`INSERT INTO acme_orders(id,job_id,certificate_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms) VALUES(?,?,?,'ca','valid','',0,0)`, v, "job."+id, id)
		exec(`INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,certificate_id,job_id,created_ms,updated_ms)
			VALUES(?1,'phones',?1,'17',?1,?1,'{}','ec','refused',?2,?3,1,1)`, "w."+id, id, "job."+id)
	}
	cases := []struct {
		id     string
		set    func(id string)
		want   Category
		reason string
	}{
		{"scep client", enrolled("phones", "client"), Devices, ""},
		{"est client", enrolled("switches", "client"), Devices, ""},
		{"client and server", enrolled("phones", "both"), Services, "server"},
		{"server only", enrolled("switches", "server"), Services, "server"},
		{"no list of purposes", enrolled("phones", "none"), Services, "unlisted"},
		{"any purpose", enrolled("phones", "any"), Services, "any"},
		{"certificate authority", enrolled("phones", "ca"), Services, "ca"},
		{"signs certificates", enrolled("phones", "signs"), Services, "ca"},
		{"domain controller", enrolled("phones", "kdc"), Services, "server"},
		{"mail only", enrolled("phones", "mail"), Services, "other"},
		{"unreadable", enrolled("phones", "broken"), Services, "unreadable"},
		{"on a system", func(id string) {
			enrolled("phones", "client")(id)
			exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms) VALUES('b','cn','con',?,'k',0)`, id)
		}, Services, KeptOnSystem},
		{"used by a service", func(id string) {
			enrolled("phones", "client")(id)
			exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,certificates_in_use) VALUES('h','h','192.0.2.1','lab','f','active',0,X'',?)`,
				`[{"fingerprint":"fp.`+id+`.v1","places":[{"service":"nps","label":"NPS"}]}]`)
		}, Services, KeptOnSystem},
		{"registration", func(id string) {
			enrolled("phones", "client")(id)
			exec(`UPDATE scep_profiles SET policy=json_set(policy,'$.registrationCertificateId',?) WHERE id='phones'`, id)
		}, Services, KeptRegistration},
		{"racrt_reserved", enrolled("phones", "client"), Services, KeptRegistration},
		{"console", func(id string) {
			enrolled("phones", "client")(id)
			exec(`INSERT INTO console_selections VALUES('console','other',?,0)`, id+".v1")
		}, Services, KeptConsole},
		{"watched", func(id string) {
			enrolled("phones", "client")(id)
			exec(`INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms,certificate_id) VALUES('m','m','192.0.2.1',443,'tls','',60,'[]',0,0,?)`, id)
		}, Services, KeptWatched},
		{"ACME server", func(id string) { version(id, "client", 1) }, Services, ""},
		{"signed request", func(id string) { version(id, "client", 1) }, Services, ""},
		{"became a server", enrolled("phones", "client", "both"), Services, "server"},
		{"became a client", enrolled("phones", "both", "client"), Devices, ""},
		{"never issued", func(id string) { request(id, "phones", "") }, Services, KeptNotIssued},
		{"first one withheld", withheld, Services, KeptNotIssued},
		{"renewal withheld", func(id string) {
			enrolled("phones", "client")(id)
			withheld(id)
		}, Devices, ""},
		{"version removed", func(id string) {
			enrolled("phones", "client", "both")(id)
			exec(`DELETE FROM scep_requests WHERE version_id=?`, id+".v2")
			exec(`DELETE FROM versions WHERE id=?`, id+".v2")
		}, Devices, ""},
	}
	var ids []string
	for _, c := range cases {
		add(c.id)
		c.set(c.id)
		ids = append(ids, c.id)
	}
	check := func(when string) {
		t.Helper()
		for name, asked := range map[string][]string{"all": nil, "named": ids} {
			got, err := Categories(ctx, db.SQL(), asked)
			platformOK(t, err)
			for _, c := range cases {
				if e := got[c.id]; CategoryOf(got, c.id) != c.want || e.Reason != c.reason {
					t.Errorf("%s, %s, %s: %q because of %q, want %q because of %q", when, name, c.id, CategoryOf(got, c.id), e.Reason, c.want, c.reason)
				}
			}
			if e := got["est client"]; e.Protocol != "est" || e.ProfileName != "Switches" {
				t.Errorf("the profile of the EST certificate is %+v", e)
			}
		}
	}
	check("stored at issue")

	// Versions from before the column answer the same at once and after the fill.
	exec(`UPDATE versions SET purpose=NULL`)
	check("not read yet")
	platformOK(t, FillPurposes(ctx, db))
	var left int
	platformOK(t, db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM versions WHERE purpose IS NULL`).Scan(&left))
	if left != 0 {
		t.Fatalf("%d versions have no purpose after the fill", left)
	}
	check("filled")

	// Another set of certificates is never answered.
	if got, err := Categories(ctx, db.SQL(), []string{"est client"}); err != nil || len(got) != 1 {
		t.Fatalf("one certificate was asked for: %v %v", got, err)
	}
	if got, err := Categories(ctx, db.SQL(), []string{}); err != nil || len(got) != 0 {
		t.Fatalf("none was asked for: %v %v", got, err)
	}
}

// An update leaves the purpose open and changes no version.
func TestMigration0170LeavesThePurposeOpen(t *testing.T) {
	t.Parallel()
	db := openReferenceAt(t, t.Context(), 168)
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','CA','','lab',0)`)
	migrationFixtures(t, db, `INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES('crt','c','[]','ca','{}','lab',0)`)
	if _, err := db.SQL().ExecContext(t.Context(), `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
		VALUES('v','crt','o',?,'','','fp',0,1,'',0)`, purposeLeaf(t, nil, x509.ExtKeyUsageClientAuth)); err != nil {
		t.Fatal(err)
	}
	platformOK(t, db.migrate(t.Context()))
	purpose := func() (out string) {
		platformOK(t, db.SQL().QueryRowContext(t.Context(), `SELECT COALESCE(purpose,'open') FROM versions WHERE id='v'`).Scan(&out))
		return out
	}
	if got := purpose(); got != "open" {
		t.Fatalf("after the update the purpose is %q", got)
	}
	platformOK(t, FillPurposes(t.Context(), db))
	if got := purpose(); got != "client" {
		t.Fatalf("after the fill the purpose is %q", got)
	}
}
