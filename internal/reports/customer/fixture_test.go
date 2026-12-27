package customer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"fmt"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

// The fixture is one provider with two customers. Everything named "internal"
// or "rival" must never reach the report of the first customer.
type fixture struct {
	t     *testing.T
	db    *store.DB
	clk   *clock.Fake
	audit *audit.Writer
	key   *ecdsa.PrivateKey
	n     int64
}

func day(month time.Month, d, hour int) time.Time {
	return time.Date(2026, month, d, hour, 0, 0, 0, time.UTC)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "reports.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, db: db, clk: clock.NewFake(day(9, 1, 8)), key: key}
	f.audit = audit.New(db, f.clk)
	f.tx(func(tx *sql.Tx) error {
		for _, team := range []string{"team_a", "team_b"} {
			if err := store.CreateTeam(t.Context(), tx, store.Team{ID: team, Name: "internal " + team}); err != nil {
				return err
			}
		}
		return store.CreateCAProfile(t.Context(), tx, store.CAProfile{ID: "ca", Name: "internal CA profile", Environment: store.EnvProduction, Source: store.CASourceManual})
	})
	return f
}

func (f *fixture) tx(run func(*sql.Tx) error) {
	f.t.Helper()
	if err := f.db.Tx(f.t.Context(), run); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.SQL().ExecContext(f.t.Context(), query, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) certificate(id, team string, names ...string) {
	f.tx(func(tx *sql.Tx) error {
		return store.CreateCertificate(f.t.Context(), tx, store.Certificate{ID: id, Name: "internal label " + id, Names: names, CAProfileID: "ca",
			Environment: store.EnvProduction, OwnerTeamID: team, RenewBeforeDays: 30, Created: f.clk.Now()})
	})
}

// version stores a real leaf and returns its fingerprint.
func (f *fixture) version(certificate, order string, at, expires time.Time, names ...string) string {
	f.t.Helper()
	f.n++
	number := new(big.Int).SetInt64(0x4A10_0000_0000 + f.n*0x1357)
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: "Example Issuing CA 1", Organization: []string{"Example Trust Services"}}}
	leaf := &x509.Certificate{SerialNumber: number, Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: at.Add(-time.Hour), NotAfter: expires}
	der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, &f.key.PublicKey, f.key)
	if err != nil {
		f.t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		f.t.Fatal(err)
	}
	fingerprint := pki.Fingerprint(parsed)
	id := fmt.Sprintf("ver_%d", f.n)
	f.tx(func(tx *sql.Tx) error {
		return store.CreateVersion(f.t.Context(), tx, store.Version{ID: id, CertificateID: certificate, OrderID: order + id, LeafPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			Fingerprint: fingerprint, Serial: number.Text(16), Created: at, NotBefore: leaf.NotBefore, NotAfter: expires})
	})
	return id
}

func (f *fixture) consumer(id, team string) {
	f.tx(func(tx *sql.Tx) error {
		if err := store.CreateConnectionProfile(f.t.Context(), tx, store.ConnectionProfile{ID: id, Name: "internal connection " + id, Adapter: "sample", Host: id + ".internal.example.test", Port: 443, Environment: store.EnvProduction}); err != nil {
			return err
		}
		return store.CreateConsumer(f.t.Context(), tx, store.Consumer{ID: id, Name: "internal device " + id, Adapter: "sample", ConnectionProfileID: id, OwnerTeamID: team, Environment: store.EnvProduction})
	})
}

func (f *fixture) binding(id, consumer, certificate string, endpoints ...store.Endpoint) {
	f.tx(func(tx *sql.Tx) error {
		return store.CreateBinding(f.t.Context(), tx, store.Binding{ID: id, ConsumerID: consumer, CertificateID: certificate, ConnectionProfileID: consumer, Kind: "sample", Params: map[string]string{"place": id}, Endpoints: endpoints})
	})
}

type delivery struct {
	id, version, consumer, certificate, binding string
	at                                          time.Time
	state, place                                string
	endpoints                                   []store.Endpoint
	failure                                     string
}

func (f *fixture) deliver(d delivery) {
	f.tx(func(tx *sql.Tx) error {
		if err := store.CreateDeployment(f.t.Context(), tx, store.Deployment{ID: d.id, VersionID: d.version, ConsumerID: d.consumer, CertificateID: d.certificate, Mode: "deploy",
			Stage: "bound", State: d.state, FailureCode: d.failure, Created: d.at, Updated: d.at.Add(5 * time.Minute)}); err != nil {
			return err
		}
		return store.CreateDeploymentBinding(f.t.Context(), tx, store.DeploymentBinding{DeploymentID: d.id, Key: d.binding, BindingID: d.binding, Kind: "sample", State: d.place, Endpoints: d.endpoints})
	})
}

func (f *fixture) probe(d delivery, at time.Time, match bool, problem string) {
	for _, e := range d.endpoints {
		f.n++
		served := ""
		if match && problem == "" {
			served = f.fingerprint(d.version)
		} else if problem == "" {
			served = "another leaf"
		}
		f.tx(func(tx *sql.Tx) error {
			return store.CreateObservation(f.t.Context(), tx, store.Observation{ID: fmt.Sprintf("obs_%d", f.n), DeploymentID: d.id, BindingID: d.binding, Host: e.Host, Port: e.Port, SNI: e.SNI,
				Checked: at, ServedLeafFP: served, FingerprintMatch: match, NameMatch: match, ChainResult: "ok", Error: problem})
		})
	}
}

func (f *fixture) fingerprint(version string) (out string) {
	f.t.Helper()
	if err := f.db.SQL().QueryRowContext(f.t.Context(), `SELECT fingerprint FROM versions WHERE id=?`, version).Scan(&out); err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *fixture) alert(objectType, object, condition string, opened time.Time, closed time.Time, reason string) {
	f.t.Helper()
	f.clk.Set(opened)
	if err := f.audit.RaiseAlert(f.t.Context(), f.db.SQL(), objectType, object, condition, "internal message with 192.0.2.10"); err != nil {
		f.t.Fatal(err)
	}
	if !closed.IsZero() {
		f.clk.Set(closed)
		if err := f.audit.CloseAlertWithReason(f.t.Context(), f.db.SQL(), objectType, object, condition, reason); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *fixture) monitor(id, certificate, version, host string, at time.Time, status string, expires time.Time) {
	f.exec(`INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms,certificate_id)
		VALUES(?,?,?,443,'tls','',21600,'[30]',0,0,NULLIF(?,''))`, id, "internal monitor "+id, host, certificate)
	if at.IsZero() {
		return
	}
	f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES(?,'monitor_probe',?,'monitored_endpoint',?,'succeeded',0,0,0)`, "job_"+id, "job_"+id, id)
	fingerprint, facts := "", "{}"
	if status == "observed" {
		if err := f.db.SQL().QueryRowContext(f.t.Context(), `SELECT COALESCE((SELECT fingerprint FROM versions WHERE id=?),'other')`, version).Scan(&fingerprint); err != nil {
			f.t.Fatal(err)
		}
		facts = store.JSONString(map[string]any{"names": []string{host}, "notAfter": expires, "nameMatches": true, "chainResult": "ok"})
	}
	f.exec(`INSERT INTO monitor_observations(endpoint_id,job_id,revision,checked_ms,status,fingerprint,expected_version_id,facts) VALUES(?,?,1,?,?,?,NULLIF(?,''),?)`,
		id, "job_"+id, store.Ms(at), status, fingerprint, version, facts)
}

func endpoint(host, name string) []store.Endpoint {
	return []store.Endpoint{{Host: host, Port: 443, SNI: name}}
}

// story seeds November and December 2026 for the first customer.
func (f *fixture) story() {
	for i, c := range []string{"dev_a", "dev_b"} {
		f.consumer(c, []string{"team_a", "team_b"}[i])
	}
	// Renewed, delivered after one failure and confirmed live.
	f.certificate("shop", "team_a", "shop.harbor.example.test", "www.harbor.example.test")
	f.version("shop", "ord_", day(9, 1, 9), day(11, 30, 9), "shop.harbor.example.test")
	shop := f.version("shop", "ord_", day(11, 3, 2), day(12, 1, 9).AddDate(0, 2, 0), "shop.harbor.example.test", "www.harbor.example.test")
	f.binding("b_shop", "dev_a", "shop", endpoint("192.0.2.10", "shop.harbor.example.test")...)
	failed := delivery{id: "dep_1", version: shop, consumer: "dev_a", certificate: "shop", binding: "b_shop", at: day(11, 3, 3), state: "failed", place: store.BindPlanned,
		endpoints: endpoint("192.0.2.10", "shop.harbor.example.test"), failure: "device_unreachable"}
	f.deliver(failed)
	good := failed
	good.id, good.at, good.state, good.place, good.failure = "dep_2", day(11, 3, 7), "succeeded", store.BindVerified, ""
	f.deliver(good)
	f.probe(good, day(11, 3, 7).Add(2*time.Minute), true, "")

	// Delivered to a system that offers no live check.
	f.certificate("vpn", "team_a", "vpn.harbor.example.test")
	vpn := f.version("vpn", "ord_", day(11, 12, 2), day(12, 20, 9).AddDate(0, 1, 0), "vpn.harbor.example.test")
	f.binding("b_vpn", "dev_a", "vpn")
	f.deliver(delivery{id: "dep_3", version: vpn, consumer: "dev_a", certificate: "vpn", binding: "b_vpn", at: day(11, 12, 3), state: "succeeded", place: store.BindBound})

	// Delivered, but the service behind an internal address answered with an error.
	f.certificate("mail", "team_a", "mail.harbor.example.test")
	mail := f.version("mail", "ord_", day(11, 20, 2), day(12, 18, 9).AddDate(0, 1, 0), "mail.harbor.example.test")
	f.binding("b_mail", "dev_a", "mail", endpoint("192.0.2.10", "")...)
	broken := delivery{id: "dep_4", version: mail, consumer: "dev_a", certificate: "mail", binding: "b_mail", at: day(11, 20, 3), state: "needs_attention", place: store.BindBound, endpoints: endpoint("192.0.2.10", "")}
	f.deliver(broken)
	f.probe(broken, day(11, 20, 3).Add(time.Minute), false, "internal probe error")

	// Taken over, never delivered by the provider; and one the customer renews.
	f.certificate("legacy", "team_a", "*.legacy.harbor.example.test")
	f.version("legacy", "import:", day(11, 25, 9), day(12, 10, 9), "*.legacy.harbor.example.test")
	f.certificate("client", "team_a", "api.harbor.example.test")
	f.version("client", "ord_", day(10, 1, 9), day(12, 12, 9), "api.harbor.example.test")
	f.exec(`INSERT INTO csr_enrollments(certificate_id,source,csr_der) VALUES('client','csr',x'00')`)

	// The other customer, and a certificate that carries names of both.
	f.certificate("rival", "team_b", "portal.rival.example.test")
	rival := f.version("rival", "ord_", day(11, 5, 2), day(12, 24, 9), "portal.rival.example.test")
	f.binding("b_rival", "dev_b", "rival", endpoint("192.0.2.20", "portal.rival.example.test")...)
	f.deliver(delivery{id: "dep_9", version: rival, consumer: "dev_b", certificate: "rival", binding: "b_rival", at: day(11, 5, 3), state: "succeeded", place: store.BindBound, endpoints: endpoint("192.0.2.20", "portal.rival.example.test")})
	f.certificate("shared", "", "shared.harbor.example.test", "shared.rival.example.test")
	f.version("shared", "ord_", day(11, 6, 2), day(12, 25, 9), "shared.harbor.example.test", "shared.rival.example.test")

	f.monitor("mon_shop", "shop", shop, "shop.harbor.example.test", day(11, 30, 6), "observed", day(12, 1, 9).AddDate(0, 2, 0))
	f.monitor("mon_mail", "mail", mail, "mail.harbor.example.test", day(11, 30, 6), "needs_attention", time.Time{})
	f.monitor("mon_loose", "", "", "status.harbor.example.test", day(11, 30, 6), "observed", day(12, 28, 9))
	f.monitor("mon_rival", "rival", rival, "portal.rival.example.test", day(11, 30, 6), "observed", day(12, 24, 9))

	f.alert("certificate", "legacy", "issuance_failed", day(10, 20, 9), day(11, 2, 9), "")
	f.alert("consumer", "dev_a", "deploy_failed:shop", day(11, 3, 3), day(11, 3, 8), "")
	f.alert("consumer", "dev_b", "deploy_failed:rival", day(11, 5, 3), day(11, 5, 4), "")
	f.alert("certificate", "shop", "approval_due", day(11, 6, 3), day(11, 6, 4), "")
	f.alert("consumer", "dev_a", "not_serving:mail", day(11, 20, 3), time.Time{}, "")
	f.alert("monitored_endpoint", "mon_shop", "device_unreachable", day(11, 22, 3), day(11, 22, 4), "")
	f.alert("certificate", "vpn", "brand_new_condition", day(11, 23, 3), day(11, 23, 4), "binding removed")
	f.clk.Set(day(12, 1, 7))
}

func (f *fixture) source() Source {
	return Source{DB: f.db, Now: f.clk.Now(), Renewal: func(_ context.Context, _ store.Querier, _ store.Certificate, v store.Version, _ time.Time) (time.Time, string, error) {
		return v.NotAfter.AddDate(0, 0, -20), "expiry", nil
	}}
}

func (f *fixture) definition(scope string) Definition {
	d := Definition{ID: "crp_1", Revision: 1, Customer: "Harbor Example Ltd", Spec: Spec{Scope: scope, Language: "en", TimeZone: "Europe/Vienna"}}
	switch scope {
	case ScopeTeam:
		d.TeamID = "team_a"
	case ScopeNames:
		d.Domains = []string{"harbor.example.test"}
	}
	d, err := d.normalize()
	if err != nil {
		f.t.Fatal(err)
	}
	return d
}

func (f *fixture) build(d Definition, period string) *Report {
	f.t.Helper()
	p, err := d.ParsePeriod(period, "", "", f.clk.Now())
	if err != nil {
		f.t.Fatal(err)
	}
	r, err := Build(f.t.Context(), f.source(), d, p)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}
