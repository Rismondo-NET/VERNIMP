package acmeserver

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/acme"
	lego "github.com/go-acme/lego/v4/acme/api"
	"github.com/go-acme/lego/v4/challenge/tlsalpn01"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type fixture struct {
	server *Server
	eng    *engine.Engine
	http   *httptest.Server
	ctx    context.Context
	caID   string
}

func testAuthority(t *testing.T, clk clock.Clock) (*issuingca.Authority, *engine.Engine) {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "acme.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	kek := make([]byte, vault.KeySize)
	fillRandom(kek)
	v, err := vault.New(1, kek)
	clear(kek)
	if err != nil {
		t.Fatal(err)
	}
	aud := audit.New(db, clk)
	ca := &issuingca.Authority{DB: db, Keys: &keystore.Keystore{Vault: v, Clock: clk}, Clock: clk, Audit: aud,
		Approvals: &approval.Service{DB: db, Clock: clk, Audit: aud}, PublicationOrigin: "http://pki.test.invalid"}
	eng := engine.New(db, clk, aud, slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng.Concurrency = 1
	return ca, eng
}

func setup(t *testing.T, clk clock.Clock, validate Validator) fixture {
	t.Helper()
	ctx := context.Background()
	ca, eng := testAuthority(t, clk)
	ts := httptest.NewUnstartedServer(nil)
	t.Cleanup(ts.Close)
	s := New(ca, eng, Options{Origin: "https://" + ts.Listener.Addr().String(), Validate: validate})
	ts.Config.Handler = s
	ts.StartTLS()
	id := newRoot(t, ca, ctx, "Enrollment Test CA", store.EnvLab)
	return fixture{s, eng, ts, ctx, id}
}

func newRoot(t *testing.T, ca *issuingca.Authority, ctx context.Context, name, environment string) string {
	t.Helper()
	return newRootWithUsage(t, ca, ctx, name, environment, "tls_server")
}

func newRootWithUsage(t *testing.T, ca *issuingca.Authority, ctx context.Context, name, environment, usage string) string {
	t.Helper()
	return newRootWithPolicy(t, ca, ctx, name, environment, issuingca.Policy{EKUTemplate: usage})
}

func newRootWithPolicy(t *testing.T, ca *issuingca.Authority, ctx context.Context, name, environment string, policy issuingca.Policy) string {
	t.Helper()
	policy.SetDefaults(name)
	prepared, err := ca.PrepareCAKey(policy.KeyPolicy)
	if err != nil {
		t.Fatal(err)
	}
	id := store.NewID("ca")
	if err := ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		profile := store.CAProfile{ID: id, Name: name, Source: store.CASourceVernimp, Environment: environment, Created: ca.Clock.Now()}
		if err := ca.CreateRoot(ctx, tx, profile, policy); err != nil {
			return err
		}
		return ca.ActivateRoot(ctx, tx, id, prepared)
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func testProfile(name, ca, kind string) Profile {
	return Profile{Name: name, CAID: ca, Identifiers: []string{"node.example.test"}, ValidityDays: 14, KeyTypes: []string{"ecdsa-p256"},
		Challenges: []string{kind}, ValidationNetworks: []string{"127.0.0.1"}, AccountOrdersPerHour: 30, ProfileOrdersPerHour: 120,
		AccountFailuresPerHour: 5, ProfileFailuresPerHour: 20}
}

func (f fixture) profile(t *testing.T, name, kind string) Profile {
	t.Helper()
	p, err := f.server.CreateProfile(f.ctx, "admin", testProfile(name, f.caID, kind))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (f fixture) core(t *testing.T, p Profile, key crypto.Signer) *lego.Core {
	t.Helper()
	c, err := lego.New(f.http.Client(), "enrollment-test", p.Directory, "", key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (f fixture) eab(t *testing.T, p Profile) (EABKey, string) {
	t.Helper()
	id, secret, err := f.server.CreateEAB(f.ctx, "admin", p.ID, "test client")
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Zero()
	return id, encoding.EncodeToString(secret.Reveal())
}

func (f fixture) enroll(t *testing.T, p Profile) (*lego.Core, acme.ExtendedAccount) {
	t.Helper()
	c := f.core(t, p, newKey(t, elliptic.P256()))
	id, key := f.eab(t, p)
	a, err := c.Accounts.NewEAB(acme.Account{TermsOfServiceAgreed: true}, id.ID, key)
	if err != nil {
		t.Fatalf("EAB registration failed: %v", err)
	}
	return c, a
}

func newKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func csrDER(t *testing.T, key crypto.Signer, hosts ...string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: hosts}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func wantProblem(t *testing.T, err error, typ string) {
	t.Helper()
	var p *acme.ProblemDetails
	if !errors.As(err, &p) || p.Type != "urn:ietf:params:acme:error:"+typ {
		t.Fatalf("want ACME %s, got %v", typ, err)
	}
}

func advanceProof(t *testing.T, f fixture, core *lego.Core, kind string, present func(string, string)) {
	t.Helper()
	o, err := core.Orders.New([]string{"node.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := core.Authorizations.Get(o.Authorizations[0])
	if err != nil || len(a.Challenges) != 1 || a.Challenges[0].Type != kind {
		t.Fatalf("authorization: %+v, %v", a, err)
	}
	ch := a.Challenges[0]
	keyAuth, err := core.GetKeyAuthorization(ch.Token)
	if err != nil {
		t.Fatal(err)
	}
	present(ch.Token, keyAuth)
	started, err := core.Challenges.New(ch.URL)
	if err != nil || started.Status != "processing" || started.AuthorizationURL != o.Authorizations[0] {
		t.Fatalf("start challenge: %+v, %v", started, err)
	}
	f.tick(t)
	proved, err := core.Challenges.Get(ch.URL)
	if err != nil || proved.Status != "valid" {
		t.Fatalf("poll challenge: %+v, %v", proved, err)
	}
	leafKey := newKey(t, elliptic.P256())
	_, err = core.Orders.UpdateForCSR(o.Finalize, csrDER(t, newKey(t, elliptic.P384()), "node.example.test"))
	wantProblem(t, err, "badCSR")
	_, err = core.Orders.UpdateForCSR(o.Finalize, csrDER(t, leafKey, "another.example.test"))
	wantProblem(t, err, "badCSR")
	leaked := newKey(t, elliptic.P256())
	f.markLeaked(t, leaked)
	_, err = core.Orders.UpdateForCSR(o.Finalize, csrDER(t, leaked, "node.example.test"))
	wantProblem(t, err, "badCSR")
	if !strings.Contains(err.Error(), cause.KeyLeakedReason()) {
		t.Fatalf("the client hears %v", err)
	}
	// The order stays ready for a CSR with another key.
	der := csrDER(t, leafKey, "node.example.test")
	o, err = core.Orders.UpdateForCSR(o.Finalize, der)
	if err != nil || o.Status != "valid" || o.Certificate == "" {
		t.Fatalf("finalize: %+v, %v", o, err)
	}
	repeat, err := core.Orders.UpdateForCSR(o.Finalize, der)
	if err != nil || repeat.Certificate != o.Certificate {
		t.Fatalf("repeat finalize: %+v, %v", repeat, err)
	}
	_, err = core.Orders.UpdateForCSR(o.Finalize, csrDER(t, newKey(t, elliptic.P256()), "node.example.test"))
	wantProblem(t, err, "badCSR")
	chain, _, err := core.Certificates.Get(o.Certificate, true)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := pki.ParseCertificatesPEM(chain)
	if err != nil || len(certs) != 2 || certs[0].CheckSignatureFrom(certs[1]) != nil ||
		!certs[0].PublicKey.(*ecdsa.PublicKey).Equal(leafKey.Public()) {
		t.Fatalf("unexpected full certificate chain: count %d, error %v", len(certs), err)
	}
	revoke := acme.RevokeCertMessage{Certificate: encoding.EncodeToString(certs[0].Raw)}
	profiles, err := f.server.Profiles(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	profile := profiles[0]
	other, _ := f.enroll(t, profile)
	wantProblem(t, other.Certificates.Revoke(revoke), "unauthorized")
	wantProblem(t, f.core(t, profile, newKey(t, elliptic.P256())).Certificates.Revoke(revoke), "unauthorized")
	if kind == tlsALPN01 {
		core = f.core(t, profile, leafKey) // revoke using the certificate key
	}
	if err := core.Certificates.Revoke(revoke); err != nil {
		t.Fatal(err)
	}
	wantProblem(t, core.Certificates.Revoke(revoke), "alreadyRevoked")
	if err := f.server.ca.RefreshCRLs(f.ctx); err != nil {
		t.Fatal(err)
	}
	g, err := store.ActiveIssuingCAGeneration(f.ctx, f.server.db(), f.caID)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(g.CRLDER)
	if err != nil || crl.CheckSignatureFrom(certs[1]) != nil || len(crl.RevokedCertificateEntries) != 1 ||
		crl.RevokedCertificateEntries[0].SerialNumber.Cmp(certs[0].SerialNumber) != 0 {
		t.Fatalf("certificate missing from signed CRL: %v", err)
	}
}

// markLeaked reports the key at a certificate that has nothing else to do with it.
func (f fixture) markLeaked(t *testing.T, key crypto.Signer) {
	t.Helper()
	other, err := f.server.PrepareCSR(f.ctx, "admin", CSRInput{CAID: f.caID, ValidityDays: 7, PEM: csrPEM(t, newKey(t, elliptic.P256()))})
	if err != nil {
		t.Fatal(err)
	}
	print, err := pki.PublicKeyFingerprint(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.MarkLeaked(f.ctx, f.server.db(), other.CertificateID, print, "admin", f.server.now()); err != nil {
		t.Fatal(err)
	}
}

func csrPEM(t *testing.T, key crypto.Signer) string {
	t.Helper()
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER(t, key, "node.example.test")}))
}

func (f fixture) tick(t *testing.T) {
	t.Helper()
	count, err := f.eng.Tick(f.ctx)
	if err != nil || count != 1 {
		t.Fatalf("validation job: started %d, error %v", count, err)
	}
}

func TestLegoLoopbackEnrollment(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{http01, dns01, tlsALPN01} {
		t.Run(kind, func(t *testing.T) {
			var want atomic.Pointer[string]
			var token atomic.Pointer[string]
			var tlsProof atomic.Pointer[tls.Certificate]
			dnsAddr := testResolver(t, &want)
			htt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := token.Load(); got != nil && r.URL.Path == "/.well-known/acme-challenge/"+*got {
					_, _ = io.WriteString(w, *want.Load()+"\n")
					return
				}
				http.NotFound(w, r)
			}))
			t.Cleanup(htt.Close)
			tlsTest := httptest.NewUnstartedServer(http.NotFoundHandler())
			tlsTest.TLS = &tls.Config{NextProtos: []string{"acme-tls/1"}, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				if c := tlsProof.Load(); c != nil {
					return c, nil
				}
				return nil, errors.New("no proof presented")
			}}
			tlsTest.StartTLS()
			t.Cleanup(tlsTest.Close)
			_, httpPort, _ := net.SplitHostPort(htt.Listener.Addr().String())
			_, tlsPort, _ := net.SplitHostPort(tlsTest.Listener.Addr().String())
			n := proofNetwork{clock: clock.Real(), resolvers: []string{dnsAddr}, httpPort: httpPort, tlsPort: tlsPort, guard: netguard.Guard{LoopbackForTests: true}}
			f := setup(t, n.clock, n.validate)
			p := f.profile(t, "Internal servers", kind)
			c, _ := f.enroll(t, p)
			advanceProof(t, f, c, kind, func(challenge, value string) {
				switch kind {
				case http01:
					want.Store(&value)
					token.Store(&challenge)
				case dns01:
					sum := sha256.Sum256([]byte(value))
					digest := encoding.EncodeToString(sum[:])
					want.Store(&digest)
				case tlsALPN01:
					cert, err := tlsalpn01.ChallengeCert("node.example.test", value)
					if err != nil {
						t.Fatal(err)
					}
					tlsProof.Store(cert)
				}
			})
		})
	}
}

func testResolver(t *testing.T, want *atomic.Pointer[string]) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started, done := make(chan struct{}), make(chan error, 1)
	srv := &dns.Server{Listener: l, NotifyStartedFunc: func() { close(started) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		ans := new(dns.Msg).SetReply(q)
		if len(q.Question) == 1 {
			question := q.Question[0]
			header := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: 5}
			switch {
			case question.Name == "node.example.test." && question.Qtype == dns.TypeA:
				ans.Answer = []dns.RR{&dns.A{Hdr: header, A: net.IPv4(127, 0, 0, 1)}}
			case question.Name == "_acme-challenge.node.example.test." && question.Qtype == dns.TypeTXT:
				if content := want.Load(); content != nil {
					ans.Answer = []dns.RR{&dns.TXT{Hdr: header, Txt: []string{*content}}}
				}
			}
		}
		_ = w.WriteMsg(ans)
	})}
	go func() { done <- srv.ActivateAndServe() }()
	select {
	case <-started:
	case err := <-done:
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = srv.Shutdown()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return l.Addr().String()
}

func TestACMEAccessGuards(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	f := setup(t, clk, func(context.Context, Profile, Proof) error { return nil })
	p := f.profile(t, "A", dns01)
	q := f.profile(t, "B", dns01)
	t.Run("EAB scope and consumption", func(t *testing.T) {
		c := f.core(t, p, newKey(t, elliptic.P256()))
		_, err := c.Accounts.New(acme.Account{})
		wantProblem(t, err, "externalAccountRequired")
		id, key := f.eab(t, p)
		_, err = c.Accounts.NewEAB(acme.Account{}, id.ID, encoding.EncodeToString(make([]byte, 32)))
		wantProblem(t, err, "unauthorized")
		foreign := f.core(t, q, newKey(t, elliptic.P256()))
		_, err = foreign.Accounts.NewEAB(acme.Account{}, id.ID, key)
		wantProblem(t, err, "unauthorized")
		a, err := c.Accounts.NewEAB(acme.Account{}, id.ID, key)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.core(t, p, newKey(t, elliptic.P256())).Accounts.NewEAB(acme.Account{}, id.ID, key)
		wantProblem(t, err, "unauthorized")
		if err := f.server.RevokeEAB(f.ctx, "admin", p.ID, id.ID); err != nil {
			t.Fatal(err)
		}
		_, err = c.Accounts.Get(a.Location)
		wantProblem(t, err, "unauthorized")
		unused, unusedSecret := f.eab(t, p)
		if err := f.server.RevokeEAB(f.ctx, "admin", p.ID, unused.ID); err != nil {
			t.Fatal(err)
		}
		_, err = f.core(t, p, newKey(t, elliptic.P256())).Accounts.NewEAB(acme.Account{}, unused.ID, unusedSecret)
		wantProblem(t, err, "unauthorized")
	})
	t.Run("order admission", func(t *testing.T) {
		c, _ := f.enroll(t, p)
		_, err := c.Orders.New([]string{"outside.example.test"})
		wantProblem(t, err, "rejectedIdentifier")
		var auditCount int
		if err := f.server.db().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action='acme.order_rejected'").Scan(&auditCount); err != nil || auditCount != 1 {
			t.Fatalf("rejected order audit count %d, error %v", auditCount, err)
		}
		o, err := c.Orders.New([]string{"node.example.test"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Orders.UpdateForCSR(o.Finalize, csrDER(t, newKey(t, elliptic.P256()), "node.example.test"))
		wantProblem(t, err, "orderNotReady")
		other, _ := f.enroll(t, p)
		_, err = other.Orders.Get(o.Location)
		wantProblem(t, err, "unauthorized")
	})
	t.Run("replayed and expired nonce", func(t *testing.T) {
		key := newKey(t, elliptic.P256())
		url := f.server.base(p.ID) + "/new-account"
		nonce, err := f.server.createNonce(f.ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		signed := signJWS(t, key, nonce, url, "", []byte("{}"))
		wantProblem(t, sendJWS(t, f, url, signed), "externalAccountRequired")
		wantProblem(t, sendJWS(t, f, url, signed), "badNonce")
		later, err := f.server.createNonce(f.ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		clk.Advance(nonceLifetime)
		wantProblem(t, sendJWS(t, f, url, signJWS(t, key, later, url, "", []byte("{}"))), "badNonce")
	})
}

func signJWS(t *testing.T, key *ecdsa.PrivateKey, nonce, url, kid string, payload []byte) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithHeader("url", url)
	if nonce != "" {
		opts.WithHeader("nonce", nonce)
	}
	var signingKey any = key
	if kid == "" {
		opts.EmbedJWK = true
	} else {
		opts.WithHeader("kid", kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: signingKey}, opts)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	return sig.FullSerialize()
}

func sendJWS(t *testing.T, f fixture, url, signed string) error {
	t.Helper()
	resp, err := f.http.Client().Post(url, "application/jose+json", strings.NewReader(signed))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 400 {
		return nil
	}
	var p acme.ProblemDetails
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		t.Fatal(err)
	}
	return &p
}

func TestValidationFailureAndIntent(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	var s *Server
	var calls int
	f := setup(t, clk, func(ctx context.Context, _ Profile, _ Proof) error {
		calls++
		var state string
		err := s.db().QueryRowContext(ctx, "SELECT state FROM steps WHERE name=?", validationStep).Scan(&state)
		if err != nil || state != engine.StepIntended {
			t.Errorf("validation without intent: %q, %v", state, err)
		}
		return remote.Errorf(remote.Unknown, "test validation timeout")
	})
	s = f.server
	f.eng.Policy.MaxAttempts = 2
	p := f.profile(t, "Intent", dns01)
	c, _ := f.enroll(t, p)
	o, err := c.Orders.New([]string{"node.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.Authorizations.Get(o.Authorizations[0])
	if err != nil {
		t.Fatal(err)
	}
	u := a.Challenges[0].URL
	if _, err := c.Challenges.New(u); err != nil {
		t.Fatal(err)
	}
	f.tick(t)
	clk.Advance(time.Hour)
	f.tick(t)
	state, err := c.Challenges.Get(u)
	if err != nil || state.Status != "invalid" || calls != 2 {
		t.Fatalf("challenge %s, calls %d, error %v", state.Status, calls, err)
	}
	var recorded int
	err = s.db().QueryRow("SELECT COUNT(*) FROM acmes_validation_failures").Scan(&recorded)
	if err != nil || recorded != 2 {
		t.Fatalf("failure count %d, error %v", recorded, err)
	}
}

func TestACMEValidationReconcilesCommittedProof(t *testing.T) {
	t.Parallel()
	calls := 0
	f := setup(t, clock.Real(), func(context.Context, Profile, Proof) error {
		calls++
		return nil
	})
	p := f.profile(t, "Recovered", dns01)
	c, _ := f.enroll(t, p)
	o, err := c.Orders.New([]string{"node.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.Authorizations.Get(o.Authorizations[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Challenges.New(a.Challenges[0].URL); err != nil {
		t.Fatal(err)
	}
	f.eng.Crash = func(kind, step string, point engine.CrashPoint) bool {
		return kind == validationKind && step == validationStep && point == engine.BeforeOutcome
	}
	if _, err := f.eng.Tick(f.ctx); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("want simulated crash, got %v", err)
	}
	f.eng.Crash = nil
	f.tick(t)
	ch, err := c.Challenges.Get(a.Challenges[0].URL)
	if err != nil || ch.Status != "valid" || calls != 1 {
		t.Fatalf("recovered challenge status %s, error %v, proof reads %d", ch.Status, err, calls)
	}
}

func TestACMEValidationDiscardsProofAfterRevocation(t *testing.T) {
	t.Parallel()
	var s *Server
	var profile, credential string
	f := setup(t, clock.Real(), func(ctx context.Context, _ Profile, _ Proof) error {
		if err := s.RevokeEAB(ctx, "admin", profile, credential); err != nil {
			t.Error(err)
		}
		return nil
	})
	s = f.server
	p := f.profile(t, "Revoked validation", dns01)
	profile = p.ID
	id, secret := f.eab(t, p)
	credential = id.ID
	c := f.core(t, p, newKey(t, elliptic.P256()))
	if _, err := c.Accounts.NewEAB(acme.Account{}, id.ID, secret); err != nil {
		t.Fatal(err)
	}
	o, err := c.Orders.New([]string{"node.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.Authorizations.Get(o.Authorizations[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Challenges.New(a.Challenges[0].URL); err != nil {
		t.Fatal(err)
	}
	f.tick(t)
	var valid int
	if err := s.db().QueryRow("SELECT COUNT(*) FROM acmes_challenges WHERE validated_ms IS NOT NULL").Scan(&valid); err != nil || valid != 0 {
		t.Fatalf("validation persisted after revocation: %d (%v)", valid, err)
	}
}

func TestMachineCSRPreparation(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	key := newKey(t, elliptic.P256())
	const node = "node.example.test"
	prepare := func(caID, expected string, names ...string) (CSRPreview, error) {
		return f.server.PrepareCSR(f.ctx, "admin", CSRInput{
			CAID: caID, MachineDNSName: &expected, ValidityDays: 7,
			PEM: string(pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE REQUEST", Bytes: csrDER(t, key, names...),
			})),
		})
	}
	if _, err := prepare(f.caID, node, node); !errors.Is(err, ErrInput) {
		t.Fatalf("server-only issuer: %v", err)
	}
	for _, usage := range []string{"tls_client", "tls_both"} {
		id := newRootWithUsage(t, f.server.ca, f.ctx, usage, store.EnvLab, usage)
		for _, tc := range []struct {
			expected string
			names    []string
		}{
			{"", []string{node}},
			{"other.example.test", []string{node}},
			{"*.example.test", []string{"*.example.test"}},
			{node, []string{node, "alias.example.test"}},
		} {
			if _, err := prepare(id, tc.expected, tc.names...); !errors.Is(err, ErrInput) {
				t.Fatalf("expected refusal for %v, got %v", tc, err)
			}
		}
		draft, err := prepare(id, strings.ToUpper(node), node)
		if err != nil {
			t.Fatal(err)
		}
		read, err := f.server.CSRRequest(f.ctx, draft.CertificateID)
		if err != nil || read.CAID != id || len(read.Names) != 1 || read.Names[0] != node || read.VersionID != "" {
			t.Fatalf("unsigned draft: %+v, %v", read, err)
		}
		// The separate, explicit lab signing step uses the CA defaults and
		// the public key from the CSR, including for dual-purpose profiles.
		signed, err := f.server.SignCSR(f.ctx, "admin", draft.CertificateID)
		if err != nil {
			t.Fatal(err)
		}
		der, _, err := f.server.DownloadCSR(f.ctx, "admin", draft.CertificateID, "der")
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if signed.VersionID == "" || !key.PublicKey.Equal(leaf.PublicKey) || !slices.Equal(leaf.DNSNames, []string{node}) ||
			!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
			slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) != (usage == "tls_both") {
			t.Fatalf("wrong key, identity or EKU for %s", usage)
		}
	}
	var drafts int
	if err := f.server.db().QueryRow("SELECT COUNT(*) FROM csr_enrollments WHERE source='csr'").Scan(&drafts); err != nil || drafts != 2 {
		t.Fatalf("want only the two accepted drafts, got %d: %v", drafts, err)
	}
}

func TestManualCSRKeyless(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	request := CSRInput{CAID: f.caID, ValidityDays: 7, PEM: string(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: csrDER(t, newKey(t, elliptic.P256()), "node.example.test"),
	}))}
	checked, err := f.server.PrepareCSR(f.ctx, "admin", request)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := f.server.SignCSR(f.ctx, "admin", checked.CertificateID)
	if err != nil {
		t.Fatal(err)
	}
	repeat, err := f.server.SignCSR(f.ctx, "admin", checked.CertificateID)
	if err != nil || repeat.VersionID != issued.VersionID {
		t.Fatalf("replayed signing: %+v, %v", repeat, err)
	}
	version, err := store.GetVersion(f.ctx, f.server.db(), issued.VersionID)
	if err != nil || version.KeySecretID != "" {
		t.Fatalf("keyless inventory: key present %v, error %v", version.KeySecretID != "", err)
	}
	for _, fmt := range []string{"der", "pem"} {
		data, mime, err := f.server.DownloadCSR(f.ctx, "viewer", issued.CertificateID, fmt)
		if err != nil || len(data) == 0 || mime == "" {
			t.Fatalf("download %s: %v", fmt, err)
		}
	}
}

// The person who submits a CSR hears it at once. One that was prepared before the
// report is not signed.
func TestManualCSRWithALeakedKey(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	key := newKey(t, elliptic.P256())
	request := CSRInput{CAID: f.caID, ValidityDays: 7, PEM: csrPEM(t, key)}
	prepared, err := f.server.PrepareCSR(f.ctx, "admin", request)
	if err != nil {
		t.Fatal(err)
	}
	f.markLeaked(t, key)
	_, again := f.server.PrepareCSR(f.ctx, "admin", request)
	_, signed := f.server.SignCSR(f.ctx, "admin", prepared.CertificateID)
	for _, err := range []error{again, signed} {
		if !errors.Is(err, ErrInput) || !strings.Contains(err.Error(), cause.KeyLeakedReason()) {
			t.Errorf("refusal: %v", err)
		}
	}
	var versions int
	if err := f.server.db().QueryRow("SELECT count(*) FROM versions").Scan(&versions); err != nil || versions != 0 {
		t.Errorf("%d versions, %v", versions, err)
	}
}
