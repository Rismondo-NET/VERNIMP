package acme

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func recoveryIssuer(t *testing.T, ca store.CAProfile, providers ...*cleanupDNS) (*Issuer, engine.Job) {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "recovery.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	kek := make([]byte, vault.KeySize)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(1, kek)
	clear(kek)
	if err != nil {
		t.Fatal(err)
	}
	lab, err := netguard.ParseAddressList([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(clock.Real().Now())
	aud := audit.New(db, clk)
	s := &Issuer{DB: db, Clock: clk, Audit: aud, Keys: &keystore.Keystore{Vault: v, Clock: clk},
		Approvals: &approval.Service{DB: db, Clock: clk, Audit: aud}, Log: slog.New(slog.DiscardHandler),
		Guard: &netguard.Guard{}, Environments: authz.Environments{LabDevices: lab}}
	ca.ID, ca.Name, ca.Environment, ca.Created, ca.AllowLoopback = "ca", "ca", store.EnvLab, clk.Now(), true
	if err := store.CreateCAProfile(ctx, db.SQL(), ca); err != nil {
		t.Fatal(err)
	}
	cert := store.Certificate{ID: "cert", Name: "cert", CAProfileID: ca.ID, Names: []string{"renew.example.test"}, KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, Created: clk.Now()}
	var defs []dnsprovider.Definition
	for _, p := range providers {
		defs = append(defs, dnsprovider.Definition{ID: p.id, LabOnly: true, New: func(vault.Secret, dnsprovider.Env) (dnsprovider.Provider, error) { return p, nil }})
		secret := vault.SecretString(rand.Text())
		id, err := s.Keys.Put(ctx, db.SQL(), p.id, keystore.PurposeDNSCredential, secret)
		secret.Zero()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.CreateDNSProfile(ctx, db.SQL(), store.DNSProfile{ID: p.id, Name: p.id, Provider: p.id,
			Zones: []string{p.id + ".test"}, CredentialSecretID: id, Environment: store.EnvLab, Created: clk.Now()}); err != nil {
			t.Fatal(err)
		}
		cert.DNSProfileIDs = append(cert.DNSProfileIDs, p.id)
	}
	s.DNS = dnsprovider.NewRegistry(defs...)
	if err := store.CreateCertificate(ctx, db.SQL(), cert); err != nil {
		t.Fatal(err)
	}
	job, _, err := engine.New(db, clk, aud, s.Log).Submit(ctx, engine.JobSpec{Kind: Kind, SubjectType: "certificate", SubjectID: cert.ID,
		IdempotencyKey: "renewal", Params: map[string]string{ParamCertificate: cert.ID, "action": approval.ActionRenew}})
	if err != nil {
		t.Fatal(err)
	}
	return s, job
}

func TestLostRegistrationWithoutBindingLooksUpSavedKey(t *testing.T) {
	ctx := t.Context()
	ca := pebbletest.Start(t)
	s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: ca.DirectoryURL, TLSRootsPEM: ca.TLSRootsPEM})
	ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.DropAfterServing})
	if err := s.account(ctx, job); err == nil {
		t.Fatal("expected a lost registration reply")
	}
	before, err := store.GetCAProfile(ctx, s.DB.SQL(), "ca")
	if err != nil || before.AccountKeySecretID == "" || before.AccountURL != "" {
		t.Fatalf("want only a saved key after the lost reply: %v", err)
	}
	if err := s.account(ctx, job); err != nil {
		t.Fatal(err)
	}
	after, err := store.GetCAProfile(ctx, s.DB.SQL(), "ca")
	if err != nil || after.AccountURL == "" || before.AccountKeySecretID != after.AccountKeySecretID {
		t.Fatalf("did not recover the account of the saved key: %v", err)
	}
	if calls, lookups := ca.Requests(pebbletest.PathAccount), ca.Lookups(); calls != 2 || lookups != 1 {
		t.Fatalf("got %d account calls with %d lookups, want registration followed by one lookup", calls, lookups)
	}
}

// eabIssuer is recoveryIssuer at a CA that registers only with an External
// Account Binding, the profile holding a generated test credential.
func eabIssuer(t *testing.T) (*Issuer, engine.Job, *pebbletest.Server) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	hmac := base64.RawURLEncoding.EncodeToString(raw)
	ca := pebbletest.StartEAB(t, 0, map[string]string{"kid-test": hmac})
	s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: ca.DirectoryURL, TLSRootsPEM: ca.TLSRootsPEM})
	secret := vault.SecretString(hmac)
	id, err := s.Keys.Put(t.Context(), s.DB.SQL(), "ca", PurposeEABKey, secret)
	secret.Zero()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.SQL().ExecContext(t.Context(), `UPDATE ca_profiles SET eab_kid='kid-test', eab_hmac_secret_id=? WHERE id='ca'`, id); err != nil {
		t.Fatal(err)
	}
	return s, job, ca
}

// A one-use EAB credential is spent by a registration whose answer is lost.
// The next attempt asks for the account of the saved key and never sends the
// credential a second time.
func TestLostOneUseEABRegistrationIsReadBack(t *testing.T) {
	ctx := t.Context()
	s, job, ca := eabIssuer(t)
	ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.DropAfterServing})
	if err := s.account(ctx, job); err == nil {
		t.Fatal("expected a lost registration reply")
	}
	if err := s.account(ctx, job); err != nil {
		t.Fatal(err)
	}
	p, err := store.GetCAProfile(ctx, s.DB.SQL(), "ca")
	if err != nil || p.AccountURL == "" {
		t.Fatalf("account not recovered: %v", err)
	}
	if r, l := ca.Registrations(), ca.Lookups(); r != 1 || l != 1 {
		t.Fatalf("%d registrations with the credential and %d lookups, want 1 and 1", r, l)
	}
}

// Review R2-1 meets a one-use credential: the CA refuses the look-up without a
// binding, so the spent credential goes out once more and is refused. The
// profile stops with the credential refused; nothing is sent again without a
// new credential. Recorded as a known limit, not a double registration.
func TestLostOneUseEABRegistrationAtACAThatWantsABindingToLookUp(t *testing.T) {
	ctx := t.Context()
	s, job, ca := eabIssuer(t)
	ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.DropAfterServing})
	ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.RespondWith, Status: 403,
		Body: `{"type":"urn:ietf:params:acme:error:externalAccountRequired","detail":"binding required","status":403}`})
	ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.RespondWith, Status: 403,
		Body: `{"type":"urn:ietf:params:acme:error:unauthorized","detail":"binding already used","status":403}`})
	if err := s.account(ctx, job); err == nil {
		t.Fatal("expected a lost registration reply")
	}
	err := s.account(ctx, job)
	if got := cause.Of(err); got.Code != cause.CAEABRejected {
		t.Fatalf("cause %q, err %v", got.Code, err)
	}
	if e, ok := remote.As(err); !ok || e.Kind != remote.Unauthorized {
		t.Fatalf("want an unauthorized refusal, got %v", err)
	}
	if r, l := ca.Registrations(), ca.Lookups(); r != 2 || l != 1 {
		t.Fatalf("%d registrations with the credential and %d lookups, want 2 and 1", r, l)
	}
	if p, err := store.GetCAProfile(ctx, s.DB.SQL(), "ca"); err != nil || p.AccountURL != "" || p.AccountKeySecretID == "" {
		t.Fatalf("want the saved key kept and no account recorded: %v", err)
	}
}

func TestAbandonProtectsUncollectedOrderAfterTerminalDownloadFailure(t *testing.T) {
	ctx := t.Context()
	s, job := recoveryIssuer(t, store.CAProfile{})
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,finalize_sent_ms,created_ms,updated_ms)
		VALUES('order','cert',?,'ca','finalizing','key',1,1,1)`, job.ID); err != nil {
		t.Fatal(err)
	}
	job.State = engine.JobFailed
	if err := s.Finished(ctx, job, stepDownload, remote.Errorf(remote.Terminal, "download refused")); err != nil {
		t.Fatal(err)
	}
	if err := s.Abandon(ctx, job.ID); !errors.Is(err, ErrFinalised) {
		t.Fatalf("a failed download can still have issued at the CA, got %v", err)
	}
	// A stored version settles the order even when cleanup failed. The
	// valid state keeps that fact after the version has been pruned.
	if err := store.CreateVersion(ctx, q, store.Version{ID: "issued", CertificateID: "cert", OrderID: "order", Created: s.Clock.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := s.Abandon(ctx, job.ID); err != nil {
		t.Fatalf("stored version still blocks renewal: %v", err)
	}
	if err := s.setOrderState(ctx, q, "order", orderValid); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `DELETE FROM versions WHERE id='issued'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Abandon(ctx, job.ID); err != nil {
		t.Fatalf("pruned version still blocks renewal: %v", err)
	}
}

func TestSubmittedOrderNeedsExplicitInvalidStatusBeforeReplacement(t *testing.T) {
	for _, step := range []string{"finalize", "reconcile", "download"} {
		t.Run(step, func(t *testing.T) {
			ctx := t.Context()
			ca := pebbletest.Start(t)
			s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: ca.DirectoryURL, TLSRootsPEM: ca.TLSRootsPEM})
			if err := s.account(ctx, job); err != nil {
				t.Fatal(err)
			}
			if err := s.order(ctx, job); err != nil {
				t.Fatal(err)
			}
			if _, err := s.DB.SQL().ExecContext(ctx, `UPDATE acme_orders SET state='finalizing',finalize_sent_ms=? WHERE job_id=?`,
				store.Ms(s.Clock.Now()), job.ID); err != nil {
				t.Fatal(err)
			}
			read := func() error {
				switch step {
				case "finalize":
					return s.finalize(ctx, job)
				case "reconcile":
					_, err := s.reconcileFinalize(ctx, job)
					return err
				default:
					return s.download(ctx, job)
				}
			}
			ca.Inject(pebbletest.Fault{Path: pebbletest.PathOrder, Mode: pebbletest.RespondRejected})
			if err := read(); remote.KindOf(err) != remote.Terminal {
				t.Fatalf("want a refused read: %v", err)
			}
			if err := s.Abandon(ctx, job.ID); !errors.Is(err, ErrFinalised) {
				t.Fatalf("a refused read says nothing about issuance: %v", err)
			}
			ca.Inject(pebbletest.Fault{Path: pebbletest.PathOrder, Mode: pebbletest.RespondWith, Status: 200, Body: `{"status":"invalid"}`})
			if err := read(); remote.KindOf(err) != remote.Terminal {
				t.Fatalf("want a terminally invalid order: %v", err)
			}
			if err := s.Abandon(ctx, job.ID); err != nil {
				t.Fatalf("a confirmed invalid order cannot be collected: %v", err)
			}
			if sent, err := s.Finalised(ctx, job.ID); err != nil || !sent || ca.Requests(pebbletest.PathFinalize) != 0 {
				t.Fatalf("invalid order lost its original submission or sent another: %v", err)
			}
		})
	}
}

func TestQueuedReplacementCannotOrderOrFinalizeOverFailedDownload(t *testing.T) {
	for _, step := range []string{stepOrder, stepFinalize} {
		t.Run(step, func(t *testing.T) {
			ctx := t.Context()
			ca := pebbletest.Start(t)
			s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: ca.DirectoryURL, TLSRootsPEM: ca.TLSRootsPEM})
			if err := s.account(ctx, job); err != nil {
				t.Fatal(err)
			}
			// A replacement queued before the upgrade may already have its
			// own open order. The earlier failed download released the lock.
			act := s.order
			if step == stepFinalize {
				if err := s.order(ctx, job); err != nil {
					t.Fatal(err)
				}
				ca.Inject(pebbletest.Fault{Path: pebbletest.PathOrder, Mode: pebbletest.RespondWith, Status: 200, Body: `{"status":"ready"}`})
				act = s.finalize
			}
			if _, err := s.DB.SQL().ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,finalize_sent_ms,created_ms,updated_ms)
				VALUES('original','cert','previous','ca','failed','key',1,1,1)`); err != nil {
				t.Fatal(err)
			}
			orders := ca.Requests(pebbletest.PathNewOrder)
			err := act(ctx, job)
			if remote.KindOf(err) != remote.Terminal || ca.Requests(pebbletest.PathNewOrder) != orders || ca.Requests(pebbletest.PathFinalize) != 0 {
				t.Fatalf("replacement bypassed the failed download: orders %d, finalizations %d, err %v",
					ca.Requests(pebbletest.PathNewOrder)-orders, ca.Requests(pebbletest.PathFinalize), err)
			}
			if sent, err := s.Finalised(ctx, job.ID); err != nil || sent {
				t.Fatalf("refused replacement recorded a submission: %v", err)
			}
			// A second job already queued on an older server must still be
			// blocked after recovery of the previous order changes inventory.
			q := s.DB.SQL()
			if _, err := q.ExecContext(ctx, `UPDATE acme_orders SET state='valid' WHERE id='original';
				UPDATE jobs SET idempotency_key='issue:cert:after:none:0',state='running' WHERE id=?`, job.ID); err != nil {
				t.Fatal(err)
			}
			if err := store.CreateVersion(ctx, q, store.Version{ID: "recovered", OrderID: "original", CertificateID: "cert", Created: s.Clock.Now()}); err != nil {
				t.Fatal(err)
			}
			if step == stepFinalize {
				ca.Inject(pebbletest.Fault{Path: pebbletest.PathOrder, Mode: pebbletest.RespondWith, Status: 200, Body: `{"status":"ready"}`})
			}
			if err := act(ctx, job); remote.KindOf(err) != remote.Terminal || ca.Requests(pebbletest.PathNewOrder) != orders || ca.Requests(pebbletest.PathFinalize) != 0 {
				t.Fatalf("queued replacement ignored the newly collected version: %v", err)
			}

		})
	}
}

func TestOlderQueuedDownloadCannotPromoteOverRecoveredVersion(t *testing.T) {
	ctx := t.Context()
	ca := pebbletest.Start(t)
	s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: ca.DirectoryURL, TLSRootsPEM: ca.TLSRootsPEM})
	if err := s.account(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := s.order(ctx, job); err != nil {
		t.Fatal(err)
	}
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='running',idempotency_key='force:cert:legacy';
		UPDATE acme_orders SET state='finalizing',finalize_sent_ms=1;
		INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,finalize_sent_ms,created_ms,updated_ms)
		VALUES('newer','cert','other','ca','valid','key',1,1,1)`); err != nil {
		t.Fatal(err)
	}
	before := ca.Requests(pebbletest.PathOrder)
	if err := s.download(ctx, job); remote.KindOf(err) != remote.Terminal || ca.Requests(pebbletest.PathOrder) != before {
		t.Fatalf("older download could promote over a newer version: %v", err)
	}
	// A legacy force job may lack a baseline version. Even with a clock
	// setback, the later collected order still closes its unsent retry.
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='failed';
		UPDATE acme_orders SET state='failed',finalize_sent_ms=NULL WHERE job_id=?`, job.ID); err != nil {
		t.Fatal(err)
	}
	if states, err := RecoveryStates(ctx, q, []string{job.ID}); err != nil || states[job.ID] != "closed" {
		t.Fatalf("older force retry was left open: %v", err)
	}
}

func TestInterruptedFinalizeResumesOnlyTheReadyOrder(t *testing.T) {
	ctx := t.Context()
	ca := pebbletest.Start(t)
	s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: ca.DirectoryURL, TLSRootsPEM: ca.TLSRootsPEM})
	if err := s.account(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := s.order(ctx, job); err != nil {
		t.Fatal(err)
	}
	// The first request never reached the CA. Only a fresh ready read
	// permits resending the CSR on the same order.
	ca.Inject(pebbletest.Fault{Path: pebbletest.PathOrder, Mode: pebbletest.RespondWith, Status: 200, Body: `{"status":"ready"}`, Times: 3})
	ca.Inject(pebbletest.Fault{Path: pebbletest.PathFinalize, Mode: pebbletest.DropBeforeServing})
	if err := s.finalize(ctx, job); remote.KindOf(err) != remote.Unknown {
		t.Fatalf("want unknown finalization: %v", err)
	}
	if done, err := s.reconcileFinalize(ctx, job); err != nil || done {
		t.Fatalf("ready order mistaken for a submitted one: %v", err)
	}
	ca.Inject(pebbletest.Fault{Path: pebbletest.PathFinalize, Mode: pebbletest.RespondWith, Status: 200, Body: `{"status":"processing"}`})
	if err := s.finalize(ctx, job); err != nil {
		t.Fatalf("original ready order blocked: %v", err)
	}
	ca.Inject(pebbletest.Fault{Path: pebbletest.PathOrder, Mode: pebbletest.RespondWith, Status: 200, Body: `{"status":"processing"}`, Times: 2})
	if done, err := s.reconcileFinalize(ctx, job); err != nil || !done {
		t.Fatalf("processing order must be collected without another submission: %v", err)
	}
	var wait *engine.Wait
	if err := s.download(ctx, job); !errors.As(err, &wait) {
		t.Fatalf("want a wait for issuance: %v", err)
	}
	if err := s.Abandon(ctx, job.ID); !errors.Is(err, ErrFinalised) || ca.Requests(pebbletest.PathNewOrder) != 1 || ca.Requests(pebbletest.PathFinalize) != 2 {
		t.Fatalf("lost or repeated a processing order: %v", err)
	}
}

type cleanupDNS struct {
	id              string
	err             error
	calls           int
	present, remove func(name, value string) error
	asked           chan struct{} // set: it is told of a call and never answers, only ends with its context
}

func (p *cleanupDNS) hang(ctx context.Context) error {
	p.asked <- struct{}{}
	<-ctx.Done()
	return ctx.Err()
}

func (p *cleanupDNS) Hosts() []string                 { return []string{"127.0.0.1:8443"} }
func (p *cleanupDNS) PropagationDelay() time.Duration { return 0 }
func (p *cleanupDNS) Present(ctx context.Context, name, value string) error {
	if p.asked != nil {
		return p.hang(ctx)
	}
	if p.present == nil {
		panic("unexpected write")
	}
	return p.present(name, value)
}
func (p *cleanupDNS) CleanUp(ctx context.Context, name, value string) error {
	if p.asked != nil {
		return p.hang(ctx)
	}
	if p.remove != nil {
		return p.remove(name, value)
	}
	if name != "_acme-challenge."+p.id+".test." || value != "value-"+p.id {
		panic("cleanup changed the journaled owner or value")
	}
	p.calls++
	return p.err
}

func TestDNSCredentialChangedBeforeJournalDefersPublication(t *testing.T) {
	ctx := t.Context()
	p := &cleanupDNS{id: "example"}
	s, job := recoveryIssuer(t, store.CAProfile{}, p)
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
		VALUES('current','cert',?,'ca','open','key',1,1)`, job.ID); err != nil {
		t.Fatal(err)
	}
	load := func() store.DNSProfile {
		t.Helper()
		profile, err := store.GetDNSProfile(ctx, q, p.id)
		if err != nil {
			t.Fatal(err)
		}
		return profile
	}
	target := dnsplan.Assignment{Record: "_acme-challenge.example.test.", Domain: "example.test"}
	calls := 0
	p.present = func(_, _ string) error { calls++; return nil }
	stale := load()
	rotateDNS(t, s, p.id)
	var wait *engine.Wait
	err := s.presentRecord(ctx, "current", target, "token-value", stale, typedProviders{})
	var records int
	if e := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM dns_records").Scan(&records); e != nil {
		t.Fatal(e)
	}
	if !errors.As(err, &wait) || wait.After <= 0 || calls != 0 || records != 0 {
		t.Fatalf("credential changed before intent: calls=%d records=%d err=%v", calls, records, err)
	}
	if err := s.presentRecord(ctx, "current", target, "token-value", load(), typedProviders{}); err != nil || calls != 1 {
		t.Fatalf("retry with current credential: calls=%d err=%v", calls, err)
	}
}

// One order at a time tries a credential that was not accepted yet. A provider
// that never answers it does not keep the others waiting for ever.
func TestDNSCallThatNeverReturnsFreesTheCredential(t *testing.T) {
	p := &cleanupDNS{id: "example", asked: make(chan struct{}, 1)}
	s, job := recoveryIssuer(t, store.CAProfile{}, p)
	q := s.DB.SQL()
	if _, err := q.ExecContext(t.Context(), `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
		VALUES('current','cert',?,'ca','open','key',1,1)`, job.ID); err != nil {
		t.Fatal(err)
	}
	profile, err := store.GetDNSProfile(t.Context(), q, p.id)
	if err != nil {
		t.Fatal(err)
	}
	present := func(ctx context.Context, name string) error {
		return s.presentRecord(ctx, "current", dnsplan.Assignment{Record: "_acme-challenge." + name + ".example.test.", Domain: name + ".example.test"}, "value-"+name, profile, typedProviders{})
	}
	// Without a limit it would only end with the test.
	ctx, cancel := clock.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	s.dnsLimit = 500 * time.Millisecond
	first := make(chan error, 1)
	go func() { first <- present(ctx, "a") }()
	<-p.asked
	var wait *engine.Wait
	if err := present(ctx, "b"); !errors.As(err, &wait) || !wait.Free {
		t.Fatalf("a second order used the same credential meanwhile: %v", err)
	}
	if err := <-first; ctx.Err() != nil || remote.KindOf(err) != remote.Unknown || cause.Of(err).Code != cause.DNSProviderUnreachable {
		t.Fatalf("the call that never returned: %v", err)
	}
	s.dnsLimit = time.Millisecond
	if err := present(ctx, "b"); errors.As(err, &wait) || len(p.asked) != 1 {
		t.Fatalf("the credential is still busy: %v", err)
	}
	<-p.asked
	if _, err := q.ExecContext(ctx, `UPDATE acme_orders SET state='failed' WHERE id='current'`); err != nil {
		t.Fatal(err)
	}
	if err := s.removeRecords(ctx, "current", ""); ctx.Err() != nil || remote.KindOf(err) != remote.Unknown || len(p.asked) != 1 {
		t.Fatalf("the clean-up that never returned: %v", err)
	}
}

func TestSlowDNSPublicationDoesNotConsumePropagationDelay(t *testing.T) {
	ctx := t.Context()
	ca := pebbletest.Start(t)
	p := &cleanupDNS{id: "example"}
	s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: ca.DirectoryURL, TLSRootsPEM: ca.TLSRootsPEM}, p)
	clk := s.Clock.(*clock.Fake)
	clk.Set(clk.Now().Truncate(time.Millisecond).Add(time.Millisecond))
	if _, err := s.DB.SQL().ExecContext(ctx, `UPDATE policy SET dns_fixed_delay_ms=10000`); err != nil {
		t.Fatal(err)
	}
	p.present = func(name, value string) error {
		clk.Advance(12 * time.Second)
		ca.SetTXT(name, value)
		return nil
	}
	if err := s.account(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := s.order(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := s.authorize(ctx, job); err != nil {
		t.Fatal(err)
	}
	var wait *engine.Wait
	if err := s.validate(ctx, job); !errors.As(err, &wait) || wait.After != 10*time.Second {
		t.Fatalf("expected the full delay after the provider finished, got %v", err)
	}
	// After an interruption the TXT could have disappeared. Present can
	// recreate it even though the original publication was journaled.
	ca.ClearTXT("_acme-challenge.renew.example.test.")
	if err := s.authorize(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := s.validate(ctx, job); !errors.As(err, &wait) || wait.After != 10*time.Second {
		t.Fatalf("expected the full delay after republication, got %v", err)
	}
	var created int
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action='dns.record.created'`).Scan(&created); err != nil || created != 1 {
		t.Fatalf("want one publication audit event, got %d: %v", created, err)
	}
	// A CA rejection during the wait ends validation immediately.
	ca.Inject(pebbletest.Fault{Path: pebbletest.PathOrder, Mode: pebbletest.RespondWith, Status: 200, Body: `{"status":"invalid"}`})
	if err := s.validate(ctx, job); remote.KindOf(err) != remote.Terminal {
		t.Fatalf("continued validation after the CA rejected the order: %v", err)
	}
}

func TestDelegatedAccountsAreReservedTogether(t *testing.T) {
	s, _ := recoveryIssuer(t, store.CAProfile{})
	ctx := t.Context()
	release, err := s.ReserveDelegatedDNS(ctx, "first", "b.", "b.")
	if err != nil {
		t.Fatal(err)
	}
	for _, order := range []string{"second", ""} {
		var wait *engine.Wait
		if _, err := s.ReserveDelegatedDNS(ctx, order, "b.", "a."); !errors.As(err, &wait) || wait.After <= 0 {
			t.Fatalf("overlapping operation did not wait: %v", err)
		}
	}
	// The conflicting request released a., without releasing b.
	other, err := s.ReserveDelegatedDNS(ctx, "", "a.")
	if err != nil {
		t.Fatal(err)
	}
	other()
	release()
	both, err := s.ReserveDelegatedDNS(ctx, "second", "a.", "b.")
	if err != nil {
		t.Fatal(err)
	}
	both()
}

func TestSweepAndReplacementSerializeIdenticalChallenge(t *testing.T) {
	ctx := t.Context()
	ca := pebbletest.Start(t)
	p := &cleanupDNS{id: "example"}
	s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: ca.DirectoryURL, TLSRootsPEM: ca.TLSRootsPEM}, p)
	if err := s.account(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := s.order(ctx, job); err != nil {
		t.Fatal(err)
	}
	var published bool
	p.present = func(name, value string) error {
		published = true
		return nil
	}
	// Give the abandoned job the exact challenge that the lab CA will
	// offer this pending authorization again.
	if err := s.authorize(ctx, job); err != nil || !published {
		t.Fatalf("prepare pending challenge: %v", err)
	}
	old, _, err := engine.New(s.DB, s.Clock, s.Audit, s.Log).Submit(ctx, engine.JobSpec{
		Kind: Kind, SubjectType: "certificate", SubjectID: "cert", IdempotencyKey: "old", Params: job.Params})
	if err != nil {
		t.Fatal(err)
	}
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='cancelled' WHERE id=?`, old.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
		VALUES('old','cert',?,'ca','abandoned','key',1,1)`, old.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `UPDATE dns_records SET order_id='old'`); err != nil {
		t.Fatal(err)
	}
	published = false
	var removing bool
	p.remove = func(name, value string) error {
		removing = true
		// The provider has accepted the removal but has not applied it.
		// Run the competing publisher precisely inside that interval.
		var wait *engine.Wait
		if err := s.authorize(ctx, job); !errors.As(err, &wait) || published {
			t.Errorf("replacement published during removal: published=%v, error=%v", published, err)
		}
		return nil
	}
	if err := s.Sweep(ctx); err != nil || !removing {
		t.Fatalf("sweep did not reach provider: %v", err)
	}
	if err := s.authorize(ctx, job); err != nil || !published {
		t.Fatalf("replacement did not publish after removal: %v", err)
	}
}

func TestCleanupRechecksLiveChallengeAfterSelectingRecords(t *testing.T) {
	ctx := t.Context()
	p := &cleanupDNS{id: "shared"}
	s, job := cleanupOrder(t, p)
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
		VALUES('new','cert','next','ca','open','key',2,2)`); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms)
		SELECT 'later','old',dns_profile_id,name,'later','created',1,1 FROM dns_records WHERE id='shared'`); err != nil {
		t.Fatal(err)
	}
	p.remove = func(name, value string) error {
		if value == "later" {
			t.Fatal("removed a challenge claimed by a new order during cleanup")
		}
		_, err := q.ExecContext(ctx, `INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms)
			SELECT 'active','new',dns_profile_id,name,value,'planned',2,2 FROM dns_records WHERE id='later'`)
		return err
	}
	if err := s.cleanup(ctx, job); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM dns_records WHERE value='later' AND state<>'removed'`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("expected the new intent and the deferred cleanup, got %d: %v", count, err)
	}
}

func rotateDNS(t *testing.T, s *Issuer, profile string) {
	t.Helper()
	ctx := t.Context()
	secret := vault.SecretString(rand.Text())
	defer secret.Zero()
	id, err := s.Keys.Put(ctx, s.DB.SQL(), profile, keystore.PurposeDNSCredential, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetDNSCredential(ctx, s.DB.SQL(), profile, id); err != nil {
		t.Fatal(err)
	}
}

func checkDNSReplacement(t *testing.T, s *Issuer, profile string, wantRejections int) {
	t.Helper()
	ctx := t.Context()
	p, err := store.GetDNSProfile(ctx, s.DB.SQL(), profile)
	if err != nil || p.Status != store.StatusOK {
		t.Errorf("stale refusal blocked the replacement credential: %s, %v", p.Status, err)
	}
	var events int
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='credential.rejected' AND object_id=?`, profile).Scan(&events); err != nil || events != wantRejections {
		t.Errorf("got %d rejection events, want %d: %v", events, wantRejections, err)
	}
}

func TestCleanupRefusalCannotRejectReplacement(t *testing.T) {
	for name, rotateDuringCall := range map[string]bool{"during call": true, "before engine report": false} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			p := &cleanupDNS{id: "rotate"}
			s, job := cleanupOrder(t, p)
			p.remove = func(name, value string) error {
				if rotateDuringCall {
					rotateDNS(t, s, p.id)
				}
				return &remote.Error{Kind: remote.Unauthorized, Host: p.Hosts()[0], Msg: "refused"}
			}
			err := s.cleanup(ctx, job)
			e, ok := remote.As(err)
			if !ok || e.Kind != remote.Unauthorized || cause.Of(err).Evidence["dnsProfileId"] != p.id {
				t.Fatalf("lost DNS refusal: %v", err)
			}
			want := 0
			if !rotateDuringCall {
				rotateDNS(t, s, p.id)
				want = 1
			}
			if err := s.Rejected(ctx, job, stepCleanup, e); err != nil {
				t.Fatal(err)
			}
			checkDNSReplacement(t, s, p.id, want)
		})
	}
}

func TestPublishRefusalCannotRejectReplacement(t *testing.T) {
	ctx := t.Context()
	ca := pebbletest.Start(t)
	p := &cleanupDNS{id: "example"}
	other := &cleanupDNS{id: "other"}
	s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: ca.DirectoryURL, TLSRootsPEM: ca.TLSRootsPEM}, p, other)
	before, err := store.GetDNSProfile(ctx, s.DB.SQL(), p.id)
	if err != nil {
		t.Fatal(err)
	}
	p.present = func(name, value string) error {
		rotateDNS(t, s, p.id)
		// Looking up the old reference in a fresh list must never redirect
		// a rejection to another profile, even a misconfigured one.
		if err := store.SetDNSCredential(ctx, s.DB.SQL(), other.id, before.CredentialSecretID); err != nil {
			t.Fatal(err)
		}
		return &remote.Error{Kind: remote.Unauthorized, Host: p.Hosts()[0], Msg: "refused"}
	}
	eng := engine.New(s.DB, s.Clock, s.Audit, s.Log)
	eng.Concurrency = 1
	eng.Register(Kind, s)
	if _, err := eng.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := eng.Job(ctx, job.ID)
	if err != nil || got.CauseCode != cause.CredentialRejected || got.CauseEvidence["dnsProfileId"] != p.id {
		t.Fatalf("want DNS credential refusal, got %s (%s): %v", got.CauseCode, got.LastError, err)
	}
	if strings.Contains(got.LastError+store.JSONString(got.CauseEvidence), before.CredentialSecretID) {
		t.Error("job disclosed the credential reference")
	}
	checkDNSReplacement(t, s, p.id, 0)
	checkDNSReplacement(t, s, other.id, 0)
}

func TestCleanupUsesNewCredentialAfterRotationBetweenRecords(t *testing.T) {
	ctx := t.Context()
	p := &cleanupDNS{id: "rotate"}
	s, job := cleanupOrder(t, p)
	if _, err := s.DB.SQL().ExecContext(ctx, `INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms)
		SELECT 'later','old',dns_profile_id,name,'later','created',1,1 FROM dns_records WHERE id='rotate'`); err != nil {
		t.Fatal(err)
	}
	next := &cleanupDNS{id: p.id}
	next.remove = func(name, value string) error { return nil }
	p.remove = func(name, value string) error {
		if value == "later" {
			return &remote.Error{Kind: remote.Unauthorized, Host: p.Hosts()[0], Msg: "old credential refused"}
		}
		rotateDNS(t, s, p.id)
		s.DNS = dnsprovider.NewRegistry(dnsprovider.Definition{ID: p.id, LabOnly: true,
			New: func(vault.Secret, dnsprovider.Env) (dnsprovider.Provider, error) { return next, nil }})
		return nil
	}
	if err := s.cleanup(ctx, job); err != nil {
		t.Errorf("cleanup reused the previous credential: %v", err)
	}
	checkDNSReplacement(t, s, p.id, 0)
}

func TestCleanupCachePreservesProfileBinding(t *testing.T) {
	ctx := t.Context()
	first, other := &cleanupDNS{id: "first"}, &cleanupDNS{id: "other"}
	s, job := cleanupOrder(t, first, other)
	p, err := store.GetDNSProfile(ctx, s.DB.SQL(), first.id)
	if err != nil {
		t.Fatal(err)
	}
	// A mismatched reference must still fail the vault's owner check.
	if err := store.SetDNSCredential(ctx, s.DB.SQL(), other.id, p.CredentialSecretID); err != nil {
		t.Fatal(err)
	}
	first.remove = func(name, value string) error {
		if name != "_acme-challenge.first.test." {
			t.Error("reused a provider for a different profile")
		}
		return nil
	}
	if err := s.cleanup(ctx, job); remote.KindOf(err) != remote.Terminal {
		t.Fatalf("want a credential binding error: %v", err)
	}
}

func TestCARefusalForMissingBindingCannotRejectNewBinding(t *testing.T) {
	ctx := t.Context()
	s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: "https://127.0.0.1:8443/directory"})
	cl := &client{host: "127.0.0.1:8443", caProfileID: "ca"}
	failure := cl.refusedRegistration(&legoacme.ProblemDetails{Type: errNS + "externalAccountRequired", HTTPStatus: 403}, nil)
	e, ok := remote.As(failure)
	if !ok || e.Kind != remote.Unauthorized || cause.Of(failure).Code != cause.CAEABRequired {
		t.Fatalf("want a missing binding refusal: %v", failure)
	}
	if ok, err := store.SetCAEAB(ctx, s.DB.SQL(), "ca", "replacement", "new"); err != nil || !ok {
		t.Fatalf("replace binding: %v", err)
	}
	if err := s.Rejected(ctx, job, stepAccount, e); err != nil {
		t.Fatal(err)
	}
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), "ca")
	if err != nil || ca.Status != store.StatusOK {
		t.Fatalf("an earlier request without EAB blocked a new binding: %s, %v", ca.Status, err)
	}
}

func TestCARefusalRechecksEABInRejectionTransaction(t *testing.T) {
	ctx := t.Context()
	s, _ := recoveryIssuer(t, store.CAProfile{EABSecretID: "original"})
	if ok, err := store.SetCAEAB(ctx, s.DB.SQL(), "ca", "replacement", "new"); err != nil || !ok {
		t.Fatalf("replace binding: %v", err)
	}
	err := s.reject(ctx, "ca_profile", "ca", &remote.Error{Kind: remote.Unauthorized, Subject: "original", Msg: "refused"})
	if err != nil {
		t.Fatal(err)
	}
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), "ca")
	if err != nil || ca.Status != store.StatusOK || ca.EABRefused {
		t.Fatalf("refusal of the original binding blocked the replacement: %s, %v", ca.Status, err)
	}
}

func cleanupOrder(t *testing.T, providers ...*cleanupDNS) (*Issuer, engine.Job) {
	t.Helper()
	ctx := t.Context()
	s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: "https://127.0.0.1:8443/directory"}, providers...)
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
		VALUES('old','cert',?,'ca','abandoned','key',1,1)`, job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='cancelled' WHERE id=?`, job.ID); err != nil {
		t.Fatal(err)
	}
	for _, p := range providers {
		if _, err := q.ExecContext(ctx, `INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms)
			VALUES(?,'old',?,?,?,'planned',1,1)`, p.id, p.id, "_acme-challenge."+p.id+".test.", "value-"+p.id); err != nil {
			t.Fatal(err)
		}
	}
	return s, job
}

func TestCleanupRecordsEachRefusalEvenAfterAnUnknownOutcome(t *testing.T) {
	ctx := t.Context()
	lost := &cleanupDNS{id: "lost", err: remote.Errorf(remote.Unknown, "lost reply")}
	denied := &remote.Error{Kind: remote.Unauthorized, Host: "127.0.0.1:8443", Msg: "refused"}
	a, b := &cleanupDNS{id: "a", err: denied}, &cleanupDNS{id: "b", err: denied}
	ok := &cleanupDNS{id: "ok"}
	s, job := cleanupOrder(t, lost, a, b, ok)
	err := s.cleanup(ctx, job)
	if remote.KindOf(err) != remote.Unauthorized || cause.Of(err).Evidence["dnsProfileId"] != a.id {
		t.Errorf("the first refusal should park the job and identify its profile: %v", err)
	}
	if e, ok := remote.As(err); ok && e.Kind == remote.Unauthorized {
		if err := s.Rejected(ctx, job, stepCleanup, e); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []*cleanupDNS{a, b} {
		profile, err := store.GetDNSProfile(ctx, s.DB.SQL(), p.id)
		if err != nil || profile.Status != store.StatusCredentialRejected {
			t.Errorf("profile %s still usable: %v", p.id, err)
		}
	}
	lost.err = nil
	if err := s.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if a.calls != 1 || b.calls != 1 || ok.calls != 1 || lost.calls != 2 {
		t.Errorf("cleanup calls: refused %d and %d, successful %d, unknown %d", a.calls, b.calls, ok.calls, lost.calls)
	}
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), "ca")
	if err != nil || ca.Status != store.StatusOK {
		t.Fatalf("DNS refusal affected the CA on the same host: %v", err)
	}
}

func TestSweepLeavesAnIdenticalLiveChallengeInPlace(t *testing.T) {
	ctx := t.Context()
	p := &cleanupDNS{id: "shared"}
	s, _ := cleanupOrder(t, p)
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
		VALUES('new','cert','next','ca','open','key',2,2)`); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms)
		SELECT 'active','new',dns_profile_id,name,value,'created',2,2 FROM dns_records WHERE order_id='old'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if p.calls != 0 {
		t.Fatal("cleanup removed a value still used by a live order")
	}
	if _, err := q.ExecContext(ctx, `UPDATE acme_orders SET state='failed' WHERE id='new'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Sweep(ctx); err != nil || p.calls != 1 {
		t.Fatalf("cleanup did not resume after the other order ended: %d calls, %v", p.calls, err)
	}
}

func TestSweepRechecksOriginalApprovalBeforeCleanup(t *testing.T) {
	ctx := t.Context()
	p := &cleanupDNS{id: "held"}
	s, job := cleanupOrder(t, p)
	q := s.DB.SQL()
	// A reissue whose reviewed scope no longer matches is refused even
	// in the lab. Exercise exactly the check used by the normal cleanup.
	if _, err := q.ExecContext(ctx, `INSERT INTO approvals(id,kind,state,action,created_by,created_ms,expires_ms)
		VALUES('old','single_use','revoked','force_renew','test',1,2)`); err != nil {
		t.Fatal(err)
	}
	held := map[string]string{ParamCertificate: "cert", "action": approval.ActionForceRenew,
		approval.ReissueApprovalParam: "old", approval.ReissueDeliveryParam: approval.ReissueAfter}
	for _, params := range []map[string]string{held, held, job.Params} {
		if _, err := q.ExecContext(ctx, `UPDATE jobs SET params=? WHERE id=?`, store.JSONString(params), job.ID); err != nil {
			t.Fatal(err)
		}
		if err := s.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		wantCalls, wantState := 0, "open"
		if params["action"] == approval.ActionRenew {
			wantCalls, wantState = 1, "closed"
		}
		if p.calls != wantCalls {
			t.Fatalf("cleanup calls %d, want %d", p.calls, wantCalls)
		}
		alerts, err := store.ListAlerts(ctx, q)
		if err != nil || len(alerts) != 1 || alerts[0].State != wantState || alerts[0].Occurrences != 1 ||
			alerts[0].ObjectID != job.ID || alerts[0].Condition != cause.ApprovalMissing {
			t.Fatalf("want one %s cleanup approval alert: %v, %v", wantState, alerts, err)
		}
	}
}

func TestAccountLookupWithoutBindingStopsOnCredentialRefusal(t *testing.T) {
	ctx := t.Context()
	ca := pebbletest.Start(t)
	s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: ca.DirectoryURL, TLSRootsPEM: ca.TLSRootsPEM})
	if _, err := s.accountKey(ctx, "ca"); err != nil {
		t.Fatal(err)
	}
	ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.RespondWith, Status: 401,
		Body: `{"type":"urn:ietf:params:acme:error:unauthorized","status":401}`})
	if err := s.account(ctx, job); remote.KindOf(err) != remote.Unauthorized || ca.Lookups() != 1 || ca.Requests(pebbletest.PathAccount) != 1 {
		t.Fatalf("a refused account lookup must stop before registration: %v", err)
	} else if ev := cause.Of(err).Evidence; ev["caProfileId"] != "ca" || ev["dnsProfileId"] != nil {
		t.Error("refused account lookup did not identify the CA profile")
	}
}

func TestSweepHonorsExistingAndNewHostPauses(t *testing.T) {
	ctx := t.Context()
	p := &cleanupDNS{id: "slow"}
	s, _ := cleanupOrder(t, p)
	clk := s.Clock.(*clock.Fake)
	eng := engine.New(s.DB, clk, s.Audit, s.Log)
	host := p.Hosts()[0]
	if err := eng.PauseHost(ctx, host, clk.Now().Add(time.Hour), "rate limit"); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		if err := s.Sweep(ctx); err != nil || p.calls != want {
			t.Fatalf("got %d calls, want %d, error %v", p.calls, want, err)
		}
	}
	check(0)
	clk.Advance(time.Hour)
	p.err = &remote.Error{Kind: remote.RateLimited, Host: host, RetryAfter: time.Minute}
	check(1)
	p.err = nil
	clk.Advance(59 * time.Second)
	check(1)
	clk.Advance(time.Second)
	check(2)
	check(2)
}

func TestRetriedCleanupClosesSweepApprovalAlert(t *testing.T) {
	ctx := t.Context()
	s, job := cleanupOrder(t, &cleanupDNS{id: "retry"})
	if err := s.Audit.RaiseAlert(ctx, s.DB.SQL(), "job", job.ID, cause.ApprovalMissing, "pending cleanup"); err != nil {
		t.Fatal(err)
	}
	if err := s.Gate(ctx, job, stepCleanup); err != nil {
		t.Fatal(err)
	}
	if err := s.cleanup(ctx, job); err != nil {
		t.Fatal(err)
	}
	if open, err := store.HasOpenAlert(ctx, s.DB.SQL(), cause.ApprovalMissing); err != nil || open {
		t.Fatalf("the retried job removed the last record but left its cleanup approval alert: %v", err)
	}
}
