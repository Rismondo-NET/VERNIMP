package monitor

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestStandingDeliveryRechecksManualVersionTrust(t *testing.T) {
	t.Parallel()
	for _, environment := range []string{store.EnvProduction, store.EnvLab} {
		t.Run(environment, func(t *testing.T) {
			s, _ := testService(t)
			ctx, now := t.Context(), s.Clock.Now()
			q := s.DB.SQL()
			c, csr := createRequest(t, s, "manual-delivery.example", environment, "")
			root, key := caCert(t, now, 1, nil, nil)
			if environment == store.EnvLab {
				s.Environments.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root)}
			}
			s.Approvals.Environments = s.Environments
			leaf := leafCert(t, now, now.Add(time.Hour), csr.DNSNames, 2, csr.PublicKey, root, key)
			v, err := s.Upload(ctx, "admin", c.ID, c.Pending.ID, string(pki.EncodeCertificatesPEM(leaf, root)), environment == store.EnvProduction)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := store.GetCertificate(ctx, q, c.ID)
			if err != nil {
				t.Fatal(err)
			}
			conn := store.ConnectionProfile{ID: "conn", Name: "Loopback fixture", Adapter: "fake", Host: "127.0.0.1",
				Port: 443, Environment: store.EnvLab, Created: now}
			if err := store.CreateConnectionProfile(ctx, q, conn); err != nil {
				t.Fatal(err)
			}
			consumer := store.Consumer{ID: "consumer", Name: "Loopback fixture", Adapter: conn.Adapter, ConnectionProfileID: conn.ID,
				Environment: store.EnvLab, Created: now}
			if err := store.CreateConsumer(ctx, q, consumer); err != nil {
				t.Fatal(err)
			}
			binding := store.Binding{ID: "binding", ConsumerID: consumer.ID, ConnectionProfileID: conn.ID, CertificateID: c.ID, Kind: "tls", Created: now}
			if err := store.CreateBinding(ctx, q, binding); err != nil {
				t.Fatal(err)
			}
			dep := store.Deployment{ID: "delivery", VersionID: v.ID, ConsumerID: consumer.ID, CertificateID: c.ID, Created: now, Updated: now}
			if err := store.CreateDeployment(ctx, q, dep); err != nil {
				t.Fatal(err)
			}
			sc := approval.Scope{Action: approval.ActionDeliver, Certificate: c.ID, CAProfile: cert.CAProfileID,
				Consumer: consumer.ID, Connection: conn.ID, Bindings: []string{binding.ID}}
			grant, err := s.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: approval.Standing, CertificateID: c.ID,
				BindingIDs: sc.Bindings, Actions: []string{approval.ActionDeliver}})
			if err != nil {
				t.Fatal(err)
			}
			job := engine.Job{ID: "test-job", SubjectType: "deployment", SubjectID: dep.ID,
				Params: map[string]string{"action": approval.ActionDeliver}, ApprovalID: grant.ID}
			id, err := s.Approvals.Check(ctx, q, job, sc)
			if err != nil || (environment == store.EnvProduction && id != grant.ID) || (environment == store.EnvLab && id != "") {
				t.Fatalf("valid version did not pass the delivery gate: %q, %v", id, err)
			}
			if environment == store.EnvProduction {
				// Model an unassessed production version from before trust evidence.
				if _, err := q.ExecContext(ctx, `UPDATE manual_certificate_requests SET chain_trust='unassessed',untrusted_acknowledged=0 WHERE version_id=?`, v.ID); err != nil {
					t.Fatal(err)
				}
			} else {
				// This admitted lab job must be checked again after anchor removal.
				s.Approvals.Environments.IssuingCAAnchors.Lab = nil
				job.ApprovalID = ""
			}
			preview, err := s.Approvals.ManualDeliveryScope(ctx, q, sc, v.ID)
			if err != nil || !preview.RequireSingleUse || (environment == store.EnvLab && !preview.CAProduction) {
				t.Fatalf("old evidence was accepted: %+v, %v", preview, err)
			}
			if need, err := s.Approvals.Need(ctx, q, preview); err != nil || need.Required != "single_use" || need.Covered() {
				t.Fatalf("standing approval unexpectedly covered new delivery: %+v, %v", need, err)
			}
			var parked *engine.Parked
			if id, err = s.Approvals.Check(ctx, q, job, sc); id != "" || !errors.As(err, &parked) {
				t.Fatalf("queued delivery passed the gate: %q, %v", id, err)
			}
		})
	}
}

func TestCancelStaleCSRDeletesItsVaultKeyAndStopsTheCurrentReminder(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	ctx, now := t.Context(), s.Clock.Now()
	c, csr := createRequest(t, s, "cancel.example", store.EnvLab, "")
	root, key := caCert(t, now, 1, nil, nil)
	s.Environments.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root)}
	leaf := leafCert(t, now, now.Add(29*24*time.Hour), csr.DNSNames, 2, csr.PublicKey, root, key)
	v, err := s.Upload(ctx, "admin", c.ID, c.Pending.ID, string(pki.EncodeCertificatesPEM(leaf, root)), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Schedule(ctx); err != nil {
		t.Fatal(err)
	}
	s.Clock.(*clock.Fake).Advance(31 * 24 * time.Hour)
	profile, err := s.Manual(ctx, c.ID)
	if err != nil || profile.Pending == nil || !profile.Pending.Stale {
		t.Fatalf("pending renewal was not marked stale: %+v, %v", profile.Pending, err)
	}
	request := profile.Pending.ID
	var keyID string
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT key_secret_id FROM manual_certificate_requests WHERE id=?`, request).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	if err := s.CancelCSR(ctx, "admin", c.ID, c.Pending.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cancelling the already signed request = %v", err)
	}
	if err := s.CancelCSR(ctx, "admin", c.ID, request); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetSecret(ctx, s.DB.SQL(), keyID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cancelled CSR key is still in the vault: %v", err)
	}
	if _, err := s.DownloadCSR(ctx, "admin", c.ID, request); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cancelled CSR download = %v", err)
	}
	if err := s.Schedule(ctx); err != nil {
		t.Fatal(err)
	}
	profile, err = s.Manual(ctx, c.ID)
	if err != nil || profile.Pending != nil || !profile.RenewalCSRCancelled || profile.VersionTrust[v.ID].ChainTrust != store.ManualTrustEnvironment {
		t.Fatalf("cancelled renewal returned or affected signed version: %+v, %v", profile, err)
	}
	generated, err := s.GenerateCSR(ctx, "admin", c.ID)
	if err != nil || generated.ID == request || generated.Stale {
		t.Fatalf("replacement CSR = %+v, %v", generated, err)
	}
	repeated, err := s.GenerateCSR(ctx, "admin", c.ID)
	if err != nil || generated.ID != repeated.ID {
		t.Fatalf("duplicate generation produced a second key: %+v, %v", repeated, err)
	}
}

// A report about a past month needs a reading from that month, however often the
// address is checked.
func TestOneReadingOfEachWeekStays(t *testing.T) {
	t.Parallel()
	t.Run("same certificate", func(t *testing.T) { readingsOfEachWeek(t, 1, 1+58+recentSamples) })
	// A load balancer with two certificates changes with every reading.
	t.Run("another one each time", func(t *testing.T) { readingsOfEachWeek(t, 2, 58+fingerprintHistoryLimit) })
}

func readingsOfEachWeek(t *testing.T, leaves, most int) {
	t.Parallel()
	s, _ := testService(t)
	ctx, clk := t.Context(), s.Clock.(*clock.Fake)
	e, err := s.Save(ctx, "admin", "", EndpointInput{Address: "127.0.0.1:443"}, "")
	if err != nil {
		t.Fatal(err)
	}
	const week = 7 * 24 * time.Hour
	clk.Set(clk.Now().Truncate(week).Add(time.Hour))
	start := clk.Now()
	facts := discovery.Facts{NotAfter: start.AddDate(3, 0, 0)}
	for n := range 60 * 14 { // Twice a day for 60 weeks.
		job, _, err := s.Engine.Submit(ctx, engine.JobSpec{Kind: Kind, SubjectType: ObjectType, SubjectID: e.ID, IdempotencyKey: store.NewID("probe"), LockKey: e.ID, Actor: "admin"})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
			return s.observed(ctx, tx, job, e, nil, fmt.Sprint("leaf ", n%leaves), "", facts)
		}); err != nil {
			t.Fatal(err)
		}
		clk.Advance(12 * time.Hour)
	}
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT checked_ms,changed FROM monitor_observations WHERE endpoint_id=? ORDER BY observation_id`, e.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	weeks, total, changes := map[int64]bool{}, 0, 0
	for rows.Next() {
		var at int64
		var changed bool
		if err := rows.Scan(&at, &changed); err != nil {
			t.Fatal(err)
		}
		if total++; !changed && store.T(at).Before(clk.Now().Add(-weeklyFor-12*time.Hour)) {
			t.Errorf("a reading of %s is still there", store.T(at))
		}
		if changed {
			changes++
		}
		weeks[at/week.Milliseconds()] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for at := clk.Now().Add(-weeklyFor); at.Before(clk.Now()); at = at.Add(week) {
		if !weeks[store.Ms(at)/week.Milliseconds()] {
			t.Errorf("no reading in the week of %s", at)
		}
	}
	if total > most || changes > fingerprintHistoryLimit {
		t.Errorf("%d readings and %d changes are kept", total, changes)
	}
}

func TestFingerprintAlternationUsesOneFindingAndKeepsFiftyChanges(t *testing.T) {
	t.Parallel()
	s, _ := testService(t)
	ctx := t.Context()
	e, err := s.Save(ctx, "admin", "", EndpointInput{Address: "127.0.0.1:443"}, "")
	if err != nil {
		t.Fatal(err)
	}
	observe := func(fingerprint string) {
		t.Helper()
		job, _, err := s.Engine.Submit(ctx, engine.JobSpec{Kind: Kind, SubjectType: ObjectType, SubjectID: e.ID,
			IdempotencyKey: store.NewID("probe"), LockKey: e.ID, Actor: "admin"})
		if err != nil {
			t.Fatal(err)
		}
		facts := discovery.Facts{NotAfter: s.Clock.Now().Add(365 * 24 * time.Hour)}
		err = s.DB.Tx(ctx, func(tx *sql.Tx) error { return s.observed(ctx, tx, job, e, nil, fingerprint, "", facts) })
		if err != nil {
			t.Fatal(err)
		}
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var count int
		if err := s.DB.SQL().QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	for i := range 60 {
		observe(fmt.Sprint(i % 2))
	}
	if got := count(`SELECT count(*) FROM alerts WHERE object_id=? AND condition=? AND state='open'`, e.ID,
		cause.MonitorFingerprintAlternating); got != 1 {
		t.Fatalf("open alternation findings = %d, want 1", got)
	}
	if got := count(`SELECT count(*) FROM audit_log WHERE object_id=? AND action='monitor.fingerprint.changed'`, e.ID); got != 2 {
		t.Fatalf("fingerprint audit events = %d, want 2 before the pattern was established", got)
	}
	observe("stable")
	if got := count(`SELECT count(*) FROM alerts WHERE object_id=? AND condition=? AND state='open'`, e.ID,
		cause.MonitorFingerprintAlternating); got != 0 {
		t.Fatalf("alternation finding did not close: %d", got)
	}
	if got := count(`SELECT count(*) FROM monitor_observations WHERE endpoint_id=? AND changed=1`, e.ID); got != 50 {
		t.Fatalf("fingerprint history contains %d changes, want 50", got)
	}
}
