package workerchan

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

func TestDNSOperationScope(t *testing.T) {
	t.Parallel()
	record := DNSRecord{Zone: "example.test", Name: "_acme-challenge.host", Value: strings.Repeat("x", 43), Action: DNSPresent}
	o := Operation{Kind: DNSChallenge, DNS: &record}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []DNSRecord{
		{Zone: "*.example.test", Name: record.Name, Value: record.Value, Action: DNSPresent},
		{Zone: record.Zone, Name: "host", Value: record.Value, Action: DNSPresent},
		{Zone: record.Zone, Name: "_acme-challenge..host", Value: record.Value, Action: DNSPresent},
		{Zone: record.Zone, Name: record.Name, Value: record.Value, Action: "delete_zone"},
		{Zone: record.Zone, Name: record.Name, Value: "", Action: DNSRemove},
	} {
		if err := (Operation{Kind: DNSChallenge, DNS: &invalid}).Validate(); err == nil {
			t.Errorf("accepted out-of-scope DNS operation for %q", invalid.Name)
		}
	}
	if err := (Operation{Kind: Inventory, DNS: &record}).Validate(); err == nil {
		t.Error("accepted a DNS record in an inventory payload")
	}
	enroll := Operation{Kind: SubmitCSR, Enrollment: &EnrollmentOperation{
		CAConfig: `ca.example.test\Lab CA`, Template: "ServerTLS", Intent: "job_csr", CSR: []byte{1},
	}}
	if err := enroll.Validate(); err != nil {
		t.Fatal(err)
	}
	enroll.DNS = &record
	if err := enroll.Validate(); err == nil {
		t.Error("accepted a DNS record in an enrollment payload")
	}
	o.Enrollment = enroll.Enrollment
	if err := o.Validate(); err == nil {
		t.Error("accepted enrollment data in a DNS payload")
	}
}

func TestDNSLeaseAuthorization(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, edit string
		cleanup    bool
		change     func(*identity, *DNSRecord)
	}{
		{name: "no Windows poll", change: func(h *identity, _ *DNSRecord) { h.AgentVersion = "" }},
		{name: "Linux agent", change: func(h *identity, _ *DNSRecord) { h.Linux = &linuxbinding.HostScope{Arch: "amd64"} }},
		{name: "wrong worker", change: func(h *identity, _ *DNSRecord) { h.ID = "wrk_other" }},
		{name: "wrong environment", change: func(h *identity, _ *DNSRecord) { h.Environment = "staging" }},
		{name: "zone outside profile", edit: `UPDATE dns_profiles SET zones='["other.test"]'`},
		{name: "present needs an open order", edit: `UPDATE acme_orders SET state='finalizing'`},
		{name: "paused certificate", edit: `UPDATE certificates SET paused=1`},
		{name: "removed profile", edit: `UPDATE certificates SET dns_profile_ids='[]'`},
		{name: "cleanup needs a finished order", cleanup: true, edit: `UPDATE acme_orders SET state='open'`},
		{name: "cleanup needs a stopped job", cleanup: true, edit: `UPDATE jobs SET state='running' WHERE id='job_dns'`},
		{name: "cleanup needs the exact name", cleanup: true, change: func(_ *identity, d *DNSRecord) { d.Name = "_acme-challenge.other" }},
		{name: "cleanup needs the exact value", cleanup: true, change: func(_ *identity, d *DNSRecord) { d.Value = strings.Repeat("Z", 43) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, job, h, record := dnsLeaseFixture(t, tt.cleanup)
			ctx := t.Context()
			q := c.DB.SQL()
			// Establish that the fixture can lease before changing just one guard input.
			if err := c.authorizeDNS(ctx, q, job, h, record); err != nil {
				t.Fatalf("valid lease refused: %v", err)
			}
			if tt.edit != "" {
				if _, err := q.ExecContext(ctx, tt.edit); err != nil {
					t.Fatal(err)
				}
			}
			if tt.change != nil {
				tt.change(&h, &record)
			}
			if err := c.authorizeDNS(ctx, q, job, h, record); !errors.Is(err, ErrInvalid) {
				t.Fatalf("guard accepted the lease or returned an unrelated error: %v", err)
			}
		})
	}
}

func TestPendingDNSAgentChangeIsPerProfile(t *testing.T) {
	t.Parallel()
	c, _, h, _ := dnsLeaseFixture(t, true)
	ctx := t.Context()
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.SetDNSStatus(ctx, tx, "dns_test", store.StatusCredentialRejected, "refused"); err != nil {
			return err
		}
		p, err := store.GetDNSProfile(ctx, tx, "dns_test")
		if err != nil {
			return err
		}
		if err := c.CheckDNSAgentChange(ctx, tx, p, h.ID); err != nil {
			t.Errorf("same-agent repair refused: %v", err)
		}
		if err := c.CheckDNSAgentChange(ctx, tx, p, "wrk_other"); !errors.Is(err, ErrInvalid) {
			t.Errorf("expected a hold for a different agent, got %v", err)
		}
		// An unrelated profile has no challenge to recover.
		return c.CheckDNSAgentChange(ctx, tx, store.DNSProfile{ID: "dns_unrelated"}, "wrk_other")
	})
	if err != nil {
		t.Fatal(err)
	}
}

func dnsLeaseFixture(t *testing.T, cleanup bool) (*Channel, engine.Job, identity, DNSRecord) {
	t.Helper()
	c, clk, _ := newTestChannel(t)
	c.Approvals = &approval.Service{DB: c.DB, Clock: clk, Audit: c.Audit}
	c.CheckDNSPolicy = func(store.DNSProfile) error { return nil }
	c.CheckDNSHost = func(_ string, secret vault.Secret, host string) bool { return string(secret.Reveal()) == host }
	h := identity{Host: Host{ID: "wrk_test", Environment: "lab"}}
	record := DNSRecord{Zone: "example.test", Name: "_acme-challenge", Value: strings.Repeat("a", 43), Action: DNSPresent}
	job := engine.Job{ID: "job_dns", Kind: "issue", SubjectType: dnsCertificateSubject, SubjectID: "crt_test"}
	ctx := t.Context()
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		id, err := c.Keys.Put(ctx, tx, "dns_test", keystore.PurposeDNSCredential, vault.SecretString(h.ID))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO dns_profiles(id,name,provider,credential_secret_id,zones,environment,created_ms)
			VALUES('dns_test','DNS test','test',?,'["example.test"]','lab',0)`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE certificates SET dns_profile_ids='["dns_test"]' WHERE id='crt_test'`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms)
			VALUES('job_dns','issue','dns','certificate','crt_test','running','{"action":"issue"}',0,0,0)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
			VALUES('ord_dns','crt_test','job_dns','ca_test','open','test',0,0)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms)
			VALUES('rec_dns','ord_dns','dns_test',?,?,'planned',0,0)`, record.fqdn(), record.Value); err != nil {
			return err
		}
		if cleanup {
			job = engine.Job{Kind: DNSCleanupKind, SubjectType: dnsCleanupSubject, SubjectID: "rec_dns"}
			record.Action = DNSRemove
			if _, err := tx.ExecContext(ctx, `UPDATE acme_orders SET state='valid' WHERE id='ord_dns'`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE jobs SET state='succeeded' WHERE id='job_dns'`); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	h.AgentVersion = "1.1.29"
	return c, job, h, record
}
