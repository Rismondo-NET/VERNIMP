package workerchan

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	dnsCertificateSubject = "certificate"
	dnsCleanupSubject     = "dns_record"
	DNSCleanupKind        = "windows_dns_cleanup"
)

type dnsIntent struct {
	record, job, certificate, profile, ca, name, value string
}

const dnsIntents = `SELECT r.id,o.job_id,o.certificate_id,r.dns_profile_id,o.ca_profile_id,r.name,r.value
	FROM dns_records r JOIN acme_orders o ON o.id=r.order_id JOIN jobs j ON j.id=o.job_id
	WHERE r.state<>'removed' AND j.kind='issue' AND j.subject_type='certificate' AND j.subject_id=o.certificate_id`

func readDNSIntent(row *sql.Row) (dnsIntent, error) {
	var d dnsIntent
	err := row.Scan(&d.record, &d.job, &d.certificate, &d.profile, &d.ca, &d.name, &d.value)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrInvalid
	}
	return d, err
}

func (c *Channel) authorizeDNS(ctx context.Context, q store.Querier, job engine.Job, h identity, record DNSRecord) error {
	if c.Approvals == nil || c.CheckDNSHost == nil || c.CheckDNSPolicy == nil {
		return ErrUnavailable
	}
	var d dnsIntent
	var err error
	if job.SubjectType == dnsCertificateSubject && job.Kind == "issue" {
		d, err = readDNSIntent(q.QueryRowContext(ctx, dnsIntents+` AND o.job_id=? AND r.name=? AND r.value=?
			AND (?='remove' OR o.state='open')`, job.ID, record.fqdn(), record.Value, record.Action))
	} else if job.SubjectType == dnsCleanupSubject && job.Kind == DNSCleanupKind && record.Action == DNSRemove {
		d, err = cleanupIntent(ctx, q, job.SubjectID)
		if err == nil && (d.name != record.fqdn() || d.value != record.Value) {
			return ErrInvalid
		}
	} else {
		return ErrInvalid
	}
	if err != nil {
		return err
	}
	if err := c.checkDNSProfile(ctx, q, d.profile, h.Host, record.Zone); err != nil {
		return err
	}
	crt, err := store.CertificateForJob(ctx, q, d.certificate, d.job)
	if err != nil {
		return err
	}
	profiles := crt.DNSProfileIDs
	if crt.Paused && record.Action == DNSPresent {
		return ErrInvalid
	}
	if !slices.Contains(profiles, d.profile) {
		if record.Action == DNSPresent {
			return ErrInvalid
		}
		profiles = append(slices.Clone(profiles), d.profile)
	}
	original, err := engine.JobIn(ctx, q, d.job)
	if err != nil {
		return err
	}
	_, err = c.Approvals.Check(ctx, q, original, approval.Scope{
		Certificate: d.certificate, CAProfile: d.ca, DNSProfiles: profiles, WorkerHost: h.ID,
	})
	return err
}

func (c *Channel) checkDNSProfile(ctx context.Context, q store.Querier, profile string, h Host, zone string) error {
	p, err := store.GetDNSProfile(ctx, q, profile)
	if err != nil {
		return err
	}
	if h.BindingPlatform() != "windows" || p.Status != store.StatusOK || p.Environment != h.Environment || !slices.Contains(p.Zones, zone) ||
		c.CheckDNSPolicy == nil || c.CheckDNSHost == nil || c.CheckDNSPolicy(p) != nil {
		return ErrInvalid
	}
	return c.requireDNSAgent(ctx, q, p, h.ID)
}

// CheckDNSAgentChange runs in the credential replacement transaction. A lost
// report can leave a published record planned, and a cleanup job keeps the
// original worker until the record is removed. Allow repairs on that worker
// even if a credential refusal currently prevents it from taking a lease.
func (c *Channel) CheckDNSAgentChange(ctx context.Context, tx *sql.Tx, p store.DNSProfile, hostID string) error {
	var pending bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM dns_records WHERE dns_profile_id=? AND state<>'removed')`, p.ID).Scan(&pending); err != nil {
		return err
	}
	if !pending {
		return nil
	}
	if c == nil || c.CheckDNSHost == nil {
		return ErrUnavailable
	}
	return c.requireDNSAgent(ctx, tx, p, hostID)
}

func (c *Channel) requireDNSAgent(ctx context.Context, q store.Querier, p store.DNSProfile, hostID string) error {
	secret, err := c.Keys.Get(ctx, q, p.CredentialSecretID, p.ID, keystore.PurposeDNSCredential)
	if err != nil {
		return err
	}
	defer secret.Zero()
	if !c.CheckDNSHost(p.Provider, secret, hostID) {
		return ErrInvalid
	}
	return nil
}

// DNSCall offers an operation only within an engine step backed by a DNS
// intent. The issuer's sweep can arrange the removal of one abandoned intent
// through its own journaled job.
func (c *Channel) DNSCall(ctx context.Context, eng *engine.Engine, worker string, d DNSRecord) error {
	op := Operation{Kind: DNSChallenge, DNS: &d}
	if op.Validate() != nil {
		return remote.Errorf(remote.Terminal, "The Windows DNS challenge operation is invalid")
	}
	h, err := GetHost(ctx, c.DB.SQL(), worker)
	if errors.Is(err, store.ErrNotFound) || (err == nil && h.ConnectionID == "") {
		return remote.Errorf(remote.Terminal, "The Windows DNS profile needs a confirmed worker")
	}
	if err != nil {
		return remote.Errorf(remote.Retryable, "The Windows DNS worker could not be loaded")
	}
	if call, ok := engine.NextExternalCall(ctx); ok {
		_, err := c.call(ctx, h.ConnectionID, op, call)
		return err
	}
	if d.Action != DNSRemove {
		return remote.Errorf(remote.Terminal, "Windows DNS writes are scheduled by a certificate issuance job")
	}
	return c.queueDNSCleanup(ctx, eng, h, d)
}

const terminalOrder = ` AND o.state IN ('failed','abandoned','valid') AND j.state NOT IN ('queued','running')`

func cleanupIntent(ctx context.Context, q store.Querier, id string) (dnsIntent, error) {
	return readDNSIntent(q.QueryRowContext(ctx, dnsIntents+terminalOrder+` AND r.id=?`, id))
}

func (c *Channel) queueDNSCleanup(ctx context.Context, eng *engine.Engine, h Host, record DNSRecord) error {
	var job engine.Job
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		d, err := readDNSIntent(tx.QueryRowContext(ctx, dnsIntents+terminalOrder+` AND r.name=? AND r.value=?`, record.fqdn(), record.Value))
		if err != nil {
			return err
		}
		if err := c.checkDNSProfile(ctx, tx, d.profile, h, record.Zone); err != nil {
			return err
		}
		job, _, err = eng.SubmitTx(ctx, tx, engine.JobSpec{
			Kind: DNSCleanupKind, IdempotencyKey: DNSCleanupKind + ":" + d.record, SubjectType: dnsCleanupSubject,
			SubjectID: d.record, LockKey: "certificate:" + d.certificate,
			Params: map[string]string{"worker": h.ID, "zone": record.Zone},
		})
		return err
	})
	if err != nil {
		return remote.Errorf(remote.Retryable, "Windows DNS could not schedule the challenge record cleanup")
	}
	switch job.State {
	case engine.JobSucceeded:
		return nil
	case engine.JobQueued, engine.JobRunning:
		return remote.Errorf(remote.Retryable, "Waiting for the Windows DNS cleanup job")
	default:
		return remote.Errorf(remote.Terminal, "Review the Windows DNS cleanup job before retrying")
	}
}

type dnsCleanup struct {
	*Channel
	jobs *engine.Engine
}

func (c *Channel) DNSCleanupHandler(jobs *engine.Engine) engine.Handler {
	return dnsCleanup{Channel: c, jobs: jobs}
}

func (h dnsCleanup) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "cleanup", Do: h.remove}}
}

func (h dnsCleanup) remove(ctx context.Context, job engine.Job) error {
	d, err := cleanupIntent(ctx, h.DB.SQL(), job.SubjectID)
	if err != nil {
		return remote.Errorf(remote.Terminal, "The pending Windows DNS record could not be loaded")
	}
	zone := job.Params["zone"]
	name := strings.TrimSuffix(d.name, "."+zone+".")
	return h.DNSCall(ctx, h.jobs, job.Params["worker"], DNSRecord{Zone: zone, Name: name, Value: d.value, Action: DNSRemove})
}

func (h dnsCleanup) Gate(context.Context, engine.Job, string) error                    { return nil } // authorizeDNS gates offers and leases.
func (h dnsCleanup) Rejected(context.Context, engine.Job, string, *remote.Error) error { return nil }
func (h dnsCleanup) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error)   { return nil, nil }

func (h dnsCleanup) Finished(ctx context.Context, job engine.Job, _ string, err error) error {
	return h.DB.Tx(ctx, func(tx *sql.Tx) error {
		const condition = "windows_dns_cleanup_failed"
		if err == nil {
			return h.Audit.CloseAlert(ctx, tx, "dns_record", job.SubjectID, condition)
		}
		return h.Audit.RaiseAlertWithEvidence(ctx, tx, "dns_record", job.SubjectID, condition, err.Error(), map[string]any{"job": job.ID, "cause": cause.Of(err).Code})
	})
}
