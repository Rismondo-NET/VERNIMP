package lifecycle

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SetCertificateArchived takes a definition out of active inventory, retaining
// the key and all historical records. Restoring it never starts new work.
func (a Acting) SetCertificateArchived(ctx context.Context, id, confirmName string, archived bool) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	// Schedule may have already read this certificate. Do not let an old pass
	// reopen an alert after archive, or wait on provider I/O in a writer tx.
	if !a.s.approvalSchedule.mu.TryLock() {
		return conflictf("the renewal scheduler is checking certificates. Try again shortly")
	}
	defer a.s.approvalSchedule.mu.Unlock()
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		c, err := store.GetCertificate(ctx, tx, id)
		if err != nil {
			return err
		}
		if c.Deleted {
			return errDeleted()
		}
		if confirmName == "" || confirmName != c.Name {
			return invalid("enter the certificate name exactly to confirm")
		}
		if c.Archived == archived {
			return nil
		}
		action := "certificate.restored"
		if archived {
			if err := a.s.checkArchive(ctx, tx, id); err != nil {
				return err
			}
			action = "certificate.archived"
			for _, condition := range []string{
				ConditionExpiring, ConditionApproval, ConditionApprovalDue, conditionRenewalTooSoon, conditionRenewalNotExtended, conditionClockSkew,
				cause.ManualCSRReady, cause.IssuingCARetired, cause.NameUnreachable, acme.ConditionIssuance,
			} {
				if err := a.s.Audit.CloseAlertWithReason(ctx, tx, "certificate", id, condition, "certificate archived"); err != nil {
					return err
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE certificates SET archived=?, paused=1 WHERE id=?`, archived, id); err != nil {
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: action, ObjectType: "certificate", ObjectID: id, Detail: map[string]any{"paused": true}})
	})
}

// Validate in the same writer transaction as the archive. New jobs, bindings,
// certificate requests and manual imports also check archive state on admission.
func (s *Service) checkArchive(ctx context.Context, tx *sql.Tx, id string) error {
	source, err := acmeserver.CertificateSource(ctx, tx, id)
	if err != nil {
		return err
	}
	externalKey, err := store.HasCertificatePublicCSR(ctx, tx, id)
	if err != nil {
		return err
	}
	if source.Source != "" || externalKey {
		return conflictf("certificates enrolled by an ACME, SCEP or EST client or signed from an external CSR cannot be archived here")
	}
	if profiles, err := registrationUse(ctx, tx, id); err != nil {
		return err
	} else if profiles != "" {
		return conflictf("SCEP profiles use it as their registration certificate: %s. Choose another one there first", profiles)
	}
	bindings, err := store.ListCertificateBindings(ctx, tx, id)
	if err != nil {
		return err
	}
	if len(bindings) != 0 {
		return conflictf("remove all bindings before archiving this certificate")
	}
	jobs, err := s.checkIssueOwner(ctx, tx, id, "")
	if err != nil {
		return err
	}
	sources := s.issuers()
	for _, job := range jobs {
		if job.State == engine.JobNeedsAttention {
			return conflictf("resolve the paused issuance job before archiving this certificate")
		}
		h, ok := sources.forJob(job).(issuerSubmission)
		if !ok || job.State == engine.JobSucceeded {
			continue
		}
		pending, err := h.SubmissionUnresolved(ctx, tx, job.ID)
		if err != nil {
			return err
		}
		if pending {
			return conflictf("resolve the submitted certificate request before archiving")
		}
	}
	var pending bool
	if err := tx.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM manual_certificate_requests WHERE certificate_id=?1 AND version_id IS NULL)
		OR EXISTS (SELECT 1 FROM certificate_requests WHERE state IN ('submitted','approved','running') AND json_extract(input,'$.certificateId')=?1)`, id).Scan(&pending); err != nil {
		return err
	}
	if pending {
		return conflictf("complete or cancel pending certificate requests before archiving")
	}
	if err := tx.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM jobs WHERE state IN ('queued','running','needs_attention') AND
			((subject_type='certificate' AND subject_id=?1) OR
			 (subject_type='deployment' AND subject_id IN (SELECT id FROM deployments WHERE certificate_id=?1))))
		OR EXISTS (SELECT 1 FROM acme_orders o WHERE o.certificate_id=?1 AND
			(o.state IN ('creating','open','finalizing') OR EXISTS (SELECT 1 FROM dns_records d WHERE d.order_id=o.id AND d.state<>'removed')))`, id).Scan(&pending); err != nil {
		return err
	}
	if pending {
		return conflictf("resolve outstanding jobs, CA orders or DNS cleanup before archiving")
	}
	return nil
}

func requireUnarchived(ctx context.Context, q store.Querier, id string) error {
	c, err := store.GetCertificate(ctx, q, id)
	if err != nil {
		return err
	}
	if c.Deleted {
		return errDeleted()
	}
	if c.Archived {
		return conflictf("restore the archived certificate first")
	}
	return nil
}
