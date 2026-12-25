package lifecycle

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// StoppedDelivery is a suggestion. Only a credential that changed in a secret
// store resumes one automatically.
type StoppedDelivery struct {
	ID              string `json:"id"`
	JobID           string `json:"jobId"`
	ConsumerID      string `json:"consumerId"`
	ConsumerName    string `json:"consumerName"`
	CertificateName string `json:"certificateName"`
	VersionID       string `json:"versionId"`
	VersionNumber   int    `json:"versionNumber"`
}

// Only offer the latest delivery of the current certificate version. An
// older job might otherwise put back a certificate that has been replaced.
// RetryWith has already marked the delivery pending inside its transaction,
// so the job and its original cause are authoritative until admission.
const credentialRecoveryFrom = credentialStoppedFrom + ` AND p.status='ok'`

const credentialStoppedFrom = ` FROM jobs j
	JOIN deployments d ON j.subject_id=d.id AND d.job_id=j.id
	JOIN active_consumers c ON c.id=d.consumer_id
	JOIN connection_profiles p ON p.id=c.connection_profile_id
	JOIN certificates cert ON cert.id=d.certificate_id
	WHERE j.kind='deploy' AND j.subject_type='deployment'
	AND j.state IN ('failed','needs_attention') AND j.cause_code='credential_rejected'
	AND d.failure_code='credential_rejected' AND d.mode='deploy' AND d.superseded_by='' AND d.rollback_job_id=''
	AND c.paused=0 AND cert.paused=0 AND cert.archived=0
	AND EXISTS (SELECT 1 FROM bindings b WHERE b.consumer_id=c.id AND b.certificate_id=cert.id)
	AND d.version_id=(SELECT id FROM versions WHERE certificate_id=cert.id ORDER BY created_ms DESC,rowid DESC LIMIT 1)
	AND d.id=(SELECT id FROM deployments WHERE consumer_id=c.id AND certificate_id=cert.id ORDER BY created_ms DESC,rowid DESC LIMIT 1)`

// StoppedDeliveries groups the recovery links on the administrator's connection list,
// oldest first: a delivery is not resumed while a newer one to the same system runs.
func StoppedDeliveries(ctx context.Context, q store.Querier) (map[string][]StoppedDelivery, error) {
	rows, err := q.QueryContext(ctx, `SELECT p.id,d.id,j.id,c.id,c.name,cert.name,d.version_id,
		(SELECT count(*)+max(deleted_before) FROM versions WHERE certificate_id=cert.id)`+credentialRecoveryFrom+
		` AND d.state IN ('failed','needs_attention') ORDER BY d.created_ms,d.rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]StoppedDelivery{}
	for rows.Next() {
		var id string
		var d StoppedDelivery
		if err := rows.Scan(&id, &d.ID, &d.JobID, &d.ConsumerID, &d.ConsumerName, &d.CertificateName, &d.VersionID, &d.VersionNumber); err != nil {
			return nil, err
		}
		out[id] = append(out[id], d)
	}
	return out, rows.Err()
}

func (s *Service) reviewCredentialRetry(ctx context.Context, tx *sql.Tx, job engine.Job, actor string, options *RetryOptions) error {
	if actor != "system" {
		if err := requireGlobalAdministrator(ctx, tx, actor); err != nil {
			return err
		}
	}
	var eligible bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1`+credentialRecoveryFrom+` AND j.id=? AND p.id=?)`,
		job.ID, options.RecoveryConnectionID).Scan(&eligible); err != nil {
		return err
	}
	if !eligible {
		return conflictf("the stopped delivery changed. Review the connection again")
	}
	if err := deploy.PinCredentialRetry(ctx, tx, job, options.ReviewedBindings); err != nil {
		return conflictf("review the current destinations on the consumer before retrying")
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "connection_profile.delivery_resumed", ObjectType: "connection_profile",
		ObjectID: options.RecoveryConnectionID, Detail: map[string]any{"job": job.ID, "deployment": job.SubjectID}})
}
