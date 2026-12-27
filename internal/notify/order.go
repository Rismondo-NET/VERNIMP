package notify

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type orderAdvice struct {
	cause.Cause
	Summary, Next, Page string
}

// orderProblem derives advice from the current order, never the error text of
// an external system or the failure of another job (for example a revocation).
func orderProblem(ctx context.Context, q store.Querier, id string, detail map[string]any) (orderAdvice, error) {
	var problem orderAdvice
	var step, state string
	err := q.QueryRowContext(ctx, `SELECT j.state,j.cause_code,j.cause_evidence,
  COALESCE((SELECT name FROM steps WHERE job_id=j.id AND state='failed_terminal' ORDER BY seq DESC LIMIT 1),'')
  FROM jobs j WHERE subject_type='certificate' AND subject_id=? AND kind='issue'
  ORDER BY created_ms DESC,rowid DESC LIMIT 1`, id).Scan(&state, &problem.Code, newEvidence{&problem.Evidence}, &step)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && state != "failed" && state != "needs_attention") {
		return orderAdvice{}, nil
	}
	if err != nil {
		return orderAdvice{}, err
	}
	if profile, ok := detail["profileEvidence"].(map[string]any); ok && problem.Code == stringField(detail, "profileCause") && stringField(problem.Evidence, "dnsProfile") == "" {
		if problem.Evidence == nil {
			problem.Evidence = map[string]any{}
		}
		problem.Evidence["dnsProfile"] = stringField(profile, "dnsProfile")
	}
	switch problem.Code {
	case cause.CAAForbidden:
		problem.Summary = "A DNS CAA record does not allow this certificate authority to issue the certificate."
		problem.Next = "Open the certificate and check the CAA record for the affected name before retrying the order."
	case cause.DeviceRefused:
		if step == "validate" {
			problem.Summary = "The certificate authority could not complete domain validation."
			problem.Next = "Open the certificate and check the validation method. For DNS, check that the challenge TXT record is visible to the authority."
		}
	case cause.DeviceRateLimited:
		problem.Summary = "The order reached a rate limit."
		problem.Next = "Wait for the rate limit to end. Check the latest order on the certificate before retrying."
	case cause.SecretStoreUnreachable:
		problem.Summary = "The secret store did not answer. The order could not continue."
		problem.Next = "Open Settings, Secret stores and choose Test. Check the order again when access is restored."
		problem.Page = "settings/secret-stores"
	}
	return problem, nil
}
