package notify

import "github.com/Rismondo-NET/VERNIMP/internal/cause"

const StoreHandoff = "Ask an administrator to test the secret store. Open the certificate to check the order."

type orderAdvice struct {
	cause.Cause
	Summary, Next, Page string
}

// Only the failure that raised this alert can explain it. Older alerts
// retain their original profile routing or neutral advice.
func orderProblem(detail map[string]any) orderAdvice {
	var problem orderAdvice
	problem.Code = stringField(detail, "orderCause")
	if problem.Code == "" {
		problem.Code = stringField(detail, "profileCause")
	}
	if profile, ok := detail["profileEvidence"].(map[string]any); ok && problem.Code == stringField(detail, "profileCause") {
		problem.Evidence = map[string]any{"dnsProfile": stringField(profile, "dnsProfile")}
	}
	switch problem.Code {
	case cause.CAAForbidden:
		problem.Summary = "A DNS CAA record prevented this certificate authority from issuing the certificate."
		problem.Next = "Open the certificate and check the CAA record for the affected name before retrying the order."
	case cause.DeviceRefused:
		if stringField(detail, "orderStep") == "validate" {
			problem.Summary = "The certificate authority could not complete domain validation."
			problem.Next = "Open the certificate and check the validation method. For DNS, check that the challenge TXT record is visible to the authority."
		}
	case cause.DeviceRateLimited:
		problem.Summary = "The order reached a rate limit."
		problem.Next = "Open the certificate and check when the authority allows another attempt before retrying."
	case cause.SecretStoreUnreachable:
		problem.Summary = "The secret store did not answer. The order could not continue."
		problem.Next = "Open Settings, Secret stores and choose Test. Check the order again when access is restored."
		problem.Page = "settings/secret-stores"
	}
	return problem
}
