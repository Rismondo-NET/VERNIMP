package notify

import "github.com/Rismondo-NET/VERNIMP/internal/cause"

// What a reader without access to the page of the next step is told. The console
// and the messages use the same words.
const AskAdministrator = "Ask an administrator to do this. "

const StoreHandoff = "Ask an administrator to test the secret store. Open the certificate to check the order."

type orderAdvice struct {
	cause.Cause
	Summary, Next, Page string
}

// Only the failure that raised this alert can explain it. Whatever it did not
// record as a confirmed cause keeps the neutral advice of the condition.
func orderProblem(detail map[string]any) orderAdvice {
	var problem orderAdvice
	if profile, ok := detail["profileEvidence"].(map[string]any); ok && stringField(detail, "profileCause") != "" {
		// The kind of the profile and its name decide the sentence. An ID only
		// says which kind it is, no sentence repeats it.
		problem.Code = stringField(detail, "profileCause")
		named := map[string]any{"reason": stringField(profile, "reason")}
		for _, kind := range []string{"dnsProfile", "caProfile"} {
			named[kind+"Id"] = stringField(profile, kind+"Id")
			named[kind] = display(stringField(profile, kind), 128)
		}
		problem.Summary = cause.Sentence(cause.Cause{Code: problem.Code, Evidence: named}, false)
		problem.Evidence = map[string]any{"dnsProfile": named["dnsProfile"]}
		return problem
	}
	switch code := stringField(detail, "orderCause"); code {
	case cause.CAAForbidden:
		problem.Code = code
		problem.Summary = "A DNS CAA record prevented this certificate authority from issuing the certificate."
		problem.Next = "Open the certificate and check the CAA record for the affected name before retrying the order."
	case cause.DeviceRefused:
		if detail["challengeRefused"] == true {
			problem.Code = code
			problem.Summary = "The certificate authority checked the domain validation and rejected it."
			problem.Next = "Open the certificate and check the validation method. For DNS, check that the challenge TXT record is visible to the authority."
		}
	case cause.DeviceRateLimited:
		// The certificate authority or a DNS provider set it.
		problem.Code = code
		problem.Summary = "The order reached a rate limit."
		problem.Next = "Open the certificate and check when another attempt is allowed before retrying."
	case cause.SecretStoreUnreachable:
		problem.Code = code
		problem.Summary = "The secret store did not answer. The order could not continue."
		problem.Next = "Open Settings, Secret stores and choose Test. Check the order again when access is restored."
		problem.Page = "settings/secret-stores"
	}
	return problem
}
