package cause

const (
	CertificateTemplateRefused = "certificate_template_refused"
	ACMEProfileUnavailable     = "acme_profile_unavailable"
)

func init() {
	registerSentences(map[string]func(Cause, bool) string{
		CertificateTemplateRefused: templateRefusalSentence,
		ACMEProfileUnavailable: func(Cause, bool) string {
			return "The ACME directory does not advertise the profile selected by the certificate template."
		},
	})
}

func templateRefusalSentence(c Cause, _ bool) string {
	switch text(c.Evidence, "reason") {
	case "disabled":
		return "The certificate template is disabled."
	case "key_policy":
		return "The certificate template does not allow the selected key type or size."
	case "san_type":
		return "The certificate template does not allow one of the selected SAN types."
	case "name_pattern":
		return "A SAN is outside the certificate template’s allowed name patterns."
	case "subject_required":
		return "A subject field required by the certificate template is missing."
	case "subject_forbidden":
		return "The certificate template does not allow one of the subject fields."
	default:
		return "The subject or SAN selection does not meet the certificate template policy."
	}
}
