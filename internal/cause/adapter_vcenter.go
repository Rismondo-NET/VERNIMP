package cause

const (
	VCenterMachineSSLMissing  = "vcenter_machine_ssl_missing"
	VCenterIssuerUntrusted    = "vcenter_issuer_untrusted"
	VCenterCertificateKeyType = "vcenter_certificate_key_type"
	VCenterNamesMissing       = "vcenter_names_missing"
)

func init() {
	registerFixedSentences(map[string]string{
		VCenterMachineSSLMissing:  "The Machine SSL certificate is missing from VECS. Check the vCenter certificate inventory before retrying.",
		VCenterIssuerUntrusted:    "The Machine SSL certificate has no valid chain to a trusted or supplied root. Check the full chain and the vCenter trust store.",
		VCenterCertificateKeyType: "Use RSA keys from 2048 to 8192 bits for the Machine SSL certificate and every certificate in its issuer chain.",
		VCenterNamesMissing:       "The replacement must cover the management hostname and retain every DNS name from the served Machine SSL certificate, including the PNID.",
	})
}
