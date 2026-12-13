package cause

const (
	NetScalerCertkeyUnsupported = "netscaler_certkey_unsupported"
	NetScalerReferencesChanged  = "netscaler_references_changed"
	NetScalerDirectoryContents  = "netscaler_directory_contents"
	NetScalerIssuerCertkey      = "netscaler_issuer_certkey"
)

func init() {
	registerFixedSentences(map[string]string{
		NetScalerDirectoryContents: "NetScaler firmware returned file contents despite the directory metadata projection.",
		NetScalerIssuerCertkey:     "CA certificate (used as an issuer), not a delivery target.",
	})
	registerSentences(map[string]func(Cause, bool) string{
		NetScalerCertkeyUnsupported: func(c Cause, _ bool) string {
			return "Not manageable by VERNIMP. " + text(c.Evidence, "reason")
		},
		NetScalerReferencesChanged: func(c Cause, _ bool) string {
			return "The references to NetScaler certkey " + text(c.Evidence, "certkey") + " changed. Refresh the preview and obtain a new approval."
		},
	})
}
