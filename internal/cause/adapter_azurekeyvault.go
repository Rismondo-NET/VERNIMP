package cause

const (
	KeyvaultImportUnconfirmed    = "keyvault_import_unconfirmed"
	KeyvaultAuthenticationFailed = "keyvault_authentication_failed"
	KeyvaultPermissionDenied     = "keyvault_permission_denied"
	KeyvaultResponseInvalid      = "keyvault_response_invalid"
	KeyvaultSelectionChanged     = "keyvault_selection_changed"
	KeyvaultVersionDisabled      = "keyvault_version_disabled"
	KeyvaultRequestRefused       = "keyvault_request_refused"
	KeyvaultPFXUnavailable       = "keyvault_pfx_unavailable"
	KeyvaultUnavailable          = "keyvault_unavailable"
	KeyvaultOperationRefused     = "keyvault_operation_refused"
)

func init() {
	registerFixedSentences(map[string]string{
		KeyvaultImportUnconfirmed:    "The import outcome is unknown. VERNIMP checks the selected certificate without sending another import.",
		KeyvaultAuthenticationFailed: "Entra could not sign in to Key Vault. Check the tenant, client and registered credential, then test the connection.",
		KeyvaultPermissionDenied:     "Key Vault refused access. Check the certificate permissions and the vault's network settings.",
		KeyvaultResponseInvalid:      "Key Vault did not return recognizable certificate metadata. Check the current version and its permissions.",
		KeyvaultSelectionChanged:     "The latest Key Vault version changed or is disabled. Review the current certificate and its consumers.",
		KeyvaultVersionDisabled:      "The latest Key Vault version changed or is disabled. Review the current certificate and its consumers.",
		KeyvaultRequestRefused:       "The cloud request was refused locally. Check the configured account, vault or region.",
		KeyvaultPFXUnavailable:       "The certificate and matching private key could not be exported for Key Vault.",
		KeyvaultUnavailable:          "The cloud service did not answer the read or sign-in. Check service and network availability.",
		KeyvaultOperationRefused:     "The cloud service refused the certificate operation. Check the certificate configuration and permissions.",
	})
}
