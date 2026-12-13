package cause

const (
	CertificateRegistrationPending         = "connection_certificate_registration_pending"
	CertificateRegistrationUnconfirmed     = "connection_certificate_registration_unconfirmed"
	ApplicationTokenClientUnavailable      = "application_token_client_unavailable"
	ApplicationTokenScope                  = "application_token_scope"
	ApplicationTokenClockSkew              = "application_token_clock_skew"
	ApplicationTokenUnavailable            = "application_token_unavailable"
	ApplicationGraphUnavailable            = "application_graph_unavailable"
	ApplicationTokenRefused                = "application_token_refused"
	ApplicationGraphRefused                = "application_graph_refused"
	ApplicationCertificatePermissionDenied = "application_certificate_permission_denied"
	ApplicationNotManaged                  = "application_not_managed"
	ApplicationReadUnavailable             = "application_read_unavailable"
	ApplicationAPIShapeChanged             = "application_api_shape_changed"
	ApplicationIdentityChanged             = "application_identity_changed"
	ApplicationEndpointChanged             = "application_endpoint_changed"
	ApplicationUploadUnknown               = "application_upload_unknown"
	ConnectionCertificateUnusable          = "connection_certificate_unusable"
	ApplicationCertificateKeyUnavailable   = "application_certificate_key_unavailable"
)

func init() {
	registerFixedSentences(map[string]string{
		CertificateRegistrationPending:         "Sign-in could not validate the assertion signature; confirm the matching public certificate is registered and allow time for it to propagate.",
		CertificateRegistrationUnconfirmed:     "Sign-in still could not validate the assertion signature; confirm the public certificate is registered, then test the connection with the same key.",
		ApplicationTokenClientUnavailable:      "Sign-in could not find or use this application or tenant; check the registration, then test the connection again.",
		ApplicationTokenScope:                  "Sign-in refused the Graph scope; check the cloud and application permissions before testing the connection again.",
		ApplicationTokenClockSkew:              "Sign-in refused the assertion time window; synchronise the server clock and test the connection again.",
		ApplicationTokenUnavailable:            "Microsoft did not complete the request; retry after the service or network recovers.",
		ApplicationGraphUnavailable:            "Microsoft did not complete the request; retry after the service or network recovers.",
		ApplicationTokenRefused:                "Microsoft refused sign-in; see the status and diagnostic code, then test the connection again.",
		ApplicationGraphRefused:                "Graph refused the request; check the status, error code and request ID before trying again.",
		ApplicationCertificatePermissionDenied: "Graph denied the certificate update: Application.ReadWrite.OwnedBy did not suffice, and Microsoft documents Application.ReadWrite.All as the higher-privileged alternative.",
		ApplicationNotManaged:                  "Graph denied publishing settings; ask the tenant administrator to check application ownership and access policy.",
		ApplicationReadUnavailable:             "The publishing settings could not be read; check the connection before drawing conclusions from partial results.",
		ApplicationAPIShapeChanged:             "The management API is missing a required field or its response shape changed; it cannot safely be used to confirm or plan a write.",
		ApplicationIdentityChanged:             "The identity or published endpoint does not match the expected target, so nothing was written.",
		ApplicationEndpointChanged:             "The identity or published endpoint does not match the expected target, so nothing was written.",
		ApplicationUploadUnknown:               "The upload outcome is not confirmed; the configured certificate must be read before another upload.",
		ConnectionCertificateUnusable:          "The connection credential certificate or matching key is missing, unusable or expired; generate and register a replacement.",
		ApplicationCertificateKeyUnavailable:   "The matching, retained private key is not available; no certificate was uploaded.",
	})
}
