package cause

const (
	SecretsInvalidRequest = "aws_secrets_invalid_request"
	SecretsAuthentication = "aws_secrets_authentication"
	SecretsScope          = "aws_secrets_scope"
	SecretsPermission     = "aws_secrets_permission"
	SecretsEncryption     = "aws_secrets_encryption"
	SecretsMissing        = "aws_secrets_missing"
	SecretsForeign        = "aws_secrets_foreign"
	SecretsMismatch       = "aws_secrets_mismatch"
	SecretsChanged        = "aws_secrets_changed"
	SecretsPrevious       = "aws_secrets_previous"
	SecretsSize           = "aws_secrets_size"
	SecretsUnavailable    = "aws_secrets_unavailable"
	SecretsUnconfirmed    = "aws_secrets_unconfirmed"
	SecretsRefused        = "aws_secrets_refused"
)

func init() {
	registerFixedSentences(map[string]string{
		SecretsInvalidRequest: "AWS refused this request in the current state of the secret. Check whether it is scheduled for deletion or managed by another service.",
		SecretsAuthentication: "AWS rejected sign in. Check the access key, session expiry and server clock.",
		SecretsScope:          "Check that the secret ARN and signing account match the connection account and region.",
		SecretsPermission:     "AWS refused access. Check the permissions on this secret and its encryption key.",
		SecretsEncryption:     "AWS could not use the encryption key. Check its state and permissions.",
		SecretsMissing:        "AWS could not find this secret or it is scheduled for deletion. Check the full ARN.",
		SecretsForeign:        "The secret contains binary data, a different format or extra fields. Use an empty secret or one written by VERNIMP.",
		SecretsMismatch:       "The stored private key does not match the certificate. Check the secret version.",
		SecretsChanged:        "The secret version or its labels changed. Preview the current version before trying again.",
		SecretsPrevious:       "The recorded version is missing or no longer has the AWSPREVIOUS label. Check the version history in AWS.",
		SecretsSize:           "The certificate, chain and key exceed the AWS secret limit of 65,536 bytes.",
		SecretsUnavailable:    "AWS did not return a usable answer. Check the service and network.",
		SecretsUnconfirmed:    "AWS did not confirm the change. VERNIMP will read the secret version before trying again.",
		SecretsRefused:        "AWS refused the operation. Check the secret state and version quota.",
	})
}
