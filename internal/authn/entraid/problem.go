package entraid

// Problem is why a sign-in or a confirmation was refused: a stable code, one
// sentence for the person (Message) and, for the audit log, safe diagnostics.
// It never carries a code, a token, an assertion or a description sent by the
// provider.
type Problem struct {
	Code   string
	Detail map[string]any
}

// Error implements error.
func (p *Problem) Error() string { return Message(p.Code) }

// Refuse makes a Problem without diagnostics.
func Refuse(code string) *Problem { return &Problem{Code: code} }

// Codes.
const (
	NotConfigured       = "sign_in_not_configured"
	Expired             = "sign_in_expired"
	SettingsChanged     = "sign_in_settings_changed"
	WrongAddress        = "wrong_address"
	AddressNotServed    = "redirect_host_not_allowed"
	Busy                = "sign_in_busy"
	Unreachable         = "provider_unreachable"
	ProviderRefused     = "provider_refused"
	Cancelled           = "sign_in_cancelled"
	NotAssigned         = "account_not_assigned"
	CredentialRejected  = "credential_rejected"
	CredentialUnusable  = "credential_unusable"
	CodeRefused         = "code_refused"
	KeysUnavailable     = "signing_keys_unavailable"
	TokenInvalid        = "token_invalid"
	TokenAlgorithm      = "token_algorithm"
	TokenSignature      = "token_signature"
	TokenIssuer         = "token_issuer"
	TokenAudience       = "token_audience"
	TokenNonce          = "token_nonce"
	TokenIdentity       = "token_identity"
	WrongTenant         = "wrong_tenant"
	ClockSkew           = "clock_skew"
	AuthTimeMissing     = "auth_time_missing"
	AuthNotFresh        = "auth_not_fresh"
	GroupOverage        = "entra_group_overage"
	GroupsMissing       = "entra_groups_missing"
	NoRoleSources       = "entra_no_role_sources"
	NoRole              = "no_role"
	AccountDisabled     = "account_disabled"
	OtherAccount        = "other_account"
	NotAdmin            = "role_not_admin"
	ConfirmationUnknown = "confirmation_invalid"
	Internal            = "sign_in_failed"
)

var messages = map[string]string{
	NotConfigured:       "Signing in with Microsoft is not set up on this server.",
	Expired:             "This sign-in took too long, was already used or was started in another browser. Start it again.",
	SettingsChanged:     "The sign-in settings changed while you were signing in. Start it again.",
	WrongAddress:        "Signing in with Microsoft only works under the console's registered address. Open the console there.",
	AddressNotServed:    "The registered address of this console is not one of the host names it answers to. An administrator corrects the server address or the allowed names under Settings > Server settings.",
	Busy:                "Too many sign-ins are under way. Wait a few minutes and try again.",
	Unreachable:         "This server cannot reach Microsoft right now. A local administrator can still sign in with a password.",
	ProviderRefused:     "Microsoft refused the sign-in.",
	Cancelled:           "The sign-in at Microsoft was cancelled.",
	NotAssigned:         "Your account is not assigned to this application. Ask the directory administrator to assign you a VERNIMP role.",
	CredentialRejected:  "Microsoft refused this server's certificate. An administrator has to check that it is registered on the app registration and has not expired.",
	CredentialUnusable:  "This server's sign-in certificate is missing or expired. An administrator has to prepare and activate a new one.",
	CodeRefused:         "Microsoft did not accept the sign-in code. Start again.",
	KeysUnavailable:     "Microsoft's signing keys could not be read, so the sign-in could not be checked.",
	TokenInvalid:        "The answer from Microsoft could not be read.",
	TokenAlgorithm:      "The answer from Microsoft was signed in a way that is not accepted.",
	TokenSignature:      "The signature of the answer from Microsoft is not valid.",
	TokenIssuer:         "The answer did not come from the configured directory.",
	TokenAudience:       "The answer was meant for another application.",
	TokenNonce:          "The answer does not belong to this sign-in.",
	TokenIdentity:       "The answer does not say who you are.",
	WrongTenant:         "That account belongs to another organisation's directory.",
	ClockSkew:           "The clock of this server and Microsoft's differ by too much. An administrator has to check time synchronisation.",
	AuthTimeMissing:     "Microsoft did not say when you signed in. An administrator has to add the auth_time claim to the ID token of the app registration.",
	AuthNotFresh:        "The sign-in at Microsoft is older than this request, so it cannot confirm the action. Try again, and enter your credentials when Microsoft asks for them.",
	GroupOverage:        "Microsoft supplied a group overage indicator. Set groupMembershipClaims to ApplicationGroup and assign the relevant groups to the enterprise application.",
	GroupsMissing:       "Microsoft did not supply the groups claim. Set groupMembershipClaims to ApplicationGroup and assign the relevant groups to the enterprise application.",
	NoRoleSources:       "Enable app roles or group mapping in the Microsoft sign-in settings.",
	NoRole:              "Your account has no VERNIMP role. Ask the directory administrator to assign Viewer, Operator or Admin.",
	AccountDisabled:     "This account is disabled in VERNIMP.",
	OtherAccount:        "You confirmed with a different account than the one you are signed in with.",
	NotAdmin:            "The test sign-in worked, but that account does not have the Admin role. Assign the Admin app role or map one of the account's groups to Admin, then test again.",
	ConfirmationUnknown: "This confirmation is not valid for this action: it was used, is older than five minutes or was given for something else. Confirm with Microsoft again.",
	Internal:            "The sign-in could not be completed because of a problem on this server. The server log has the cause.",
}

// Message is the sentence of a code, and nothing for a code that is not one.
func Message(code string) string { return messages[code] }
