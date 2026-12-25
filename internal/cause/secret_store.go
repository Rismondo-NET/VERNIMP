package cause

// A credential that is read from a secret store and could not be read. The call
// it was needed for was not made. Evidence: secretStore, its name; endpoint,
// host and port; storePath, mount and path; storeField, the field of the secret.
// Nothing the store answered is in it.
const (
	SecretStoreUnreachable    = "secret_store_unreachable"
	SecretStoreUntrusted      = "secret_store_untrusted"
	SecretStoreAddressRefused = "secret_store_address_refused"
	SecretStoreUnexpected     = "secret_store_unexpected_answer"
	SecretStoreSignIn         = "secret_store_sign_in_refused"
	SecretStoreLocked         = "secret_store_sign_in_locked"
	SecretStoreNoAccess       = "secret_store_no_access"
	SecretStoreMissing        = "secret_store_secret_missing"
	SecretStoreDeleted        = "secret_store_secret_deleted"
	SecretStoreFieldMissing   = "secret_store_field_missing"
	SecretStoreFieldColon     = "secret_store_field_colon"
)

func init() {
	say := func(render func(store, path string, ev map[string]any) string) func(Cause, bool) string {
		return func(c Cause, rolledBack bool) string {
			name := "The secret store"
			if n := text(c.Evidence, "secretStore"); n != "" {
				name = "Secret store " + n
			}
			path := text(c.Evidence, "storePath")
			if path == "" {
				path = "the path"
			}
			return finishSentence(render(name, path, c.Evidence), rolledBack)
		}
	}
	registerSentences(map[string]func(Cause, bool) string{
		SecretStoreUnreachable: say(func(store, _ string, ev map[string]any) string {
			if text(ev, "status") == "503" {
				return store + " is sealed or in maintenance" + endpointSuffix(ev) + ". VERNIMP tries again by itself"
			}
			return store + " did not answer" + endpointSuffix(ev) + ". VERNIMP tries again by itself. Check that the store runs and that the firewall lets this server through"
		}),
		SecretStoreUntrusted: say(func(store, _ string, ev map[string]any) string {
			return store + " shows a certificate that is not trusted" + endpointSuffix(ev) + ". Check the address and the trusted CA of the store in Settings > Secret stores"
		}),
		SecretStoreAddressRefused: say(func(store, _ string, ev map[string]any) string {
			return store + " leads to an address this server may not contact" + endpointSuffix(ev) + ". Add the address to the device networks, or correct the store in Settings > Secret stores"
		}),
		SecretStoreUnexpected: say(func(store, _ string, ev map[string]any) string {
			return "The address of " + lowerThe(store) + " does not answer like OpenBao or Vault" + endpointSuffix(ev) + ". Enter the address of its API in Settings > Secret stores"
		}),
		SecretStoreSignIn: say(func(store, _ string, _ map[string]any) string {
			return store + " refused the sign-in. Check the role ID, the secret ID and the namespace in Settings > Secret stores"
		}),
		SecretStoreLocked: say(func(store, _ string, _ map[string]any) string {
			return store + " refuses the sign-in without checking it. After several wrong ones it locks the role for about 15 minutes. Wait or have the role unlocked, then choose Test in Settings > Secret stores. If it stays, check the namespace"
		}),
		SecretStoreNoAccess: say(func(store, path string, _ map[string]any) string {
			return store + " does not let VERNIMP read " + path + ". Allow \"read\" on it in the policy of the AppRole"
		}),
		SecretStoreMissing: say(func(store, path string, _ map[string]any) string {
			return store + " has no secret at " + path + ". Check the mount and the path"
		}),
		SecretStoreDeleted: say(func(store, path string, _ map[string]any) string {
			return "The secret " + path + " was deleted in " + lowerThe(store) + ". Restore it there, or enter the credential in VERNIMP"
		}),
		SecretStoreFieldMissing: say(func(store, path string, ev map[string]any) string {
			field := "a field"
			if f := text(ev, "storeField"); f != "" {
				field = "the field " + f
			}
			return "The secret " + path + " in " + lowerThe(store) + " does not have " + field + ", or it is empty. Add it there, or choose another field"
		}),
		SecretStoreFieldColon: say(func(store, path string, ev map[string]any) string {
			return "The field " + text(ev, "storeField") + " of the secret " + path + " in " + lowerThe(store) + " contains a colon, and the system does not accept one there. Choose another field, or enter the credential in VERNIMP"
		}),
	})
}

func lowerThe(s string) string {
	switch s {
	case "The secret store":
		return "the secret store"
	}
	return "s" + s[1:]
}
