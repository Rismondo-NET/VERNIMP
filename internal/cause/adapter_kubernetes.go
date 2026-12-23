package cause

const (
	KubernetesUntrusted          = "kubernetes_untrusted"
	KubernetesAPIUnexpected      = "kubernetes_api_unexpected"
	KubernetesVersionUnsupported = "kubernetes_version_unsupported"
	KubernetesTokenFormat        = "kubernetes_token_format"
	KubernetesTokenExpired       = "kubernetes_token_expired"
	KubernetesNotServiceAccount  = "kubernetes_not_service_account"
	KubernetesAccessMissing      = "kubernetes_access_missing"
	KubernetesListNotAllowed     = "kubernetes_list_not_allowed"
	KubernetesListLimited        = "kubernetes_list_limited"
	KubernetesNamespaceMissing   = "kubernetes_namespace_missing"
	KubernetesSecretMissing      = "kubernetes_secret_missing"
	KubernetesSecretType         = "kubernetes_secret_type"
	KubernetesSecretImmutable    = "kubernetes_secret_immutable"
	KubernetesSecretOwned        = "kubernetes_secret_owned"
	KubernetesSecretDeleting     = "kubernetes_secret_deleting"
	KubernetesSecretChanged      = "kubernetes_secret_changed"
	KubernetesSecretAppeared     = "kubernetes_secret_appeared"
	KubernetesSecretCreated      = "kubernetes_secret_created"
	KubernetesSecretReplaced     = "kubernetes_secret_replaced"
	KubernetesSecretDeleted      = "kubernetes_secret_deleted"
	KubernetesCertificateChanged = "kubernetes_certificate_changed"
	KubernetesRefused            = "kubernetes_refused"
)

func init() {
	registerFixedSentences(map[string]string{
		KubernetesUntrusted:          "The certificate of the API server was not issued by the CA certificate of this connection, or does not cover the address. No token was sent. Compare the CA certificate with the one in the cluster.",
		KubernetesAPIUnexpected:      "This address does not answer like a Kubernetes API server. Enter the address and port of the API server itself, not of a proxy or dashboard.",
		KubernetesVersionUnsupported: "This cluster does not offer the review VERNIMP needs. Kubernetes 1.28 or later is required.",
		KubernetesTokenFormat:        "This is not a service account token. A token has three parts separated by dots and begins with eyJ. A value copied from a secret must be decoded from Base64 first.",
		KubernetesNotServiceAccount:  "The token does not belong to a service account. Create a service account for VERNIMP and enter its token.",
		KubernetesListNotAllowed:     "The service account may not list secrets, and does not need to. Enter the namespace and the secret name.",
		KubernetesListLimited:        "The cluster has more TLS secrets than are listed here. Enter the namespace and name of a secret that is missing.",
	})
	secret := func(c Cause) string {
		if n := text(c.Evidence, "secret"); n != "" {
			return "The secret " + text(c.Evidence, "namespace") + "/" + n
		}
		return "The secret"
	}
	about := func(rest string) func(Cause, bool) string {
		return func(c Cause, _ bool) string { return secret(c) + rest }
	}
	// since tells a stopped delivery from a stopped rollback.
	since := func(delivery, rollback string) func(Cause, bool) string {
		return func(c Cause, _ bool) string {
			if back, _ := c.Evidence["rollback"].(bool); back {
				return secret(c) + rollback
			}
			return secret(c) + delivery
		}
	}
	registerSentences(map[string]func(Cause, bool) string{
		KubernetesTokenExpired: func(c Cause, _ bool) string {
			s := "The token of the service account expired"
			if at := text(c.Evidence, "expired"); at != "" {
				s += " on " + at
			}
			return s + ". Create a new token for the same service account, then use Replace credential on the connection."
		},
		KubernetesAccessMissing: func(c Cause, _ bool) string {
			verb, name := text(c.Evidence, "verb"), text(c.Evidence, "secret")
			if name == "" {
				return "The service account is not allowed to ask the cluster about its own access. Allow it the standard role system:basic-user."
			}
			return "The service account may not " + verb + " the secret " + name + " in the namespace " + text(c.Evidence, "namespace") +
				". Add the right " + verb + " for secrets to its role in that namespace, then try again. Nothing was changed."
		},
		KubernetesNamespaceMissing: func(c Cause, _ bool) string {
			return "The namespace " + text(c.Evidence, "namespace") + " does not exist in this cluster. Create it or correct the binding. Nothing was changed."
		},
		KubernetesSecretMissing:   about(" does not exist. Create it, or add the binding again with the choice to create a missing secret. Nothing was changed."),
		KubernetesSecretImmutable: about(" is immutable, so Kubernetes accepts no new certificate for it. Replace it with a secret that can be changed."),
		KubernetesSecretDeleting:  about(" is being deleted. Nothing was changed. Try again when the deletion has finished."),
		KubernetesSecretChanged:   about(" was changed at the same moment. Nothing was overwritten. VERNIMP reads it again before the next attempt."),
		KubernetesSecretAppeared:  about(" did not exist when this delivery was planned, and exists now. VERNIMP did not change it. Check who created it. To replace its content, preview and deliver again."),
		KubernetesSecretCreated:   about(" did not exist before this delivery. VERNIMP created it, so there is no earlier certificate to go back to. VERNIMP does not delete it. Nothing was changed."),
		KubernetesSecretReplaced: since(
			" was deleted and created again after this delivery was planned. It is another secret with the same name, so VERNIMP did not change it. Check who replaced it, then preview and deliver again.",
			" was deleted and created again after the delivery. It is another secret with the same name, so the rollback did not change it. Check who replaced it and what it holds. To write to it, preview and deliver again."),
		KubernetesSecretDeleted: since(
			" was deleted after this delivery was planned. VERNIMP did not create it again. Check who deleted it, then preview and deliver again.",
			" was deleted after the delivery. The rollback did not create it again. Check who deleted it. If it is still needed, preview and deliver again."),
		KubernetesCertificateChanged: since(
			" no longer holds what this delivery was planned to replace: the certificate, its chain or the private key was changed. Nothing was overwritten. Check who changed it, then preview and deliver again.",
			" no longer holds what VERNIMP delivered: the certificate, its chain or the private key was changed. The rollback did not overwrite it. Check who changed it. To write to it, preview and deliver again."),
		KubernetesSecretType: func(c Cause, _ bool) string {
			return secret(c) + " has the type " + text(c.Evidence, "type") + ". VERNIMP changes only secrets of the type kubernetes.io/tls. Nothing was changed."
		},
		KubernetesSecretOwned: func(c Cause, _ bool) string {
			return secret(c) + " belongs to " + text(c.Evidence, "owner") + " (recognised by " + text(c.Evidence, "sign") +
				"), which would put its own certificate back. Let that tool manage it, or use another secret. VERNIMP does not change it."
		},
		KubernetesRefused: func(c Cause, _ bool) string {
			s := "Kubernetes refused the request and changed nothing."
			if r := text(c.Evidence, "reason"); r != "" {
				s += " Kubernetes says: " + r
			}
			return s
		},
	})
}
