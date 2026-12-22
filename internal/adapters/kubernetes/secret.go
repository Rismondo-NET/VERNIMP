package kubernetes

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	tlsType = "kubernetes.io/tls"
	certKey = "tls.crt"
	keyKey  = "tls.key"

	managedByLabel = "app.kubernetes.io/managed-by"
	managedByUs    = "vernimp"
	// instanceLabel is what Argo CD before 3.0 marks its objects with. Many
	// other tools set it too, so it is a reason to warn and not to refuse.
	instanceLabel = "app.kubernetes.io/instance"
)

// owners are the labels and annotations by which other tools mark a secret
// they keep in their own state. A key ending in "/" is a prefix. Such a tool
// would put its own certificate back.
func owners() []struct{ key, tool string } {
	return []struct{ key, tool string }{
		{"cert-manager.io/certificate-name", "cert-manager"},
		{"cert-manager.io/issuer-name", "cert-manager"},
		{"controller.cert-manager.io/", "cert-manager"},
		{"argocd.argoproj.io/", "Argo CD"},
		{"kustomize.toolkit.fluxcd.io/", "Flux"},
		{"helm.toolkit.fluxcd.io/", "Flux"},
		{"meta.helm.sh/release-name", "Helm"},
		{"reconcile.external-secrets.io/", "External Secrets"},
		{"sealedsecrets.bitnami.com/managed", "Sealed Secrets"},
		{"objectset.rio.cattle.io/", "Rancher Fleet or K3s"},
		{"configmanagement.gke.io/", "Config Sync"},
		{"configsync.gke.io/", "Config Sync"},
		{"reflector.v1.k8s.emberstack.com/reflects", "Reflector"},
		{"replicator.v1.mittwald.de/replicate-from", "Kubernetes Replicator"},
		{"replicator.v1.mittwald.de/replicated-from-version", "Kubernetes Replicator"},
	}
}

type metadata struct {
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace"`
	UID             string            `json:"uid"`
	ResourceVersion string            `json:"resourceVersion"`
	Deleted         string            `json:"deletionTimestamp"`
	Labels          map[string]string `json:"labels"`
	Annotations     map[string]string `json:"annotations"`
	Owners          []struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"ownerReferences"`
}

// owner names the tool that keeps this secret, and the sign it was
// recognised by. Both are empty for a secret without such a sign.
func (m metadata) owner() (tool, sign string) {
	if len(m.Owners) != 0 {
		o := m.Owners[0]
		return plainLine(o.Kind + " " + o.Name), "ownerReferences"
	}
	if by := m.Labels[managedByLabel]; by != "" && by != managedByUs {
		return plainLine(by), managedByLabel
	}
	for _, o := range owners() {
		for _, set := range []map[string]string{m.Labels, m.Annotations} {
			for key := range set {
				if key == o.key || strings.HasSuffix(o.key, "/") && strings.HasPrefix(key, o.key) {
					return o.tool, plainLine(key)
				}
			}
		}
	}
	return "", ""
}

func (m metadata) owned(p place) error {
	tool, sign := m.owner()
	if sign == "" {
		return nil
	}
	evidence := p.evidence()
	evidence["owner"], evidence["sign"] = tool, sign
	return cause.With(remote.Errorf(remote.Terminal, "the secret belongs to %s", tool), cause.KubernetesSecretOwned, evidence)
}

// secret is one secret as it was read. object keeps every field, so that a
// write changes nothing but the certificate and its key.
type secret struct {
	place
	metadata
	exists    bool
	kind      string // the type of the secret
	immutable bool
	object    map[string]json.RawMessage
	data      map[string]json.RawMessage
	// leaf is set only when the secret holds a certificate with its key.
	leaf        *x509.Certificate
	fingerprint string
	// content names the certificate and its chain as contentName does, empty
	// without a usable pair. clean: the two fields are byte for byte what
	// VERNIMP writes for that content.
	content string
	clean   bool
}

// contentName identifies a certificate with its complete chain in this order.
// The private key needs no part in it: only one fits the certificate.
func contentName(b pki.Bundle) string {
	return nameOf(b.Leaf, b.PEM())
}

func nameOf(leaf *x509.Certificate, certPEM []byte) string {
	sum := sha256.Sum256(certPEM)
	return pki.Fingerprint(leaf) + "-" + hex.EncodeToString(sum[:])
}

// identity names the secret itself. A secret that was deleted and created
// again has another UID, whatever it holds.
func (m metadata) identity() string { return "secret " + m.UID }

// state is the object with a digest of all it holds in the two fields. Labels
// and other keys are not part of it.
func (s *secret) state() string {
	h := sha256.New()
	for _, name := range []string{certKey, keyKey} {
		h.Write(orNull(s.data[name])) // JSON tokens, so the two cannot run together
	}
	return s.identity() + " SHA-256 " + hex.EncodeToString(h.Sum(nil))
}

// selections is what a plan records and a read-back compares: the content by
// its name, and the state of the object. A missing secret has none.
func (s *secret) selections() []string {
	switch {
	case !s.exists:
		return nil
	case s.content == "":
		return []string{s.state()}
	}
	return []string{s.content, s.state()}
}

// zero overwrites what was read, private keys included.
func (s *secret) zero() {
	for _, m := range []map[string]json.RawMessage{s.object, s.data} {
		for _, raw := range m {
			clear(raw)
		}
	}
}

// read loads the secret. A missing one is not an error.
func (c *client) read(ctx context.Context, p place) (*secret, error) {
	s := &secret{place: p}
	raw, refused, err := c.call(ctx, request{method: http.MethodGet, path: p.path()})
	if err != nil {
		return nil, err
	}
	if refused != nil {
		if refused.status == http.StatusNotFound && refused.native && refused.resource == "secrets" {
			return s, nil
		}
		return nil, c.failure(refused, "get", p, false)
	}
	defer clear(raw)
	var head struct {
		Kind      string   `json:"kind"`
		Type      string   `json:"type"`
		Immutable bool     `json:"immutable"`
		Metadata  metadata `json:"metadata"`
	}
	unexpected := json.Unmarshal(raw, &head) != nil || json.Unmarshal(raw, &s.object) != nil ||
		head.Kind != "Secret" || head.Metadata.Name != p.name || head.Metadata.Namespace != p.namespace || head.Metadata.ResourceVersion == "" || head.Metadata.UID == ""
	if data := s.object["data"]; !unexpected && len(data) != 0 {
		unexpected = json.Unmarshal(data, &s.data) != nil
	}
	if unexpected {
		s.zero()
		return nil, cause.With(remote.Errorf(remote.Terminal, "the server did not return the requested secret"),
			cause.KubernetesAPIUnexpected, map[string]any{"endpoint": c.host})
	}
	s.exists, s.kind, s.immutable, s.metadata = true, head.Type, head.Immutable, head.Metadata
	s.identify()
	return s, nil
}

// maxKeyPEM is far above an RSA key with 16384 bits.
const maxKeyPEM = 64 << 10

// identify finds the certificate the secret offers. One that does not match
// its key cannot be served, so it counts as none.
func (s *secret) identify() {
	var certPEM, keyPEM []byte
	if json.Unmarshal(orNull(s.data[certKey]), &certPEM) != nil || json.Unmarshal(orNull(s.data[keyKey]), &keyPEM) != nil {
		return
	}
	held := vault.NewSecret(keyPEM)
	defer held.Zero()
	// Checking an RSA key takes time that grows with the square of its size.
	// Anyone who may edit the secret could keep VERNIMP busy with a huge one.
	if len(keyPEM) > maxKeyPEM {
		return
	}
	bundle, err := pki.ParseBundle(certPEM)
	if err != nil {
		return
	}
	key, err := pki.ReadPEMKey(held)
	if err != nil || pki.KeyMatchesCertificate(key, bundle.Leaf) != nil {
		return
	}
	s.leaf, s.fingerprint = bundle.Leaf, pki.Fingerprint(bundle.Leaf)
	written, err := pki.MarshalPKCS8(key)
	if err != nil {
		return
	}
	defer written.Zero()
	s.content = contentName(bundle)
	if bytes.Count(certPEM, []byte("-----BEGIN ")) != 1+len(bundle.Chain) {
		s.content = nameOf(bundle.Leaf, certPEM) // something other than certificates is in it
	}
	s.clean = bytes.Equal(certPEM, bundle.PEM()) && bytes.Equal(keyPEM, written.Reveal())
}

func orNull(raw json.RawMessage) []byte {
	if len(raw) == 0 {
		return []byte("null")
	}
	return raw
}

// writable refuses a secret that VERNIMP must not change.
func (s *secret) writable() error {
	refuse := func(code, message string) error {
		evidence := s.evidence()
		if s.kind != tlsType {
			evidence["type"] = plainLine(s.kind)
		}
		return cause.With(remote.Errorf(remote.Terminal, "%s", message), code, evidence)
	}
	switch {
	case s.Deleted != "":
		return refuse(cause.KubernetesSecretDeleting, "the secret is being deleted")
	case s.kind != tlsType:
		return refuse(cause.KubernetesSecretType, "the secret is not a TLS secret")
	case s.immutable:
		return refuse(cause.KubernetesSecretImmutable, "the secret is immutable")
	}
	return s.owned(s.place)
}

// list returns the TLS secrets the token may list, without their contents:
// the API server is asked for metadata only.
func (c *client) list(ctx context.Context) (found []adapters.InventoryPlace, more bool, err error) {
	next := ""
	for range 5 {
		query := url.Values{"fieldSelector": {"type=" + tlsType}, "limit": {"100"}}
		if next != "" {
			query.Set("continue", next)
		}
		raw, refused, err := c.call(ctx, request{method: http.MethodGet, path: allSecretsPath, query: query, accept: metadataAs})
		if err != nil {
			return nil, false, err
		}
		if refused != nil {
			return nil, false, c.failure(refused, "list", place{}, false)
		}
		var page struct {
			Kind     string `json:"kind"`
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []struct {
				Metadata metadata `json:"metadata"`
			} `json:"items"`
		}
		err = json.Unmarshal(raw, &page)
		clear(raw) // an annotation of kubectl can repeat the whole secret
		if err != nil || page.Kind != "PartialObjectMetadataList" {
			return nil, false, cause.With(remote.Errorf(remote.Terminal, "the server did not return a metadata list"),
				cause.KubernetesAPIUnexpected, map[string]any{"endpoint": c.host})
		}
		for _, item := range page.Items {
			p := place{item.Metadata.Namespace, item.Metadata.Name}
			b := bindingOf(p)
			if (*Adapter)(nil).CheckBinding(b) != nil {
				continue
			}
			entry := adapters.InventoryPlace{Binding: b.Key(), Name: p.String(), Managed: true}
			if err := item.Metadata.owned(p); err != nil {
				entry.Managed, entry.Cause = false, issue(err)
			}
			found = append(found, entry)
		}
		if next = page.Metadata.Continue; next == "" {
			break
		}
	}
	slices.SortFunc(found, func(a, b adapters.InventoryPlace) int { return strings.Compare(a.Name, b.Name) })
	return found, next != "", nil
}

func issue(err error) *adapters.InventoryIssue {
	why := cause.Of(err)
	if why.Evidence == nil {
		why.Evidence = map[string]any{}
	}
	return &adapters.InventoryIssue{Code: why.Code, Severity: "info", Summary: cause.Sentence(why, false), Evidence: why.Evidence}
}
