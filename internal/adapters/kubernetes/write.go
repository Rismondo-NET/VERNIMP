package kubernetes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// allowed is every request this adapter can make. Nothing is ever deleted,
// and the two reviews only answer questions about the token itself.
func allowed(method, path string) bool {
	namespace, name, inNamespace := strings.Cut(strings.TrimPrefix(path, namespacesPath), "/secrets")
	inNamespace = inNamespace && strings.HasPrefix(path, namespacesPath) && namespaceText.MatchString(namespace)
	name, slash := strings.CutPrefix(name, "/")
	one := inNamespace && slash && secretText.MatchString(name)
	switch method {
	case http.MethodGet:
		return path == allSecretsPath || one
	case http.MethodPut:
		return one
	case http.MethodPost:
		return path == selfReviewPath || path == accessReviewPath || inNamespace && !slash && name == ""
	}
	return false
}

// Upload implements adapters.AtomicBindingAdapter. The write carries the
// resource version of the secret it was prepared from, so the API server
// refuses it if anything changed in between.
func (a *Adapter) Upload(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change, req adapters.Request) error {
	name, err := a.Stage(ctx, t, req)
	if err != nil {
		return err
	}
	if change.To != name {
		return remote.Errorf(remote.Terminal, "the Kubernetes change does not match the delivery plan")
	}
	key, err := pki.ParsePKCS8(req.Key)
	if err != nil || pki.KeyMatchesCertificate(key, req.Bundle.Leaf) != nil {
		return remote.Errorf(remote.Terminal, "the private key does not match the certificate for Kubernetes")
	}
	// Written in one form whatever the form it is stored in, so that reading it
	// back can tell whether anything was changed since.
	keyPEM, err := pki.MarshalPKCS8(key)
	if err != nil {
		return remote.Errorf(remote.Terminal, "could not encode the private key for Kubernetes")
	}
	defer keyPEM.Zero()
	c, p, err := a.open(t, b)
	if err != nil {
		return err
	}
	s, err := c.read(ctx, p)
	if err != nil {
		return err
	}
	defer s.zero()
	if s.content == name {
		return nil
	}
	if err := s.permits(change); err != nil {
		return err
	}
	r, verb := request{method: http.MethodPut, path: p.path(), query: url.Values{"fieldManager": {managedByUs}}, write: true}, "update"
	if s.exists {
		if err := s.writable(); err != nil {
			return err
		}
	} else {
		if b.Params[OptionMissing] != missingCreate {
			return missingSecret(p)
		}
		r.method, r.path, verb = http.MethodPost, namespacesPath+p.namespace+"/secrets", "create"
		if err := s.start(); err != nil {
			return err
		}
	}
	if r.body, err = s.with(req.Bundle.PEM(), keyPEM.Reveal()); err != nil {
		return err
	}
	raw, refused, err := c.call(ctx, r)
	clear(raw) // the answer repeats the secret; the engine reads it back anyway
	if err != nil {
		return err
	}
	if refused != nil {
		return c.failure(refused, verb, p, true)
	}
	return nil
}

// CheckChange implements adapters.ChangeCheck.
func (a *Adapter) CheckChange(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change) error {
	c, p, err := a.open(t, b)
	if err != nil {
		return err
	}
	s, err := c.read(ctx, p)
	if err != nil {
		return err
	}
	defer s.zero()
	if s.content != "" && s.content == change.To {
		return nil
	}
	return s.permits(change)
}

// permits compares the secret with the one the change was made for. A
// delivery writes only to exactly what its plan recorded, and creates only
// what the plan found missing. A rollback writes only to the same object while
// it holds, byte for byte, what VERNIMP delivered to it.
func (s *secret) permits(change adapters.Change) error {
	stop := func(code, message string) error {
		evidence := s.evidence()
		evidence["rollback"] = change.Restoring
		return cause.With(remote.Errorf(remote.Conflict, "%s", message), code, evidence)
	}
	if len(change.Planned) == 0 {
		if change.Restoring {
			return stop(cause.KubernetesSecretCreated, "the secret did not exist before this delivery, and VERNIMP does not delete it")
		}
		if s.exists {
			return stop(cause.KubernetesSecretAppeared, "the secret did not exist when this delivery was planned, and exists now")
		}
		return nil
	}
	same := func(planned string) bool { return strings.HasPrefix(planned, s.identity()+" ") }
	switch {
	case !s.exists:
		return stop(cause.KubernetesSecretDeleted, "the secret was deleted since this change was planned")
	case !slices.ContainsFunc(change.Planned, same):
		return stop(cause.KubernetesSecretReplaced, "the secret was deleted and created again since this change was planned")
	case !change.Restoring && !slices.Contains(change.Planned, s.state()),
		change.Restoring && (s.content != change.From || !s.clean):
		return stop(cause.KubernetesCertificateChanged, "the certificate, chain or private key in the secret was changed since")
	}
	return nil
}

// start prepares a secret that does not exist yet.
func (s *secret) start() error {
	raw, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "Secret", "type": tlsType,
		"metadata": map[string]any{"name": s.name, "namespace": s.namespace, "labels": map[string]string{managedByLabel: managedByUs}}})
	if err != nil || json.Unmarshal(raw, &s.object) != nil {
		return remote.Errorf(remote.Terminal, "could not encode the Kubernetes secret")
	}
	return nil
}

// with returns the secret with another certificate and key. All other fields
// are sent back exactly as they were read.
func (s *secret) with(certPEM, keyPEM []byte) ([]byte, error) {
	failed := remote.Errorf(remote.Terminal, "could not encode the Kubernetes secret")
	if s.data == nil {
		s.data = map[string]json.RawMessage{}
	}
	for name, value := range map[string][]byte{certKey: certPEM, keyKey: keyPEM} {
		raw, err := json.Marshal(value)
		if err != nil {
			return nil, failed
		}
		clear(s.data[name])
		s.data[name] = raw
	}
	data, err := json.Marshal(s.data)
	if err != nil {
		return nil, failed
	}
	clear(s.object["data"])
	s.object["data"] = data
	body, err := json.Marshal(s.object)
	if err != nil {
		return nil, failed
	}
	return body, nil
}

// review asks one of the two self reviews. They store nothing.
func (c *client) review(ctx context.Context, path string, body, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return remote.Errorf(remote.Terminal, "could not encode the Kubernetes request")
	}
	answer, refused, err := c.call(ctx, request{method: http.MethodPost, path: path, body: raw})
	if err != nil {
		return err
	}
	if refused != nil {
		if refused.status == http.StatusNotFound {
			return cause.With(remote.Errorf(remote.Terminal, "the server does not offer %s", path), cause.KubernetesVersionUnsupported, map[string]any{"endpoint": c.host})
		}
		return c.failure(refused, "create", place{}, false)
	}
	if json.Unmarshal(answer, out) != nil {
		return cause.With(remote.Errorf(remote.Terminal, "the server did not answer as the Kubernetes API does"), cause.KubernetesAPIUnexpected, map[string]any{"endpoint": c.host})
	}
	return nil
}

// may asks whether the token has one right on the secret.
func (c *client) may(ctx context.Context, verb string, p place) error {
	type attributes struct {
		Namespace string `json:"namespace"`
		Verb      string `json:"verb"`
		Version   string `json:"version"`
		Resource  string `json:"resource"`
		Name      string `json:"name"`
	}
	body := map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
		"spec": map[string]any{"resourceAttributes": attributes{p.namespace, verb, "v1", "secrets", p.name}}}
	var answer struct {
		Status struct {
			Allowed bool `json:"allowed"`
		} `json:"status"`
	}
	if err := c.review(ctx, accessReviewPath, body, &answer); err != nil {
		return err
	}
	if !answer.Status.Allowed {
		return missingRight(verb, p)
	}
	return nil
}
