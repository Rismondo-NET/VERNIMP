// Package kubernetes keeps the certificate in a TLS secret of a Kubernetes
// cluster current. It changes the certificate and key of one named secret and
// nothing else in the cluster. What uses the secret is seen only by the live
// check of an endpoint the operator names.
package kubernetes

import (
	"context"
	"crypto/x509"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	Type           = "kubernetes"
	KindTLSSecret  = "tls-secret"
	ParamNamespace = "namespace"
	ParamSecret    = "secret_name"
	OptionMissing  = adapters.BindingOptionPrefix + "missing_secret"
	missingStop    = "stop"
	missingCreate  = "create"
)

const accountSnippet = `apiVersion: v1
kind: Namespace
metadata:
  name: vernimp
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: vernimp
  namespace: vernimp
automountServiceAccountToken: false
---
apiVersion: v1
kind: Secret
metadata:
  name: vernimp-token
  namespace: vernimp
  annotations:
    kubernetes.io/service-account.name: vernimp
type: kubernetes.io/service-account-token
`

const readSnippet = `# Cluster CA certificate
kubectl -n vernimp get secret vernimp-token -o jsonpath='{.data.ca\.crt}' | base64 -d
# API token
kubectl -n vernimp get secret vernimp-token -o jsonpath='{.data.token}' | base64 -d
`

const roleSnippet = `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: "vernimp-{secret_name}"
  namespace: "{namespace}"
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["{secret_name}"]
    verbs: ["get", "update"]
`

const createRule = `  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["create"]
`

const roleBindingSnippet = `---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: "vernimp-{secret_name}"
  namespace: "{namespace}"
subjects:
  - kind: ServiceAccount
    name: vernimp
    namespace: vernimp
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: "vernimp-{secret_name}"
`

// Adapter implements adapters.Adapter.
type Adapter struct{}

// New returns the adapter.
func New() *Adapter { return &Adapter{} }

var _ adapters.ChangeCheck = (*Adapter)(nil)

// Manifest implements adapters.Adapter.
func (*Adapter) Manifest() adapters.Manifest {
	const roleTitle = "Let VERNIMP change this secret"
	return adapters.Manifest{
		Setup: []string{
			"In a Kubernetes 1.28 or later cluster, create the service account below. It can change nothing until you allow a secret.",
			"Read the CA certificate of the cluster and the token of the account with the commands below.",
		},
		SignIn: &adapters.SignIn{Port: 6443, Credential: "Service account token"},
		Snippets: []adapters.Snippet{
			{Title: "Service account", Hint: "Save this as vernimp.yaml and run: kubectl apply -f vernimp.yaml", Text: accountSnippet},
			{Title: "CA certificate and token", Hint: "These commands print the two values to enter here. The token does not expire. Keep it out of files and tickets.", Text: readSnippet},
		},
		Type: Type, DisplayName: "Kubernetes",
		BindingKinds: []adapters.BindingKind{{
			Kind: KindTLSSecret, Description: "TLS secret", Params: []string{ParamNamespace, ParamSecret},
			Options: []adapters.BindingOption{{Name: OptionMissing, Label: "If missing", Default: missingStop,
				Values: []string{missingStop, missingCreate}, Unlisted: true,
				Words: map[string]string{missingStop: "Stop", missingCreate: "Create the secret"}}},
			EndpointOptional: true, Listed: "TLS secret",
			Snippets: []adapters.Snippet{
				{Title: roleTitle, Hint: "This role may read and update this one secret. Change the subject if you use another service account.",
					Text: roleSnippet + roleBindingSnippet, When: map[string]string{OptionMissing: missingStop}},
				{Title: roleTitle, Hint: "Kubernetes cannot limit the right to create to one name, so this role can create any secret in this namespace. It may read and update only this one. Remove the rule with create after the first delivery: renewals do not need it. Change the subject if you use another service account.",
					Text: roleSnippet + createRule + roleBindingSnippet, When: map[string]string{OptionMissing: missingCreate}},
			},
		}},
		Capabilities: adapters.Capabilities{
			// No ClaimNamespace: the identity is a service account, not the
			// cluster, which can have an account for each tenant.
			ReceivesPrivateKey: true, CanRollback: true, SupportsDryRun: true, BindingScopeShared: true,
			VerificationPropagationDelay: 5 * time.Minute, ReportsCredentialExpiry: true, RequiresTrustedCA: true,
			LossyRollbackNotice: "VERNIMP cannot put back what the secret holds now, because it does not hold that certificate with its chain and private key. It also never deletes a secret, not even one it created.",
		},
	}
}

func bindingOf(p place) adapters.Binding {
	return adapters.Binding{Kind: KindTLSSecret, Params: map[string]string{ParamNamespace: p.namespace, ParamSecret: p.name}}
}

// CheckBinding implements adapters.Adapter.
func (*Adapter) CheckBinding(b adapters.Binding) error {
	if b.Kind != KindTLSSecret {
		return errors.New("choose a TLS secret in the cluster")
	}
	for key := range b.Params {
		if key != ParamNamespace && key != ParamSecret && key != OptionMissing {
			return errors.New("a Kubernetes TLS secret takes a namespace and a secret name")
		}
	}
	if !namespaceText.MatchString(b.Params[ParamNamespace]) {
		return errors.New("enter the namespace as Kubernetes shows it: lower-case letters, digits and hyphens, at most 63 characters")
	}
	if name := b.Params[ParamSecret]; len(name) > 253 || !secretText.MatchString(name) {
		return errors.New("enter the secret name as Kubernetes shows it: lower-case letters, digits, hyphens and dots, at most 253 characters")
	}
	switch b.Params[OptionMissing] {
	case "", missingStop, missingCreate:
		return nil
	}
	return errors.New("choose stop or create for a secret that does not exist")
}

func (a *Adapter) open(t adapters.Target, b adapters.Binding) (*client, place, error) {
	if err := a.CheckBinding(b); err != nil {
		return nil, place{}, remote.New(remote.Terminal, "binding", err)
	}
	c, err := connect(t)
	return c, place{b.Params[ParamNamespace], b.Params[ParamSecret]}, err
}

var accountUID = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// Identity implements adapters.Adapter. The API server says which service
// account the token belongs to. Its UID exists in this cluster only and stays
// when the address, the server certificate or the token changes.
func (*Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	c, err := connect(t)
	if err != nil {
		return "", err
	}
	var answer struct {
		Status struct {
			User struct {
				Name string `json:"username"`
				UID  string `json:"uid"`
			} `json:"userInfo"`
		} `json:"status"`
	}
	if err := c.review(ctx, selfReviewPath, map[string]string{"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"}, &answer); err != nil {
		return "", err
	}
	user := answer.Status.User
	account, ok := strings.CutPrefix(user.Name, "system:serviceaccount:")
	namespace, name, both := strings.Cut(account, ":")
	if !ok || !both || !namespaceText.MatchString(namespace) || !secretText.MatchString(name) || !accountUID.MatchString(user.UID) {
		return "", cause.With(remote.Errorf(remote.Terminal, "the token does not belong to a service account"), cause.KubernetesNotServiceAccount, nil)
	}
	return namespace + "/" + name + "/" + user.UID, nil
}

// Inventory implements adapters.Adapter. The recommended role cannot list
// secrets, so a refused list is a notice and not a failure.
func (*Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	c, err := connect(t)
	if err != nil {
		return adapters.Inventory{}, err
	}
	out := adapters.Inventory{Bindings: map[string][]string{}, CredentialExpires: tokenExpiry(t.Token)}
	places, more, err := c.list(ctx)
	switch {
	case cause.Of(err).Code == cause.KubernetesAccessMissing:
		out.Notice = issue(cause.With(err, cause.KubernetesListNotAllowed, nil))
	case err != nil:
		return adapters.Inventory{}, err
	case more:
		out.Notice = issue(cause.With(remote.Errorf(remote.Terminal, "the list is incomplete"), cause.KubernetesListLimited, nil))
	}
	out.Places = places
	return out, nil
}

// Stage implements adapters.Adapter. The certificate with its complete chain
// names the selection.
func (*Adapter) Stage(_ context.Context, _ adapters.Target, req adapters.Request) (string, error) {
	if req.Bundle.Leaf == nil || pki.Fingerprint(req.Bundle.Leaf) != req.Fingerprint {
		return "", remote.Errorf(remote.Terminal, "invalid certificate for Kubernetes")
	}
	return contentName(req.Bundle), nil
}

func missingSecret(p place) error {
	return cause.With(remote.Missing(remote.Terminal, "the secret does not exist"), cause.KubernetesSecretMissing, p.evidence())
}

// Plan implements adapters.Adapter.
func (a *Adapter) Plan(ctx context.Context, t adapters.Target, req adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	name, err := a.Stage(ctx, t, req)
	out := adapters.Plan{ObjectName: name, ObjectExists: len(bindings) > 0}
	if err != nil {
		return out, err
	}
	for _, b := range bindings {
		p, changes, err := a.planOne(ctx, t, b, name, req.Fingerprint)
		if err != nil {
			return out, err
		}
		out.Places = append(out.Places, p)
		out.Changes = append(out.Changes, changes...)
		out.ObjectExists = out.ObjectExists && len(changes) == 0
	}
	if until := tokenExpiry(t.Token); !until.IsZero() && until.Before(req.Bundle.Leaf.NotAfter) {
		out.Changes = append(out.Changes, "The token of this connection expires on "+until.Format(time.DateOnly)+
			", before this certificate does. Replace it by then, or the next renewal cannot be delivered.")
	}
	return out, nil
}

func (a *Adapter) planOne(ctx context.Context, t adapters.Target, b adapters.Binding, name, fingerprint string) (adapters.Place, []string, error) {
	out := adapters.Place{Key: b.Key()}
	c, p, err := a.open(t, b)
	if err != nil {
		return out, nil, err
	}
	s, err := c.read(ctx, p)
	if err != nil {
		return out, nil, err
	}
	defer s.zero()
	if !s.exists {
		if b.Params[OptionMissing] != missingCreate {
			return out, nil, missingSecret(p)
		}
		// Without update the first renewal would fail later.
		for _, verb := range []string{"create", "update"} {
			if err := c.may(ctx, verb, p); err != nil {
				return out, nil, err
			}
		}
		return out, []string{"Create the TLS secret " + p.String() + "."}, nil
	}
	out.Current = s.selections()
	if s.content == name {
		return out, nil, nil
	}
	if err := s.writable(); err != nil {
		return out, nil, err
	}
	if err := c.may(ctx, "update", p); err != nil {
		return out, nil, err
	}
	changes := []string{"Replace the certificate, its chain and the private key in the TLS secret " + p.String() + ". Everything else in it stays as it is."}
	if s.content == "" {
		changes = append(changes, "The secret holds no certificate with a matching private key now.")
	} else {
		out.Replaces, out.ReplacesFingerprint, out.ReplacesNotAfter = s.content, s.fingerprint, s.leaf.NotAfter.UTC()
	}
	if s.fingerprint == fingerprint {
		changes = append(changes, "The secret already holds this certificate, but its chain is incomplete, in another order or holds something else. This delivery repairs it.")
	}
	if s.Labels[instanceLabel] != "" {
		changes = append(changes, "The secret has the label "+instanceLabel+". If Argo CD manages it, Argo CD puts its own certificate back. VERNIMP cannot tell, because other tools set this label too.")
	}
	if len(s.data["ca.crt"]) != 0 {
		changes = append(changes, "The secret also holds ca.crt. VERNIMP does not change it. Check that it still fits if the issuing CA changes.")
	}
	return out, changes, nil
}

// ReadBack implements adapters.Adapter. A single secret is always read from
// the current state of the cluster, so a negative answer is conclusive.
func (a *Adapter) ReadBack(ctx context.Context, t adapters.Target, name string, bindings []adapters.Binding) (adapters.State, error) {
	out := adapters.State{ObjectExists: name != "" && len(bindings) > 0,
		Bindings: map[string][]string{}, Fingerprints: map[string]string{}, Leaves: map[string]*x509.Certificate{}, EmptySelections: map[string]bool{}, Refused: map[string]error{}}
	for _, b := range bindings {
		c, p, err := a.open(t, b)
		if err != nil {
			return adapters.State{}, err
		}
		s, err := c.read(ctx, p)
		if err != nil {
			return adapters.State{}, err
		}
		if s.exists {
			out.Bindings[b.Key()], out.Refused[b.Key()] = s.selections(), s.writable()
		} else if b.Params[OptionMissing] != missingCreate {
			out.Refused[b.Key()] = missingSecret(p)
		}
		if s.fingerprint != "" {
			out.Fingerprints[b.Key()] = s.fingerprint
			out.Leaves[b.Key()] = s.leaf
		}
		s.zero()
		out.EmptySelections[b.Key()] = !s.exists
		out.ObjectExists = out.ObjectExists && s.content == name
		if out.ObjectExists {
			out.ObjectFingerprint = s.fingerprint
		}
	}
	if !out.ObjectExists {
		out.ObjectFingerprint = ""
	}
	return out, nil
}

// The remaining steps belong to targets with a separate certificate object.

func (*Adapter) Import(context.Context, adapters.Target, adapters.Request, string) error {
	return directBinding()
}
func (*Adapter) ChainPresent(context.Context, adapters.Target, adapters.Request) (bool, error) {
	return false, directBinding()
}
func (*Adapter) ImportChain(context.Context, adapters.Target, adapters.Request) error {
	return directBinding()
}
func (*Adapter) Bind(context.Context, adapters.Target, adapters.Binding, adapters.Change) error {
	return directBinding()
}
func (*Adapter) Rollback(context.Context, adapters.Target, []adapters.Binding, map[string]adapters.Change) error {
	return directBinding()
}

func directBinding() error {
	return remote.Errorf(remote.Terminal, "Kubernetes secret writes require the atomic binding flow")
}
