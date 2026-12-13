// Package entra manages only Application Proxy custom-domain certificates.
package entra

import (
	"context"
	"crypto/sha1" // #nosec G505 -- Graph metadata uses SHA-1 thumbprints, not signatures.
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	loginHost        = "login.microsoftonline.com"
	graphHost        = "graph.microsoft.com"
	Kind             = "app_proxy_custom_domain"
	ParamApplication = "application_object_id"
	tenantField      = "tenant_id"
	clientField      = "client_id"
)

var guid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func isID(s string) bool { return guid.MatchString(s) && s != "00000000-0000-0000-0000-000000000000" }

type Adapter struct {
	mu     sync.Mutex
	tokens map[string]accessToken
}

func New() *Adapter { return &Adapter{tokens: make(map[string]accessToken)} }

var _ adapters.AtomicBindingAdapter = (*Adapter)(nil)
var _ adapters.ConnectionValidator = (*Adapter)(nil)

func (a *Adapter) Manifest() adapters.Manifest {
	return adapters.Manifest{
		Setup: []string{
			"Use a separate single-tenant app registration for each directory. Copy Directory (tenant) ID and Application (client) ID from its Overview. Keep console sign-in separate.",
			"Grant Microsoft Graph application permission Application.ReadWrite.OwnedBy with admin consent. It allows creating apps and managing owned apps, including their credentials.",
			"Make the registration’s service principal an owner of each published application you intend to manage.",
			"Save here, download the public certificate and upload it under Certificates & secrets in that registration. No client secret is needed. Test sign-in, then read published applications to check access.",
		},
		Type: "entra-appproxy", DisplayName: "Microsoft Entra Application Proxy",
		Connection:   &adapters.Connection{CredentialKind: adapters.CertificateAssertion, Environment: "production", OutboundHosts: []string{loginHost, graphHost}},
		ConfigSchema: []adapters.Field{{Name: tenantField, Type: "uuid", Required: true, Description: "Directory (tenant) ID"}, {Name: clientField, Type: "uuid", Required: true, Description: "Application (client) ID"}},
		BindingKinds: []adapters.BindingKind{{Kind: Kind, Params: []string{ParamApplication}, EndpointFromTarget: true, PublicEndpoint: true, Description: "Custom-domain certificate of one published application"}},
		Capabilities: adapters.Capabilities{ReceivesPrivateKey: true, CanRollback: true, SupportsDryRun: true, EventuallyConsistentReadBack: true, CanConfirmUploadNotApplied: true, VerificationPropagationDelay: 15 * time.Minute},
	}
}

func problem(kind remote.Kind, code, msg string, evidence map[string]any) error {
	return cause.With(remote.Errorf(kind, "%s", msg), code, evidence)
}

func (a *Adapter) CheckConnection(config map[string]string) (map[string]string, error) {
	tenant, client := strings.ToLower(config[tenantField]), strings.ToLower(config[clientField])
	if len(config) != 2 || !isID(tenant) || !isID(client) {
		return nil, fmt.Errorf("connection requires exactly a tenant_id and client_id in UUID form")
	}
	return map[string]string{tenantField: tenant, clientField: client}, nil
}

func (a *Adapter) PublishedApplicationID(b adapters.Binding) string {
	if a.CheckBinding(b) != nil {
		return ""
	}
	return b.Params[ParamApplication]
}

func (a *Adapter) CheckBinding(b adapters.Binding) error {
	if b.Kind != Kind || len(b.Params) != 1 || !isID(b.Params[ParamApplication]) {
		return problem(remote.Terminal, "application_binding_invalid", "The binding needs one lowercase application object ID in UUID form.", nil)
	}
	return nil
}

// Thumbprint is only the Graph comparison identifier. The version and all
// actual TLS observations use pki.Fingerprint (SHA-256).
func Thumbprint(c *x509.Certificate) string {
	sum := sha1.Sum(c.Raw) // #nosec G401 -- this is the identifier Graph returns.
	return hex.EncodeToString(sum[:])
}

func (a *Adapter) Plan(ctx context.Context, t adapters.Target, r adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	if len(bindings) == 0 {
		return adapters.Plan{}, unsupported()
	}
	name, err := a.Stage(ctx, t, r)
	if err != nil {
		return adapters.Plan{}, err
	}
	out := adapters.Plan{ObjectName: name, ObjectExists: true}
	for _, b := range bindings {
		if err := a.CheckBinding(b); err != nil {
			return adapters.Plan{}, err
		}
		p, err := a.publishing(ctx, t, b.Params[ParamApplication])
		if err != nil {
			return adapters.Plan{}, err
		}
		ep := p.endpoint()
		if defaultDomain(ep.Host) {
			return adapters.Plan{}, problem(remote.Terminal, "application_default_domain", "The application uses the default proxy domain; it does not take a custom certificate.", nil)
		}
		if err := r.Bundle.Leaf.VerifyHostname(ep.Host); err != nil {
			return adapters.Plan{}, problem(remote.Terminal, "application_certificate_name_mismatch", "The intended leaf does not cover the published external name.", map[string]any{"binding": b.Key(), "externalHost": ep.Host})
		}
		place := adapters.Place{Key: b.Key(), Current: p.selection(), Endpoint: &ep}
		if p.Metadata != nil {
			place.Replaces, place.ReplacesNotAfter = p.Metadata.Thumbprint, p.Metadata.NotAfter
		}
		if place.Replaces != name {
			out.ObjectExists = false
			out.Changes = append(out.Changes, "Upload and select the PFX for "+b.Key())
		}
		out.Places = append(out.Places, place)
	}
	return out, nil
}

func (a *Adapter) Stage(_ context.Context, _ adapters.Target, r adapters.Request) (string, error) {
	if r.Bundle.Leaf == nil || pki.Fingerprint(r.Bundle.Leaf) != r.Fingerprint {
		return "", problem(remote.Terminal, "application_leaf_invalid", "The intended leaf is missing or does not match its version fingerprint.", nil)
	}
	return Thumbprint(r.Bundle.Leaf), nil
}

func unsupported() error {
	return problem(remote.Terminal, "atomic_certificate_binding_required", "The target uploads and selects the certificate in one operation and needs the binding and the version key.", nil)
}

func (*Adapter) Import(context.Context, adapters.Target, adapters.Request, string) error {
	return unsupported()
}
func (*Adapter) Bind(context.Context, adapters.Target, adapters.Binding, adapters.Change) error {
	return unsupported()
}
func (*Adapter) Rollback(context.Context, adapters.Target, []adapters.Binding, map[string]adapters.Change) error {
	return unsupported()
}
func (*Adapter) ChainPresent(context.Context, adapters.Target, adapters.Request) (bool, error) {
	return false, unsupported()
}
func (*Adapter) ImportChain(context.Context, adapters.Target, adapters.Request) error {
	return unsupported()
}
