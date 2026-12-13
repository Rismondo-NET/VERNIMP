// Package azurekeyvault delivers versioned certificates to Azure Key Vault.
package azurekeyvault

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	Type         = "azure-key-vault"
	Kind         = "certificate"
	ParamName    = "certificate_name"
	pfxOption    = adapters.BindingOptionPrefix + "pfx_encryption"
	vaultField   = "vault_name"
	tenantField  = "tenant_id"
	clientField  = "client_id"
	vaultSuffix  = ".vault.azure.net"
	loginHost    = "login.microsoftonline.com"
	tokenSuffix  = "/oauth2/v2.0/token"
	certificates = "/certificates"
	apiVersion   = "2025-07-01"
)

var (
	guid      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	vaultName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,22}[a-z0-9]$`)
	certName  = regexp.MustCompile(`^[a-z0-9-]{1,127}$`)
	versionID = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

type Adapter struct {
	mu     sync.Mutex
	tokens map[string]cachedToken
}

var _ adapters.AtomicBindingAdapter = (*Adapter)(nil)

func New() *Adapter { return &Adapter{tokens: make(map[string]cachedToken)} }

func (*Adapter) Manifest() adapters.Manifest {
	return adapters.Manifest{
		Setup: []string{
			"Select the tenant, client and vault. Scope Key Vault Certificates Officer to that vault or grant certificate get, list and import under access policies.",
			"For certificate sign-in, register the downloaded public certificate on the client application. Give vault readers their own identities.",
		},
		Type: Type, DisplayName: "Azure Key Vault",
		BindingKinds: []adapters.BindingKind{{
			Kind: Kind, Description: "Latest version of a named vault certificate", Params: []string{ParamName},
			Options: []adapters.BindingOption{{
				Name: pfxOption, Label: "PFX encryption", Default: string(pki.PFXModern),
				Values: []string{string(pki.PFXModern), string(pki.PFXCompatible)},
			}},
			EndpointOptional: true, PublicEndpoint: true,
		}},
		ConfigSchema: []adapters.Field{
			{Name: vaultField, Type: "string", Required: true, Description: "Key Vault name"},
			{Name: tenantField, Type: "string", Required: true, Description: "Microsoft Entra tenant UUID"},
			{Name: clientField, Type: "string", Required: true, Description: "Microsoft Entra application UUID"},
			{Name: "credential_kind", Type: "string", Description: "certificate_assertion (default) or supplied_secret"},
		},
		Capabilities: adapters.Capabilities{
			ReceivesPrivateKey: true, CanRollback: true, SupportsDryRun: true, BindingScopeShared: true,
			VerificationPropagationDelay: 24 * time.Hour, EventuallyConsistentReadBack: true,
		},
		Connection: &adapters.Connection{
			Environment: "production", CredentialKind: adapters.CertificateAssertion,
			AlternativeCredentialKinds: []string{adapters.SuppliedSecret},
			RejectedCredentialCause:    "keyvault_authentication_failed",
			OutboundHosts:              []string{loginHost}, OutboundHostTemplates: []adapters.HostTemplate{{ConfigKey: vaultField, Suffix: vaultSuffix}},
		},
	}
}

func (a *Adapter) CheckConnection(config map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(config))
	for key, value := range config {
		switch key {
		case vaultField, tenantField, clientField, "credential_kind":
			out[key] = strings.ToLower(strings.TrimSpace(value))
		default:
			return nil, errors.New("Key Vault connection accepts vault_name, tenant_id, client_id and credential_kind")
		}
	}
	if !vaultName.MatchString(out[vaultField]) || strings.Contains(out[vaultField], "--") ||
		!guid.MatchString(out[tenantField]) || !guid.MatchString(out[clientField]) {
		return nil, errors.New("Key Vault requires a vault name and tenant_id and client_id UUIDs")
	}
	if _, err := a.Manifest().Connection.Credential(out); err != nil {
		return nil, err
	}
	return out, nil
}

func (*Adapter) CheckConnectionSecret(_ map[string]string, secret vault.Secret) error {
	if secret.IsZero() || secret.Len() > 4096 {
		return errors.New("supply the Entra application's client secret value as token")
	}
	return nil
}

func (*Adapter) CheckBinding(b adapters.Binding) error {
	if b.Kind != Kind || !certName.MatchString(b.Params[ParamName]) {
		return errors.New("Key Vault certificate bindings require a lowercase certificate_name")
	}
	for name, value := range b.Params {
		switch name {
		case ParamName:
		case pfxOption:
			if value != string(pki.PFXModern) && value != string(pki.PFXCompatible) {
				return errors.New("PFX encryption must be modern or compatible")
			}
		default:
			return errors.New("Key Vault certificate bindings accept only certificate_name and the PFX encryption option")
		}
	}
	return nil
}

func (*Adapter) Stage(_ context.Context, _ adapters.Target, r adapters.Request) (string, error) {
	if r.Bundle.Leaf == nil || r.Fingerprint != pki.Fingerprint(r.Bundle.Leaf) {
		return "", remote.Errorf(remote.Terminal, "the version's public certificate could not be identified")
	}
	return r.Fingerprint, nil
}

func (a *Adapter) Plan(ctx context.Context, t adapters.Target, r adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	fp, err := a.Stage(ctx, t, r)
	if err != nil {
		return adapters.Plan{}, err
	}
	out := adapters.Plan{ObjectName: fp, ObjectExists: len(bindings) > 0}
	for _, b := range bindings {
		c, err := a.selected(ctx, t, b)
		if err != nil {
			return adapters.Plan{}, err
		}
		p := adapters.Place{Key: b.Key()}
		if c.fingerprint != "" {
			p.Current = []string{c.fingerprint}
			p.Replaces, p.ReplacesFingerprint, p.ReplacesNotAfter = c.fingerprint, c.fingerprint, c.notAfter
		}
		if c.fingerprint != fp {
			out.ObjectExists = false
			out.Changes = append(out.Changes, "Import a new Key Vault version of "+b.Params[ParamName]+".")
		}
		out.Places = append(out.Places, p)
	}
	return out, nil
}

func (a *Adapter) ReadBack(ctx context.Context, t adapters.Target, object string, bindings []adapters.Binding) (adapters.State, error) {
	out := adapters.State{ObjectExists: object != "" && len(bindings) > 0, Bindings: map[string][]string{}, Fingerprints: map[string]string{}}
	for _, b := range bindings {
		c, err := a.selected(ctx, t, b)
		if err != nil {
			return adapters.State{}, err
		}
		if c.fingerprint != "" {
			out.Bindings[b.Key()] = []string{c.fingerprint}
			out.Fingerprints[b.Key()] = c.fingerprint
		}
		out.ObjectExists = out.ObjectExists && c.fingerprint == object
	}
	if out.ObjectExists {
		out.ObjectFingerprint = object
	}
	return out, nil
}

func unsupported() error {
	return remote.Errorf(remote.Terminal, "Key Vault changes a binding through a single certificate import")
}

func (*Adapter) Import(context.Context, adapters.Target, adapters.Request, string) error {
	return unsupported()
}
func (*Adapter) ChainPresent(context.Context, adapters.Target, adapters.Request) (bool, error) {
	return false, unsupported()
}
func (*Adapter) ImportChain(context.Context, adapters.Target, adapters.Request) error {
	return unsupported()
}
func (*Adapter) Bind(context.Context, adapters.Target, adapters.Binding, adapters.Change) error {
	return unsupported()
}
func (*Adapter) Rollback(context.Context, adapters.Target, []adapters.Binding, map[string]adapters.Change) error {
	return unsupported()
}

func problem(kind remote.Kind, code, message string) error {
	return cause.With(remote.Errorf(kind, "%s", message), code, nil)
}

func shape() error {
	return problem(remote.Retryable, "keyvault_response_invalid", "Key Vault did not return recognizable certificate metadata.")
}
