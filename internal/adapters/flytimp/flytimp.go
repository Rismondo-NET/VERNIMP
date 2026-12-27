// Package flytimp renews the certificate of a FLYTIMP or STYRIMP console
// through its certificate API. The console installs the certificate in its
// running HTTPS listener, checks it over a new connection and puts the previous
// one back by itself if that check fails.
package flytimp

import (
	"context"
	"crypto/x509"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	Type        = "flytimp"
	KindConsole = "console-https"
)

// Adapter implements adapters.Adapter for one product.
type Adapter struct{ p product }

// New returns the adapter for a FLYTIMP console.
func New() *Adapter { return &Adapter{flytimp()} }

// NewSTYRIMP returns the adapter for a STYRIMP console, which offers the same API.
func NewSTYRIMP() *Adapter { return &Adapter{styrimp()} }

var _ adapters.UploadOutcomeAdapter = (*Adapter)(nil)

// Manifest implements adapters.Adapter.
func (a *Adapter) Manifest() adapters.Manifest {
	return adapters.Manifest{
		Setup:  a.p.setup,
		SignIn: &adapters.SignIn{Port: a.p.port, Credential: "API token"},
		Type:   a.p.kind, DisplayName: a.p.name + " console",
		BindingKinds: []adapters.BindingKind{{Kind: KindConsole, Description: "Console HTTPS certificate",
			Params: []string{}, AffectsControlChannel: true, EndpointFromTarget: true,
			Effect: a.p.name + " does not restart. " + strings.ToUpper(a.p.keeps[:1]) + a.p.keeps[1:] + "."}},
		Capabilities: adapters.Capabilities{
			ReceivesPrivateKey: true, BindingAffectsControlChannel: true, CanRollback: true, SupportsDryRun: true,
			CompensateOnProbeMismatch: true, VerificationPropagationDelay: 30 * time.Second,
			LossyRollbackNotice:     "VERNIMP cannot restore the certificate this console uses now, because it does not hold its private key. Keep a backup of that certificate and key on the " + a.p.name + " server.",
			ReportsCredentialExpiry: true, ClaimNamespace: a.p.kind,
		},
	}
}

// CheckBinding implements adapters.Adapter.
func (a *Adapter) CheckBinding(b adapters.Binding) error {
	if b.Kind != KindConsole || len(b.Params) != 0 {
		return remote.Errorf(remote.Terminal, "%s has one certificate place, %s, without parameters", a.p.name, KindConsole)
	}
	return nil
}

// platform is the state FLYTIMP reports, with the certificate parsed.
type platform struct {
	instance          string
	hostname          string
	external          string // a second host name the certificate must cover, or ""
	leaf              *x509.Certificate
	fingerprint       string
	credentialExpires time.Time
	readOnly          bool // the credential lacks the write action
}

// names lists the host names the certificate must cover.
func (p platform) names() string {
	if p.external == "" || p.external == p.hostname {
		return p.hostname
	}
	return p.hostname + " and " + p.external
}

func (c *client) platform(ctx context.Context) (platform, error) {
	var out platform
	var answer struct {
		InstanceID  string `json:"instanceId"`
		Hostname    string `json:"hostname"`
		External    string `json:"externalHostname"`
		Certificate *struct {
			Fingerprint string `json:"fingerprint"`
			Chain       string `json:"chain"`
		} `json:"certificate"`
		Credential struct {
			ExpiresAt time.Time `json:"expiresAt"`
			Actions   []string  `json:"actions"`
		} `json:"credential"`
	}
	refused, err := c.call(ctx, http.MethodGet, c.p.path, nil, &answer)
	if err != nil {
		return out, err
	}
	if refused != nil {
		return out, c.failure(refused, actionRead, false)
	}
	if !validUUID(answer.InstanceID) {
		return out, remote.Errorf(remote.Terminal, "%s did not report a valid instance ID", c.p.name)
	}
	out.instance, out.credentialExpires = answer.InstanceID, answer.Credential.ExpiresAt
	out.readOnly = !slices.Contains(answer.Credential.Actions, actionWrite)
	out.hostname, out.external = plainLine(answer.Hostname), plainLine(answer.External)
	if answer.Certificate == nil {
		return out, cause.With(remote.Errorf(remote.Terminal, "%s reports no certificate of its own HTTPS listener", c.p.name),
			c.p.cause(cause.FLYTIMPHTTPSNotManaged), map[string]any{"endpoint": c.host})
	}
	chain, err := pki.ParseCertificatesPEM([]byte(answer.Certificate.Chain))
	if err != nil || pki.Fingerprint(chain[0]) != answer.Certificate.Fingerprint {
		return out, remote.Errorf(remote.Retryable, "%s reported a certificate that does not match its fingerprint", c.p.name)
	}
	out.leaf, out.fingerprint = chain[0], answer.Certificate.Fingerprint
	return out, nil
}

// console reads the state for the one place this adapter manages.
func (a *Adapter) console(ctx context.Context, t adapters.Target, bindings []adapters.Binding) (*client, platform, error) {
	if len(bindings) != 1 {
		return nil, platform{}, remote.Errorf(remote.Terminal, "select exactly one %s console certificate", a.p.name)
	}
	if err := a.CheckBinding(bindings[0]); err != nil {
		return nil, platform{}, err
	}
	c, err := a.connect(t)
	if err != nil {
		return nil, platform{}, err
	}
	p, err := c.platform(ctx)
	return c, p, err
}

// Identity implements adapters.Adapter.
func (a *Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	c, err := a.connect(t)
	if err != nil {
		return "", err
	}
	p, err := c.platform(ctx)
	if p.instance == "" {
		return "", err
	}
	return a.p.kind + "-" + p.instance, nil
}

// notDirect reports that the listener at this address is not the one whose
// certificate FLYTIMP manages.
func (c *client) notDirect(p platform) error {
	if c.served == p.fingerprint {
		return nil
	}
	return cause.With(remote.Errorf(remote.Terminal, "the certificate at this address differs from the one %s reports", c.p.name),
		c.p.cause(cause.FLYTIMPNotDirect), map[string]any{"endpoint": c.host, "servedFingerprint": c.served, "reportedFingerprint": p.fingerprint})
}

func objectOf(p platform) adapters.Object {
	return adapters.Object{Name: p.fingerprint, Fingerprint: p.fingerprint, DNSNames: p.leaf.DNSNames, NotAfter: p.leaf.NotAfter.UTC()}
}

// Inventory implements adapters.Adapter.
func (a *Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	b := adapters.Binding{Kind: KindConsole}
	c, p, err := a.console(ctx, t, []adapters.Binding{b})
	if err != nil {
		return adapters.Inventory{}, err
	}
	place := adapters.InventoryPlace{Binding: b.Key(), Name: "Console HTTPS", Thumbprint: p.fingerprint,
		Subject: p.leaf.Subject.String(), NotAfter: p.leaf.NotAfter.UTC(), Managed: true}
	issue := func(err error, evidence map[string]any) *adapters.InventoryIssue {
		why := cause.Of(err)
		return &adapters.InventoryIssue{Code: why.Code, Severity: "warning", Summary: cause.Sentence(why, false), Evidence: evidence}
	}
	if err := c.notDirect(p); err != nil {
		place.Cause = issue(err, cause.Of(err).Evidence)
	} else if p.hostname == "" {
		place.Cause = issue(c.hostnameNotSet(), map[string]any{"endpoint": c.host})
	}
	if p.hostname != "" {
		place.ExternalURL = "https://" + p.hostname
	}
	return adapters.Inventory{
		Objects:           []adapters.Object{objectOf(p)},
		Bindings:          map[string][]string{b.Key(): {p.fingerprint}},
		Places:            []adapters.InventoryPlace{place},
		CredentialExpires: p.credentialExpires.UTC(),
	}, nil
}

func (c *client) hostnameNotSet() error {
	return cause.With(remote.Errorf(remote.Terminal, "%s has no Console HTTPS address", c.p.name),
		c.p.cause(cause.FLYTIMPHostnameNotSet), map[string]any{"endpoint": c.host})
}

func (c *client) hostnameMismatch(hostname string) error {
	return cause.With(remote.Errorf(remote.Terminal, "the certificate does not cover the host name of the %s console", c.p.name),
		c.p.cause(cause.FLYTIMPHostnameMismatch), map[string]any{"endpoint": c.host, "hostname": hostname})
}

// Plan implements adapters.Adapter.
func (a *Adapter) Plan(ctx context.Context, t adapters.Target, req adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	name, err := a.Stage(ctx, t, req)
	out := adapters.Plan{ObjectName: name}
	if err != nil {
		return out, err
	}
	c, p, err := a.console(ctx, t, bindings)
	if err != nil {
		return out, err
	}
	if err := c.notDirect(p); err != nil {
		return out, err
	}
	if p.readOnly {
		return out, c.missing(remote.Errorf(remote.Unauthorized, "the %s credential cannot replace the certificate", c.p.name), actionWrite)
	}
	if p.hostname == "" {
		return out, c.hostnameNotSet()
	}
	for _, name := range []string{p.hostname, p.external} {
		if name != "" && req.Bundle.Leaf.VerifyHostname(name) != nil {
			return out, c.hostnameMismatch(name)
		}
	}
	endpoint := c.endpoint
	place := adapters.Place{Key: bindings[0].Key(), Current: []string{p.fingerprint}, Endpoint: &endpoint}
	out.ObjectExists = p.fingerprint == name
	if !out.ObjectExists {
		place.Replaces, place.ReplacesFingerprint, place.ReplacesNotAfter = p.fingerprint, p.fingerprint, p.leaf.NotAfter.UTC()
		out.Changes = append(out.Changes, "Replace the HTTPS certificate of the "+c.p.name+" console for "+p.names()+". "+c.p.name+" does not restart; "+c.p.keeps+".")
	}
	if e := p.credentialExpires; !e.IsZero() && e.Before(req.Bundle.Leaf.NotAfter) {
		out.Changes = append(out.Changes, "The "+c.p.name+" credential of this connection expires on "+e.UTC().Format(time.DateOnly)+
			", before this certificate does. Replace it by then, or the next renewal cannot be delivered.")
	}
	out.Places = []adapters.Place{place}
	return out, nil
}

// Stage implements adapters.Adapter. The leaf fingerprint names the selection.
func (a *Adapter) Stage(_ context.Context, _ adapters.Target, req adapters.Request) (string, error) {
	if req.Bundle.Leaf == nil || pki.Fingerprint(req.Bundle.Leaf) != req.Fingerprint {
		return "", remote.Errorf(remote.Terminal, "invalid certificate for %s", a.p.name)
	}
	return req.Fingerprint, nil
}

// ReadBack implements adapters.Adapter.
func (a *Adapter) ReadBack(ctx context.Context, t adapters.Target, name string, bindings []adapters.Binding) (adapters.State, error) {
	out := adapters.State{Bindings: map[string][]string{}, Fingerprints: map[string]string{},
		ServedFingerprints: map[string]string{}, Endpoints: map[string]adapters.Endpoint{}}
	if len(bindings) == 0 {
		return out, nil
	}
	c, p, err := a.console(ctx, t, bindings)
	if err != nil {
		return out, err
	}
	key := bindings[0].Key()
	out.Bindings[key], out.Fingerprints[key], out.Endpoints[key] = []string{p.fingerprint}, p.fingerprint, c.endpoint
	out.ServedFingerprints[key] = c.served
	out.Leaves = map[string]*x509.Certificate{key: p.leaf}
	if p.fingerprint == name {
		out.ObjectExists, out.ObjectFingerprint = true, name
	}
	return out, nil
}

// The remaining steps belong to targets with a separate certificate object.

func (a *Adapter) Import(context.Context, adapters.Target, adapters.Request, string) error {
	return a.directBinding()
}
func (a *Adapter) ChainPresent(context.Context, adapters.Target, adapters.Request) (bool, error) {
	return false, a.directBinding()
}
func (a *Adapter) ImportChain(context.Context, adapters.Target, adapters.Request) error {
	return a.directBinding()
}
func (a *Adapter) Bind(context.Context, adapters.Target, adapters.Binding, adapters.Change) error {
	return a.directBinding()
}
func (a *Adapter) Rollback(context.Context, adapters.Target, []adapters.Binding, map[string]adapters.Change) error {
	return a.directBinding()
}

func (a *Adapter) directBinding() error {
	return remote.Errorf(remote.Terminal, "%s certificate writes require the atomic binding flow", a.p.name)
}
