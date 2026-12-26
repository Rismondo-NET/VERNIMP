// Package packetfence manages PacketFence's two built-in certificate stores.
package packetfence

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	Type       = "packetfence"
	KindHTTP   = "http"
	KindRADIUS = "radius"
)

type Adapter struct{}

func New() *Adapter { return &Adapter{} }

var _ adapters.AtomicApplyAdapter = (*Adapter)(nil)
var _ adapters.ApplyEvidenceAdapter = (*Adapter)(nil)

func (*Adapter) CheckPlaceKey(_ adapters.Binding, key pki.KeyPolicy) error {
	if key == "" || strings.HasPrefix(string(key), "rsa-") {
		return nil
	}
	return cause.With(remote.Errorf(remote.Terminal, "PacketFence certificate upload requires an RSA leaf"), cause.PacketFenceKeyType, nil)
}

func (*Adapter) Manifest() adapters.Manifest {
	return adapters.Manifest{
		Setup: []string{
			"In PacketFence, open Configuration → Integration → Web Services and set the user name and password of the web service.",
		},
		SignIn: &adapters.SignIn{Port: 9999, Credential: "User name and password", Format: "username:password"},
		Type:   Type, DisplayName: "PacketFence",
		BindingKinds: []adapters.BindingKind{
			{Kind: KindHTTP, Description: "Shared portal, admin and API HTTPS certificate", AffectsControlChannel: true,
				Effect: "The PacketFence web services restart. The portal is unavailable for that moment."},
			{Kind: KindRADIUS, Description: "RADIUS EAP server certificate (read-back only)", ReadBackOnly: true,
				Effect: "The PacketFence RADIUS service restarts. Sign-ins wait for that moment."},
		},
		Capabilities: adapters.Capabilities{
			// Identity reports what the device is: claimable for one tenant.
			ClaimNamespace:     Type,
			ReceivesPrivateKey: true, CanRollback: true, SupportsDryRun: true, BindingScopeShared: true,
			CompensateOnProbeMismatch: true,
			LossyRollbackNotice:       "To undo the first replacement, restore the previous certificate and private key from your PacketFence backup.",
		},
	}
}

func (*Adapter) CheckBinding(b adapters.Binding) error {
	if (b.Kind != KindHTTP && b.Kind != KindRADIUS) || len(b.Params) != 0 {
		return remote.Errorf(remote.Terminal, "PacketFence binding must be http or radius and takes no parameters")
	}
	return nil
}

var digest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (*Adapter) Identity(ctx context.Context, target adapters.Target) (string, error) {
	s, err := login(ctx, target)
	if err != nil {
		return "", err
	}
	defer s.close()
	var result struct {
		UUID string `json:"uuid"`
	}
	if err := s.call(ctx, http.MethodGet, "/api/v1/system_summary", nil, &result); err != nil {
		return "", err
	}
	if !digest.MatchString(result.UUID) {
		return "", remote.Errorf(remote.Terminal, "PacketFence system summary did not report an installation identity")
	}
	return fmt.Sprintf("packetfence-%x", sha256.Sum256([]byte("vernimp:packetfence:"+result.UUID))), nil
}

const certificatePath = "/api/v1/config/certificate/"

type configured struct {
	leaf *x509.Certificate
	ca   string
	// chain holds the intermediates of the certificate file. chainKnown is
	// false when the answer does not name them.
	chain      []*x509.Certificate
	chainKnown bool
}

func (s *session) certificate(ctx context.Context, kind string) (configured, error) {
	var result struct {
		Certificate string `json:"certificate"`
		CA          string `json:"ca"`
		LetsEncrypt *bool  `json:"lets_encrypt"`
		// PacketFence reads the certificate file and returns what follows the leaf.
		Intermediates *[]string `json:"intermediate_cas"`
	}
	if err := s.call(ctx, http.MethodGet, certificatePath+kind, nil, &result); err != nil {
		return configured{}, err
	}
	if result.LetsEncrypt == nil || *result.LetsEncrypt {
		return configured{}, remote.Errorf(remote.Conflict, "PacketFence certificate must have its built-in Let's Encrypt renewal disabled")
	}
	certs, err := pki.ParseCertificatesPEM([]byte(result.Certificate))
	if err != nil || len(certs) != 1 {
		return configured{}, remote.Errorf(remote.Terminal, "PacketFence API did not return one configured leaf certificate")
	}
	if kind == KindRADIUS {
		cas, err := pki.ParseCertificatesPEM([]byte(result.CA))
		if err != nil || slices.ContainsFunc(cas, func(c *x509.Certificate) bool { return !c.IsCA }) {
			return configured{}, remote.Errorf(remote.Terminal, "PacketFence RADIUS client trust CA bundle could not be read")
		}
	}
	out := configured{leaf: certs[0], ca: result.CA}
	if result.Intermediates != nil {
		out.chain, out.chainKnown = parseChain(*result.Intermediates)
	}
	return out, nil
}

// parseChain reads the reported intermediates. An entry that cannot be read
// makes the whole report unusable: a guess could start a needless delivery.
func parseChain(entries []string) ([]*x509.Certificate, bool) {
	chain := []*x509.Certificate{}
	for _, entry := range entries {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		certs, err := pki.ParseCertificatesPEM([]byte(entry))
		if err != nil {
			return nil, false
		}
		chain = append(chain, certs...)
	}
	return chain, true
}

// missing lists the delivered intermediates that PacketFence reports not to hold.
func (c configured) missing(delivered pki.Bundle) []*x509.Certificate {
	if !c.chainKnown {
		return nil
	}
	return adapters.MissingIntermediates(delivered, c.chain)
}

func (s *session) confirmKey(ctx context.Context, kind string) error {
	var info struct {
		Match struct {
			Success json.RawMessage `json:"success"`
		} `json:"cert_key_match"`
	}
	if err := s.call(ctx, http.MethodGet, certificatePath+kind+"/info", nil, &info); err != nil {
		return err
	}
	switch string(info.Match.Success) {
	case "true", "1":
		return nil
	default:
		return remote.Errorf(remote.Unknown, "PacketFence did not confirm that the configured key matches the leaf")
	}
}

func (s *session) standalone(ctx context.Context) error {
	var cfg struct {
		Item map[string]struct {
			ManagementIP string `json:"management_ip"`
			MultiZone    string `json:"multi_zone"`
		} `json:"item"`
	}
	if err := s.call(ctx, http.MethodGet, "/api/v1/cluster/config", nil, &cfg); err != nil {
		return err
	}
	if cfg.Item == nil {
		return remote.Errorf(remote.Terminal, "PacketFence cluster configuration could not be read")
	}
	for section, setting := range cfg.Item {
		if strings.HasSuffix(strings.ToUpper(section), "CLUSTER") && setting.ManagementIP != "" ||
			strings.EqualFold(section, "general") && setting.MultiZone != "" && setting.MultiZone != "disabled" {
			return remote.Errorf(remote.Terminal, "PacketFence clustered delivery requires per-node apply and is unavailable")
		}
	}
	var members struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := s.call(ctx, http.MethodGet, "/api/v1/cluster/servers", nil, &members); err != nil {
		return err
	}
	if members.Items == nil || len(members.Items) != 0 {
		return remote.Errorf(remote.Terminal, "PacketFence clustered delivery requires per-node apply and is unavailable")
	}
	return nil
}

func (*Adapter) Stage(_ context.Context, _ adapters.Target, request adapters.Request) (string, error) {
	if request.Bundle.Leaf == nil || request.Bundle.Leaf.IsCA || pki.Fingerprint(request.Bundle.Leaf) != request.Fingerprint {
		return "", remote.Errorf(remote.Terminal, "PacketFence intended leaf does not match the delivery fingerprint")
	}
	if _, ok := request.Bundle.Leaf.PublicKey.(*rsa.PublicKey); !ok {
		return "", remote.Errorf(remote.Terminal, "PacketFence certificate upload requires an RSA leaf")
	}
	return request.Fingerprint, nil
}

func checkLeaf(kind string, cert *x509.Certificate) error {
	if kind == KindRADIUS && (strings.Contains(cert.Subject.CommonName, "*") || slices.ContainsFunc(cert.DNSNames, func(name string) bool {
		return strings.Contains(name, "*")
	})) {
		return remote.Errorf(remote.Terminal, "PacketFence RADIUS requires a certificate without wildcard names")
	}
	return nil
}

func (a *Adapter) Plan(ctx context.Context, target adapters.Target, request adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	name, err := a.Stage(ctx, target, request)
	if err != nil {
		return adapters.Plan{}, err
	}
	if len(bindings) == 0 {
		return adapters.Plan{}, unsupported()
	}
	s, err := login(ctx, target)
	if err != nil {
		return adapters.Plan{}, err
	}
	defer s.close()
	if err := s.standalone(ctx); err != nil {
		return adapters.Plan{}, err
	}
	plan := adapters.Plan{ObjectName: name, ObjectExists: true}
	for _, b := range bindings {
		if err := a.CheckBinding(b); err != nil {
			return adapters.Plan{}, err
		}
		if err := checkLeaf(b.Kind, request.Bundle.Leaf); err != nil {
			return adapters.Plan{}, err
		}
		item, err := s.certificate(ctx, b.Kind)
		if err != nil {
			return adapters.Plan{}, err
		}
		fp := pki.Fingerprint(item.leaf)
		place := adapters.Place{Key: b.Key(), Current: []string{fp}}
		if fp != name {
			place.Replaces, place.ReplacesFingerprint, place.ReplacesNotAfter = fp, fp, item.leaf.NotAfter
			plan.ObjectExists = false
			plan.Changes = append(plan.Changes, "Replace the "+b.Kind+" certificate and restart its services")
		} else if missing := item.missing(request.Bundle); len(missing) != 0 {
			plan.Changes = append(plan.Changes, adapters.ChainRepairNote(missing)+" It restarts the "+b.Kind+" services.")
		} else {
			plan.Changes = append(plan.Changes, "Check whether the "+b.Kind+" services loaded the selected certificate and restart them if needed")
		}
		plan.Places = append(plan.Places, place)
	}
	return plan, nil
}

func (a *Adapter) ReadBack(ctx context.Context, target adapters.Target, name string, bindings []adapters.Binding) (adapters.State, error) {
	s, err := login(ctx, target)
	if err != nil {
		return adapters.State{}, err
	}
	defer s.close()
	state := adapters.State{Bindings: make(map[string][]string), Fingerprints: make(map[string]string), StoredChains: make(map[string][]*x509.Certificate), Leaves: make(map[string]*x509.Certificate)}
	for _, b := range bindings {
		if err := a.CheckBinding(b); err != nil {
			return adapters.State{}, err
		}
		item, err := s.certificate(ctx, b.Kind)
		if err != nil {
			return adapters.State{}, err
		}
		fp := pki.Fingerprint(item.leaf)
		state.Bindings[b.Key()] = []string{fp}
		state.Fingerprints[b.Key()] = fp
		state.Leaves[b.Key()] = item.leaf
		if item.chainKnown {
			state.StoredChains[b.Key()] = item.chain
		}
		if fp == name {
			if err := s.confirmKey(ctx, b.Kind); err != nil {
				return adapters.State{}, err
			}
			state.ObjectExists, state.ObjectFingerprint = true, fp
		}
	}
	return state, nil
}

func (*Adapter) Inventory(ctx context.Context, target adapters.Target) (adapters.Inventory, error) {
	s, err := login(ctx, target)
	if err != nil {
		return adapters.Inventory{}, err
	}
	defer s.close()
	inv := adapters.Inventory{Objects: []adapters.Object{}, Bindings: make(map[string][]string), Unmanaged: []adapters.Reference{}}
	for _, kind := range []string{KindHTTP, KindRADIUS} {
		item, err := s.certificate(ctx, kind)
		if err != nil {
			return adapters.Inventory{}, err
		}
		fp := pki.Fingerprint(item.leaf)
		if !slices.ContainsFunc(inv.Objects, func(object adapters.Object) bool { return object.Name == fp }) {
			inv.Objects = append(inv.Objects, adapters.Object{Name: fp, Fingerprint: fp, DNSNames: item.leaf.DNSNames, NotAfter: item.leaf.NotAfter})
		}
		inv.Bindings[kind] = []string{fp}
	}
	return inv, nil
}

func unsupported() error {
	return remote.Errorf(remote.Terminal, "PacketFence certificate changes require the binding and private key together")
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
