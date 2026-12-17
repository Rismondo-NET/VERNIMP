// Package truenas manages the single HTTPS certificate of the TrueNAS Web UI.
package truenas

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	Type     = "truenas"
	TypeCore = "truenas-core"
	WebUI    = "web_ui"
)

type Adapter struct{ core bool }

func New() *Adapter     { return &Adapter{} }
func NewCore() *Adapter { return &Adapter{core: true} }

var _ adapters.BindingApplyAdapter = (*Adapter)(nil)

func (a *Adapter) Manifest() adapters.Manifest {
	kind, name := Type, "TrueNAS Community Edition / SCALE 25.04+ (JSON-RPC)"
	setup := "Choose this for TrueNAS Community Edition or SCALE 25.04 and later. Use an API key with access to the WebSocket API at /api/current."
	if a.core {
		kind, name = TypeCore, "TrueNAS CORE (REST v2)"
		setup = "Choose this for TrueNAS CORE 13, or SCALE before 25.04, which use REST v2. Use an API key with access to /api/v2.0."
	}
	return adapters.Manifest{
		Type: kind, DisplayName: name,
		Setup:        []string{setup, "Use the direct Web UI address and its current public certificate. VERNIMP updates the pin when it changes the Web UI certificate.", "Allow reading the host ID, certificates, settings and import jobs, importing certificates, changing the UI certificate and restarting the Web UI. A restart can interrupt open sessions."},
		BindingKinds: []adapters.BindingKind{{Kind: WebUI, Description: "TrueNAS Web UI and API over HTTPS", Params: []string{}, AffectsControlChannel: true, EndpointFromTarget: true}},
		Capabilities: adapters.Capabilities{ClaimNamespace: Type, ReceivesPrivateKey: true, CanRollback: true, SupportsDryRun: true, BindingAffectsControlChannel: true, VerificationPropagationDelay: 30 * time.Second},
	}
}

func (*Adapter) CheckBinding(b adapters.Binding) error {
	if b.Kind != WebUI || len(b.Params) != 0 {
		return remote.Errorf(remote.Terminal, "choose the TrueNAS Web UI without additional parameters")
	}
	return nil
}

func (a *Adapter) checkOne(bs []adapters.Binding) error {
	if len(bs) != 1 {
		return remote.Errorf(remote.Terminal, "a TrueNAS delivery requires exactly one Web UI binding")
	}
	return a.CheckBinding(bs[0])
}

var hostHash = regexp.MustCompile("^[0-9a-f]{64}$")

func (a *Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	c, err := a.connect(ctx, t)
	if err != nil {
		return "", err
	}
	defer c.close()
	var id string
	if err := c.call(ctx, hostID, nil, &id); err != nil {
		return "", err
	}
	if !hostHash.MatchString(id) || id == "0000000000000000000000000000000000000000000000000000000000000000" {
		return "", remote.Errorf(remote.Terminal, "TrueNAS did not report a stable host ID")
	}
	return "truenas-" + id, nil
}

func objectName(r adapters.Request) (string, error) {
	if r.Bundle.Leaf == nil || r.Bundle.Leaf.IsCA || pki.Fingerprint(r.Bundle.Leaf) != r.Fingerprint {
		return "", remote.Errorf(remote.Terminal, "TrueNAS delivery requires a matching leaf certificate")
	}
	return "vernimp_" + r.Fingerprint, nil
}

type certificate struct {
	id     int
	object adapters.Object
	bundle pki.Bundle
}
type inventory struct {
	objects map[string]*certificate
	current *certificate
	view    adapters.Inventory
}

// The journal must distinguish a retained certificate from another leaf
// later installed under the same name. Managed names include the full hash.
// For an existing native selection keep its ID and hash as the rollback key.
func (c *client) inventory(ctx context.Context, selection bool) (inventory, error) {
	var s inventory
	var rows []struct {
		ID          int
		Name        string
		Certificate string
	}
	if err := c.call(ctx, certificates, []any{[]any{}, map[string]any{"select": []string{"id", "name", "certificate"}}}, &rows); err != nil {
		return s, err
	}
	if rows == nil {
		return s, failure(certificates.rpc, false)
	}
	s.objects = make(map[string]*certificate)
	ids := make(map[int]*certificate)
	names := make(map[string]bool)
	for _, row := range rows {
		if row.ID <= 0 || row.Name == "" || names[row.Name] || ids[row.ID] != nil {
			return s, remote.Errorf(remote.Conflict, "TrueNAS returned ambiguous certificate identifiers")
		}
		names[row.Name] = true
		entry := &certificate{id: row.ID}
		ids[row.ID] = entry
		// CSRs are not certificates, but still reserve their names.
		if row.Certificate == "" {
			continue
		}
		bundle, err := pki.ParseBundle([]byte(row.Certificate))
		if err != nil {
			return s, remote.Errorf(remote.Conflict, "TrueNAS returned an unreadable certificate")
		}
		fp := pki.Fingerprint(bundle.Leaf)
		selector := row.Name
		if selector != "vernimp_"+fp {
			selector = fmt.Sprintf("certificate-%d@%s", row.ID, fp)
		}
		entry.bundle = bundle
		entry.object = adapters.Object{Name: selector, Fingerprint: fp, NotAfter: bundle.Leaf.NotAfter, DNSNames: bundle.Leaf.DNSNames}
		s.objects[selector] = entry
		s.view.Objects = append(s.view.Objects, entry.object)
	}
	// A CSR or a differently named/encoded leaf must not occupy a planned
	// version name. Never treat a collision as an invitation to overwrite.
	for name := range names {
		if strings.HasPrefix(name, "vernimp_") && hostHash.MatchString(strings.TrimPrefix(name, "vernimp_")) && s.objects[name] == nil {
			return s, remote.Errorf(remote.Conflict, "a TrueNAS managed name holds a different certificate or a signing request")
		}
	}
	if selection {
		var conf struct {
			Certificate struct{ ID int } `json:"ui_certificate"`
		}
		if err := c.call(ctx, general, nil, &conf); err != nil {
			return s, err
		}
		s.current = ids[conf.Certificate.ID]
		if s.current == nil || s.current.bundle.Leaf == nil {
			return s, remote.Errorf(remote.Conflict, "TrueNAS did not identify a retained Web UI certificate for rollback")
		}
		s.view.Bindings = map[string][]string{WebUI: {s.current.object.Name}}
	}
	return s, nil
}

func (a *Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	c, err := a.connect(ctx, t)
	if err != nil {
		return adapters.Inventory{}, err
	}
	defer c.close()
	s, err := c.inventory(ctx, true)
	if err != nil {
		return adapters.Inventory{}, err
	}
	return s.view, nil
}

func (a *Adapter) Plan(ctx context.Context, t adapters.Target, r adapters.Request, bs []adapters.Binding) (adapters.Plan, error) {
	var plan adapters.Plan
	if err := a.checkOne(bs); err != nil {
		return plan, err
	}
	name, err := objectName(r)
	if err != nil {
		return plan, err
	}
	c, err := a.connect(ctx, t)
	if err != nil {
		return plan, err
	}
	defer c.close()
	s, err := c.inventory(ctx, true)
	if err != nil {
		return plan, err
	}
	plan.ObjectName = name
	plan.ObjectExists = s.objects[name] != nil
	if !plan.ObjectExists {
		plan.Changes = append(plan.Changes, "Import the full chain and private key as a new TrueNAS certificate.")
	}
	prev := s.current.object
	p := adapters.Place{Key: WebUI, Current: s.view.Bindings[WebUI], Endpoint: &c.endpoint}
	if prev.Name != name {
		if c.served != prev.Fingerprint {
			return adapters.Plan{}, remote.Errorf(remote.Conflict, "the TrueNAS Web UI is serving another certificate. Check for pending settings or a TLS proxy before delivery")
		}
		p.Replaces = prev.Name
		p.ReplacesFingerprint = prev.Fingerprint
		p.ReplacesNotAfter = prev.NotAfter
		plan.Changes = append(plan.Changes, "Select the new Web UI certificate. Keep the previous certificate for rollback.")
	}
	if c.served != r.Fingerprint {
		plan.Changes = append(plan.Changes, "Restart the TrueNAS Web UI and verify HTTPS on the management connection. Open sessions may disconnect.")
	}
	plan.Places = []adapters.Place{p}
	return plan, nil
}

func (a *Adapter) Stage(ctx context.Context, t adapters.Target, r adapters.Request) (string, error) {
	name, err := objectName(r)
	if err != nil {
		return "", err
	}
	_, err = a.ReadBack(ctx, t, name, nil)
	if err != nil {
		return "", err
	}
	return name, nil
}

func (a *Adapter) ReadBack(ctx context.Context, t adapters.Target, name string, bs []adapters.Binding) (adapters.State, error) {
	var st adapters.State
	if len(bs) > 0 {
		if err := a.checkOne(bs); err != nil {
			return st, err
		}
	}
	c, err := a.connect(ctx, t)
	if err != nil {
		return st, err
	}
	defer c.close()
	s, err := c.inventory(ctx, len(bs) > 0)
	if err != nil {
		return st, err
	}
	if obj := s.objects[name]; obj != nil {
		st.ObjectExists = true
		st.ObjectFingerprint = obj.object.Fingerprint
	}
	if s.current != nil {
		st.Bindings = s.view.Bindings
		st.Fingerprints = map[string]string{WebUI: s.current.object.Fingerprint}
		st.ServedFingerprints = map[string]string{WebUI: c.served}
		st.Endpoints = map[string]adapters.Endpoint{WebUI: c.endpoint}
	}
	return st, nil
}
