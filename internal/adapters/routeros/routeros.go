// Package routeros delivers certificates to MikroTik RouterOS 7 over its REST
// API. docs/adapters/routeros.md names the documentation behind every call.
package routeros

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const Type = "routeros"

// The places a certificate can be selected at.
const (
	KindWeb          = "www-ssl"
	KindAPI          = "api-ssl"
	KindReverseProxy = "reverse-proxy"
	KindSSTP         = "sstp-server"
)

// none is what RouterOS calls an empty certificate setting.
const none = "none"

type place struct {
	adapters.BindingKind
	name string // what the router calls the listener
	// service: one entry of /ip/service. Otherwise the SSTP server, a menu
	// without records.
	service bool
	// rsa: with its default settings the listener serves only an RSA key.
	rsa bool
}

var places = []place{
	{name: "www-ssl", service: true, BindingKind: adapters.BindingKind{Kind: KindWeb, Description: "WebFig and REST API (www-ssl)",
		AffectsControlChannel: true, EndpointFromTarget: true,
		Effect: "New HTTPS connections to the router use the new certificate."}},
	{name: "api-ssl", service: true, BindingKind: adapters.BindingKind{Kind: KindAPI, Description: "RouterOS API over TLS (api-ssl)", DefaultPort: 8729,
		Effect: "Programs that trust only the previous certificate can no longer connect."}},
	{name: "reverse-proxy", service: true, BindingKind: adapters.BindingKind{Kind: KindReverseProxy, Description: "Reverse proxy, default certificate", DefaultPort: 443,
		Effect: "Rules with a certificate of their own keep it."}},
	{name: "sstp-server", rsa: true, BindingKind: adapters.BindingKind{Kind: KindSSTP, Description: "SSTP server (RSA key only)", DefaultPort: 443,
		Effect: "The certificate needs an RSA key. New SSTP connections use the new certificate."}},
}

type Adapter struct{}

func New() *Adapter { return &Adapter{} }

var (
	_ adapters.ImportRecorder            = (*Adapter)(nil)
	_ adapters.ImportRetirer             = (*Adapter)(nil)
	_ adapters.ConnectionSecretValidator = (*Adapter)(nil)
)

func (*Adapter) Manifest() adapters.Manifest {
	kinds := make([]adapters.BindingKind, len(places))
	for i, p := range places {
		kinds[i] = p.BindingKind
		kinds[i].Params = []string{}
	}
	return adapters.Manifest{
		Type: Type, DisplayName: "MikroTik RouterOS 7",
		Setup: []string{
			"RouterOS 7.19 or later is required, with a certificate selected for the www-ssl service under IP → Services and the service turned on.",
			"Create a group for VERNIMP with only the rights it needs. The command below does it.",
			"Create a user in this group under System → Users. Give it a long password, and enter the address of VERNIMP as its allowed address.",
		},
		Snippets: []adapters.Snippet{{Title: "Command for the group", Hint: "Enter it in a terminal of the router.",
			Text: "/user/group/add name=vernimp policy=read,write,ftp,api,rest-api"}},
		SignIn:       &adapters.SignIn{Port: 443, Credential: "User name and password", Format: "username:password"},
		BindingKinds: kinds,
		ConfigSchema: []adapters.Field{},
		Capabilities: adapters.Capabilities{ClaimNamespace: Type, ReceivesPrivateKey: true, CanRollback: true, SupportsDryRun: true, BindingAffectsControlChannel: true,
			RetirementNotChecked: "On a MikroTik router, VERNIMP does not check scripts, or settings that a newer RouterOS release adds. A selection made by hand in the few seconds before the removal is not noticed."},
	}
}

func (*Adapter) CheckConnectionSecret(_ map[string]string, s vault.Secret) error {
	_, _, err := credential(s)
	return err
}

func resolve(b adapters.Binding) (place, error) {
	i := slices.IndexFunc(places, func(p place) bool { return p.Kind == b.Kind })
	if i < 0 || len(b.Params) != 0 {
		return place{}, remote.Errorf(remote.Terminal, "choose one of the RouterOS places without additional settings")
	}
	return places[i], nil
}

func (*Adapter) CheckBinding(b adapters.Binding) error {
	_, err := resolve(b)
	return err
}

func (*Adapter) CheckPlaceKey(b adapters.Binding, key pki.KeyPolicy) error {
	p, err := resolve(b)
	if err != nil || key == "" {
		return err
	}
	return checkKey(p, strings.HasPrefix(string(key), "rsa-"))
}

func checkKey(p place, rsa bool) error {
	if p.rsa && !rsa {
		return cause.With(remote.Errorf(remote.Terminal, "the RouterOS listener %s needs a certificate with an RSA key", p.name), cause.RouterOSNeedsRSA, map[string]any{"place": p.name})
	}
	return nil
}

var identityForm = regexp.MustCompile(`^[A-Za-z0-9+/=-]{4,64}$`)

// Identity is the serial number of a RouterBOARD, the system ID of a Cloud
// Hosted Router or the software ID of another PC.
func (*Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	kind, id := "serial", ""
	board, err := one(ctx, t, "/system/routerboard", "routerboard", "serial-number")
	if err != nil {
		if e, ok := remote.As(err); !ok || !e.Missing {
			return "", err
		}
	}
	if board.yes("routerboard") {
		id = board["serial-number"]
	} else {
		license, err := one(ctx, t, "/system/license", "system-id", "software-id")
		if err != nil {
			return "", err
		}
		kind, id = "system", license["system-id"]
		if id == "" {
			kind, id = "software", license["software-id"]
		}
	}
	// It goes into a unique column, the audit log and alerts.
	if !identityForm.MatchString(id) {
		return "", remote.Errorf(remote.Terminal, "RouterOS did not report a serial number or a license ID")
	}
	return "routeros-" + kind + "-" + id, nil
}

var versionForm = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})`)

// checkVersion refuses a release before 7.19: from there on the router sends
// intermediates that are not marked as trusted.
func checkVersion(ctx context.Context, t adapters.Target) error {
	system, err := one(ctx, t, "/system/resource", "version")
	if err != nil {
		return err
	}
	v := versionForm.FindStringSubmatch(system["version"])
	if v == nil {
		return remote.Errorf(remote.Terminal, "RouterOS did not report its version")
	}
	major, _ := strconv.Atoi(v[1])
	minor, _ := strconv.Atoi(v[2])
	if major > 7 || major == 7 && minor >= 19 {
		return nil
	}
	return cause.With(remote.Errorf(remote.Terminal, "RouterOS %s is too old", v[0]), cause.RouterOSVersionUnsupported, map[string]any{"version": v[0]})
}

// certificate is one entry of /certificate.
type certificate struct {
	id, name, fingerprint string
	key                   bool
	localNotAfter         time.Time // on the clock of the router, see offset
	dnsNames              []string
}

func fingerprint(s string) string {
	s = strings.ToLower(strings.ReplaceAll(s, ":", ""))
	if b, err := hex.DecodeString(s); err != nil || len(b) != 32 {
		return ""
	}
	return s
}

func certificates(ctx context.Context, t adapters.Target) ([]certificate, string, error) {
	rows, served, err := list(ctx, t, "/certificate", nil, "name", "fingerprint", "private-key", "invalid-after", "subject-alt-name")
	if err != nil {
		return nil, served, err
	}
	out := make([]certificate, 0, len(rows))
	names := map[string]bool{}
	for _, r := range rows {
		if !recordID.MatchString(r[".id"]) || r["name"] == "" || names[r["name"]] {
			return nil, served, remote.Errorf(remote.Conflict, "RouterOS listed a certificate without an unambiguous name")
		}
		names[r["name"]] = true
		c := certificate{id: r[".id"], name: r["name"], fingerprint: fingerprint(r["fingerprint"]), key: r.yes("private-key")}
		if at, err := time.Parse(time.DateTime, r["invalid-after"]); err == nil {
			c.localNotAfter = at
		}
		for _, name := range strings.Split(r["subject-alt-name"], ",") {
			if dns, ok := strings.CutPrefix(strings.TrimSpace(name), "DNS:"); ok {
				c.dnsNames = append(c.dnsNames, dns)
			}
		}
		out = append(out, c)
	}
	return out, served, nil
}

// offset reads how far the clock of the router is ahead of UTC today. known is
// false if the router does not say it. Then every expiry stays unknown, and a
// certificate with an unknown expiry is never restored.
func offset(ctx context.Context, t adapters.Target) (ahead time.Duration, known bool, err error) {
	clock, err := one(ctx, t, "/system/clock", "gmt-offset")
	if err != nil {
		return 0, false, err
	}
	at, err := time.Parse("-07:00", clock["gmt-offset"])
	if err != nil {
		return 0, false, nil
	}
	_, seconds := at.Zone()
	return time.Duration(seconds) * time.Second, true, nil
}

func (c certificate) notAfter(ahead time.Duration, known bool) time.Time {
	if !known || c.localNotAfter.IsZero() {
		return time.Time{}
	}
	return c.localNotAfter.Add(-ahead)
}

func named(all []certificate, name string) *certificate {
	if i := slices.IndexFunc(all, func(c certificate) bool { return c.name == name }); i >= 0 {
		return &all[i]
	}
	return nil
}

func leafName(fp string) string  { return "vernimp-" + fp[:24] }
func chainName(fp string) string { return "vernimp-ca-" + fp[:24] }

// objectName is the name a delivery uses: the certificate the router already
// holds with its key, or a new one named after the fingerprint.
func objectName(all []certificate, r adapters.Request) (string, error) {
	if r.Bundle.Leaf == nil || r.Bundle.Leaf.IsCA || pki.Fingerprint(r.Bundle.Leaf) != r.Fingerprint {
		return "", remote.Errorf(remote.Terminal, "a RouterOS delivery requires a matching server certificate")
	}
	own := leafName(r.Fingerprint)
	if c := named(all, own); c != nil {
		if c.fingerprint != r.Fingerprint || !c.key {
			return "", remote.Errorf(remote.Conflict, "the RouterOS certificate %s is a different one or has no private key; it is not overwritten", own)
		}
		return own, nil
	}
	for _, c := range all {
		if c.fingerprint == r.Fingerprint && c.key {
			return c.name, nil
		}
	}
	return own, nil
}

type selection struct {
	id, certificate string
	port            string
	off, invalid    bool
}

// services reads the static entries of /ip/service. The list also holds
// dynamic listeners and established connections, some under the same names.
func services(ctx context.Context, t adapters.Target) (map[string]selection, error) {
	rows, _, err := list(ctx, t, "/ip/service", nil, "name", "certificate", "port", "disabled", "invalid", "dynamic", "connection")
	if err != nil {
		return nil, err
	}
	out := map[string]selection{}
	for _, r := range rows {
		if r.yes("dynamic") || r.yes("connection") {
			continue
		}
		name := r["name"]
		if _, twice := out[name]; twice || !recordID.MatchString(r[".id"]) {
			return nil, remote.Errorf(remote.Conflict, "RouterOS listed the service %q more than once", name)
		}
		out[name] = selection{id: r[".id"], certificate: r["certificate"], port: r["port"], off: r.yes("disabled"), invalid: r.yes("invalid")}
	}
	return out, nil
}

func sstp(ctx context.Context, t adapters.Target) (selection, error) {
	r, err := one(ctx, t, sstpMenu, "certificate", "enabled", "port")
	if err != nil {
		return selection{}, err
	}
	return selection{certificate: r["certificate"], port: r["port"], off: !r.yes("enabled")}, nil
}

// selections reads the wanted places. A listener this router does not have is
// not in the result.
func selections(ctx context.Context, t adapters.Target, wanted []place) (map[string]selection, error) {
	out := map[string]selection{}
	var static map[string]selection
	for _, p := range wanted {
		var s selection
		found := true
		var err error
		if p.service {
			if static == nil {
				if static, err = services(ctx, t); err != nil {
					return nil, err
				}
			}
			s, found = static[p.name]
		} else if s, err = sstp(ctx, t); err != nil {
			if e, ok := remote.As(err); !ok || !e.Missing {
				return nil, err
			}
			found = false
		}
		if found {
			if s.certificate == none {
				s.certificate = ""
			}
			out[p.Kind] = s
		}
	}
	return out, nil
}

func resolveAll(bs []adapters.Binding) ([]place, error) {
	out := make([]place, len(bs))
	for i, b := range bs {
		p, err := resolve(b)
		if err != nil {
			return nil, err
		}
		out[i] = p
	}
	return out, nil
}

func (*Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	out := adapters.Inventory{Bindings: map[string][]string{}}
	all, _, err := certificates(ctx, t)
	if err != nil {
		return out, err
	}
	ahead, known, err := offset(ctx, t)
	if err != nil {
		return out, err
	}
	for _, c := range all {
		if c.key {
			out.Objects = append(out.Objects, adapters.Object{Name: c.name, Fingerprint: c.fingerprint, NotAfter: c.notAfter(ahead, known), DNSNames: c.dnsNames})
		}
	}
	now, err := selections(ctx, t, places)
	if err != nil {
		return out, err
	}
	for kind, s := range now {
		out.Bindings[kind] = []string{}
		if s.certificate != "" {
			out.Bindings[kind] = []string{s.certificate}
		}
	}
	return out, nil
}

func missingPlace(p place) error {
	return cause.With(remote.Missing(remote.Terminal, "RouterOS has no %s", p.name), cause.RouterOSPlaceMissing, map[string]any{"place": p.name})
}

func placeOff(p place) error {
	return cause.With(remote.Errorf(remote.Terminal, "the RouterOS listener %s is not running", p.name), cause.RouterOSPlaceOff, map[string]any{"place": p.name})
}

// usable says whether this certificate can be served at the place as it is now.
func usable(p place, now map[string]selection, leaf *x509.Certificate) (selection, error) {
	s, found := now[p.Kind]
	switch {
	case !found:
		return s, missingPlace(p)
	case s.off || s.invalid:
		return s, placeOff(p)
	}
	return s, checkKey(p, leaf.PublicKeyAlgorithm == x509.RSA)
}

// CheckLiveSelections repeats the checks of the plan right before the key leaves.
func (*Adapter) CheckLiveSelections(ctx context.Context, t adapters.Target, r adapters.Request, bs []adapters.Binding, planned []adapters.Place) error {
	wanted, err := resolveAll(bs)
	if err != nil {
		return err
	}
	all, _, err := certificates(ctx, t)
	if err != nil {
		return err
	}
	name, err := objectName(all, r)
	if err != nil {
		return err
	}
	now, err := selections(ctx, t, wanted)
	if err != nil {
		return err
	}
	for _, p := range wanted {
		s, err := usable(p, now, r.Bundle.Leaf)
		if err != nil {
			return err
		}
		if s.certificate == name {
			continue // objectName compared its fingerprint
		}
		i := slices.IndexFunc(planned, func(at adapters.Place) bool { return at.Key == p.Kind })
		if i < 0 || !slices.Equal(planned[i].Current, []string{s.certificate}) {
			return selectionChanged(p)
		}
		if old := named(all, s.certificate); old != nil && old.fingerprint != planned[i].ReplacesFingerprint || old == nil && s.certificate != "" {
			return selectionChanged(p)
		}
	}
	return nil
}

func selectionChanged(p place) error {
	return remote.Errorf(remote.Conflict, "the certificate at the RouterOS listener %s changed after planning", p.name)
}

func (*Adapter) Plan(ctx context.Context, t adapters.Target, r adapters.Request, bs []adapters.Binding) (adapters.Plan, error) {
	wanted, err := resolveAll(bs)
	if err != nil {
		return adapters.Plan{}, err
	}
	if err := checkVersion(ctx, t); err != nil {
		return adapters.Plan{}, err
	}
	all, served, err := certificates(ctx, t)
	if err != nil {
		return adapters.Plan{}, err
	}
	name, err := objectName(all, r)
	if err != nil {
		return adapters.Plan{}, err
	}
	now, err := selections(ctx, t, wanted)
	if err != nil {
		return adapters.Plan{}, err
	}
	ahead, known, err := offset(ctx, t)
	if err != nil {
		return adapters.Plan{}, err
	}
	object := named(all, name)
	plan := adapters.Plan{ObjectName: name, ObjectExists: object != nil}
	if !plan.ObjectExists {
		plan.Changes = append(plan.Changes, "Import the certificate and its private key as "+name+". The key cannot be exported from the router again.")
	}
	if len(missingChain(all, r)) > 0 {
		plan.Changes = append(plan.Changes, "Import the missing intermediate certificates, not marked as trusted.")
	}
	for _, p := range wanted {
		s, err := usable(p, now, r.Bundle.Leaf)
		if err != nil {
			return adapters.Plan{}, err
		}
		at := adapters.Place{Key: p.Kind, Current: []string{s.certificate}}
		if p.EndpointFromTarget {
			if at.Endpoint, err = endpoint(t); err != nil {
				return adapters.Plan{}, err
			}
		}
		if s.certificate != name {
			at.Replaces = s.certificate
			before := "no certificate"
			if old := named(all, s.certificate); old != nil {
				before, at.ReplacesFingerprint, at.ReplacesNotAfter = old.name, old.fingerprint, old.notAfter(ahead, known)
				// The offset at the expiry can be an hour larger than today, in
				// summer time. Count the certificate as expired an hour early.
				if !at.ReplacesNotAfter.IsZero() {
					at.ReplacesNotAfter = at.ReplacesNotAfter.Add(-time.Hour)
				}
			} else if s.certificate != "" {
				return adapters.Plan{}, remote.Errorf(remote.Retryable, "RouterOS selects a certificate at %s that it does not list", p.name)
			}
			// VERNIMP comes in through this listener. If something else answers
			// here, a change would not show and could not be verified.
			if p.AffectsControlChannel && served != at.ReplacesFingerprint {
				return adapters.Plan{}, cause.With(remote.Errorf(remote.Conflict, "another certificate answers at the RouterOS address"), cause.RouterOSOtherListener, nil)
			}
			plan.Changes = append(plan.Changes, "Select it at "+p.Description+" in place of "+before+".")
		}
		plan.Places = append(plan.Places, at)
	}
	return plan, nil
}

func endpoint(t adapters.Target) (*adapters.Endpoint, error) {
	u, err := origin(t)
	if err != nil {
		return nil, err
	}
	port := 443
	if u.Port() != "" {
		if port, err = strconv.Atoi(u.Port()); err != nil || port < 1 || port > 65535 {
			return nil, remote.Errorf(remote.Terminal, "invalid RouterOS HTTPS port")
		}
	}
	return &adapters.Endpoint{Host: u.Hostname(), Port: port, SNI: u.Hostname()}, nil
}

func (*Adapter) Stage(ctx context.Context, t adapters.Target, r adapters.Request) (string, error) {
	all, _, err := certificates(ctx, t)
	if err != nil {
		return "", err
	}
	return objectName(all, r)
}

func (*Adapter) ReadBack(ctx context.Context, t adapters.Target, name string, bs []adapters.Binding) (adapters.State, error) {
	wanted, err := resolveAll(bs)
	if err != nil {
		return adapters.State{}, err
	}
	all, served, err := certificates(ctx, t)
	if err != nil {
		return adapters.State{}, err
	}
	st := adapters.State{Bindings: map[string][]string{}, Fingerprints: map[string]string{}, EmptySelections: map[string]bool{},
		ServedFingerprints: map[string]string{}, Endpoints: map[string]adapters.Endpoint{}}
	if c := named(all, name); c != nil {
		st.ObjectExists, st.ObjectFingerprint, st.ObjectKeyMissing = true, c.fingerprint, !c.key
	}
	now, err := selections(ctx, t, wanted)
	if err != nil {
		return adapters.State{}, err
	}
	for _, p := range wanted {
		s, found := now[p.Kind]
		if !found {
			return adapters.State{}, missingPlace(p)
		}
		st.Bindings[p.Kind] = []string{s.certificate}
		if c := named(all, s.certificate); c != nil {
			st.Fingerprints[p.Kind] = c.fingerprint
		}
		st.EmptySelections[p.Kind] = s.certificate == ""
		if p.EndpointFromTarget {
			at, err := endpoint(t)
			if err != nil {
				return adapters.State{}, err
			}
			st.ServedFingerprints[p.Kind], st.Endpoints[p.Kind] = served, *at
		}
	}
	return st, nil
}

// missingChain lists the intermediates of the delivery that the router does
// not hold under any name. Clients bring the root themselves.
func missingChain(all []certificate, r adapters.Request) []int {
	var out []int
	for i, c := range r.Bundle.Chain {
		fp := pki.Fingerprint(c)
		if c.CheckSignatureFrom(c) == nil || slices.ContainsFunc(all, func(have certificate) bool { return have.fingerprint == fp }) {
			continue
		}
		out = append(out, i)
	}
	return out
}

func (*Adapter) ChainPresent(ctx context.Context, t adapters.Target, r adapters.Request) (bool, error) {
	all, _, err := certificates(ctx, t)
	return err == nil && len(missingChain(all, r)) == 0, err
}
