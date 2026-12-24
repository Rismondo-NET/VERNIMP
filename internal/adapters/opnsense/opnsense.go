// Package opnsense manages certificates and API-backed selections on OPNsense.
package opnsense

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	Type              = "opnsense"
	KindCaptivePortal = "captive-portal"
	KindOpenVPN       = "openvpn"
	KindHAProxy       = "haproxy"
	KindCaddy         = "caddy"
	ParamUUID         = "uuid"
)

type Adapter struct{}

func New() *Adapter { return &Adapter{} }

var _ adapters.Adapter = (*Adapter)(nil)
var _ adapters.ApplyEvidenceAdapter = (*Adapter)(nil)

var (
	uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	refPattern  = regexp.MustCompile(`^[0-9a-f]{13}$`)
)

func isUUID(id string) bool {
	return uuidPattern.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}

func (*Adapter) Manifest() adapters.Manifest {
	m := adapters.Manifest{
		Type: Type, DisplayName: "OPNsense",
		Setup: []string{
			"In OPNsense, open System → Access → Users and create a user for VERNIMP. Allow certificates and the services that use them, for example HAProxy.",
			"Create an API key for this user. The downloaded file holds the key and the secret.",
		},
		SignIn:       &adapters.SignIn{Port: 443, Credential: "API key and secret", Format: "key:secret"},
		Capabilities: adapters.Capabilities{ReceivesPrivateKey: true, CanRollback: true, SupportsDryRun: true},
	}
	for _, k := range bindingKinds {
		m.BindingKinds = append(m.BindingKinds, adapters.BindingKind{
			Kind: k.kind, Params: []string{ParamUUID}, Description: k.description, ReadBackOnly: k.kind == KindOpenVPN,
		})
		if k.kind == KindOpenVPN {
			m.BindingKinds[len(m.BindingKinds)-1].Effect = "OpenVPN is reconfigured. Every OpenVPN instance can restart, and clients reconnect."
		}
	}
	return m
}

func (*Adapter) CheckBinding(b adapters.Binding) error {
	_, _, err := resolve(b)
	return err
}

func (*Adapter) Identity(ctx context.Context, target adapters.Target) (string, error) {
	var interfaces []struct {
		HardwareMAC string `json:"macaddr_hw"`
	}
	if err := call(ctx, target, "GET", "/api/interfaces/overview/export", nil, &interfaces); err != nil {
		return "", err
	}
	var addresses []string
	for _, i := range interfaces {
		addr, err := net.ParseMAC(i.HardwareMAC)
		if err != nil || len(addr) != 6 || addr[0]&1 != 0 || addr.String() == "00:00:00:00:00:00" {
			continue
		}
		addresses = append(addresses, addr.String())
	}
	if len(addresses) == 0 {
		return "", remote.Errorf(remote.Terminal, "OPNsense API did not report a hardware MAC for identity")
	}
	slices.Sort(addresses)
	return fmt.Sprintf("opnsense-%x", sha256.Sum256([]byte(strings.Join(slices.Compact(addresses), ",")))), nil
}

func intendedRef(r adapters.Request) (string, error) {
	if r.Bundle.Leaf == nil || r.Bundle.Leaf.IsCA || pki.Fingerprint(r.Bundle.Leaf) != r.Fingerprint {
		return "", remote.Errorf(remote.Terminal, "OPNsense intended leaf does not match the delivery fingerprint")
	}
	return r.Fingerprint[:13], nil
}

func (*Adapter) Stage(ctx context.Context, target adapters.Target, r adapters.Request) (string, error) {
	name, err := intendedRef(r)
	if err != nil {
		return "", err
	}
	cert, err := leafStore.lookup(ctx, target, name)
	if err != nil {
		return "", err
	}
	if cert != nil && cert.Fingerprint != r.Fingerprint {
		return "", remote.Errorf(remote.Conflict, "OPNsense trust refid is already used by another certificate")
	}
	return name, nil
}

func (*Adapter) Plan(ctx context.Context, target adapters.Target, r adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	name, err := intendedRef(r)
	if err != nil {
		return adapters.Plan{}, err
	}
	objects := make(map[string]*certificate)
	state, err := readBack(ctx, target, name, bindings, objects)
	if err != nil {
		return adapters.Plan{}, err
	}
	if state.ObjectExists && state.ObjectFingerprint != r.Fingerprint {
		return adapters.Plan{}, remote.Errorf(remote.Conflict, "OPNsense trust refid is already used by another certificate")
	}
	plan := adapters.Plan{ObjectName: name, ObjectExists: state.ObjectExists}
	if !state.ObjectExists {
		plan.Changes = append(plan.Changes, "Import a new certificate into OPNsense Trust")
	}
	if len(r.Bundle.Chain) > 0 {
		plan.Changes = append(plan.Changes, "Import any missing intermediates, which runs OPNsense system trust configuration")
	}
	if slices.ContainsFunc(bindings, func(b adapters.Binding) bool { return b.Kind == KindOpenVPN }) {
		plan.Changes = append(plan.Changes, "Reconfiguring OpenVPN may restart every OpenVPN instance. Read-back reports the selected certificate with its key not checked.")
	}
	for _, b := range bindings {
		key := b.Key()
		place := adapters.Place{Key: key, Current: state.Bindings[key]}
		if len(place.Current) == 1 && place.Current[0] != name {
			place.Replaces = place.Current[0]
			place.ReplacesFingerprint = state.Fingerprints[key]
			place.ReplacesNotAfter = objects[place.Replaces].NotAfter
		}
		if place.Replaces != "" {
			plan.Changes = append(plan.Changes, "Select "+name+" and apply "+key)
		} else {
			plan.Changes = append(plan.Changes, "Apply the selected certificate for "+key+" if its reload cannot be confirmed")
		}
		plan.Places = append(plan.Places, place)
	}
	return plan, nil
}

func (*Adapter) ReadBack(ctx context.Context, target adapters.Target, name string, bindings []adapters.Binding) (adapters.State, error) {
	return readBack(ctx, target, name, bindings, make(map[string]*certificate))
}

func readBack(ctx context.Context, target adapters.Target, name string, bindings []adapters.Binding, objects map[string]*certificate) (adapters.State, error) {
	state := adapters.State{Bindings: make(map[string][]string), Fingerprints: make(map[string]string), KeyStatus: make(map[string]string)}
	if name != "" {
		cert, err := leafStore.lookup(ctx, target, name)
		if err != nil {
			return adapters.State{}, err
		}
		if cert != nil {
			state.ObjectExists = true
			state.ObjectFingerprint = cert.Fingerprint
			objects[name] = cert
		}
	}
	for _, b := range bindings {
		k, uuid, err := resolve(b)
		if err != nil {
			return adapters.State{}, err
		}
		ref, err := k.selection(ctx, target, uuid)
		if err != nil {
			return adapters.State{}, err
		}
		if ref == "" {
			state.Bindings[b.Key()] = []string{}
			continue
		}
		if objects[ref] == nil {
			objects[ref], err = leafStore.lookup(ctx, target, ref)
			if err != nil {
				return adapters.State{}, err
			}
		}
		cert := objects[ref]
		if cert == nil || cert.Fingerprint == "" {
			return adapters.State{}, remote.Errorf(remote.Conflict, "OPNsense selection refers to an unreadable certificate")
		}
		state.Bindings[b.Key()] = []string{ref}
		state.Fingerprints[b.Key()] = cert.Fingerprint
		state.KeyStatus[b.Key()] = "key not checked"
	}
	return state, nil
}
