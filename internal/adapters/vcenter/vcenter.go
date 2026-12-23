// Package vcenter manages the Machine SSL certificate of a vCenter Server.
package vcenter

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const KindMachineSSL = "machine-ssl"

type Adapter struct{}

var (
	_ adapters.AtomicApplyAdapter   = (*Adapter)(nil)
	_ adapters.ApplyEvidenceAdapter = (*Adapter)(nil)
)

func New() *Adapter { return &Adapter{} }

func (*Adapter) Manifest() adapters.Manifest {
	return adapters.Manifest{
		Setup: []string{
			"In vCenter, create a user for VERNIMP and give it a role with the certificate management privileges at the top level.",
		},
		SignIn: &adapters.SignIn{Port: 443, Credential: "User name and password", Format: "username:password"},
		Type:   "vcenter", DisplayName: "VMware vCenter",
		BindingKinds: []adapters.BindingKind{{
			Kind: KindMachineSSL, Description: "Machine SSL (vCenter HTTPS)",
			AffectsControlChannel: true, EndpointFromTarget: true,
			Effect: "vCenter services can restart. Management access can be interrupted for that time.",
		}},
		Capabilities: adapters.Capabilities{
			// Identity reports what the device is: claimable for one tenant.
			ClaimNamespace:     "vcenter",
			ApplyObserveOnly:   true,
			ReceivesPrivateKey: true, BindingAffectsControlChannel: true,
			CanRollback: true, SupportsDryRun: true,
			EventuallyConsistentReadBack: true,
			LossyRollbackNotice:          "Automatic rollback is unavailable because VERNIMP does not hold the current vCenter certificate and private key.",
		},
	}
}

func (*Adapter) CheckBinding(b adapters.Binding) error {
	if b.Kind != KindMachineSSL || len(b.Params) != 0 {
		return remote.Errorf(remote.Terminal, "select the vCenter Machine SSL binding without parameters")
	}
	return nil
}

func (*Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	c, err := connect(t)
	if err != nil {
		return "", err
	}
	var result struct {
		About struct {
			APIType string `json:"apiType"`
			UUID    string `json:"instanceUuid"`
		} `json:"about"`
	}
	if _, err := c.call(ctx, httpGet, identityPath, nil, &result); err != nil {
		return "", err
	}
	uuid := strings.ToLower(result.About.UUID)
	if result.About.APIType != "VirtualCenter" || !instanceUUID.MatchString(uuid) ||
		uuid == "00000000-0000-0000-0000-000000000000" {
		return "", remote.Errorf(remote.Terminal, "vCenter did not report a valid instance UUID")
	}
	return uuid, nil
}

func (*Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	inv := adapters.Inventory{Bindings: map[string][]string{}}
	c, err := openSession(ctx, t)
	if err != nil {
		return inv, err
	}
	defer c.close(ctx)
	cert, _, err := c.machineCertificate(ctx)
	if err != nil {
		return inv, err
	}
	if cert == nil {
		inv.Places = []adapters.InventoryPlace{{Binding: KindMachineSSL, Name: "Machine SSL", Cause: &adapters.InventoryIssue{
			Code: cause.VCenterMachineSSLMissing, Severity: "warning", Summary: "The Machine SSL certificate is missing from VECS.",
		}}}
		return inv, nil
	}
	fp := pki.Fingerprint(cert)
	inv.Objects = []adapters.Object{{Name: fp, Fingerprint: fp, DNSNames: cert.DNSNames, NotAfter: cert.NotAfter}}
	inv.Bindings[KindMachineSSL] = []string{fp}
	inv.Places = []adapters.InventoryPlace{{Binding: KindMachineSSL, Name: "Machine SSL", Thumbprint: fp,
		Subject: cert.Subject.String(), NotAfter: cert.NotAfter, Managed: true}}
	return inv, nil
}

func (a *Adapter) Plan(ctx context.Context, t adapters.Target, request adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	name, err := a.Stage(ctx, t, request)
	plan := adapters.Plan{ObjectName: name}
	if err != nil {
		return plan, err
	}
	if len(bindings) != 1 {
		return plan, remote.Errorf(remote.Terminal, "select exactly one vCenter Machine SSL binding")
	}
	if err := a.CheckBinding(bindings[0]); err != nil {
		return plan, err
	}
	c, err := openSession(ctx, t)
	if err != nil {
		return plan, err
	}
	defer c.close(ctx)
	cert, _, err := c.machineCertificate(ctx)
	if err != nil {
		return plan, err
	}
	if cert == nil {
		return plan, missing()
	}
	fp := pki.Fingerprint(cert)
	place := adapters.Place{Key: KindMachineSSL, Current: []string{fp}, Endpoint: &c.endpoint}
	plan.ObjectExists = fp == name
	if !plan.ObjectExists {
		if c.peer == nil || pki.Fingerprint(c.peer) != fp {
			return plan, remote.Errorf(remote.Conflict, "the vCenter HTTPS peer does not serve the selected Machine SSL certificate")
		}
		if err := checkNames(request.Bundle.Leaf, c.peer, c.endpoint.Host); err != nil {
			return plan, err
		}
		_, root, err := c.deliveryChain(ctx, request.Bundle)
		if err != nil {
			return plan, err
		}
		place.Replaces, place.ReplacesFingerprint, place.ReplacesNotAfter = fp, fp, cert.NotAfter
		plan.Changes = []string{"Replace the vCenter Machine SSL certificate. Services can restart and interrupt management access while the replacement activates."}
		if root != "" {
			plan.Changes = append(plan.Changes, "Add the issuing root certificate to the vCenter trust store.")
		}
	}
	plan.Places = []adapters.Place{place}
	return plan, nil
}

func (a *Adapter) ReadBack(ctx context.Context, t adapters.Target, name string, bindings []adapters.Binding) (adapters.State, error) {
	st := adapters.State{Bindings: map[string][]string{}, Fingerprints: map[string]string{}, Endpoints: map[string]adapters.Endpoint{}}
	if len(bindings) == 0 {
		return st, nil
	}
	if len(bindings) != 1 {
		return st, remote.Errorf(remote.Terminal, "read one vCenter Machine SSL binding at a time")
	}
	c, cert, served, err := a.read(ctx, t, bindings[0])
	if err != nil {
		return st, err
	}
	st.Endpoints[KindMachineSSL] = c.endpoint
	st.ServedFingerprints = map[string]string{KindMachineSSL: served}
	if cert != nil {
		fp := pki.Fingerprint(cert)
		st.Bindings[KindMachineSSL], st.Fingerprints[KindMachineSSL] = []string{fp}, fp
		st.Leaves = map[string]*x509.Certificate{KindMachineSSL: cert}
		if fp == name {
			st.ObjectExists, st.ObjectFingerprint = true, fp
		}
	}
	return st, nil
}

func (a *Adapter) read(ctx context.Context, t adapters.Target, b adapters.Binding) (*client, *x509.Certificate, string, error) {
	if err := a.CheckBinding(b); err != nil {
		return nil, nil, "", err
	}
	c, err := openSession(ctx, t)
	if err != nil {
		return nil, nil, "", err
	}
	defer c.close(ctx)
	cert, served, err := c.machineCertificate(ctx)
	return c, cert, served, err
}

func (*Adapter) Stage(_ context.Context, _ adapters.Target, request adapters.Request) (string, error) {
	if request.Bundle.Leaf == nil || !fingerprint(request.Fingerprint) ||
		pki.Fingerprint(request.Bundle.Leaf) != request.Fingerprint {
		return "", remote.Errorf(remote.Terminal, "invalid vCenter delivery certificate")
	}
	if !allowedRSA(request.Bundle.Leaf) || slices.ContainsFunc(request.Bundle.Chain, func(cert *x509.Certificate) bool {
		return !allowedRSA(cert)
	}) {
		return "", unsuitableRSA()
	}
	return request.Fingerprint, nil
}

func fingerprint(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == 32 && strings.ToLower(value) == value
}

func (*Adapter) Import(context.Context, adapters.Target, adapters.Request, string) error {
	return atomicOnly()
}
func (*Adapter) ChainPresent(context.Context, adapters.Target, adapters.Request) (bool, error) {
	return false, atomicOnly()
}
func (*Adapter) ImportChain(context.Context, adapters.Target, adapters.Request) error {
	return atomicOnly()
}
func (*Adapter) Bind(context.Context, adapters.Target, adapters.Binding, adapters.Change) error {
	return atomicOnly()
}
func (*Adapter) Rollback(context.Context, adapters.Target, []adapters.Binding, map[string]adapters.Change) error {
	return atomicOnly()
}

func atomicOnly() error {
	return remote.Errorf(remote.Terminal, "vCenter changes require atomic certificate delivery")
}

func missing() error {
	return cause.With(remote.Missing(remote.Conflict, "the Machine SSL certificate is missing from VECS"), cause.VCenterMachineSSLMissing, nil)
}
