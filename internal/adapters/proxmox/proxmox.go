// Package proxmox implements the certificate slots of Proxmox VE, Backup
// Server and Mail Gateway. A profile connects directly to the node it changes.
package proxmox

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	TypeVE     = "proxmox-ve"
	TypeBackup = "proxmox-backup"
	TypeMail   = "proxmox-mail"
	KindVE     = "pveproxy"
	KindBackup = "proxy"
	KindMail   = "pmg-api"
	ParamNode  = "node"
)

type product int

const (
	ve product = iota
	backup
	mail
)

type productSpec struct {
	id, name, kind, description, file, notice string
	port                                      int
	setup, credential, format                 string
}

var products = [...]productSpec{
	ve: {TypeVE, "Proxmox VE", KindVE, "PVE node HTTPS certificate", "pveproxy-ssl.pem",
		"Rollback removes the custom certificate and serves the node's factory certificate if that certificate and its pin are known. Keep a backup of the current certificate and key.", 8006,
		"In Proxmox VE, open Datacenter → Permissions → API Tokens and create a token. It needs Sys.Audit on / and Sys.Modify on /nodes. With privilege separation, give both to the token and to its user.",
		"API token", "user@realm!name=secret"},
	backup: {TypeBackup, "Proxmox Backup Server", KindBackup, "Backup Server HTTPS certificate", "proxy.pem",
		"Without the previous private key, restore a backup of the previous certificate and key on Backup Server. Deleting its certificate generates a new self-signed key that must be trusted separately.", 8007,
		"In Backup Server, open Configuration → Access Control → API Token and create a token. It needs Sys.Modify on /system/certificates.",
		"API token", "user@realm!name:secret"},
	mail: {TypeMail, "Proxmox Mail Gateway", KindMail, "Mail Gateway HTTPS certificate", "pmg-api.pem",
		"Without the previous private key, restore a backup of the previous certificate and key on Mail Gateway. Deleting its API certificate generates a new self-signed key that must be trusted separately.", 8006,
		"In Mail Gateway, open Configuration → User Management and create a user with the role Administrator that signs in without a second factor.",
		"User name and password", "user@realm:password"},
}

func (p product) port() int { return products[p].port }

type Adapter struct{ product product }

type VE struct{ *Adapter }

func NewVE() *VE          { return &VE{&Adapter{product: ve}} }
func NewBackup() *Adapter { return &Adapter{product: backup} }
func NewMail() *Adapter   { return &Adapter{product: mail} }

var (
	_           adapters.AtomicBindingAdapter   = (*Adapter)(nil)
	_           adapters.FactoryRollbackAdapter = (*VE)(nil)
	nodeName                                    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)
	clusterName                                 = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

func (a *Adapter) Manifest() adapters.Manifest {
	p := products[a.product]
	return adapters.Manifest{
		Setup: []string{
			p.setup,
		},
		SignIn: &adapters.SignIn{Port: p.port, Credential: p.credential, Format: p.format},
		Type:   p.id, DisplayName: p.name,
		BindingKinds: []adapters.BindingKind{{Kind: p.kind, Description: p.description,
			Params: []string{ParamNode}, AffectsControlChannel: true, EndpointFromTarget: true,
			Effect: "The web interface of the node reloads. Guests keep running."}},
		Capabilities: adapters.Capabilities{
			ReceivesPrivateKey: true, BindingAffectsControlChannel: true, CanRollback: true, SupportsDryRun: true,
			CompensateOnProbeMismatch: true, VerificationPropagationDelay: 30 * time.Second, LossyRollbackNotice: p.notice,
		},
	}
}

func (a *Adapter) CheckBinding(b adapters.Binding) error {
	if b.Kind != products[a.product].kind || len(b.Params) != 1 || !nodeName.MatchString(b.Params[ParamNode]) {
		return remote.Errorf(remote.Terminal, "the Proxmox HTTPS binding requires one valid node name")
	}
	return nil
}

type node struct {
	Name   string
	Online bool
}

type nodeList struct {
	Local    string
	Identity string
	Nodes    []node
}

func flag(raw json.RawMessage) bool { return string(raw) == "1" || string(raw) == "true" }

func (c *client) nodes(ctx context.Context) (nodeList, error) {
	var out nodeList
	invalid := remote.Errorf(remote.Terminal, "the Proxmox API did not identify one local node")
	if c.product == ve {
		var rows []struct {
			Type, Name, ID string
			NodeID         *int
			Local, Online  json.RawMessage
		}
		if err := c.get(ctx, apiRoot+"/cluster/status", &rows); err != nil {
			return out, err
		}
		cluster, number := "", -1
		for _, row := range rows {
			switch row.Type {
			case "cluster":
				if cluster != "" || !clusterName.MatchString(row.Name) {
					return out, invalid
				}
				cluster = row.Name
			case "node":
				if !nodeName.MatchString(row.Name) || row.ID != "node/"+row.Name {
					return out, invalid
				}
				out.Nodes = append(out.Nodes, node{row.Name, flag(row.Online)})
				if flag(row.Local) {
					if out.Local != "" || row.NodeID == nil || *row.NodeID < 0 {
						return out, invalid
					}
					out.Local, number = row.Name, *row.NodeID
				}
			}
		}
		if cluster == "" {
			out.Identity = fmt.Sprintf("pve/standalone/%s/%d", out.Local, number)
		} else {
			out.Identity = fmt.Sprintf("pve/cluster/%s/%s/%d", cluster, out.Local, number)
		}
	} else {
		var rows []struct{ Node string }
		if err := c.get(ctx, apiRoot+"/nodes", &rows); err != nil {
			return out, err
		}
		if len(rows) == 0 || (c.product == backup && len(rows) != 1) {
			return out, invalid
		}
		// PBS returns its only node. PMG's node index puts the responding
		// node first, then appends any other cluster members.
		out.Local = rows[0].Node
		out.Identity = products[c.product].id + "/" + out.Local
		for _, row := range rows {
			if !nodeName.MatchString(row.Node) {
				return out, invalid
			}
			out.Nodes = append(out.Nodes, node{row.Node, true})
		}
	}
	if out.Local == "" || len(out.Nodes) > 128 {
		return nodeList{}, invalid
	}
	seen := map[string]bool{}
	for _, row := range out.Nodes {
		if seen[row.Name] {
			return nodeList{}, invalid
		}
		seen[row.Name] = true
	}
	return out, nil
}

func (a *Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	c, err := a.connect(ctx, t)
	if err != nil {
		return "", err
	}
	found, err := c.nodes(ctx)
	return found.Identity, err
}

func (a *Adapter) localPlace(ctx context.Context, c *client, b adapters.Binding) (string, error) {
	if err := a.CheckBinding(b); err != nil {
		return "", err
	}
	nodes, err := c.nodes(ctx)
	if err != nil {
		return "", err
	}
	if b.Params[ParamNode] != nodes.Local {
		return "", remote.Missing(remote.Conflict, "the binding does not name this profile's local Proxmox node")
	}
	return nodes.Local, nil
}

type certificate struct {
	Filename, Fingerprint, PEM string
	NotAfter                   int64
}

func (cert certificate) expires() time.Time {
	if cert.NotAfter == 0 {
		return time.Time{}
	}
	return time.Unix(cert.NotAfter, 0).UTC()
}

func (cert certificate) leaf() *x509.Certificate {
	certs, err := pki.ParseCertificatesPEM([]byte(cert.PEM))
	if err != nil || len(certs) == 0 || pki.Fingerprint(certs[0]) != cert.Fingerprint {
		return nil
	}
	return certs[0]
}

// chain returns what the product reports behind the leaf. Backup Server returns
// its whole certificate file. VE and Mail Gateway return only the leaf of theirs,
// whatever the file holds, so their answer says nothing about the chain.
func (cert certificate) chain(p product) ([]*x509.Certificate, bool) {
	if p != backup || cert.leaf() == nil {
		return nil, false
	}
	certs, err := pki.ParseCertificatesPEM([]byte(cert.PEM))
	if err != nil {
		return nil, false
	}
	return certs[1:], true
}

func (cert certificate) factory() *adapters.FactoryCertificate {
	if leaf := cert.leaf(); leaf != nil {
		return &adapters.FactoryCertificate{Selection: cert.Fingerprint, DER: leaf.Raw}
	}
	return nil
}

func (cert certificate) inventory(product product) adapters.Object {
	o := adapters.Object{Name: cert.Fingerprint, Fingerprint: cert.Fingerprint, NotAfter: cert.expires(), Source: "unknown"}
	if product == ve {
		o.Source = "custom"
		if cert.Filename == "pve-ssl.pem" {
			o.Source = "default"
		}
	}
	if leaf := cert.leaf(); leaf != nil {
		o.DNSNames = leaf.DNSNames
	}
	return o
}

func validFingerprint(fp string) bool {
	raw, err := hex.DecodeString(fp)
	return err == nil && len(raw) == 32 && fp == strings.ToLower(fp)
}

func certificateRoot(node string) string { return apiRoot + "/nodes/" + node + "/certificates/" }

func (c *client) certificates(ctx context.Context, node string) (selected, factory certificate, err error) {
	var rows []certificate
	if err := c.get(ctx, certificateRoot(node)+"info", &rows); err != nil {
		return selected, factory, err
	}
	file := products[c.product].file
	for _, row := range rows {
		if row.Filename != file && (c.product != ve || row.Filename != "pve-ssl.pem") {
			continue
		}
		row.Fingerprint = strings.ToLower(strings.ReplaceAll(row.Fingerprint, ":", ""))
		if !validFingerprint(row.Fingerprint) {
			return selected, factory, remote.Errorf(remote.Terminal, "Proxmox did not report a valid certificate fingerprint")
		}
		if row.Filename == file && selected.Fingerprint == "" {
			selected = row
		} else if row.Filename == "pve-ssl.pem" && factory.Fingerprint == "" {
			factory = row
		} else {
			return selected, factory, remote.Errorf(remote.Terminal, "Proxmox returned duplicate certificate information")
		}
	}
	if selected.Fingerprint == "" {
		selected = factory
	}
	if selected.Fingerprint == "" {
		return selected, factory, remote.Errorf(remote.Terminal, "Proxmox did not report the HTTPS certificate")
	}
	return selected, factory, nil
}

func (a *Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	out := adapters.Inventory{Objects: []adapters.Object{}, Bindings: map[string][]string{}}
	c, err := a.connect(ctx, t)
	if err != nil {
		return out, err
	}
	nodes, err := c.nodes(ctx)
	if err != nil {
		return out, err
	}
	kind := products[a.product].kind
	objects := map[string]int{}
	addObject := func(cert certificate) {
		object := cert.inventory(c.product)
		if i, ok := objects[object.Name]; ok {
			if out.Objects[i].Source != object.Source {
				out.Objects[i].Source = "unknown"
			}
			return
		}
		objects[object.Name] = len(out.Objects)
		out.Objects = append(out.Objects, object)
	}
	for _, n := range nodes.Nodes {
		b := adapters.Binding{Kind: kind, Params: map[string]string{ParamNode: n.Name}}
		place := adapters.InventoryPlace{Binding: b.Key(), Name: n.Name}
		var selected, factory certificate
		if n.Online {
			selected, factory, err = c.certificates(ctx, n.Name)
		} else {
			err = remote.Errorf(remote.Retryable, "the Proxmox node is offline")
		}
		if err != nil {
			if n.Name == nodes.Local {
				return out, err
			}
			place.Cause = &adapters.InventoryIssue{Code: "proxmox_node_unavailable", Summary: "Certificate information could not be read for this node.",
				Severity: "warning", Evidence: map[string]any{"node": n.Name}}
			out.Places = append(out.Places, place)
			continue
		}
		place.Managed, place.Thumbprint, place.NotAfter = n.Name == nodes.Local, selected.Fingerprint, selected.expires()
		if leaf := selected.leaf(); leaf != nil {
			place.Subject = leaf.Subject.String()
		}
		// The TLS peer is evidence only for the local node. The same
		// connection can return another node's API configuration.
		if peer := c.peerFingerprint; place.Managed && c.product == ve && peer != "" &&
			peer != selected.Fingerprint && peer != factory.Fingerprint {
			place.Cause = &adapters.InventoryIssue{
				Code: cause.ServedOtherCertificate, Severity: "warning",
				Summary:  "The HTTPS listener served a certificate that differs from the selected and factory certificates. If it changed outside VERNIMP, verify it out of band and re-pin under approval.",
				Evidence: map[string]any{"servedFingerprint": peer, "configuredFingerprint": selected.Fingerprint, "factoryFingerprint": factory.Fingerprint},
			}
		}
		out.Places = append(out.Places, place)
		addObject(selected)
		if factory.Filename != "" {
			addObject(factory)
		}
		out.Bindings[b.Key()] = []string{selected.Fingerprint}
	}
	return out, nil
}

func (a *Adapter) Plan(ctx context.Context, t adapters.Target, req adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	name, err := a.Stage(ctx, t, req)
	out := adapters.Plan{ObjectName: name}
	if err != nil {
		return out, err
	}
	if len(bindings) != 1 {
		return out, remote.Errorf(remote.Terminal, "select exactly one Proxmox node HTTPS binding")
	}
	b := bindings[0]
	c, node, endpoint, err := a.binding(ctx, t, b)
	if err != nil {
		return out, err
	}
	if err := c.checkACMERenewal(ctx, node); err != nil {
		return out, err
	}
	selected, factory, err := c.certificates(ctx, node)
	if err != nil {
		return out, err
	}
	p := adapters.Place{Key: b.Key(), Current: []string{selected.Fingerprint}, Endpoint: endpoint}
	out.ObjectExists = selected.Fingerprint == name
	if !out.ObjectExists {
		p.Replaces, p.ReplacesFingerprint, p.ReplacesNotAfter = selected.Fingerprint, selected.Fingerprint, selected.expires()
		if a.product == ve {
			p.Factory = factory.factory()
		}
		out.Changes = append(out.Changes, "Replace the node's HTTPS certificate and reload the proxy.")
	} else if chain, known := selected.chain(a.product); known {
		if missing := adapters.MissingIntermediates(req.Bundle, chain); len(missing) != 0 {
			out.Changes = append(out.Changes, adapters.ChainRepairNote(missing))
		}
	}
	out.Places = []adapters.Place{p}
	return out, nil
}

func (a *Adapter) binding(ctx context.Context, t adapters.Target, b adapters.Binding) (*client, string, *adapters.Endpoint, error) {
	c, err := a.connect(ctx, t)
	if err != nil {
		return nil, "", nil, err
	}
	node, err := a.localPlace(ctx, c, b)
	if err != nil {
		return nil, "", nil, err
	}
	endpoint, err := c.endpoint()
	return c, node, endpoint, err
}

func (a *Adapter) ReadBack(ctx context.Context, t adapters.Target, name string, bindings []adapters.Binding) (adapters.State, error) {
	out := adapters.State{Bindings: map[string][]string{}, Fingerprints: map[string]string{}, Endpoints: map[string]adapters.Endpoint{}}
	if len(bindings) == 0 {
		return out, nil
	}
	if len(bindings) != 1 {
		return out, remote.Errorf(remote.Terminal, "read one Proxmox node HTTPS binding at a time")
	}
	b := bindings[0]
	c, node, endpoint, err := a.binding(ctx, t, b)
	if err != nil {
		return out, err
	}
	selected, _, err := c.certificates(ctx, node)
	if err != nil {
		return out, err
	}
	p := b.Key()
	out.Bindings[p], out.Fingerprints[p], out.Endpoints[p] = []string{selected.Fingerprint}, selected.Fingerprint, *endpoint
	out.Leaves = map[string]*x509.Certificate{p: selected.leaf()}
	if chain, known := selected.chain(a.product); known {
		out.StoredChains = map[string][]*x509.Certificate{p: chain}
	}
	if slices.Contains(out.Bindings[p], name) {
		out.ObjectExists, out.ObjectFingerprint = true, name
	}
	return out, nil
}

func (a *Adapter) Stage(_ context.Context, _ adapters.Target, req adapters.Request) (string, error) {
	if req.Bundle.Leaf == nil || !validFingerprint(req.Fingerprint) || pki.Fingerprint(req.Bundle.Leaf) != req.Fingerprint {
		return "", remote.Errorf(remote.Terminal, "invalid Proxmox delivery certificate")
	}
	return req.Fingerprint, nil
}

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
	return remote.Errorf(remote.Terminal, "Proxmox certificate writes require the atomic binding flow")
}
