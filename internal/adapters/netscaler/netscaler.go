package netscaler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const Type = "netscaler"
const KindCertKey = "sslcertkey"
const ParamName = "certkey"

type Adapter struct{}

func New() adapters.Adapter { return &Adapter{} }

var _ adapters.BindingApplyAdapter = (*Adapter)(nil)

func (*Adapter) Manifest() adapters.Manifest {
	return adapters.Manifest{
		Setup: []string{
			"Create a user for VERNIMP under System → User Administration that may use NITRO to read, upload and update SSL certificates and their bindings.",
		},
		SignIn: &adapters.SignIn{Port: 443, Credential: "User name and password", Format: "username:password"},
		Type:   Type, DisplayName: "Citrix NetScaler ADC",
		BindingKinds: []adapters.BindingKind{{Kind: KindCertKey, Description: "SSL certkey (with all its virtual servers and services)", Params: []string{ParamName}}},
		ConfigSchema: []adapters.Field{},
		Capabilities: adapters.Capabilities{ClaimNamespace: Type, ReceivesPrivateKey: true, CanRollback: true, SupportsDryRun: true, BindingScopeShared: true},
	}
}

func serverCertKey(name string) bool {
	return resourceName.MatchString(name) && !managedCA.MatchString(name) && !strings.EqualFold(name, "ns-server-certificate")
}

func (*Adapter) CheckBinding(b adapters.Binding) error {
	if b.Kind != KindCertKey || len(b.Params) != 1 || !serverCertKey(b.Params[ParamName]) {
		return remote.Errorf(remote.Terminal, "a NetScaler binding must name one existing SSL server certkey")
	}
	return nil
}

func (*Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	c, err := connect(t)
	if err != nil {
		return "", err
	}
	type hardware struct {
		Serial string `json:"serialno"`
	}
	var res struct {
		Hardware nitroRows[hardware] `json:"nshardware"`
	}
	_, err = c.request(ctx, http.MethodGet, "nshardware", "attrs=serialno", nil, &res)
	if err != nil {
		return "", err
	}
	if len(res.Hardware) != 1 || !resourceName.MatchString(res.Hardware[0].Serial) {
		return "", remote.Errorf(remote.Conflict, "NetScaler did not report one hardware serial")
	}
	return res.Hardware[0].Serial, nil
}

type certKey struct {
	Name          string `json:"certkey"`
	Cert          string `json:"cert,omitempty"`
	Key           string `json:"key,omitempty"`
	Link          string `json:"linkcertkeyname,omitempty"`
	Format        string `json:"inform,omitempty"`
	NoDomainCheck bool   `json:"nodomaincheck,omitempty"`
	FIPS          string `json:"fipskey,omitempty"`
	HSM           string `json:"hsmkey,omitempty"`
}

func (c *client) certkeys(ctx context.Context, name string) ([]certKey, error) {
	path := "sslcertkey"
	if name != "" {
		path += "/" + name
	}
	var res struct {
		Rows []certKey `json:"sslcertkey"`
	}
	found, err := c.request(ctx, http.MethodGet, path, "attrs=certkey,cert,key,linkcertkeyname,inform,fipskey,hsmkey", nil, &res)
	if err != nil || !found {
		return nil, err
	}
	if res.Rows == nil || (name != "" && (len(res.Rows) > 1 || len(res.Rows) == 1 && res.Rows[0].Name != name)) {
		return nil, remote.Errorf(remote.Conflict, "NITRO returned unexpected SSL certkey data")
	}
	return res.Rows, nil
}

func sslFile(name string) string { return strings.TrimPrefix(name, sslDir+"/") }

type unsupportedCertkey string

func (e unsupportedCertkey) Error() string { return string(e) }

func unsupported(reason string) error {
	return remote.New(remote.Conflict, "NetScaler certkey is not manageable by VERNIMP", unsupportedCertkey(reason))
}

type selection struct {
	Cert        string
	Key         string
	Link        string
	Fingerprint string
}

func (s selection) valid() bool {
	return resourceName.MatchString(s.Cert) && resourceName.MatchString(s.Key) && s.Cert != s.Key &&
		(s.Link == "" || resourceName.MatchString(s.Link)) && len(s.Fingerprint) == 64 && objectName.MatchString(s.Fingerprint)
}

// The plan keeps public reference evidence beside the selection. Only the
// file references, issuer and fingerprint identify the selected certificate.
type plannedSelection struct {
	selection
	ReferenceDigest string   `json:"reference_digest,omitempty"`
	References      []string `json:"references,omitempty"`
}

func (s plannedSelection) token() string {
	raw, _ := json.Marshal(s)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func priorSelection(token string) (plannedSelection, error) {
	var s plannedSelection
	if len(token) > base64.RawURLEncoding.EncodedLen(4*maxReply) {
		return s, remote.Errorf(remote.Terminal, "invalid NetScaler rollback selection")
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || json.Unmarshal(raw, &s) != nil || !s.valid() ||
		s.ReferenceDigest != "" && (len(s.ReferenceDigest) != 64 || !objectName.MatchString(s.ReferenceDigest)) {
		return s, remote.Errorf(remote.Terminal, "invalid NetScaler rollback selection")
	}
	return s, nil
}

func sameSelection(observed, expected string) bool {
	a, err := priorSelection(observed)
	if err != nil {
		return false
	}
	b, err := priorSelection(expected)
	return err == nil && a.selection == b.selection
}

func (c *client) leaf(ctx context.Context, file string) (*x509.Certificate, bool, error) {
	data, found, err := c.file(ctx, file)
	if err != nil || !found {
		return nil, found, err
	}
	defer clear(data)
	chain, err := pki.ParseCertificatesPEM(data)
	if err != nil || len(chain) != 1 {
		return nil, false, unsupported("The certificate file must hold exactly one PEM certificate.")
	}
	return chain[0], true, nil
}

func (c *client) selected(ctx context.Context, name string) (selection, *x509.Certificate, error) {
	rows, err := c.certkeys(ctx, name)
	if err != nil || len(rows) == 0 {
		return selection{}, nil, err
	}
	return c.rowSelection(ctx, rows[0])
}

func (c *client) rowSelection(ctx context.Context, row certKey) (selection, *x509.Certificate, error) {
	if row.Format != "PEM" || row.FIPS != "" || row.HSM != "" || row.Key == "" {
		return selection{}, nil, unsupported("The certkey must use a PEM certificate and a file-backed private key.")
	}
	s := selection{Cert: sslFile(row.Cert), Key: sslFile(row.Key), Link: row.Link}
	if s.Cert != "" && s.Cert == s.Key {
		return selection{}, nil, unsupported("The certificate and key must use separate files.")
	}
	if !resourceName.MatchString(s.Cert) || !resourceName.MatchString(s.Key) {
		return selection{}, nil, unsupported("The certificate and key must be within /nsconfig/ssl.")
	}
	leaf, found, err := c.leaf(ctx, s.Cert)
	if err != nil {
		return selection{}, nil, err
	}
	if !found {
		return selection{}, nil, unsupported("The certificate file is missing.")
	}
	s.Fingerprint = pki.Fingerprint(leaf)
	if !s.valid() {
		return selection{}, nil, unsupported("The certkey reports unsupported file references.")
	}
	return s, leaf, nil
}

func caChain(bundle pki.Bundle) []*x509.Certificate {
	var result []*x509.Certificate
	for _, ca := range bundle.Chain {
		if !bytes.Equal(ca.RawSubject, ca.RawIssuer) || ca.CheckSignatureFrom(ca) != nil {
			result = append(result, ca)
		}
	}
	return result
}

func chainID(chain []*x509.Certificate) string {
	h := sha256.New()
	for _, cert := range chain {
		h.Write(cert.Raw)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func (*Adapter) Stage(_ context.Context, _ adapters.Target, r adapters.Request) (string, error) {
	if r.Bundle.Leaf == nil || pki.Fingerprint(r.Bundle.Leaf) != r.Fingerprint {
		return "", remote.Errorf(remote.Terminal, "invalid NetScaler delivery fingerprint")
	}
	chain := caChain(r.Bundle)
	if len(chain) == 0 {
		return r.Fingerprint, nil
	}
	return r.Fingerprint + "-" + chainID(chain), nil
}

func fileStem(name string) string {
	sum := sha256.Sum256([]byte(name))
	return "vn-" + hex.EncodeToString(sum[:16])
}

func caName(c *x509.Certificate) string { return "vnca-" + pki.Fingerprint(c)[:32] }

func (c *client) staged(ctx context.Context, name string) (*x509.Certificate, bool, error) {
	if !objectName.MatchString(name) {
		return nil, false, remote.Errorf(remote.Terminal, "invalid NetScaler staged version")
	}
	leaf, found, err := c.leaf(ctx, fileStem(name)+".crt")
	if !found || err != nil {
		return leaf, found, err
	}
	found, err = c.keyExists(ctx, fileStem(name)+".key")
	return leaf, found, err
}

func (c *client) desired(ctx context.Context, name string, leaf *x509.Certificate) (selection, bool, error) {
	stem := fileStem(name)
	s := selection{Cert: stem + ".crt", Key: stem + ".key", Fingerprint: pki.Fingerprint(leaf)}
	if len(name) == 64 {
		return s, true, nil
	}
	raw, found, err := c.file(ctx, stem+".chain")
	if err != nil || !found {
		return selection{}, false, err
	}
	chain, parseErr := pki.ParseCertificatesPEM(raw)
	if parseErr != nil || chainID(chain) != name[65:] || leaf.CheckSignatureFrom(chain[0]) != nil {
		return selection{}, false, remote.Errorf(remote.Conflict, "the staged NetScaler chain differs from the intended chain")
	}
	if ok, err := c.hasChain(ctx, chain); err != nil || !ok {
		return selection{}, false, err
	}
	s.Link = caName(chain[0])
	return s, true, nil
}

func (c *client) requireDesired(ctx context.Context, name string) (selection, error) {
	leaf, found, err := c.staged(ctx, name)
	if err != nil {
		return selection{}, err
	}
	if !found {
		return selection{}, remote.Errorf(remote.Retryable, "the staged NetScaler files are incomplete")
	}
	if pki.Fingerprint(leaf) != name[:64] {
		return selection{}, remote.Errorf(remote.Conflict, "the staged NetScaler certificate differs from the intended certificate")
	}
	s, ready, err := c.desired(ctx, name, leaf)
	if err != nil {
		return selection{}, err
	}
	if !ready {
		return selection{}, remote.Errorf(remote.Retryable, "the installed NetScaler chain is incomplete")
	}
	return s, nil
}

func (a *Adapter) Plan(ctx context.Context, t adapters.Target, r adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	name, err := a.Stage(ctx, t, r)
	if err != nil {
		return adapters.Plan{}, err
	}
	refsByBinding := make(map[string]referenceSet, len(bindings))
	st, err := a.readBack(ctx, t, name, bindings, refsByBinding)
	if err != nil {
		return adapters.Plan{}, err
	}
	c, err := connect(t)
	if err != nil {
		return adapters.Plan{}, err
	}
	plan := adapters.Plan{ObjectName: name, ObjectExists: st.ObjectExists}
	if len(bindings) > 0 {
		plan.Changes = append(plan.Changes, "Save the active NetScaler configuration, including other pending changes")
	}
	for _, b := range bindings {
		key := b.Key()
		refs := refsByBinding[key]
		if len(st.Bindings[key]) != 1 {
			return adapters.Plan{}, remote.Missing(remote.Conflict, "the planned NetScaler certkey disappeared")
		}
		if err := refs.checkForward(); err != nil {
			return adapters.Plan{}, err
		}
		selected := st.Bindings[key][0]
		place := adapters.Place{Key: key, Current: st.Bindings[key], Replaces: selected, ReplacesFingerprint: st.Fingerprints[key]}
		if selected != name {
			prior, err := priorSelection(selected)
			if err != nil {
				return adapters.Plan{}, err
			}
			leaf, found, err := c.leaf(ctx, prior.Cert)
			if err != nil {
				return adapters.Plan{}, err
			}
			if !found || pki.Fingerprint(leaf) != prior.Fingerprint {
				return adapters.Plan{}, remote.Errorf(remote.Conflict, "NetScaler rollback certificate is missing or changed")
			}
			place.ReplacesNotAfter = leaf.NotAfter
			prior.ReferenceDigest, prior.References = refs.digest, refs.names
			place.Replaces = prior.token()
		}
		plan.Places = append(plan.Places, place)
		for _, ref := range refs.names {
			plan.Changes = append(plan.Changes, "Certkey "+b.Params[ParamName]+" serves "+ref)
		}
	}
	return plan, nil
}

func (a *Adapter) ReadBack(ctx context.Context, t adapters.Target, name string, bindings []adapters.Binding) (adapters.State, error) {
	return a.readBack(ctx, t, name, bindings, nil)
}

func (a *Adapter) readBack(ctx context.Context, t adapters.Target, name string, bindings []adapters.Binding, refsByBinding map[string]referenceSet) (adapters.State, error) {
	st := adapters.State{Bindings: map[string][]string{}, Fingerprints: map[string]string{}, MatchSelection: sameSelection}
	c, err := connect(t)
	if err != nil {
		return st, err
	}
	var desired *selection
	if name != "" {
		leaf, found, err := c.staged(ctx, name)
		if err != nil {
			return st, err
		}
		if found {
			st.ObjectExists, st.ObjectFingerprint = true, pki.Fingerprint(leaf)
			if len(bindings) > 0 && st.ObjectFingerprint == name[:64] {
				s, ready, err := c.desired(ctx, name, leaf)
				if err != nil {
					return st, err
				}
				if ready {
					desired = &s
				}
			}
		}
	}
	for _, b := range bindings {
		if err := a.CheckBinding(b); err != nil {
			return st, err
		}
		s, leaf, err := c.selected(ctx, b.Params[ParamName])
		if err != nil {
			return st, err
		}
		if leaf == nil {
			continue
		}
		refs, err := c.references(ctx, b.Params[ParamName])
		if err != nil {
			return st, err
		}
		if refsByBinding != nil {
			refsByBinding[b.Key()] = refs
		}
		var token string
		if desired != nil && s == *desired {
			token = name
		} else {
			token = plannedSelection{selection: s}.token()
		}
		st.Bindings[b.Key()] = []string{token}
		st.Fingerprints[b.Key()] = s.Fingerprint
	}
	return st, nil
}

func (a *Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	inv := adapters.Inventory{Objects: []adapters.Object{}, Bindings: map[string][]string{}}
	c, err := connect(t)
	if err != nil {
		return inv, err
	}
	rows, err := c.certkeys(ctx, "")
	if err != nil {
		return inv, err
	}
	for _, row := range rows {
		b := adapters.Binding{Kind: KindCertKey, Params: map[string]string{ParamName: row.Name}}
		if !resourceName.MatchString(row.Name) {
			continue
		}
		issuer, err := c.isIssuer(ctx, row)
		if err != nil {
			return inv, err
		}
		if issuer {
			why := cause.Cause{Code: cause.NetScalerIssuerCertkey}
			inv.Places = append(inv.Places, adapters.InventoryPlace{Binding: b.Key(), Name: row.Name,
				Cause: &adapters.InventoryIssue{Code: why.Code, Summary: cause.Sentence(why, false), Severity: "info"}})
			continue
		}
		var s selection
		var leaf *x509.Certificate
		if a.CheckBinding(b) != nil {
			err = unsupported("The certkey serves appliance management.")
		} else {
			s, leaf, err = c.rowSelection(ctx, row)
		}
		if err != nil {
			var reason unsupportedCertkey
			if !errors.As(err, &reason) {
				return inv, err
			}
			inv.Places = append(inv.Places, adapters.InventoryPlace{Binding: b.Key(), Name: row.Name, Managed: false,
				Cause: &adapters.InventoryIssue{Code: cause.NetScalerCertkeyUnsupported, Summary: "Not manageable by VERNIMP. " + reason.Error(), Severity: "warning", Evidence: map[string]any{"reason": reason.Error()}}})
			continue
		}
		if leaf == nil {
			continue
		}
		inv.Objects = append(inv.Objects, adapters.Object{Name: row.Name, Fingerprint: s.Fingerprint, NotAfter: leaf.NotAfter, DNSNames: leaf.DNSNames})
		inv.Bindings[b.Key()] = []string{row.Name}
		inv.Places = append(inv.Places, adapters.InventoryPlace{Binding: b.Key(), Name: row.Name, Thumbprint: s.Fingerprint, NotAfter: leaf.NotAfter, Managed: true})
	}
	return inv, nil
}

func (c *client) isIssuer(ctx context.Context, row certKey) (bool, error) {
	if managedCA.MatchString(row.Name) {
		return true, nil
	}
	if !serverCertKey(row.Name) || row.Key != "" || row.HSM != "" || row.FIPS != "" || !resourceName.MatchString(sslFile(row.Cert)) {
		return false, nil
	}
	leaf, found, err := c.leaf(ctx, sslFile(row.Cert))
	var unsupported unsupportedCertkey
	if errors.As(err, &unsupported) {
		return false, nil
	}
	return found && leaf.IsCA, err
}
