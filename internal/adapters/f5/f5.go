package f5

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const Type = "f5_bigip"
const KindClientSSL = "client-ssl"
const ParamProfile = "profile"

type Adapter struct{}

func New() adapters.Adapter { return &Adapter{} }

var _ adapters.BindingApplyAdapter = (*Adapter)(nil)

func (*Adapter) Manifest() adapters.Manifest {
	return adapters.Manifest{
		Setup: []string{
			"Create a user for VERNIMP under System → Users that may manage certificates and client SSL profiles in the partition you use.",
		},
		SignIn: &adapters.SignIn{Port: 443, Credential: "User name and password", Format: "partition:username:password"},
		Type:   Type, DisplayName: "F5 BIG-IP",
		BindingKinds: []adapters.BindingKind{{Kind: KindClientSSL, Description: "Client SSL profile", Params: []string{ParamProfile},
			Effect: "New connections use the new certificate. The staged certificate and key uploads stay on the device."}},
		ConfigSchema: []adapters.Field{},
		Capabilities: adapters.Capabilities{ClaimNamespace: Type, ReceivesPrivateKey: true, CanRollback: true, SupportsDryRun: true, BindingScopeShared: true},
	}
}

func (*Adapter) CheckBinding(b adapters.Binding) error {
	_, name, ok := splitRef(b.Params[ParamProfile])
	if b.Kind != KindClientSSL || len(b.Params) != 1 || !ok || name == "clientssl" || name == "clientssl-insecure-compatible" || name == "clientssl-secure" {
		return remote.Errorf(remote.Terminal, "a BIG-IP binding requires an existing custom client SSL profile in /partition/name form")
	}
	return nil
}

func (*Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	c, err := connect(t)
	if err != nil {
		return "", err
	}
	var res struct {
		Items []struct {
			Self    string `json:"selfDevice"`
			Chassis string `json:"chassisId"`
		} `json:"items"`
	}
	_, err = c.get(ctx, "/mgmt/tm/cm/device", url.Values{"$select": {"selfDevice,chassisId"}}, &res)
	if err != nil {
		return "", err
	}
	identity := ""
	for _, row := range res.Items {
		if row.Self != "true" {
			continue
		}
		if identity != "" || !component.MatchString(row.Chassis) || strings.EqualFold(row.Chassis, "none") {
			return "", remote.Errorf(remote.Conflict, "BIG-IP did not report one valid local chassis identity")
		}
		identity = row.Chassis
	}
	if identity == "" {
		return "", remote.Errorf(remote.Conflict, "BIG-IP did not report a local chassis identity")
	}
	return identity, nil
}

func (*Adapter) Stage(_ context.Context, _ adapters.Target, r adapters.Request) (string, error) {
	if r.Bundle.Leaf == nil || pki.Fingerprint(r.Bundle.Leaf) != r.Fingerprint {
		return "", remote.Errorf(remote.Terminal, "invalid BIG-IP delivery fingerprint")
	}
	name := "vn-" + r.Fingerprint
	if len(r.Bundle.Chain) == 0 {
		return name, nil
	}
	sum := sha256.Sum256(pki.EncodeCertificatesPEM(r.Bundle.Chain...))
	return name + "-" + hex.EncodeToString(sum[:16]), nil
}

type fileInfo struct {
	Name        string `json:"name"`
	Partition   string `json:"partition"`
	FullPath    string `json:"fullPath"`
	Fingerprint string `json:"fingerprint"`
	Checksum    string `json:"checksum"`
	Expiry      int64  `json:"expirationDate"`
	Names       string `json:"subjectAlternativeName"`
	Revision    int    `json:"revision"`
}

// dnsNames reads the DNS entries of "DNS:www.example.com, IP Address:192.0.2.1".
func dnsNames(raw string) (names []string) {
	for part := range strings.SplitSeq(raw, ",") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(part), "DNS:"); ok && name != "" {
			names = append(names, name)
		}
	}
	return names
}

func fingerprint(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	for _, label := range []string{"sha256 fingerprint=", "sha256/", "sha256:"} {
		raw = strings.TrimPrefix(raw, label)
	}
	raw = strings.ReplaceAll(raw, ":", "")
	if !hex256.MatchString(raw) {
		return ""
	}
	return raw
}

func (c *client) file(ctx context.Context, root, value string) (fileInfo, bool, error) {
	var file fileInfo
	partition, name, ok := splitRef(value)
	if !ok || !inPartition(value, c.partition, true) {
		return file, false, remote.Errorf(remote.Conflict, "BIG-IP object reference is outside the configured partition and Common")
	}
	found, err := c.get(ctx, itemPath(root, partition, name), nil, &file)
	if err != nil || !found {
		return file, found, err
	}
	if file.Name != name || file.Partition != partition || file.FullPath != value {
		return file, false, remote.Errorf(remote.Conflict, "BIG-IP returned a different certificate or key object")
	}
	file.Fingerprint = fingerprint(file.Fingerprint)
	return file, true, nil
}

type pair struct {
	Name       string `json:"name"`
	Cert       string `json:"cert"`
	Key        string `json:"key"`
	Chain      string `json:"chain"`
	Usage      string `json:"usage,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
	LegacyOCSP string `json:"ocspStaplingParams,omitempty"`
}

func normalized(p pair) pair {
	if p.Chain == "" {
		p.Chain = "none"
	}
	p.Usage = strings.ToUpper(p.Usage)
	if p.LegacyOCSP == "none" {
		p.LegacyOCSP = ""
	}
	if p.Passphrase == "none" {
		p.Passphrase = ""
	}
	return p
}

func (p pair) valid(partition string) bool {
	return component.MatchString(p.Name) && p.Passphrase == "" && p.LegacyOCSP == "" && (p.Usage == "" || p.Usage == "SERVER") &&
		inPartition(p.Cert, partition, true) && inPartition(p.Key, partition, true) &&
		(p.Chain == "" || p.Chain == "none" || inPartition(p.Chain, partition, true))
}

type profile struct {
	FullPath     string          `json:"fullPath"`
	DefaultsFrom string          `json:"defaultsFrom"`
	Inherits     json.RawMessage `json:"inheritCertkeychain"`
	Pairs        []pair          `json:"certKeyChain"`
}

func (c *client) profile(ctx context.Context, value string) (pair, bool, error) {
	partition, name, ok := splitRef(value)
	if !ok || partition != c.partition {
		return pair{}, false, remote.Errorf(remote.Conflict, "the BIG-IP profile is outside the credential's partition")
	}
	var res profile
	found, err := c.get(ctx, profilePath(partition, name), nil, &res)
	if err != nil || !found {
		return pair{}, found, err
	}
	if res.FullPath != value || len(res.Pairs) != 1 || !normalized(res.Pairs[0]).valid(c.partition) {
		return pair{}, false, remote.Errorf(remote.Conflict, "BIG-IP profile must report one unencrypted server certKeyChain entry without legacy OCSP settings")
	}
	return normalized(res.Pairs[0]), true, nil
}

type selection struct {
	Pair        pair
	Fingerprint string
}

func (s selection) token() string {
	raw, _ := json.Marshal(s)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func priorSelection(token, partition string) (selection, error) {
	var s selection
	if len(token) > 1024 {
		return s, remote.Errorf(remote.Terminal, "invalid BIG-IP rollback selection")
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || json.Unmarshal(raw, &s) != nil || !s.Pair.valid(partition) || !hex256.MatchString(s.Fingerprint) {
		return s, remote.Errorf(remote.Terminal, "invalid BIG-IP rollback selection")
	}
	return s, nil
}

func desiredPair(partition, name string, p pair) pair {
	p.Cert, p.Key, p.Chain = ref(partition, name+".crt"), ref(partition, name+".key"), "none"
	if len(name) > 67 {
		p.Chain = ref(partition, name+".chain.crt")
	}
	return p
}

func (c *client) staged(ctx context.Context, name string) (fileInfo, bool, error) {
	if !objectName.MatchString(name) {
		return fileInfo{}, false, remote.Errorf(remote.Terminal, "invalid BIG-IP versioned object name")
	}
	cert, found, err := c.file(ctx, certRoot, ref(c.partition, name+".crt"))
	if err != nil || !found {
		return cert, found, err
	}
	if cert.Fingerprint != name[3:67] {
		return cert, false, remote.Errorf(remote.Conflict, "the versioned BIG-IP certificate fingerprint differs")
	}
	_, found, err = c.file(ctx, keyRoot, ref(c.partition, name+".key"))
	return cert, found, err
}

func (c *client) selected(ctx context.Context, value string) (selection, fileInfo, bool, error) {
	p, found, err := c.profile(ctx, value)
	if err != nil || !found {
		return selection{}, fileInfo{}, false, err
	}
	cert, found, err := c.file(ctx, certRoot, p.Cert)
	if err != nil {
		return selection{}, fileInfo{}, false, err
	}
	if !found || cert.Fingerprint == "" {
		return selection{}, fileInfo{}, false, remote.Errorf(remote.Conflict, "BIG-IP selected certificate is missing or has no SHA-256 fingerprint")
	}
	return selection{Pair: p, Fingerprint: cert.Fingerprint}, cert, true, nil
}

func (a *Adapter) ReadBack(ctx context.Context, t adapters.Target, name string, bindings []adapters.Binding) (adapters.State, error) {
	st := adapters.State{Bindings: map[string][]string{}, Fingerprints: map[string]string{}}
	c, err := connect(t)
	if err != nil {
		return st, err
	}
	if name != "" {
		cert, found, err := c.staged(ctx, name)
		if err != nil {
			return st, err
		}
		st.ObjectExists, st.ObjectFingerprint = found, cert.Fingerprint
	}
	for _, b := range bindings {
		if err := a.CheckBinding(b); err != nil {
			return st, err
		}
		s, _, found, err := c.selected(ctx, b.Params[ParamProfile])
		if err != nil {
			return st, err
		}
		if !found {
			continue
		}
		token := s.token()
		if st.ObjectExists && s.Fingerprint == st.ObjectFingerprint && s.Pair == desiredPair(c.partition, name, s.Pair) {
			token = name
		}
		st.Bindings[b.Key()] = []string{token}
		st.Fingerprints[b.Key()] = s.Fingerprint
	}
	return st, nil
}

func (a *Adapter) Plan(ctx context.Context, t adapters.Target, r adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	name, err := a.Stage(ctx, t, r)
	if err != nil {
		return adapters.Plan{}, err
	}
	c, err := connect(t)
	if err != nil {
		return adapters.Plan{}, err
	}
	st, err := a.ReadBack(ctx, t, name, bindings)
	if err != nil {
		return adapters.Plan{}, err
	}
	plan := adapters.Plan{ObjectName: name, ObjectExists: st.ObjectExists}
	if len(bindings) == 0 {
		return plan, nil
	}
	profiles, err := c.profiles(ctx)
	if err != nil {
		return adapters.Plan{}, err
	}
	virtuals, err := c.virtuals(ctx)
	if err != nil {
		return adapters.Plan{}, err
	}
	plan.Changes = append(plan.Changes, "Staged certificate and private key uploads stay on the BIG-IP device.")
	if c.partition == "Common" {
		plan.Changes = append(plan.Changes, "Warning: This credential targets the shared Common partition. Checks cover what this account can see. Virtual servers or child profiles in other partitions may be missing.")
	}
	for _, b := range bindings {
		value := b.Params[ParamProfile]
		if err := refuseInheritedChildren(profiles, value); err != nil {
			return adapters.Plan{}, err
		}
		values := st.Bindings[b.Key()]
		if len(values) != 1 {
			return adapters.Plan{}, remote.Missing(remote.Conflict, "the planned BIG-IP profile disappeared")
		}
		place := adapters.Place{Key: b.Key(), Current: values, Replaces: values[0], ReplacesFingerprint: st.Fingerprints[b.Key()]}
		if values[0] != name {
			old, err := priorSelection(values[0], c.partition)
			if err != nil {
				return adapters.Plan{}, err
			}
			cert, found, err := c.file(ctx, certRoot, old.Pair.Cert)
			if err != nil {
				return adapters.Plan{}, err
			}
			if !found || cert.Fingerprint != old.Fingerprint || cert.Expiry <= 0 {
				return adapters.Plan{}, remote.Errorf(remote.Conflict, "the previous BIG-IP certificate is missing, changed or has no expiry")
			}
			place.ReplacesNotAfter = time.Unix(cert.Expiry, 0).UTC()
		}
		plan.Places = append(plan.Places, place)
		plan.Changes = append(plan.Changes, "Select the versioned certificate on "+value+" and save its partition")
		attached := false
		for _, virtual := range virtuals {
			for _, attachment := range virtual.Profiles.Items {
				if attachment.FullPath == value {
					attached = true
					plan.Changes = append(plan.Changes, "Profile "+value+" serves virtual server "+virtual.FullPath)
					break
				}
			}
		}
		if !attached {
			plan.Changes = append(plan.Changes, "No virtual servers visible to this account reference profile "+value+".")
		}
	}
	return plan, nil
}

func (a *Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	inv := adapters.Inventory{Objects: []adapters.Object{}, Bindings: map[string][]string{}}
	c, err := connect(t)
	if err != nil {
		return inv, err
	}
	profiles, err := c.profiles(ctx)
	if err != nil {
		return inv, err
	}
	for _, row := range profiles {
		p, _, _ := splitRef(row.FullPath)
		b := adapters.Binding{Kind: KindClientSSL, Params: map[string]string{ParamProfile: row.FullPath}}
		if p != c.partition || a.CheckBinding(b) != nil || len(row.Pairs) != 1 || !normalized(row.Pairs[0]).valid(p) {
			continue
		}
		s, cert, found, err := c.selected(ctx, row.FullPath)
		if err != nil {
			return inv, err
		}
		if !found {
			continue
		}
		inv.Objects = append(inv.Objects, adapters.Object{Name: s.Pair.Cert, Fingerprint: s.Fingerprint, NotAfter: time.Unix(cert.Expiry, 0).UTC(), DNSNames: dnsNames(cert.Names)})
		inv.Bindings[b.Key()] = []string{s.Pair.Cert}
	}
	return inv, nil
}
