// Package panos delivers certificates to PAN-OS firewalls using the XML API.
package panos

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const (
	Type                  = "panos"
	KindManagementProfile = "management-tls-profile"
	KindTLSProfile        = "ssl-tls-profile"
	KindInboundInspection = "inbound-inspection"
	devicePath            = "/config/devices/entry[@name='localhost.localdomain']"
	certificatesPath      = "/config/shared/certificate"
	profilesPath          = "/config/shared/ssl-tls-service-profile"
	managementPath        = devicePath + "/deviceconfig/system/ssl-tls-service-profile"
	virtualSystemsPath    = devicePath + "/vsys"
	interfacesPath        = devicePath + "/network/interface"
	interfaceProfilesPath = devicePath + "/network/profiles/interface-management-profile"
)

var (
	namePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_. -]{0,62}$`)
	adminPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,62}$`)
	vsysPattern   = regexp.MustCompile(`^vsys[1-9][0-9]{0,3}$`)
	serialPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{5,39}$`)
	versionedName = regexp.MustCompile(`^vernimp-[0-9a-f]{20,55}$`)
)

type Adapter struct {
	mu     sync.Mutex
	scopes []scopeRead
}

func New() *Adapter { return &Adapter{} }

var _ adapters.Adapter = (*Adapter)(nil)
var _ adapters.ApplyEvidenceAdapter = (*Adapter)(nil)

func (*Adapter) Manifest() adapters.Manifest {
	return adapters.Manifest{
		Setup: []string{
			"Create an administrator for VERNIMP whose XML API role allows configuration, operational requests, import and commit.",
			"Generate an API key for this administrator, and choose a passphrase. VERNIMP protects the uploaded certificate file with it.",
		},
		SignIn: &adapters.SignIn{Port: 443, Credential: "Administrator, API key and passphrase", Format: "administrator:API-key:passphrase"},
		Type:   Type, DisplayName: "Palo Alto PAN-OS",
		Capabilities: adapters.Capabilities{
			// Identity reports what the device is: claimable for one tenant.
			ClaimNamespace:     Type,
			ReceivesPrivateKey: true, CanRollback: true, SupportsDryRun: true,
			BindingScopeShared: true, BindingAffectsControlChannel: true,
		},
		BindingKinds: []adapters.BindingKind{
			{Kind: KindManagementProfile, Params: []string{"name"}, AffectsControlChannel: true,
				Description: "Shared SSL/TLS profile used by the management interface"},
			{Kind: KindTLSProfile, Params: []string{"name"},
				Description: "Shared SSL/TLS service profile used by GlobalProtect portals or gateways"},
			{Kind: KindInboundInspection, Params: []string{"vsys", "name"},
				Description: "SSL Inbound Inspection rule. Probe the protected server through the firewall."},
		},
	}
}

type location struct {
	entry, field string
	list         bool
}

func entry(path, name string) string { return path + "[@name='" + name + "']" }

func binding(kind string, params map[string]string) adapters.Binding {
	return adapters.Binding{Kind: kind, Params: params}
}

func locate(b adapters.Binding) (location, error) {
	name := b.Params["name"]
	if namePattern.MatchString(name) {
		switch b.Kind {
		case KindTLSProfile, KindManagementProfile:
			if len(b.Params) == 1 {
				return location{entry: entry(profilesPath+"/entry", name), field: "/certificate"}, nil
			}
		case KindInboundInspection:
			if vsys := b.Params["vsys"]; len(b.Params) == 2 && vsysPattern.MatchString(vsys) {
				return location{entry: entry(entry(virtualSystemsPath+"/entry", vsys)+"/rulebase/decryption/rules/entry", name),
					field: "/type/ssl-inbound-inspection/certificates", list: true}, nil
			}
		}
	}
	return location{}, remote.Errorf(remote.Terminal, "PAN-OS binding needs an existing shared TLS profile or inbound rule with a virtual system")
}

func (*Adapter) CheckBinding(b adapters.Binding) error {
	_, err := locate(b)
	return err
}

func (*Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	res, err := form(ctx, t, url.Values{"type": {"version"}}, false)
	if err != nil {
		return "", err
	}
	var versions struct {
		Serial string `xml:"serial"`
		Model  string `xml:"model"`
	}
	if err := result(res, &versions); err != nil {
		return "", err
	}
	if !strings.HasPrefix(versions.Model, "PA-") || !serialPattern.MatchString(versions.Serial) ||
		strings.EqualFold(versions.Serial, "unknown") || strings.Trim(versions.Serial, "0") == "" {
		return "", remote.Errorf(remote.Terminal, "PAN-OS API did not identify a supported firewall and serial number")
	}
	return "panos-" + versions.Serial, nil
}

func objectName(r adapters.Request) (string, error) {
	if r.Bundle.Leaf == nil || r.Bundle.Leaf.IsCA || pki.Fingerprint(r.Bundle.Leaf) != r.Fingerprint {
		return "", remote.Errorf(remote.Terminal, "PAN-OS delivery requires the intended leaf certificate")
	}
	return "vernimp-" + r.Fingerprint[:20], nil
}
