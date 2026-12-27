// Package hostagent adapts the delivery machine to typed pull operations.
package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const Type = "hostagent"

const (
	postfixUnit = "postfix.service"
	postfixPort = 25
)

type Adapter struct{}

func New() *Adapter { return &Adapter{} }

var _ adapters.Adapter = (*Adapter)(nil)

func (*Adapter) Manifest() adapters.Manifest {
	kinds := []adapters.BindingKind{
		{Kind: "rdgw", DefaultPort: 443, Description: "RD Gateway listener (Windows Server 2019, build 17763, or later)"},
		{Kind: "iis", Description: "IIS HTTPS site binding (Windows Server 2019, build 17763, or later)", Params: []string{"site", "ip", "port", "hostname"}, AddressParam: "ip", Options: []adapters.BindingOption{{
			Name: workerchan.IISSSLModeOption, Label: "IIS HTTPS binding mode", Default: workerchan.IISSSLModeAuto,
			Values: []string{workerchan.IISSSLModeAuto, workerchan.IISSSLModeIP, workerchan.IISSSLModeSNI}, Unlisted: true,
		}}},
		{Kind: "rdp_listener", DefaultPort: 3389, Description: "RDP-TCP listener (Windows Server 2019, build 17763, or later)"},
		{Kind: workerchan.LDAPSBinding, Description: "Active Directory LDAPS on TCP 636 (Windows Server 2019, build 17763, or later)", Params: []string{"dc_fqdn"}, EndpointFromTarget: true, Initialization: true},
		{Kind: workerchan.WinRMHTTPSBinding, DefaultPort: 5986, Description: "WinRM HTTPS listener (Windows Server 2019, build 17763, or later)", Params: []string{"address"}},
		{Kind: workerchan.SSTPBinding, DefaultPort: 443, Description: "RRAS SSTP VPN on TCP 443 (Windows Server 2019, build 17763, or later)", Options: []adapters.BindingOption{{
			Name: workerchan.SSTPOwnerOption, Label: "HTTP.sys registration owner", Default: workerchan.SSTPOwnerOnly,
			Values: []string{workerchan.SSTPOwnerOnly, workerchan.SSTPOwnerShared},
		}}},
		{Kind: workerchan.RDSRoleBinding, Description: "Remote Desktop deployment role: RDWebAccess, RDRedirector, or RDPublishing (Windows Server 2019, build 17763, or later)", Params: []string{"role"}, EndpointOptional: true},
		{Kind: workerchan.HTTPSysAppBinding, Description: "Existing HTTP.sys certificate registration of another application (Windows Server 2019, build 17763, or later)", Params: []string{"address", "port", "app_id"}},
		{Kind: workerchan.SQLServerBinding, DefaultPort: 1433, Description: "SQL Server instance (Windows Server 2019, build 17763, or later)", Params: []string{"instance"}, OwnConsumer: true},
		{Kind: workerchan.ManagementServiceBinding, DefaultPort: 8172, Description: "IIS Management Service for Web Deploy and remote administration (Windows Server 2019, build 17763, or later)", Params: []string{}, OwnConsumer: true},
		{Kind: workerchan.FederationBinding, DefaultPort: 443, Description: "AD FS farm: TLS certificate of every server, given to the primary one (Windows Server 2019, build 17763, or later)", Params: []string{workerchan.FederationNodesParam}, OwnConsumer: true},
		{Kind: workerchan.FederationProxyBinding, DefaultPort: 443, Description: "Web Application Proxy: TLS certificate for AD FS sign-in (Windows Server 2019, build 17763, or later)", Params: []string{}, OwnConsumer: true},
		{Kind: workerchan.ReportingServicesBinding, DefaultPort: 443, Description: "SQL Server Reporting Services or Power BI Report Server (Windows Server 2019, build 17763, or later)", Params: []string{"instance"}, OwnConsumer: true},
		{Kind: workerchan.NPSBinding, Description: "Network Policy Server (certificate for Protected EAP in one network policy, Windows Server 2019, build 17763, or later)", Params: []string{workerchan.NPSPolicyParam}, OwnConsumer: true, ReadBackOnly: true, WrittenOnce: cause.NetworkPolicyServerReplaced},
		{Kind: workerchan.ExchangeBinding, DefaultPort: 25, Description: "Mail services of Exchange (Exchange Server 2019 or Subscription Edition with the mailbox role)", Params: []string{}, OwnConsumer: true, EndpointOptional: true, Options: []adapters.BindingOption{{
			Name: workerchan.ExchangeReplacesOption, Label: "Certificate to replace", Values: []string{}, Certificate: true,
		}}},
		storeKind(),
	}
	for _, profile := range []struct{ kind, description string }{
		{linuxbinding.PEM, "Linux PEM certificate and key files"},
		{linuxbinding.PFX, "Linux PKCS#12 file"},
		{linuxbinding.PFXUnit, "Linux PKCS#12 service with a local configuration test and reload or restart (for example, Java or Tomcat configured for PKCS#12)"},
		{linuxbinding.Nginx, "Linux nginx certificate files and reload"},
		{linuxbinding.Apache, "Linux Apache certificate files and reload"},
		{linuxbinding.HAProxy, "Linux HAProxy certificate files and reload"},
		{linuxbinding.Generic, "Linux systemd service with a local configuration test and reload or restart"},
		{linuxbinding.OpenClaw, "OpenClaw Gateway TLS (Linux)"},
		{linuxbinding.Unchecked, "Linux VPN, RADIUS or database service whose certificate cannot be checked over the network"},
	} {
		fields := linuxbinding.Fields(profile.kind)
		var optional []string
		for _, name := range fields {
			required := name == "unit" || name == "pkcs12_path" || name == "password_secret_id" ||
				profile.kind == linuxbinding.OpenClaw && (name == "fullchain_path" || name == "key_path")
			if !required {
				optional = append(optional, name)
			}
		}
		kinds = append(kinds, adapters.BindingKind{Kind: profile.kind, Description: profile.description, Params: fields, OptionalParams: optional,
			EndpointOptional: linuxbinding.FileOnly(profile.kind), ReadBackOnly: profile.kind == linuxbinding.Unchecked})
	}
	for i := range kinds {
		kinds[i].AgentPlatform = bindingPlatform(kinds[i].Kind)
		switch kinds[i].Kind {
		case linuxbinding.Nginx, linuxbinding.Apache, linuxbinding.HAProxy:
			kinds[i].DefaultPort = 443
		case linuxbinding.OpenClaw:
			kinds[i].DefaultPort = 18789
		}
		kinds[i].Effect = effect(kinds[i].Kind)
		if kinds[i].Kind == linuxbinding.Generic {
			kinds[i].Options = []adapters.BindingOption{{
				Name: linuxbinding.ProbeOption, Label: "Live check protocol", Default: "tls",
				Values: []string{"tls", linuxbinding.SMTPStartTLS, linuxbinding.PostgreSQLStartTLS, linuxbinding.FTPStartTLS, linuxbinding.ZabbixTLS},
			}}
			kinds[i].PEMTemplates = []adapters.PEMTemplate{
				{Label: "Caddy HTTPS", Unit: "caddy.service", Port: 443, KeyOwner: "service",
					Guidance: "Use a site that loads both PEM files explicitly. Confirm that the local test validates the active Caddyfile and that reload rereads the files. Exclude certificates managed by Caddy."},
				{Label: "Dovecot IMAPS", Unit: "dovecot.service", Port: 993, KeyOwner: "root",
					Guidance: "Use a Dovecot master that reads both PEM files as root. Confirm that the local test checks the active configuration. IMAP with STARTTLS is unsupported."},
				{Label: "Envoy HTTPS", Unit: "envoy.service", Port: 443, KeyOwner: "service", ProxyListener: true,
					Guidance: "Choose a downstream TLS listener that reads a local certificate chain and key. Exclude secrets supplied by SDS. Confirm that the local test checks this configuration and activation reloads both files."},
				{Label: "Postfix SMTP STARTTLS", Unit: postfixUnit, Port: postfixPort, KeyOwner: "root", ProbeProtocol: linuxbinding.SMTPStartTLS,
					Guidance: "Confirm that Postfix reads both files as root and the local test checks the active configuration. VERNIMP checks STARTTLS without signing in or sending mail."},
				{Label: "Traefik HTTPS", Unit: "traefik.service", Port: 443, KeyOwner: "service", ProxyListener: true,
					Guidance: "Choose a router that terminates TLS with certFile and keyFile from the file provider. Exclude certificates managed by ACME. Confirm that the local test covers the dynamic configuration and activation rereads both files."},
			}
		}
	}
	return adapters.Manifest{Type: Type, DisplayName: "VERNIMP agent", BindingKinds: kinds, Capabilities: adapters.Capabilities{AsyncExternalActor: true, ReceivesPrivateKey: true, CanRollback: true, SupportsDryRun: true}}
}

// effect says what a delivery does to the users of the service.
func effect(kind string) string {
	switch kind {
	case linuxbinding.Nginx, linuxbinding.Apache, linuxbinding.HAProxy:
		return "The host tests the configuration first, then the service reloads."
	case linuxbinding.Generic, linuxbinding.PFXUnit, linuxbinding.Unchecked:
		return "The host tests the configuration first. The service then reloads or restarts, as set on the host."
	case linuxbinding.PEM, linuxbinding.PFX:
		return "The files are replaced. No service is reloaded: the program that reads them has to notice the change."
	case workerchan.WindowsStoreBinding:
		return "The agent installs the certificate without changing service settings."
	case workerchan.SQLServerBinding:
		return "SQL Server uses the new certificate after its next restart. The agent restarts it only if the host allows that."
	case workerchan.ReportingServicesBinding:
		return "The report server does not restart. New connections fail for a moment while its addresses are set again."
	case workerchan.NPSBinding:
		return "Only the certificate of the policy changes. Network Policy Server does not restart and uses the new certificate for new sign-ins within seconds. Devices must trust its authority and accept its name. Otherwise they lose Wi-Fi, VPN or wired access."
	case workerchan.ExchangeBinding:
		return "Nothing restarts. Every mail service with the old certificate changes to the new one within seconds. The old certificate is then hidden from programs that search the certificate store. It stays visible if Exchange servers use it between each other. The Windows account NETWORK SERVICE, with which Exchange reads keys, gets read access to the key of the new certificate. It keeps that access even if the agent goes back to the old certificate. The new one is then hidden again, unless IIS or the connection between Exchange servers uses it. If it stays visible, check the connectors between servers."
	case "rdgw":
		return "Usually nothing is interrupted. If the gateway keeps the previous certificate, it needs a restart, which VERNIMP does not do."
	}
	return ""
}

// PreviousStillServedCause applies only when read-back confirmed the new
// selection but the independent probe still observed the previous leaf.
func (*Adapter) PreviousStillServedCause(b adapters.Binding) string {
	if b.Kind == "rdgw" {
		return cause.GatewayRestartNeeded
	}
	if b.Kind == workerchan.ExchangeBinding {
		return cause.ExchangeElsewhere
	}
	if workerchan.NeedsServiceRestart(b.Kind) {
		return cause.ServiceRestartNeeded
	}
	return ""
}

func selection(b adapters.Binding) workerchan.Binding {
	p := b.Params
	if p == nil {
		p = map[string]string{}
	}
	if b.Kind == "iis" && p[workerchan.IISSSLModeOption] == workerchan.IISSSLModeAuto {
		// Auto uses the host's IIS flags, including on workers that predate the option.
		p = maps.Clone(p)
		delete(p, workerchan.IISSSLModeOption)
	}
	if b.Kind == workerchan.ExchangeBinding && p[workerchan.ExchangeReplacesOption] == "" {
		p = map[string]string{} // no choice yet: nothing is replaced but VERNIMP's own
	}
	return workerchan.Binding{Kind: b.Kind, Params: p}.AgentSelection()
}

func (*Adapter) CheckBinding(b adapters.Binding) error {
	if _, err := serviceProtocol(b); err != nil {
		return err
	}
	if storePlace(b) {
		return checkStorePlace(b)
	}
	return selection(b).Validate()
}

// Neither the unit name nor the endpoint port alone opts a binding into SMTP.
func serviceProtocol(b adapters.Binding) (string, error) {
	protocol, set := b.Params[linuxbinding.ProbeOption]
	if !set {
		return "", nil
	}
	if b.Kind == linuxbinding.Generic {
		if protocol == "tls" {
			return "", nil
		}
		// The template permits exactly two root-owned files with default modes.
		if protocol == linuxbinding.SMTPStartTLS && b.Params["unit"] == postfixUnit &&
			len(b.Params) == 4 && b.Params["fullchain_path"] != "" && b.Params["key_path"] != "" {
			return protocol, nil
		}
		if protocol == linuxbinding.PostgreSQLStartTLS || protocol == linuxbinding.FTPStartTLS {
			return protocol, nil // these services also listen on other ports
		}
		if protocol == linuxbinding.ZabbixTLS {
			if linuxbinding.ZabbixUnit(b.Params["unit"]) {
				return protocol, nil
			}
			return "", errors.New("the live check for Zabbix needs zabbix-server.service, zabbix-proxy.service, zabbix-agent.service or zabbix-agent2.service")
		}
	}
	return "", errors.New("choose direct TLS or use the Postfix SMTP STARTTLS template with a separate full chain and key")
}

func (*Adapter) ProbeProtocol(b adapters.Binding, port int) (string, error) {
	if b.Kind == workerchan.SQLServerBinding {
		return "tds", nil // SQL Server starts TLS inside its own protocol
	}
	if b.Kind == workerchan.ExchangeBinding {
		switch port {
		case 993, 995:
			return "", nil
		case 143, 110:
			return "", errors.New("use port 993 for IMAP or port 995 for POP. The live check does not start TLS on ports 143 and 110")
		}
		return linuxbinding.SMTPStartTLS, nil
	}
	protocol, err := serviceProtocol(b)
	if err != nil || protocol == "" {
		return "", err
	}
	if err := selection(b).Validate(); err != nil {
		return "", err
	}
	if protocol == linuxbinding.SMTPStartTLS && port != postfixPort {
		return "", errors.New("use port 25 for Postfix SMTP STARTTLS")
	}
	return protocol, nil
}

func bindingPlatform(kind string) string {
	if linuxbinding.Kind(kind) {
		return "linux"
	}
	return "windows"
}

func (*Adapter) CheckTargetBinding(ctx context.Context, t adapters.Target, b adapters.Binding) error {
	requested := selection(b)
	c, err := channel(t)
	if err != nil {
		return err
	}
	h, err := c.OutboundHost(ctx, t.ConnectionID)
	if err != nil {
		return err
	}
	if platform := h.BindingPlatform(); platform != "" && platform != bindingPlatform(b.Kind) {
		return remote.Errorf(remote.Terminal, "this binding is not available on the host’s operating system. Refresh the host and choose a compatible service")
	}
	if err := checkServiceScope(h, b); err != nil {
		return err
	}
	// The enrolled name is the only one the host proved. An LDAPS pairing
	// that names any other controller is refused before anything is sent.
	if err := (&Adapter{}).CheckPlaceNames(b, h.Hostname, nil); err != nil {
		return err
	}
	if storePlace(b) {
		// Every Windows agent imports into LocalMachine\My and reads it back.
		return checkStorePlace(b)
	}
	if err := checkFarm(ctx, c, h, b); err != nil {
		return err
	}
	return h.CheckBindingPayload(requested)
}

func checkServiceScope(h workerchan.Host, b adapters.Binding) error {
	if protocol, err := serviceProtocol(b); err != nil {
		return err
	} else if protocol != "" && (selection(b).Validate() != nil || !h.Linux.Allows(b.Kind, b.Params)) {
		return remote.Errorf(remote.Terminal, "check the reported Linux service and both PEM paths on the host, then wait for its next poll")
	}
	if b.Kind == linuxbinding.PFXUnit && !h.Linux.AllowsPKCS12Unit(b.Params) {
		return remote.Errorf(remote.Terminal, "the host has not reported this PKCS#12 service and path. Check the Linux agent version and local scope, then wait for its next poll")
	}
	if b.Kind == linuxbinding.OpenClaw && !h.Linux.AllowsOpenClawUnit(b.Params) {
		return remote.Errorf(remote.Terminal, "the host has not reported this OpenClaw Gateway service with both file paths in its local scope. Check the Linux agent version and local scope, then wait for its next poll")
	}
	if b.Kind == linuxbinding.Unchecked && !h.Linux.AllowsUncheckedUnit(b.Params) {
		return remote.Errorf(remote.Terminal, "the host has not reported this service for a delivery without a live check, with every file path in its local scope. Allow it on the host, then wait for its next poll")
	}
	return nil
}

func (*Adapter) BindingOverlap(first, second adapters.Binding) string {
	// A password, owner or service change does not create a second file.
	if linuxbinding.PKCS12(first.Kind) && linuxbinding.PKCS12(second.Kind) &&
		first.Params["pkcs12_path"] != "" && first.Params["pkcs12_path"] == second.Params["pkcs12_path"] {
		return "This PKCS#12 file"
	}
	return windowsBindingOverlap(first, second)
}

type transport interface {
	Call(context.Context, string, workerchan.Operation) (json.RawMessage, error)
	OutboundHost(context.Context, string) (workerchan.Host, error)
}

func channel(t adapters.Target) (transport, error) {
	if c, ok := t.External.(transport); ok && c != nil && t.ConnectionID != "" {
		return c, nil
	}
	return nil, remote.Errorf(remote.Terminal, "the asynchronous transport is not configured")
}

func (*Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	c, err := channel(t)
	if err != nil {
		return "", err
	}
	h, err := c.OutboundHost(ctx, t.ConnectionID)
	if err != nil {
		var parked *engine.Parked
		if errors.As(err, &parked) {
			return "", parked
		}
		return "", remote.Errorf(remote.Terminal, "the enrolled host is unavailable")
	}
	return h.Hostname + ":" + h.Fingerprint, nil
}

func call(ctx context.Context, t adapters.Target, o workerchan.Operation, result any) error {
	c, err := channel(t)
	if err != nil {
		return err
	}
	raw, err := c.Call(ctx, t.ConnectionID, o)
	if err != nil {
		return err
	}
	if result != nil && json.Unmarshal(raw, result) != nil {
		return remote.Errorf(remote.Terminal, "the worker operation report is invalid")
	}
	return nil
}

func readInventory(ctx context.Context, t adapters.Target, fp string, bindings []adapters.Binding) (adapters.Inventory, error) {
	var r workerchan.InventoryResult
	o := workerchan.Operation{Kind: workerchan.Inventory, Fingerprint: fp, Bindings: wireSelections(bindings)}
	if err := call(ctx, t, o, &r); err != nil {
		return adapters.Inventory{}, err
	}
	return inventory(r)
}

func inventory(r workerchan.InventoryResult) (adapters.Inventory, error) {
	out := adapters.Inventory{Bindings: map[string][]string{}}
	for _, c := range r.Certificates {
		out.Objects = append(out.Objects, adapters.Object{Name: c.Fingerprint, Fingerprint: c.Fingerprint, NotAfter: c.NotAfter})
	}
	for _, b := range r.Bindings {
		k := adapters.Binding{Kind: b.Binding.Kind, Params: b.Binding.Params}.Key()
		if b.Shared {
			return adapters.Inventory{}, sharedBinding(k)
		}
		if err := b.HeldError(); err != nil {
			if out.Held == nil {
				out.Held = map[string]error{}
			}
			out.Held[k] = err
			continue
		}
		out.Bindings[k] = []string{b.Fingerprint}
	}
	return out, nil
}

func sharedBinding(key string) error {
	why := cause.Cause{Code: cause.WorkerBindingShared, Evidence: map[string]any{"binding": key}}
	return &engine.Parked{Code: why.Code, Evidence: why.Evidence, Reason: cause.Sentence(why, false)}
}

func (*Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	return readInventory(ctx, t, "", nil)
}

func (a *Adapter) Plan(ctx context.Context, t adapters.Target, r adapters.Request, b []adapters.Binding) (adapters.Plan, error) {
	for _, binding := range b {
		if err := a.CheckTargetBinding(ctx, t, binding); err != nil {
			return adapters.Plan{}, err
		}
		// The leaf is known here, before the import that sends its key.
		if err := a.CheckPlaceNames(binding, "", adapters.LeafNames(r.Bundle.Leaf)); err != nil {
			return adapters.Plan{}, err
		}
	}
	inv, err := readInventory(ctx, t, r.Fingerprint, b)
	if err != nil {
		return adapters.Plan{}, farmRead(settledRead(err, b))
	}
	if b, err = readable(b, inv); err != nil {
		return adapters.Plan{}, err
	}
	// A service selector also returns the leaf it uses, even for an
	// unmanaged key. In that case only a separate, selector-free inventory
	// can attest to the store copy. Keep the service facts for rollback.
	if slices.ContainsFunc(b, storePlace) {
		for _, selected := range inv.Bindings {
			if slices.Contains(selected, r.Fingerprint) {
				managed, err := managedLeaf(ctx, t, r.Fingerprint)
				if err != nil {
					return adapters.Plan{}, err
				}
				p, err := planPlaces(r, b, inv, managed)
				p.ObjectExists = managed
				return a.withServiceEffects(ctx, t, r, p, b, err)
			}
		}
	}
	p, err := planSelections(r, b, inv)
	return a.withServiceEffects(ctx, t, r, p, b, err)
}

// readable leaves out the bindings that the host holds. For one binding the
// reason is the answer, as it is when the host refuses the whole inventory.
func readable(bindings []adapters.Binding, inv adapters.Inventory) ([]adapters.Binding, error) {
	if len(inv.Held) == 0 {
		return bindings, nil
	}
	var rest []adapters.Binding
	for _, b := range bindings {
		if err := inv.Held[b.Key()]; err == nil {
			rest = append(rest, b)
		} else {
			inv.Held[b.Key()] = farmRead(settledRead(err, nil))
			if len(bindings) == 1 {
				return nil, placeError(b, inv.Held[b.Key()])
			}
		}
	}
	return rest, nil
}

func planSelections(r adapters.Request, bindings []adapters.Binding, inv adapters.Inventory) (adapters.Plan, error) {
	return planPlaces(r, bindings, inv, true)
}

// planPlaces plans every binding. managed says that the inventory named the
// leaf, so a reported leaf is the agent's own import with its key; only then
// does a store place count as already delivered.
func planPlaces(r adapters.Request, bindings []adapters.Binding, inv adapters.Inventory, managed bool) (adapters.Plan, error) {
	p := adapters.Plan{ObjectName: r.Fingerprint, Held: inv.Held}
	byFP := map[string]adapters.Object{}
	for _, obj := range inv.Objects {
		byFP[obj.Fingerprint] = obj
	}
	_, p.ObjectExists = byFP[r.Fingerprint]
	for _, b := range bindings {
		k := b.Key()
		if storePlace(b) {
			// Nothing gives way in a store: the other certificates stay.
			place := adapters.Place{Key: k}
			if managed && p.ObjectExists {
				place.Current = []string{r.Fingerprint}
			} else {
				p.Changes = append(p.Changes, k)
			}
			p.Places = append(p.Places, place)
			continue
		}
		values := inv.Bindings[k]
		if len(values) != 1 {
			return adapters.Plan{}, remote.Errorf(remote.Terminal, "the worker did not report the requested selection")
		}
		place := adapters.Place{Key: k, Current: values, Replaces: values[0], ReplacesFingerprint: values[0], ReplacesNotAfter: byFP[values[0]].NotAfter}
		if b.Kind == workerchan.LDAPSBinding {
			ep, _ := ldapsEndpoint(b)
			place.Endpoint = &ep
		}
		if values[0] != r.Fingerprint {
			p.Changes = append(p.Changes, k)
		}
		p.Places = append(p.Places, place)
	}
	return p, nil
}

func (*Adapter) Stage(_ context.Context, _ adapters.Target, r adapters.Request) (string, error) {
	return r.Fingerprint, nil
}

func (*Adapter) Import(ctx context.Context, t adapters.Target, r adapters.Request, _ string) error {
	return call(ctx, t, workerchan.Operation{Kind: workerchan.ImportPFX, Fingerprint: r.Fingerprint, LocalKey: r.LocalKey}, nil)
}

// ImportWithOrigin records the worker's managed import, which may reuse a key
// from its protected journal. It does not claim that the key was freshly made.
func (a *Adapter) ImportWithOrigin(ctx context.Context, t adapters.Target, r adapters.Request, name string) (adapters.ImportOrigin, error) {
	if err := a.Import(ctx, t, r, name); err != nil {
		return "", err
	}
	return adapters.AgentManaged, nil
}

// The full chain goes in the same PFX. There is no standalone chain write.
func (*Adapter) ChainPresent(context.Context, adapters.Target, adapters.Request) (bool, error) {
	return true, nil
}
func (*Adapter) ImportChain(context.Context, adapters.Target, adapters.Request) error { return nil }

func (*Adapter) Bind(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change) error {
	if storePlace(b) {
		return confirmStored(ctx, t, c.To)
	}
	if err := checkFarmNow(ctx, t, b); err != nil {
		return err
	}
	p := selection(b)
	return call(ctx, t, workerchan.Operation{Kind: workerchan.Bind, Binding: &p, Fingerprint: c.To, Previous: &c.From}, nil)
}

func (*Adapter) ReadBack(ctx context.Context, t adapters.Target, name string, bindings []adapters.Binding) (adapters.State, error) {
	st := adapters.State{Bindings: map[string][]string{}, Fingerprints: map[string]string{}, EmptySelections: map[string]bool{}}
	if name != "" {
		inv, err := readInventory(ctx, t, name, nil)
		if err != nil {
			return st, err
		}
		for _, x := range inv.Objects {
			if x.Name == name {
				st.ObjectExists = true
				st.ObjectFingerprint = x.Fingerprint
				break
			}
		}
	}
	for _, b := range bindings {
		if storePlace(b) {
			// The store holds the named leaf when the agent reports it as its
			// own import with a matching key. Without a name it cannot say.
			if st.ObjectExists {
				st.Bindings[b.Key()] = []string{name}
				st.Fingerprints[b.Key()] = st.ObjectFingerprint
			}
			continue
		}
		var r workerchan.ReadResult
		p := selection(b)
		if err := call(ctx, t, workerchan.Operation{Kind: workerchan.ReadBinding, Binding: &p}, &r); err != nil {
			return st, placeError(b, farmRead(err))
		}
		if r.Fingerprint == nil {
			return st, remote.Errorf(remote.Terminal, "the worker did not report a binding fingerprint")
		}
		if r.Shared {
			return st, sharedBinding(b.Key())
		}
		key := b.Key()
		st.Bindings[key] = []string{*r.Fingerprint}
		if *r.Fingerprint == "" {
			st.EmptySelections[key] = true
		} else {
			st.Fingerprints[key] = *r.Fingerprint
		}
	}
	return st, nil
}

func (a *Adapter) Rollback(ctx context.Context, t adapters.Target, bindings []adapters.Binding, previous map[string]adapters.Change) error {
	for _, b := range bindings {
		if _, ok := previous[b.Key()]; ok && storePlace(b) {
			return storeRollbackRefused()
		}
		if c, ok := previous[b.Key()]; ok {
			if err := a.Bind(ctx, t, b, c); err != nil {
				return err
			}
		}
	}
	return nil
}
