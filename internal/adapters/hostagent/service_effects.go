package hostagent

import (
	"context"
	"crypto/x509"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func (*Adapter) withServiceEffects(ctx context.Context, t adapters.Target, r adapters.Request, p adapters.Plan, bindings []adapters.Binding, err error) (adapters.Plan, error) {
	if err != nil || !slices.ContainsFunc(bindings, func(b adapters.Binding) bool { return workerchan.ServiceTarget(b.Kind) }) {
		return p, err
	}
	c, err := channel(t)
	if err != nil {
		return p, err
	}
	h, err := c.OutboundHost(ctx, t.ConnectionID)
	if err != nil {
		return p, err
	}
	return p, nameServiceEffects(ctx, c, &p, h, r.Bundle.Leaf, bindings)
}

// issuerTransport says who issued a certificate that a host uses now.
type issuerTransport interface {
	IssuerInUse(context.Context, workerchan.Host, string) (string, error)
}

// nameNewIssuer warns before a network policy gets a certificate of another
// issuer: the devices that sign in decide whether they trust it. It says nothing
// if no inspection named the present one.
func nameNewIssuer(ctx context.Context, c any, p *adapters.Plan, h workerchan.Host, leaf *x509.Certificate, bindings []adapters.Binding) error {
	issuers, ok := c.(issuerTransport)
	if !ok || leaf == nil {
		return nil
	}
	after := adapters.IssuerName(leaf)
	for _, b := range bindings {
		i := slices.IndexFunc(p.Places, func(place adapters.Place) bool { return place.Key == b.Key() })
		if b.Kind != workerchan.NPSBinding || i < 0 || !slices.Contains(p.Changes, b.Key()) {
			continue
		}
		before, err := issuers.IssuerInUse(ctx, h, p.Places[i].ReplacesFingerprint)
		if err != nil {
			return err
		}
		if before != "" && after != "" && before != after {
			p.Changes = append(p.Changes, "The issuer changes from "+before+" to "+after+". Devices that do not trust the new issuer can no longer sign in. Give them its root certificate first.")
		}
	}
	return nil
}

// serviceName is how a sentence names the service behind a binding.
func serviceName(b adapters.Binding) string {
	if workerchan.ServiceTarget(b.Kind) {
		return workerchan.ServiceName(b.Kind, b.Params)
	}
	name := adapters.KindName((&Adapter{}).Manifest(), b.Kind)
	if site := b.Params["site"]; site != "" {
		return "IIS site " + site
	}
	return name
}

// PlaceName implements adapters.PlaceNamer.
func (*Adapter) PlaceName(b adapters.Binding) string { return serviceName(b) }

// CheckPlaceKey refuses a certificate whose key the service cannot use, before
// it shares the certificate with a service that can.
func (*Adapter) CheckPlaceKey(b adapters.Binding, key pki.KeyPolicy) error {
	if key == "" || strings.HasPrefix(string(key), "rsa-") || !workerchan.NeedsClassicRSAKey(b.Kind) {
		return nil
	}
	return refused(cause.ServiceKeyType, nil)
}

// sqlServiceIdentity is the Windows identity that only the service of this instance has.
func sqlServiceIdentity(instance string) string {
	if instance == "MSSQLSERVER" {
		return `NT SERVICE\MSSQLSERVER`
	}
	return `NT SERVICE\MSSQL$` + instance
}

// nameServiceEffects adds what a change does to the users of a service, so that
// the preview says it before anybody approves the delivery. The preview from an
// inspection and the plan of the delivery both take their words from here.
func nameServiceEffects(ctx context.Context, c any, p *adapters.Plan, h workerchan.Host, leaf *x509.Certificate, bindings []adapters.Binding) error {
	for _, b := range bindings {
		if err := p.Held[b.Key()]; err != nil {
			p.Changes = append(p.Changes, serviceName(b)+" is not changed now. "+cause.Sentence(cause.Of(err), false)+
				" It gets a delivery of its own, which goes on when this is settled. The other services do not wait for it.")
			continue
		}
		if !slices.Contains(p.Changes, b.Key()) {
			continue
		}
		switch b.Kind {
		case workerchan.ReportingServicesBinding:
			p.Changes = append(p.Changes, "Report server "+b.Params["instance"]+" is not restarted. Its bindings are removed and created again. New HTTPS connections fail for that moment.")
		case workerchan.FederationBinding:
			p.Changes = append(p.Changes, "Change the TLS certificate of the whole AD FS farm: "+strings.Join(workerchan.FederationNodes(b.Params), ", ")+". The service communications certificate changes too if it is the same one today. Token signing and token decryption certificates stay. New sign-ins can fail while the servers change one after the other.",
				"The agent does not restart AD FS. If the service communications certificate changes, Windows asks for a restart of AD FS on every server. In a test the running server took the certificate over by itself (event 358 in the AD FS log); for the other servers that is not confirmed. Look for that event on each server. A restart of AD FS on a server settles it.",
				"Windows gives the AD FS service of every server read access to the private key. Every Web Application Proxy needs the same new certificate: give each one a binding of its own.")
			if farm, ok := c.(farmTransport); ok {
				servers, err := farm.FarmServers(ctx, h, workerchan.FederationNodes(b.Params))
				if err != nil {
					return err
				}
				if len(servers.Unenrolled) != 0 {
					p.Changes = append(p.Changes, "The change also reaches "+strings.Join(servers.Unenrolled, ", ")+". No agent is enrolled there under that name, so VERNIMP does not know its environment or whether it may be changed.")
				}
			}
		case workerchan.FederationProxyBinding:
			p.Changes = append(p.Changes, "Change the sign-in certificate of this Web Application Proxy only. Published applications keep the certificates selected for them. The AD FS servers and every other proxy need the same new certificate. Deliver to AD FS first: a proxy with another certificate than AD FS loses its trust.")
		case workerchan.NPSBinding:
			p.Changes = append(p.Changes, "Change the certificate of the network policy "+b.Params[workerchan.NPSPolicyParam]+" on this Network Policy Server. Every other setting stays. The service is not restarted and uses the new certificate for new sign-ins within about 15 seconds. Another Network Policy Server needs a delivery of its own.",
				"Devices that expect a certain server name or root certificate must accept the new certificate. Otherwise they cannot connect to Wi-Fi, VPN or the wired network. VERNIMP cannot check a sign-in: the agent reads the setting back after 20 seconds and looks whether the service still runs.",
				"If this server logs to SQL Server, check that setting after the first delivery. Windows does not include it in the configuration that the agent exports and imports.")
		case workerchan.ExchangeBinding:
			p.Changes = append(p.Changes, "Give the new certificate to every connector, IMAP and POP of this Exchange server that uses the old one. Before the first change the agent works out for each service which certificate it would take. If one would lose the old certificate without getting the new one, or change from another certificate, the agent refuses and names it. Services without a certificate and connectors between servers can take the new one as well, because Exchange moves them itself.",
				"The agent makes three changes: the new certificate becomes visible to Exchange, the Windows account NETWORK SERVICE may read its private key, and the old certificate is hidden. It changes no connector and no other setting of Exchange, and no service restarts.",
				"If a connector names its certificate and the new one has another issuer or subject, the agent refuses the delivery and names the connector. Nothing is installed then.",
				"The old certificate stays on the computer with its key. Programs that search the certificate store no longer find it. The website of Exchange and Remote Desktop go on with it. If Exchange servers use it between each other, it stays visible.",
				"At the end the agent asks every port for its certificate. If one shows another or does not answer, the agent goes back to the old certificate. The new one is then hidden again, unless IIS or the connection between Exchange servers uses it. If it stays visible, check the connectors between servers. The access to its key that the agent gave stays.")
		case workerchan.SQLServerBinding:
			name := "SQL Server instance " + b.Params["instance"]
			p.Changes = append(p.Changes, "Give "+sqlServiceIdentity(b.Params["instance"])+" read access to the private key of the new certificate. Only this instance has that identity. The agent takes the access back when the instance no longer uses the certificate.")
			if h.RestartsService(b.Kind) {
				p.Changes = append(p.Changes, "Restart "+name+" and the running services that depend on it, such as SQL Server Agent. This ends every connection to its databases. An instance with availability groups is not restarted: it keeps serving the previous certificate until somebody restarts it. If the agent cannot tell whether the instance belongs to a failover cluster or an availability group, it refuses the delivery and changes nothing.")
			} else {
				p.Changes = append(p.Changes, name+" is not restarted. It keeps serving the previous certificate until somebody restarts it. The agent restarts it only if the host allows Restart SQL Server under Windows service roles.")
			}
		}
	}
	return nameNewIssuer(ctx, c, p, h, leaf, bindings)
}
