package hostagent

import (
	"context"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func (*Adapter) withServiceEffects(ctx context.Context, t adapters.Target, p adapters.Plan, bindings []adapters.Binding, err error) (adapters.Plan, error) {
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
	nameServiceEffects(&p, h, bindings)
	return p, nil
}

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
// the preview says it before anybody approves the delivery.
func nameServiceEffects(p *adapters.Plan, h workerchan.Host, bindings []adapters.Binding) {
	for _, b := range bindings {
		if !slices.Contains(p.Changes, b.Key()) {
			continue
		}
		switch b.Kind {
		case workerchan.ReportingServicesBinding:
			p.Changes = append(p.Changes, "Report server "+b.Params["instance"]+" is not restarted. Its bindings are removed and created again. New HTTPS connections fail for that moment.")
		case workerchan.FederationProxyBinding:
			p.Changes = append(p.Changes, "Change the sign-in certificate of this Web Application Proxy only. Published applications keep the certificates selected for them. The AD FS servers and every other proxy need the same new certificate. VERNIMP does not change AD FS: select the certificate there first.")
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
}
