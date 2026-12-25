package workerchan

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	// SQLServerBinding is the certificate selection of one local instance.
	SQLServerBinding = "sql_server"
	// ReportingServicesBinding is every HTTPS binding of one report server.
	ReportingServicesBinding = "reporting_services"
	// ManagementServiceBinding is the IIS Management Service (Web Deploy).
	ManagementServiceBinding = "wmsvc"
	// FederationBinding is the TLS certificate of a whole AD FS farm, and the
	// service communications certificate where it is the same one. The agent on
	// the primary server changes every server that the binding names.
	FederationBinding = "adfs"
	// FederationNodesParam lists every server of the farm.
	FederationNodesParam = "nodes"
	// FederationProxyBinding is the TLS certificate of one Web Application Proxy.
	FederationProxyBinding = "wap"
	// NPSBinding is the certificate for Protected EAP in one network policy of
	// this Network Policy Server.
	NPSBinding = "nps"
	// NPSPolicyParam is the exact name of the policy.
	NPSPolicyParam = "policy"
	// npsPolicyPlace begins the place of a network policy. A connection request
	// policy with EAP is reported without it.
	npsPolicyPlace = "Network policy "
	// ExchangeBinding is one certificate at the mail services of this Exchange
	// server: every connector, IMAP and POP that uses the certificate to be
	// replaced gets the new one, and every other service keeps its own. Exchange
	// chooses among all certificates of the computer, so no service can change
	// alone. The website of Exchange is an ordinary IIS place.
	ExchangeBinding = "exchange"
	// ExchangeReplacesOption is the SHA-256 fingerprint of the certificate that
	// the first delivery replaces. Later ones replace what VERNIMP delivered.
	ExchangeReplacesOption = "option.replaces"

	// ServiceWindowsRolesHeader carries the granted roles of the services
	// below. A server before worker 1.1.41 ignores it.
	ServiceWindowsRolesHeader = "Vernimp-Windows-Service-Roles"

	// LegacyKeyFeature asks an agent to store the key of one import with the
	// classic Windows key provider. An older agent ignores it, and also knows
	// none of the services that need it.
	LegacyKeyFeature = "legacy-key"

	serviceTargetPayload = "1.1.41"
	federationPayload    = "1.1.43"
	npsPayload           = "1.1.46"
	exchangePayload      = "1.1.48"
	maxFederationNodes   = 32
	maxFederationParam   = 2048
	restartRole          = "_restart"
)

// serviceTarget is a Windows service that keeps its own certificate selection.
type serviceTarget struct {
	restarts  bool   // reads a new selection only when it starts; restartRole allows that
	legacyKey bool   // needs an RSA key in a classic provider, not in a newer (CNG) one
	payload   string // the first agent that knows it, if later than serviceTargetPayload
}

func (t serviceTarget) firstPayload() string { return cmp.Or(t.payload, serviceTargetPayload) }

// The kinds are $script:WorkerServiceTargetKinds in worker/windows/Wire.ps1.
func serviceTargets() map[string]serviceTarget {
	return map[string]serviceTarget{
		FederationBinding:        {legacyKey: true, payload: federationPayload},
		SQLServerBinding:         {restarts: true, legacyKey: true},
		NPSBinding:               {payload: npsPayload},
		ExchangeBinding:          {legacyKey: true, payload: exchangePayload},
		ReportingServicesBinding: {},
		ManagementServiceBinding: {},
		FederationProxyBinding:   {},
	}
}

// serviceRoles is every role that travels in ServiceWindowsRolesHeader.
func serviceRoles() []string {
	var out []string
	for kind, target := range serviceTargets() {
		out = append(out, kind)
		if target.restarts {
			out = append(out, kind+restartRole)
		}
	}
	return out
}

// ServiceTarget reports whether the kind is a service with a selection of its own.
func ServiceTarget(kind string) bool {
	_, ok := serviceTargets()[kind]
	return ok
}

// NeedsServiceRestart reports whether the service reads a new selection only when it starts.
func NeedsServiceRestart(kind string) bool { return serviceTargets()[kind].restarts }

// NeedsClassicRSAKey reports whether the service can use only an RSA key in a classic provider.
func NeedsClassicRSAKey(kind string) bool { return serviceTargets()[kind].legacyKey }

// RestartsService reports whether the console lets this host's agent restart the service.
func (h Host) RestartsService(kind string) bool {
	return serviceTargets()[kind].restarts && h.allowsWindowsRole(kind+restartRole)
}

// consoleRole reports whether only an administrator in the console can allow the
// role. The agent refuses it from its local settings too (Test-WorkerConsoleRole).
func consoleRole(role string) bool { return slices.Contains(serviceRoles(), role) }

// rolePayload is the first agent that knows a role, empty for the oldest ones.
func rolePayload(role string) string {
	switch {
	case role == HTTPSysAppBinding:
		return httpSysAppPayload
	case consoleRole(role):
		return serviceTargets()[strings.TrimSuffix(role, restartRole)].firstPayload()
	}
	return ""
}

func (h Host) knowsRole(role string) bool {
	first := rolePayload(role)
	return first == "" || h.payloadFrom(first)
}

// AddServiceWindowsRoles returns one report from the role headers of a poll.
func AddServiceWindowsRoles(report, services string) (string, error) {
	src, roles, ok := strings.Cut(report, ":")
	if !ok || !validWindowsRoles(roles) || !validWindowsRoles(services) {
		return "", ErrInvalid
	}
	known := serviceRoles()
	all := strings.Split(services, "+")
	for _, role := range all {
		if !slices.Contains(known, role) {
			return "", ErrInvalid
		}
	}
	if roles != "-" {
		all = append(all, strings.Split(roles, "+")...)
	}
	slices.Sort(all)
	merged := strings.Join(all, "+")
	if !validWindowsRoles(merged) {
		return "", ErrInvalid
	}
	return src + ":" + merged, nil
}

// needsLegacyKey reports whether a service that this import's certificate is
// paired with on the same host cannot use a newer key. The key is stored once
// for all of them, and every other Windows service can use a classic one too.
// An AD FS farm uses the certificate on servers that have no binding for it, so
// there the certificate decides and not the host.
// It only chooses where a new key goes: an import never fails because of it.
func needsLegacyKey(ctx context.Context, tx *sql.Tx, delivery string) (bool, error) {
	var kinds []any
	for kind, target := range serviceTargets() {
		if target.legacyKey {
			kinds = append(kinds, kind)
		}
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(kinds)), ",")
	args := append([]any{delivery}, kinds...)
	args = append(args, delivery)
	args = append(args, kinds...)
	args = append(args, delivery, FederationBinding)
	var needed bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM deployment_bindings WHERE deployment_id=? AND kind IN (`+marks+`))
		OR EXISTS(SELECT 1 FROM deployments d JOIN consumers c ON c.id=d.consumer_id
			JOIN bindings b ON b.connection_profile_id=c.connection_profile_id AND b.certificate_id=d.certificate_id
			WHERE d.id=? AND b.kind IN (`+marks+`))
		OR EXISTS(SELECT 1 FROM deployments d JOIN bindings b ON b.certificate_id=d.certificate_id WHERE d.id=? AND b.kind=?)`, args...).Scan(&needed)
	return needed, err
}

// importReplaces is the certificate that the import of this job replaces at the
// mail services of Exchange, empty if there is none. It is nil for an import for
// another service, which stays as it is.
func importReplaces(ctx context.Context, tx *sql.Tx, job string) (*string, error) {
	var replaces string
	err := tx.QueryRowContext(ctx, `SELECT b.replaces_fp FROM jobs j JOIN deployment_bindings b ON b.deployment_id=j.subject_id
		WHERE j.id=? AND j.subject_type='deployment' AND b.kind=?`, job, ExchangeBinding).Scan(&replaces)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &replaces, err
}

// importWaits is the wait of an import that this agent would not hide. It would
// carry out the import all the same, and Exchange would use the certificate
// before anything was checked. So it is not even offered.
func (h Host) importWaits(ctx context.Context, tx *sql.Tx, job string, o Operation) (error, error) {
	if o.Kind != ImportPFX || h.payloadFrom(exchangePayload) {
		return nil, nil
	}
	if replaces, err := importReplaces(ctx, tx, job); err != nil || replaces == nil {
		return nil, err
	}
	return &engine.Wait{After: time.Minute, Reason: "Waiting for an update of the agent on " + h.Label() + ". The mail services of Exchange need version " + exchangePayload + " or later.", Free: true}, nil
}

// FederationNodes is the farm that an AD FS binding names: complete DNS names in
// lower case, sorted, each once. One farm has one spelling, so an approval of it
// cannot be read in two ways. Nil means the list is not valid.
func FederationNodes(params map[string]string) []string {
	list := params[FederationNodesParam]
	nodes := strings.Split(list, ",")
	if len(params) != 1 || len(list) > maxFederationParam || len(nodes) > maxFederationNodes {
		return nil
	}
	for i, node := range nodes {
		if !strings.Contains(node, ".") || !internalca.ValidDNSName(node) || node != strings.ToLower(node) || i > 0 && nodes[i-1] >= node {
			return nil
		}
	}
	return nodes
}

// FarmServers is what the records here say about the servers that an AD FS
// binding names. The agent on the primary server changes them all, whatever
// their own settings say.
type FarmServers struct {
	// Restricted may not be changed through this host: one that only inspects, is
	// suspended or blocks deliveries itself, and a production server behind a host
	// of another environment.
	Restricted []string
	// ShortNamed is enrolled under a name without its domain. It can be the server
	// or another machine, so its settings cannot be applied to the farm.
	ShortNamed []string
	// Unenrolled has no agent here, so nothing is known about its settings.
	Unenrolled []string
}

// Refuses reports whether the farm must not be changed.
func (f FarmServers) Refuses() bool { return len(f.Restricted)+len(f.ShortNamed) != 0 }

// FarmServers looks up every server of the farm behind h. A revoked host is
// passed over: its record says nothing about the server any more.
func (c *Channel) FarmServers(ctx context.Context, h Host, nodes []string) (FarmServers, error) {
	return farmServers(ctx, c.DB.SQL(), h, nodes)
}

// policyName reports whether the name of a network policy or connector can be sent, kept and
// shown exactly: 1 to 256 UTF-16 units that a person can see, with no space at
// the ends. The agent has the same rule (Test-WorkerPolicyName in Wire.ps1).
func policyName(name string) bool {
	if name == "" || !utf8.ValidString(name) || len(utf16.Encode([]rune(name))) > 256 || strings.TrimSpace(name) != name {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return r == utf8.RuneError || unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Zl, unicode.Zp)
	})
}

// IssuerInUse is the name of the issuer of a certificate that a service of the
// host uses, as its inspections said it. It is empty if none did.
func (c *Channel) IssuerInUse(ctx context.Context, h Host, fingerprint string) (string, error) {
	list, err := inUse(ctx, c.DB.SQL(), h.ID)
	for _, used := range list {
		if used.Fingerprint == fingerprint {
			return used.Issuer, nil
		}
	}
	return "", err
}

func inUse(ctx context.Context, q store.Querier, hostID string) ([]CertificateInUse, error) {
	var raw string
	if err := q.QueryRowContext(ctx, `SELECT certificates_in_use FROM worker_hosts WHERE id=?`, hostID).Scan(&raw); err != nil {
		return nil, err
	}
	return ParseCertificatesInUse(raw)
}

// ErrNoPlan: the last inspection of a host does not say everything that a
// delivery can change. ErrNotUsed: it does, and nothing uses the certificate.
var (
	ErrNoPlan  = errors.New("the last inspection does not name every service")
	ErrNotUsed = errors.New("no service uses this certificate")
)

// ReplacedInUse is what a delivery of this kind changes on a host, by the
// settings that its last inspection read: who uses the certificate that is
// replaced, and who can change to the new one without having used it.
func ReplacedInUse(ctx context.Context, q store.Querier, hostID, kind, fingerprint string) (*store.SetupBefore, error) {
	r, plan, err := lastPlan(ctx, q, hostID, kind)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(r.Certificates, func(c Installed) bool { return c.Fingerprint == fingerprint })
	if len(plan) == 0 || i < 0 {
		return nil, ErrNoPlan
	}
	u := r.Certificates[i].described()
	out := &store.SetupBefore{Name: u.Name, Issuer: u.Issuer, NotAfter: u.NotAfter, Names: append([]string{}, u.Names...), MoreNames: u.More, UsedBy: []store.SetupService{}, CanChange: []store.SetupService{}}
	for _, p := range plan {
		one := store.SetupService{ID: p.ID, Kind: p.Kind, Name: p.Name, Ports: p.Ports, Named: p.Named}
		if slices.Contains(p.Certificates, fingerprint) {
			out.UsedBy = append(out.UsedBy, one)
		} else if p.Moves {
			out.CanChange = append(out.CanChange, one)
		}
	}
	if len(out.UsedBy) == 0 {
		return nil, ErrNotUsed
	}
	return out, nil
}

// lastPlan is the last inspection that looked at this service, and its plan.
// Other inventories do not ask for services and say nothing about them.
func lastPlan(ctx context.Context, q store.Querier, hostID, kind string) (InventoryResult, []PlannedService, error) {
	rows, err := q.QueryContext(ctx, `SELECT result FROM worker_observations WHERE host_id=? AND kind=? AND binding='' ORDER BY rowid DESC`, hostID, Inventory)
	if err != nil {
		return InventoryResult{}, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return InventoryResult{}, nil, err
		}
		var r InventoryResult
		if json.Unmarshal([]byte(raw), &r) != nil || r.Discovery == nil {
			continue
		}
		for _, s := range r.Discovery.Services {
			if s.Service == kind {
				return r, s.Plan, nil
			}
		}
	}
	return InventoryResult{}, nil, rows.Err()
}

func farmServers(ctx context.Context, q store.Querier, h Host, nodes []string) (FarmServers, error) {
	hosts, err := listHosts(ctx, q)
	if err != nil {
		return FarmServers{}, err
	}
	var out FarmServers
	known := []string{strings.ToLower(strings.TrimSuffix(h.Hostname, "."))}
	for _, other := range hosts {
		if other.ID == h.ID || other.State != "active" && other.State != "suspended" {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(other.Hostname, "."))
		if !strings.Contains(name, ".") {
			for _, node := range nodes {
				if first, _, _ := strings.Cut(node, "."); first == name {
					out.ShortNamed = append(out.ShortNamed, name)
				}
			}
			continue
		}
		if !slices.Contains(nodes, name) {
			continue
		}
		known = append(known, name)
		if other.State == "suspended" || other.Mode != ModeDeliver || other.WindowsRoleReport == rolesBlocked ||
			other.Environment == "production" && h.Environment != "production" {
			out.Restricted = append(out.Restricted, name)
		}
	}
	for _, node := range nodes {
		if !slices.Contains(known, node) {
			out.Unenrolled = append(out.Unenrolled, node)
		}
	}
	slices.Sort(out.Restricted)
	slices.Sort(out.ShortNamed)
	out.Restricted, out.ShortNamed = slices.Compact(out.Restricted), slices.Compact(out.ShortNamed)
	return out, nil
}

// authorizeFarm refuses the change of a farm at the lease when one of its
// servers became protected after the delivery was planned or began to wait.
func authorizeFarm(ctx context.Context, q store.Querier, h Host, o Operation) error {
	if readOnly(o.Kind) || o.Binding == nil || o.Binding.Kind != FederationBinding {
		return nil
	}
	farm, err := farmServers(ctx, q, h, FederationNodes(o.Binding.Params))
	if err == nil && farm.Refuses() {
		return ErrConflict
	}
	return err
}

// UnenrolledFarmServers names the servers that a change of this binding reaches
// and that have no agent here. It is empty for a binding of any other kind.
func UnenrolledFarmServers(ctx context.Context, q store.Querier, connectionID, kind, params string) ([]string, error) {
	if kind != FederationBinding {
		return nil, nil
	}
	var values map[string]string
	if err := json.Unmarshal([]byte(params), &values); err != nil {
		return nil, err
	}
	id, err := store.WorkerHostIDForConnection(ctx, q, connectionID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil // the host was removed
	}
	if err != nil {
		return nil, err
	}
	h, err := GetHost(ctx, q, id)
	if err != nil {
		return nil, err
	}
	farm, err := farmServers(ctx, q, h, FederationNodes(values))
	return farm.Unenrolled, err
}
