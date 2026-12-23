package workerchan

import (
	"context"
	"database/sql"
	"slices"
	"strings"
)

const (
	// SQLServerBinding is the certificate selection of one local instance.
	SQLServerBinding = "sql_server"
	// ReportingServicesBinding is every HTTPS binding of one report server.
	ReportingServicesBinding = "reporting_services"
	// ManagementServiceBinding is the IIS Management Service (Web Deploy).
	ManagementServiceBinding = "wmsvc"
	// FederationProxyBinding is the TLS certificate of one Web Application Proxy.
	FederationProxyBinding = "wap"

	// ServiceWindowsRolesHeader carries the granted roles of the services
	// below. A server before worker 1.1.41 ignores it.
	ServiceWindowsRolesHeader = "Vernimp-Windows-Service-Roles"

	// LegacyKeyFeature asks an agent to store the key of one import with the
	// classic Windows key provider. An older agent ignores it, and also knows
	// none of the services that need it.
	LegacyKeyFeature = "legacy-key"

	serviceTargetPayload = "1.1.41"
	restartRole          = "_restart"
)

// serviceTarget is a Windows service that keeps its own certificate selection.
type serviceTarget struct {
	restarts  bool // reads a new selection only when it starts; restartRole allows that
	legacyKey bool // needs an RSA key in a classic provider, not in a newer (CNG) one
}

// The kinds are $script:WorkerServiceTargetKinds in worker/windows/State.ps1.
func serviceTargets() map[string]serviceTarget {
	return map[string]serviceTarget{
		SQLServerBinding:         {restarts: true, legacyKey: true},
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
		return serviceTargetPayload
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
	var needed bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM deployment_bindings WHERE deployment_id=? AND kind IN (`+marks+`))
		OR EXISTS(SELECT 1 FROM deployments d JOIN consumers c ON c.id=d.consumer_id
			JOIN bindings b ON b.connection_profile_id=c.connection_profile_id AND b.certificate_id=d.certificate_id
			WHERE d.id=? AND b.kind IN (`+marks+`))`, args...).Scan(&needed)
	return needed, err
}
