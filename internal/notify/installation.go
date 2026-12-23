package notify

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// InstallationAlert explains an alert of the platform database. The console and
// the messages use the same words. In tenant mode the settings that the general
// texts point to do not exist, so these name what this installation offers.
type InstallationAlert struct {
	Title, Severity string
	// Object names what the alert is about. Empty: the object's own name.
	Object string
	// Summary never contains the alert's message, which can name directories.
	Summary, Next string
	// Page is the console page that helps. Every platform administrator can
	// open it.
	Page string
}

const (
	pageAlerts       = "alerts"
	pageTenants      = "settings/tenants"
	pageInstallation = "settings/installation"
	installationRule = "Installation alerts"
)

// Conditions that only the platform of a tenant installation raises.
const (
	conditionTenantAudit = "tenant_audit_chain"
	conditionSignInCert  = "sign_in_certificate_expiry"
	conditionBackupStale = "backup_stale"
)

var installationAlerts = map[string]InstallationAlert{
	cause.TenantUnavailable: {Title: "Tenant is closed", Severity: "error",
		Summary: "The tenant is closed because its data could not be verified, opened or changed. The other tenants keep working.",
		Next:    "Open Settings > Tenants for the reason. Correct it on the server as the runbook describes. Then restart the service, unless the reason says that the tenant opens by itself.", Page: pageTenants},
	conditionTenantAudit: {Title: "Tenant audit log does not verify", Severity: "error",
		Summary: "The stored audit history of the tenant does not match its recorded head. The tenant is closed.",
		Next:    "Keep all files of this tenant unchanged. Follow the tenant recovery steps in the runbook.", Page: pageTenants},
	store.ConditionDeviceClaimed: {Title: "Device belongs to another tenant", Severity: "warning",
		Summary: "The tenant tried to use a device that another tenant already uses. The attempt was refused.",
		Next:    "The device stays with the tenant that used it first. This cannot be changed yet. Remove the target connection from the tenant that was refused. The alert closes when no attempt was refused for seven days.", Page: pageTenants},
	cause.DiskSpace: {Title: "Server disk space is low", Severity: "error", Object: "Server storage",
		Summary: "The server is running out of disk space. When the disk is full, no tenant can save changes or renew certificates.",
		Next:    "Free space on the server or enlarge the volume. The alert closes by itself within a minute.", Page: pageAlerts},
	conditionSignInCert: {Title: "Sign-in certificate needs renewal", Severity: "warning", Object: "Microsoft sign-in",
		Summary: "The certificate for the sign-in with Microsoft is about to expire or cannot be read. After that, directory accounts cannot sign in to any tenant.",
		Next:    "This certificate cannot be replaced in tenant mode yet. Check now that a local platform administrator can sign in with a password.", Page: pageAlerts},
	cause.ConsoleCertificate: {Title: "Console certificate needs attention", Severity: "error", Object: "Console",
		Summary: "The server could not renew the certificate of the console.",
		Next:    "The server tries again every hour. If the alert stays open, ask the server administrator to check the service log.", Page: pageAlerts},
	cause.ConsoleNames: {Title: "Console names without a certificate", Severity: "error", Object: "Console",
		Summary: "The console has no certificate for some of its names. Browsers warn when it is opened under them.",
		Next:    "Ask the server administrator to set a certificate that covers the names (tls_cert and tls_key), or to remove unused names from allowed_hosts. Restart the service afterwards.", Page: pageAlerts},
	"validation_listener_closed": {Title: "Validation listener is closed", Severity: "error", Object: "Validation listener",
		Summary: "The server could not open its listener for HTTP-01 or TLS-ALPN-01. Certificates that a CA validates through it are not renewed.",
		Next:    "Check that no other service uses the port and that VERNIMP may open it. VERNIMP tries again every 30 seconds.", Page: pageAlerts},
	"est_listener_closed": {Title: "EST listener is closed", Severity: "error", Object: "EST listener",
		Summary: "The server could not open its listener for EST. Devices of all tenants cannot enroll or renew through EST.",
		Next:    "Check that no other service uses the port and that VERNIMP may open it. VERNIMP tries again every 30 seconds.", Page: pageAlerts},
	"listener_full": {Title: "Listener is full", Severity: "warning", Object: "Listener",
		Summary: "A listener for EST, HTTP-01 or TLS-ALPN-01 closed new connections, because too many were open in total or from one private address.",
		Next:    "Look in the firewall log for a client that opens many connections to this port, and block it. The alert closes after 10 minutes without a closed connection.", Page: pageAlerts},
	conditionBackupStale: {Title: "Backup needed", Severity: "warning", Object: "Installation backup",
		Summary: "The last backup copy of the whole installation is older than the limit.",
		Next:    "Stop the service, export a copy with vernimpd tenant-export-stop and start the service again. The runbook has the steps.", Page: pageInstallation},
	"audit_chain": {Title: "Audit log does not verify", Severity: "error", Object: "Installation audit log",
		Summary: "The audit history of the installation could not be verified. All tenants are blocked, and the service will not start again in this state.",
		Next:    "Keep all files unchanged. Ask the server administrator to follow the recovery steps in the runbook.", Page: pageAlerts},
	ConditionFailed: {Title: "Notification delivery failed", Severity: "error",
		Summary: "The notification channel could not confirm delivery.",
		Next:    "Check the channel in Settings > Installation alerts and send a test message.", Page: pageInstallation},
}

// DescribeInstallation returns the texts for a condition of the platform
// database. A condition without its own entry still leads to the alert list.
func DescribeInstallation(condition string) InstallationAlert {
	if a, ok := installationAlerts[condition]; ok {
		return a
	}
	return InstallationAlert{Severity: "error", Summary: cause.Sentence(cause.Cause{Code: condition}, false),
		Next: "Open the alert in the console and follow its details.", Page: pageAlerts}
}

// ForInstallation makes this the service of the platform database in tenant
// mode. It reports alerts about the installation, never anything of a tenant.
// Each channel receives every installation alert at once: failures, warnings
// and their end. Call it during construction.
func (s *Service) ForInstallation() { s.installation = true }

// HasChannels says whether there is anything to send to.
func (s *Service) HasChannels(ctx context.Context) (exists bool, err error) {
	err = s.db.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM notification_channels WHERE deleted=0)`).Scan(&exists)
	return exists, err
}

// describe replaces the general texts of m by those for tenant mode.
func (s *Service) describe(ctx context.Context, q store.Querier, m *Message, condition string) error {
	a := DescribeInstallation(condition)
	switch {
	case a.Object != "":
		m.Object.Name = a.Object
	case m.Object.Type == "tenant":
		var name string
		if err := q.QueryRowContext(ctx, `SELECT name FROM tenants WHERE id=?`, m.Object.ID).Scan(&name); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if name != "" {
			m.Object.Name = display(name, 128)
		}
	}
	m.CertificateIDs = nil
	m.Cause = &MessageCause{Code: condition, Severity: a.Severity, Summary: a.Summary}
	m.NextAction, m.URL = a.Next, s.consoleLink(a.Page)
	m.Event, m.Subject = Failure, "Installation failure: "+m.Object.Name
	if a.Severity == "warning" {
		m.Event, m.Subject = Warning, "Installation warning: "+m.Object.Name
	}
	return nil
}

// addToInstallation subscribes a new channel to the installation alerts.
func (s *Service) addToInstallation(ctx context.Context, tx *sql.Tx, actor, channel string) error {
	existing, err := rules(ctx, tx, ` WHERE r.name=?`, installationRule)
	if err != nil {
		return err
	}
	in, id := RuleInput{Name: installationRule, Events: []string{Failure, Warning, Resolved}, Delivery: Immediately}, ""
	if len(existing) != 0 {
		in, id = existing[0].RuleInput, existing[0].ID
	}
	in.ChannelIDs = append(slices.Clone(in.ChannelIDs), channel)
	_, err = s.saveRuleTx(ctx, tx, actor, id, in)
	return err
}
