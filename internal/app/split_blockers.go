package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/splitpreflight"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// conversionAdvice words one obstacle for the administrator: what is in the
// way, what clears it and where. Codes of the check that mean the same thing to
// the reader share an entry, and Detail then names the check that failed.
type conversionAdvice struct{ code, title, action, link string }

const databaseAction = "Restart the VERNIMP service and check again. If the check still fails, restore the last good backup, and report the check named here."

func conversionAdvices() map[string]conversionAdvice {
	return map[string]conversionAdvice{
		"managed_service_required":  {"managed_service_required", "This server is not a standard managed installation.", "Conversion needs the packaged Linux service with its default paths. Install that package on a server, restore a backup of this installation there and convert that one.", ""},
		"busy":                      {"busy", "The check could not finish.", "Another check or conversion is running. Wait two minutes and check again.", ""},
		"storage_unavailable":       {"storage_unavailable", "The server could not finish the check.", "Check again. If this message stays, restart the VERNIMP service. If it still stays, check that the service account can read the data directory and the key file, and restore the last good backup if they are damaged.", ""},
		"disk_space":                {"disk_space", "There is not enough free disk space.", "Conversion keeps a copy and a backup of the database beside the original, and unpacks the backup in the temporary directory to check it. Free up the space and check again.", ""},
		"update_running":            {"update_pending", "An update has not finished.", "Wait until Platform updates shows the result, then check again. An update that is ready to install can be installed or cancelled there.", "#settings/updates"},
		"updater_disabled":          {"updater_disabled", "The update service is not switched on.", "The conversion runs through it. As root on the server, run systemctl enable --now vernimp-updater.path and check again.", ""},
		"updater_waiting":           {"updater_waiting", "The update service has not picked up the last request.", "This takes a few seconds. If the message stays, run systemctl start vernimp-updater.service as root on the server and check again.", "#settings/updates"},
		"updater_silent":            {"updater_silent", "The update service did not answer.", "The conversion did not start and nothing changed. As root on the server, check systemctl status vernimp-updater.service and start it, then check again.", ""},
		"updater_status_unreadable": {"updater_status_unreadable", "The state of the update service is unreadable or out of date.", "As root on the server, run systemctl start vernimp-updater.service, which writes the state again, and check again.", ""},
		"updater_recovery":          {"updater_recovery", "The last update stopped halfway.", "It has to be completed or taken back on the server. As root, run /opt/vernimp/vernimp-updater recover status and follow “A platform update stopped” in the runbook.", "#settings/updates"},
		"recovery_required":         {"recovery_required", "An earlier conversion was not completed.", "Keep all files of that attempt. Restore a backup from before that attempt into an empty data directory, as described under “An earlier conversion is in the way” in the runbook, and convert there.", ""},
		"administrator_required":    {"administrator_required", "Your account can’t start a conversion.", "Sign in as an active local or Microsoft Entra administrator.", "#settings/users"},
		"other_sessions":            {"other_sessions", "Other sessions are signed in.", "Only your own session can stay signed in. You can sign out the others here as the last step.", ""},
		"conversion_too_slow":       {"conversion_too_slow", "The conversion would take too long on this server.", "An approval is valid for two minutes, and with this database the server would need longer. Check again when it is less busy. If this message stays, give the server more processors or faster storage for the conversion.", ""},
		"sign_in_again":             {"sign_in_again", "Your sign-in is too old.", "Sign out, sign in again and check again.", ""},

		"local_admin_missing":         {"local_admin_missing", "No local administrator can sign in.", "Create an active local administrator with a password. This account is the way in if the directory is unavailable.", "#settings/users"},
		"restore_quarantine":          {"restore_quarantine", "The server was restored and is still on hold.", "Open Backup, check the restored state and choose Review acknowledgement.", "#settings/backup"},
		"audit_hold":                  {"audit_hold", "The audit log does not match its recorded head.", "Follow “The audit chain does not match” in the runbook. Either put back the matching database and audit head file, or accept the verified log on the server while the service is stopped.", "#alerts"},
		"update_unresolved":           {"update_pending", "An update has no confirmed result.", "Open Platform updates. Check the result of the last request there and confirm it.", "#settings/updates"},
		"update_prepared":             {"update_pending", "An update is downloaded and waiting.", "Install or cancel it in Platform updates.", "#settings/updates"},
		"update_transfer_unsupported": {"update_state", "The update settings could not be verified.", "Open Platform updates, save the settings and choose Check for updates, then check again.", "#settings/updates"},
		"split_metadata_present":      {"tenants_present", "This server already holds records of tenants.", "They come from an earlier or partial conversion. Restore a backup from before it, or report this with the runbook’s inspection output.", ""},
		"work_pending":                {"work_pending", "Work is still running.", "It ends by itself, so wait and check again. For a job with a next attempt, open it and choose Try now. Jobs that failed, stopped or only wait for their turn don’t matter. They are carried over as they are.", "#jobs"},
		"external_tls_unverified":     {"console_certificate_missing", "The server has no console certificate of its own.", "It serves the files named by tls_cert and tls_key in its configuration. As the server administrator, remove both entries from /etc/vernimp/vernimpd.json and restart the service. It then issues its own certificate. To keep your own certificate, manage it in VERNIMP and select it under Console address.", "#settings/address"},
		"directory_login_ldap":        {"directory_ldap", "LDAP sign-in is configured.", "The conversion can’t carry it over yet. Note its settings, switch it off and choose Remove LDAP connection. After the conversion, set the same directory up again as the directory of the installation. Its people then get their accounts back.", "#settings/signin"},
		"directory_key_pending":       {"directory_pending", "A new sign-in certificate is not in use yet.", "Test and activate it, or choose Discard the prepared certificate.", "#settings/signin"},
		"directory_certificate":       {"directory_certificate", "The certificate for Microsoft sign-in is expired or doesn’t match.", "With OpenID Connect, prepare a new certificate, register it, test it and activate it. With SAML, save the current signing certificate from Microsoft Entra and test the sign-in.", "#settings/signin"},
		"directory_accounts":          {"directory_accounts", "Some accounts can’t be carried over.", "For a listed local account, choose Reset password. If it stays on the list, choose Retire and then Delete permanently. For a listed directory account, choose Disable and then Delete permanently.", "#settings/users"},
		"keys_unreadable":             {"keys_unreadable", "Some stored keys can’t be opened or don’t match their certificate.", "Open each entry and replace what it names. Then check again.", ""},
		"key_missing":                 {"key_missing", "Some certificates in use have no stored key and no record says why.", "Restore a backup that still has the keys, or replace each listed version. If one then stays listed as a rollback copy, the next renewal and delivery replaces it too.", ""},
		"record_missing":              {"record_missing", "Some certificates are gone and no record says that they were deleted.", "Restore a backup that still has them, then convert the restored installation. The list names their IDs from the audit log.", "#settings/backup"},
		"erasure_unverified":          {"erasure_unverified", "The record of erased certificate keys could not be verified.", "Restart the VERNIMP service, which finishes interrupted deletions, and check again. If the message stays, follow “Certificate key erasure” in the runbook to put back an intact copy.", "#alerts"},

		"table_unknown":      {"table_unknown", "The database holds tables this version doesn’t know.", "Conversion can’t decide who owns them. Install the current version and check again. If they remain, report the names listed here.", "#settings/updates"},
		"credential_unknown": {"credential_unknown", "The database holds credentials this version doesn’t know.", "Conversion can’t decide who owns them. Install the current version and check again. If they remain, report the names listed here.", "#settings/updates"},

		"instance_missing":               {"database_check", "The database did not pass its check.", databaseAction, ""},
		"db_evidence_unavailable":        {"database_check", "The database did not pass its check.", databaseAction, ""},
		"schema_not_current":             {"database_check", "The database did not pass its check.", databaseAction, ""},
		"not_combined":                   {"database_check", "The database did not pass its check.", databaseAction, ""},
		"split_inventory_unverified":     {"database_check", "The database did not pass its check.", databaseAction, ""},
		"platform_authority_unverified":  {"database_check", "The database did not pass its check.", databaseAction, ""},
		"console_address_unverified":     {"database_check", "The database did not pass its check.", databaseAction, ""},
		"directory_inventory_unverified": {"database_check", "The database did not pass its check.", databaseAction, ""},
		"secret_ownership_unverified":    {"database_check", "The database did not pass its check.", databaseAction, ""},
		"source_profile_unverified":      {"database_check", "The database did not pass its check.", databaseAction, ""},
	}
}

// Objects beyond this number are counted, not listed.
const conversionObjects = 20

// conversionBlocker builds the entry for one code of the check. A code without
// advice would be a defect here; it stays visible instead of being dropped.
func conversionBlocker(code string) httpapi.ConversionBlocker {
	advice := conversionAdvices()
	a, ok := advice[code]
	if !ok {
		a = advice["db_evidence_unavailable"]
	}
	b := httpapi.ConversionBlocker{Code: a.code, Title: a.title, Action: a.action, Link: a.link}
	if b.Code == "database_check" {
		b.Objects = []httpapi.ConversionObject{{Label: code}}
	}
	return b
}

// describeConversion turns the codes of one snapshot into the list for the
// administrator, naming the records to act on. It is advice, not evidence.
func describeConversion(ctx context.Context, tx *sql.Tx, codes []string, objects map[string][]httpapi.ConversionObject) ([]httpapi.ConversionBlocker, error) {
	var out []httpapi.ConversionBlocker
	for _, code := range codes {
		b := conversionBlocker(code)
		b.Objects = append(b.Objects, objects[code]...)
		if code == "work_pending" {
			work, err := splitpreflight.ListUnfinished(ctx, tx, conversionObjects+1)
			if err != nil {
				return nil, err
			}
			for _, w := range work {
				b.Objects = append(b.Objects, unfinishedObject(w))
			}
		}
		if i := slices.IndexFunc(out, func(o httpapi.ConversionBlocker) bool { return o.Code == b.Code }); i >= 0 {
			out[i].Objects = append(out[i].Objects, b.Objects...)
			continue
		}
		out = append(out, b)
	}
	for i := range out {
		if len(out[i].Objects) > conversionObjects {
			out[i].Objects, out[i].More = out[i].Objects[:conversionObjects], true
		}
	}
	return out, nil
}

func unfinishedObject(w splitpreflight.Unfinished) httpapi.ConversionObject {
	switch w.Kind {
	case splitpreflight.WorkRunning:
		return httpapi.ConversionObject{Label: "Running job: " + w.Name, Link: "#jobs/" + w.Job, JobKind: w.Name}
	case splitpreflight.WorkUnconfirmed:
		o := httpapi.ConversionObject{Label: "Job still checking an earlier result: " + w.Name, Link: "#jobs/" + w.Job, JobKind: w.Name}
		if !w.Next.IsZero() {
			next := w.Next.UTC()
			o.NextAttempt = &next
		}
		return o
	case splitpreflight.WorkAgentUpdate:
		return httpapi.ConversionObject{Label: "Agent updating itself: " + w.Name, Link: "#hosts"}
	default:
		return httpapi.ConversionObject{Label: "Notification being sent: " + w.Name, Link: "#settings/notifications"}
	}
}

// conversionSpace reports missing space in the units an administrator reads.
func conversionSpace(database string) (httpapi.ConversionBlocker, bool) {
	short, err := splitSpaceShort(database, freeBytes)
	if err != nil {
		return conversionBlocker("storage_unavailable"), true
	}
	b := conversionBlocker("disk_space")
	for _, dir := range slices.Sorted(maps.Keys(short)) {
		b.Objects = append(b.Objects, httpapi.ConversionObject{Label: fmt.Sprintf("Needed in %s: %d MB", dir, short[dir]>>20)})
	}
	return b, len(short) != 0
}

// splitRemnants names what an earlier conversion left beside the database, for
// the person who looks at it on the server.
func splitRemnants(dir string) []string {
	var out []string
	names := []string{splitStageDir}
	for _, suffix := range []string{"", ".audit-anchor", ".lock", "-wal", "-shm", "-journal", erasure.Suffix} {
		names = append(names, "platform.db"+suffix)
	}
	for _, name := range names {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			out = append(out, filepath.Join(dir, name))
		}
	}
	return out
}

// otherSessions counts the unexpired sessions beside the caller's own.
func otherSessions(ctx context.Context, tx *sql.Tx, clk clock.Clock) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, "SELECT count(*) FROM main.sessions WHERE expires_ms>?", store.Ms(clk.Now())).Scan(&n)
	return max(n-1, 0), err
}
