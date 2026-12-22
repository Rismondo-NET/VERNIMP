package app

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/splitpreflight"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// conversionAdvice words one obstacle for the administrator: what is in the
// way, what clears it and where. Codes of the check that mean the same thing to
// the reader share an entry, and Detail then names the check that failed.
type conversionAdvice struct{ code, title, action, link string }

const databaseAction = "Restart the VERNIMP service and check again. If the check still fails, restore the last good backup or report the check named here."

func conversionAdvices() map[string]conversionAdvice {
	return map[string]conversionAdvice{
		"managed_service_required": {"managed_service_required", "This server is not a standard managed installation.", "Conversion needs the packaged Linux service with its default paths and the update service enabled. Install that package, restore a backup of this server there and convert that installation.", ""},
		"busy":                     {"busy", "The check could not finish.", "Another check or conversion is running. Wait two minutes and check again.", ""},
		"storage_unavailable":      {"storage_unavailable", "The server could not read its storage.", "Check that the data directory and the key file are readable, then check again.", ""},
		"disk_space":               {"disk_space", "There is not enough free disk space.", "Conversion keeps a copy and a backup of the database beside the original, and unpacks the backup in the temporary directory to check it. Free up the space and check again.", ""},
		"update_running":           {"update_pending", "An update has not finished.", "Wait for the update to finish, or cancel it in Platform updates.", "#settings/updates"},
		"recovery_required":        {"recovery_required", "An earlier update or conversion did not finish.", "Follow the runbook section on interrupted conversions before starting another one.", ""},
		"administrator_required":   {"administrator_required", "Your account can’t start a conversion.", "Sign in as an active local or Microsoft Entra administrator.", "#settings/users"},
		"other_sessions":           {"other_sessions", "Other sessions are signed in.", "Only your own session can stay signed in. You can sign out the others here as the last step.", ""},
		"conversion_too_slow":      {"conversion_too_slow", "The conversion would take too long on this server.", "An approval is valid for two minutes, and with this database the server would need longer. Check again when it is less busy. If this message stays, give the server more processors or faster storage for the conversion.", ""},
		"sign_in_again":            {"sign_in_again", "Your sign-in is too old.", "Sign out, sign in again and check again.", ""},

		"local_admin_missing":         {"local_admin_missing", "No local administrator can sign in.", "Create an active local administrator with a password. This account is the way in if the directory is unavailable.", "#settings/users"},
		"restore_quarantine":          {"restore_quarantine", "The server was restored and is still on hold.", "Review the restored state and release it.", "#alerts"},
		"audit_hold":                  {"audit_hold", "The audit chain is on hold.", "Review the audit chain alert and resolve it first.", "#alerts"},
		"update_unresolved":           {"update_pending", "An update has no confirmed result.", "Open Platform updates and finish, cancel or confirm the last update.", "#settings/updates"},
		"update_prepared":             {"update_pending", "An update is downloaded and waiting.", "Install or cancel it in Platform updates.", "#settings/updates"},
		"update_transfer_unsupported": {"update_state", "The update settings could not be verified.", "Open Platform updates, save the settings and choose Check for updates, then check again.", "#settings/updates"},
		"split_metadata_present":      {"tenants_present", "This server already holds records of tenants.", "They come from an earlier or partial conversion. Restore a backup from before it, or report this with the runbook’s inspection output.", ""},
		"work_pending":                {"work_pending", "Work is still running.", "Wait for it to finish, or cancel the listed jobs. Jobs that failed or need attention don’t matter here: they are carried over as they are.", "#jobs"},
		"external_tls_unverified":     {"console_certificate_missing", "The server has no console certificate of its own.", "It uses certificate files from its configuration. Remove tls_cert and tls_key from the configuration and restart the service, so that it issues its own certificate.", "#settings/address"},
		"directory_login_ldap":        {"directory_ldap", "LDAP sign-in is configured.", "The conversion can’t carry it over yet. Note its settings, switch it off and remove the LDAP connection. After the conversion, set the same directory up again as the directory of the installation. Its people then get their accounts back.", "#settings/signin"},
		"directory_key_pending":       {"directory_pending", "A new sign-in certificate is not in use yet.", "Test and activate it, or discard it.", "#settings/signin"},
		"directory_certificate":       {"directory_certificate", "The Microsoft Entra sign-in certificate is expired or doesn’t match.", "Renew the certificate in the sign-in settings and test the sign-in.", "#settings/signin"},
		"directory_accounts":          {"directory_accounts", "Some accounts can’t be assigned.", "Check that every account from a directory belongs to the active sign-in method, and retire the ones that don’t.", "#settings/users"},
		"keys_unreadable":             {"keys_unreadable", "Some stored keys can’t be opened or don’t match their certificate.", "Renew or remove the listed certificates and re-enter the listed credentials.", ""},
		"key_missing":                 {"key_missing", "Some certificates have no stored key and no record says why.", "Restore a backup that still has the keys, or create a replacement for each listed certificate, deliver it, then archive and delete the listed one.", ""},
		"record_missing":              {"record_missing", "Some certificates are gone and no record says that they were deleted.", "Restore a backup that still has them. The list names their IDs from the audit log.", ""},
		"erasure_unverified":          {"erasure_unverified", "The record of erased certificate keys could not be verified.", "Restart the VERNIMP service, which finishes interrupted deletions, and check again. If an alert reports the record as damaged, restore an intact copy as described in the runbook.", "#alerts"},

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
		return httpapi.ConversionObject{Label: "Running job: " + w.Name, Link: "#jobs/" + w.Job}
	case splitpreflight.WorkUnconfirmed:
		return httpapi.ConversionObject{Label: "Job still checking an earlier result: " + w.Name, Link: "#jobs/" + w.Job}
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

// otherSessions counts the unexpired sessions beside the caller's own.
func otherSessions(ctx context.Context, tx *sql.Tx, clk clock.Clock) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, "SELECT count(*) FROM main.sessions WHERE expires_ms>?", store.Ms(clk.Now())).Scan(&n)
	return max(n-1, 0), err
}
