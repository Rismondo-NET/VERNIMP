package store

import (
	"context"
	"database/sql"
	"strings"
)

// SplitDirectoryMode describes only the selected protocol and stored switch.
// No row is different from an inactive row, including one with saved mappings.
type SplitDirectoryMode uint8

const (
	SplitDirectoryUnknown SplitDirectoryMode = iota
	SplitDirectoryAbsent
	SplitDirectorySAMLInactive
	SplitDirectorySAMLActive
	SplitDirectoryOIDCInactive
	SplitDirectoryOIDCActive
)

// SplitDirectoryInventory contains no identifiers, labels, credential material
// or permission decision. Counts describe stored rows, never effective grants.
type SplitDirectoryInventory struct {
	Mode SplitDirectoryMode
	// Stored policy, even when inactive; metadata presence is not validation.
	TenantConfigured, BreakGlassOnly, SAMLEntityPresent, SAMLSigningCertPresent bool
	LegacyAppRoles, AppRoles, GroupMapping                                      bool
	// Includes saved mappings even if GroupMapping is off.
	GroupRoles SplitDirectoryRoleCounts
	// Retired users are a subset of local users.
	LocalUsers, EnabledLocalAdmins, RetiredUsers int64
	// SAML and OIDC share Entra identities. Matching means the configured
	// tenant, not proof of the protocol used at the last sign-in.
	MatchingEntraUsers, OtherEntraUsers, LDAPUsers      int64
	EntraRoles                                          SplitDirectoryRoleCounts
	DisabledExternalUsers, DirectoryVerifications       int64
	LocalTeamSources, EntraTeamSources, LDAPTeamSources int64
	VerifiedEntraGroups, VerifiedLDAPGroups             int64
	Unresolved                                          SplitDirectoryUnresolved
}

// SplitDirectoryRoleCounts counts assignments, not distinct people or groups.
type SplitDirectoryRoleCounts struct {
	Admin, Operator, Viewer, Scoped, Requester int64
}

// SplitDirectoryUnresolved flags facts requiring a separate decision. Fields
// can overlap; zero does not imply a supported migration or working sign-in.
type SplitDirectoryUnresolved struct {
	IncompleteSAML, OIDCSettings, LDAPSettings, LDAPActive bool
	OIDCClient, OIDCCertificate, PendingOIDCCertificate    bool
	CurrentKeyRefs, PendingKeyRefs, LDAPBindRefs           int64
	SAMLTestMarkers, OtherTestRefs, TestRecords            int64
	Flows, SAMLFlowMarkers, OtherFlowRefs                  int64
	UnboundEntraTeamSources, UnmappedVerifiedGroups        int64
}

// ReadSplitDirectory inventories one caller-verified, query-only Combined
// snapshot. It neither tests an issuer nor establishes migration eligibility.
// Pass authn.SourceDirectory as directorySource, never a value from the file.
// A conflict invalidates the entire result, not just the affected category.
func ReadSplitDirectory(ctx context.Context, source *sql.Tx, installationID, directorySource string) (SplitDirectoryInventory, error) {
	var out SplitDirectoryInventory
	if ctx == nil || !splitAdminID(installationID, "inst_") || directorySource == "" || directorySource == "local" ||
		directorySource == LDAPIdentityTenant || strings.TrimSpace(directorySource) != directorySource || strings.ContainsRune(directorySource, 0) ||
		!splitSourceReady(ctx, source, "sign_in_settings", SplitMovePlatform) || !splitDirectorySource(ctx, source, installationID) ||
		!out.readDirectorySettings(ctx, source) || !out.readDirectoryAccounts(ctx, source, directorySource) || ctx.Err() != nil {
		return SplitDirectoryInventory{}, ErrConflict
	}
	return out, nil
}

func splitDirectorySource(ctx context.Context, tx *sql.Tx, installationID string) bool {
	var ignored bool
	if tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignored) != nil || ignored ||
		!inactiveCheck(ctx, tx, splitDirectoryIdentity, installationID) || CheckSplitInventory(ctx, tx) != nil {
		return false
	}
	return splitDirectoryLayout(ctx, tx)
}

func splitDirectoryLayout(ctx context.Context, tx *sql.Tx) bool {
	// These are the input layouts, not SELECT * lists. No row values are
	// needed to detect a new mapping column, even on an empty installation.
	for _, table := range []struct {
		name    string
		plan    SplitDisposition
		columns string
	}{
		{"sign_in_settings", SplitMovePlatform, "id,version,tenant_id,client_id,local_sign_in,active,secret_id,certificate_pem,pending_secret_id,pending_certificate_pem,tested_secret_id,tested_ms,updated_ms,session_minutes,role_sources,tested_redirect_uri,tested_subject,protocol,login_label,saml_entity_id,saml_signing_certificate"},
		{"ldap_sign_in", SplitMovePlatform, "id,version,config,bind_secret_id,active,session_minutes,tested_ms"},
		{"users", SplitUsers, "id,username,password_hash,role,disabled,created_ms,idp_tenant,idp_subject,display_name,directory_verified_ms,idp_login,team_only,request_only,retired"},
		{"team_member_sources", SplitKeepTenant, "team_id,source,principal,access"},
		{"verified_team_groups", SplitKeepTenant, "user_id,source,principal"},
		{"sign_in_flows", SplitDiscard, "id,state_hash,binding_hash,purpose,user_id,session_hash,request,request_hash,credential_id,config_version,state,problem,created_ms,expires_ms,auth_time_ms,result"},
	} {
		if plan, ok := SplitTablePlan(table.name); !ok || plan != table.plan || !inactiveCheck(ctx, tx, `SELECT
			count(*)=? AND max(hidden)=0 AND group_concat(name,',' ORDER BY cid)=?
			FROM main.pragma_table_xinfo(?,'main')`, strings.Count(table.columns, ",")+1, table.columns, table.name) {
			return false
		}
	}
	return true
}

const splitDirectoryIdentity = `SELECT NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
	AND (SELECT count(*) FROM main.database_role)=1 AND EXISTS(SELECT 1 FROM main.database_role
		WHERE typeof(singleton)='integer' AND singleton=1 AND role='combined' COLLATE BINARY
		AND typeof(preparing)='integer' AND preparing=0 AND tenant_id IS NULL AND platform_instance_id IS NULL)
	AND (SELECT count(*) FROM main.instance)=1 AND EXISTS(SELECT 1 FROM main.instance
		WHERE typeof(id)='integer' AND id=1 AND typeof(instance_id)='text' AND instance_id=? COLLATE BINARY)
	AND (SELECT count(*) FROM main.sign_in_settings)<=1 AND (SELECT count(*) FROM main.ldap_sign_in)<=1`
