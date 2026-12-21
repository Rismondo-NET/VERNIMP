package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

func (d *SplitDirectoryInventory) readDirectorySettings(ctx context.Context, tx *sql.Tx) bool {
	u := &d.Unresolved
	if tx.QueryRowContext(ctx, splitDirectoryOther).Scan(&u.LDAPSettings, &u.LDAPActive, &u.LDAPBindRefs,
		&u.Flows, &u.SAMLFlowMarkers, &u.OtherFlowRefs) != nil {
		return false
	}
	// GetSignInSettings would also load certificates, subject and key IDs.
	// Only bounded role_sources needs decoding; the rest are predicates.
	var saml, active, valid bool
	var raw string
	err := tx.QueryRowContext(ctx, splitDirectorySettings, SignInProtocolSAML, SignInProtocolOIDC,
		LocalSignInBreakGlass, LocalSignInAll).Scan(&valid, &saml, &active, &d.BreakGlassOnly,
		&d.TenantConfigured, &d.SAMLEntityPresent, &d.SAMLSigningCertPresent, &u.OIDCClient, &u.OIDCCertificate,
		&u.PendingOIDCCertificate, &u.CurrentKeyRefs, &u.PendingKeyRefs, &u.SAMLTestMarkers,
		&u.OtherTestRefs, &u.TestRecords, &raw)
	if err == sql.ErrNoRows {
		d.Mode = SplitDirectoryAbsent
		return true
	}
	if err != nil || !valid || !d.readDirectoryRoles(raw) {
		return false
	}
	u.OIDCSettings = !saml
	u.IncompleteSAML = (saml || d.SAMLEntityPresent || d.SAMLSigningCertPresent) && !(d.TenantConfigured && d.SAMLEntityPresent && d.SAMLSigningCertPresent)
	switch {
	case saml && active:
		d.Mode = SplitDirectorySAMLActive
	case saml:
		d.Mode = SplitDirectorySAMLInactive
	case active:
		d.Mode = SplitDirectoryOIDCActive
	default:
		d.Mode = SplitDirectoryOIDCInactive
	}
	return true
}

// Like PutSignInSettings, use the exact EntraRoles encoding. Refuse unknown,
// duplicate or missing fields rather than losing rules in a permissive decode.
func (d *SplitDirectoryInventory) readDirectoryRoles(raw string) bool {
	var policy *EntraRoles
	if json.Unmarshal([]byte(raw), &policy) != nil || JSONString(policy) != raw {
		return false
	}
	if policy == nil { // 0034: legacy configuration accepts app roles.
		d.LegacyAppRoles, d.AppRoles = true, true
		return true
	}
	if !policy.AppRoles && !policy.GroupMapping || policy.GroupMapping && len(policy.Groups) == 0 || len(policy.Groups) > 32 {
		return false
	}
	d.AppRoles, d.GroupMapping = policy.AppRoles, policy.GroupMapping
	seen := make(map[string]bool)
	for _, g := range policy.Groups {
		if !directoryGroupID(g.Group) || seen[g.Group] || g.DisplayName == "" || strings.TrimSpace(g.DisplayName) != g.DisplayName ||
			utf8.RuneCountInString(g.DisplayName) > 100 || strings.ContainsFunc(g.DisplayName, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return false
		}
		seen[g.Group] = true
		switch g.Role {
		case "admin":
			d.GroupRoles.Admin++
		case "operator":
			d.GroupRoles.Operator++
		case "viewer":
			d.GroupRoles.Viewer++
		case TeamOnlyRole:
			d.GroupRoles.Scoped++
		case RequestOnlyRole:
			d.GroupRoles.Requester++
		default:
			return false
		}
	}
	return true
}

// Same identifier shape as entraid.ValidID; authn depends on store.
func directoryGroupID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	hex := strings.ReplaceAll(s, "-", "")
	return len(hex) == 32 && strings.Trim(hex, "0123456789abcdef") == "" && strings.Trim(hex, "0") != ""
}

// A SAML test/flow marker is not an OIDC vault reference. Identify only its
// shape; never infer certificate equality, test validity or ownership from it.
const splitDirectorySettings = `WITH settings AS (SELECT *,
	tested_secret_id GLOB 'saml:*' AND length(tested_secret_id)=69
	AND substr(tested_secret_id,6) NOT GLOB '*[^0-9a-f]*' AS marker FROM main.sign_in_settings)
SELECT typeof(id)='integer' AND id=1 AND typeof(version)='integer' AND version>0
	AND typeof(active)='integer' AND active IN (0,1) AND typeof(session_minutes)='integer' AND session_minutes BETWEEN 5 AND 720
	AND protocol COLLATE BINARY IN (?1,?2) AND local_sign_in COLLATE BINARY IN (?3,?4)
	AND typeof(tenant_id)='text' AND instr(tenant_id,char(0))=0 AND typeof(client_id)='text'
	AND typeof(saml_entity_id)='text' AND typeof(saml_signing_certificate)='text'
	AND instr(saml_entity_id,char(0))=0 AND instr(saml_signing_certificate,char(0))=0
	AND typeof(secret_id)='text' AND typeof(pending_secret_id)='text' AND typeof(tested_secret_id)='text'
	AND typeof(certificate_pem)='text' AND typeof(pending_certificate_pem)='text'
	AND typeof(tested_redirect_uri)='text' AND typeof(tested_subject)='text' AND instr(tested_secret_id,char(0))=0
	AND (tested_ms IS NULL OR typeof(tested_ms)='integer') AND typeof(role_sources)='text',
	protocol=?1, active, local_sign_in=?3, tenant_id<>'',
	trim(saml_entity_id,char(9,10,11,12,13,32))<>'', trim(saml_signing_certificate,char(9,10,11,12,13,32))<>'',
	client_id<>'',certificate_pem<>'',pending_certificate_pem<>'',secret_id<>'',pending_secret_id<>'',
	marker, tested_secret_id<>'' AND NOT marker,
	tested_ms IS NOT NULL OR tested_subject<>'' OR tested_redirect_uri<>'' OR tested_secret_id<>'',
	CASE WHEN length(CAST(role_sources AS BLOB))<=32768 THEN role_sources END FROM settings`

const splitDirectoryOther = `WITH flows AS (SELECT credential_id<>'' AS present,
	credential_id GLOB 'saml:*' AND length(credential_id)=69 AND substr(credential_id,6) NOT GLOB '*[^0-9a-f]*' AS marker
	FROM main.sign_in_flows)
SELECT (SELECT count(*) FROM main.ldap_sign_in), (SELECT count(*) FROM main.ldap_sign_in WHERE active=1),
	(SELECT count(*) FROM main.ldap_sign_in WHERE bind_secret_id<>''), count(*),
	count(*) FILTER (WHERE marker), count(*) FILTER (WHERE present AND NOT marker) FROM flows
HAVING (SELECT count(*) FROM main.ldap_sign_in)=(SELECT count(*) FROM main.ldap_sign_in WHERE id=1 AND typeof(id)='integer'
	AND typeof(active)='integer' AND active IN (0,1) AND typeof(bind_secret_id)='text')
	AND count(*)=(SELECT count(*) FROM main.sign_in_flows WHERE typeof(credential_id)='text' AND instr(credential_id,char(0))=0)`
