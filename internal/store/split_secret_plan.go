package store

import (
	"context"
	"database/sql"
	"strings"
)

// SplitSecretClass describes ownership in one combined snapshot. In particular,
// a missing map entry must never default to a key retained by the tenant.
type SplitSecretClass uint8

const (
	SplitSecretUnknown SplitSecretClass = iota
	SplitSecretKEKProbe
	SplitSecretPlatformPair
	SplitSecretTenant
)

// SplitSecretPlan maps secret IDs to their disposition, not to their contents.
type SplitSecretPlan map[string]SplitSecretClass

// ReadSplitSecretPlan checks references in both directions. It returns no
// partial plan. The caller verifies the exact schema, file and KEK separately;
// the plan is neither cryptographic evidence nor valid for a later snapshot.
func ReadSplitSecretPlan(ctx context.Context, source *sql.Tx) (SplitSecretPlan, error) {
	if !splitSourceReady(ctx, source, "secrets", SplitSecrets) {
		return nil, ErrConflict
	}
	return splitSecretPlanInTx(ctx, source)
}

// Shared by the query-only reader and the checked combined writer. Never
// reuse a caller-supplied plan: the reference graph belongs to this snapshot.
func splitSecretPlanInTx(ctx context.Context, source *sql.Tx) (SplitSecretPlan, error) {
	a, err := splitAuthorityInTx(ctx, source)
	if err != nil || CheckSplitInventory(ctx, source) != nil || !splitSecretColumnsKnown(ctx, source) {
		return nil, ErrConflict
	}
	var probe string
	var total int
	if err := source.QueryRowContext(ctx, splitSecretInventory).Scan(&probe, &total); err != nil {
		return nil, ErrConflict
	}
	plan := SplitSecretPlan{probe: SplitSecretKEKProbe}
	for _, id := range a.pairIDs() {
		plan[id] = SplitSecretPlatformPair
	}
	if !plan.seedMoved(ctx, source) {
		return nil, ErrConflict
	}
	for _, ref := range splitAuthorityOtherRefs() {
		query, ok := splitSecretReference(ref.table, ref.column)
		if !ok || !plan.checkReferences(ctx, source, query) {
			return nil, ErrConflict
		}
	}
	var conflict bool
	if err := source.QueryRowContext(ctx, splitLeafConflicts).Scan(&conflict); err != nil || conflict {
		return nil, ErrConflict
	}
	if !plan.checkReferences(ctx, source, splitLinuxSecretRefs) || !plan.addUnreferenced(ctx, source) ||
		len(plan) != total || ctx.Err() != nil {
		return nil, ErrConflict
	}
	return plan, nil
}

// A credential that nothing refers to, such as a PKCS#12 password stored for a
// binding that was never saved, stays with the tenant that owned it. One that
// carries an installation binding or an unknown purpose has no safe owner and
// refuses.
func (plan SplitSecretPlan) addUnreferenced(ctx context.Context, tx *sql.Tx) bool {
	rows, err := tx.QueryContext(ctx, `SELECT id,purpose,object_id IN ('internal-ca','console-certificate','`+splitDirectoryObject+`') FROM main.secrets`)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var id, purpose string
		var installation bool
		if rows.Scan(&id, &purpose, &installation) != nil {
			return false
		}
		if plan[id] != SplitSecretUnknown {
			continue
		}
		if class, _ := splitSecretPurpose(purpose); installation || class != SplitSecretTenant {
			return false
		}
		plan[id] = SplitSecretTenant
	}
	return rows.Err() == nil
}

// splitSecretPurpose classifies every purpose this release seals.
// TestEverySecretPurposeHasAnOwner finds the places that store a credential
// and fails when one uses a purpose that is missing here.
func splitSecretPurpose(purpose string) (SplitSecretClass, bool) {
	switch purpose {
	case "kek-check":
		return SplitSecretKEKProbe, true
	case "internal-ca-key", "console-key", splitDirectoryPurpose, splitUpdatePurpose, DeviceClaimKeyPurpose, "ldap-bind":
		return SplitSecretPlatformPair, true
	case "acme-account-key", "acme-eab-hmac-key", "acme-server-eab", "certificate-key", "issuing-ca-key", "dns-credential",
		"device-token", "certificate_assertion", "supplied_secret", "worker-pfx-password", "linux-pkcs12-password",
		"discovery-ssh-key", "discovery-cert-spotter-token", "heartbeat-url", "scep-challenge", "scep-ra-key", "scep-intune-key", "secret-store-sign-in":
		return SplitSecretTenant, true
	}
	if field, ok := strings.CutPrefix(purpose, "notification_"); ok && field != "" {
		return SplitSecretTenant, true
	}
	return SplitSecretUnknown, false
}

// UnknownSplitSecrets names the purposes of stored credentials that this
// release cannot assign to the platform or a tenant.
func UnknownSplitSecrets(ctx context.Context, tx *sql.Tx) ([]string, error) {
	return unknownNames(ctx, tx, `SELECT DISTINCT purpose FROM main.secrets ORDER BY purpose`, func(name string) bool {
		_, ok := splitSecretPurpose(name)
		return ok
	})
}

const splitInstallationPurposes = `'internal-ca-key','console-key','` + splitDirectoryPurpose + `','` + splitUpdatePurpose + `','` + DeviceClaimKeyPurpose + `'`

// The Entra client key and the release token move unchanged, like the two
// platform pairs: rewrap leaves them under the installation KEK and the clear
// removes them from the tenant. They must not alias the probe or a pair. Any
// other reference then collides with this seed and refuses the plan.
func (plan SplitSecretPlan) seedMoved(ctx context.Context, tx *sql.Tx) bool {
	ids, ok := splitMovedCredentials(ctx, tx)
	if !ok {
		return false
	}
	for _, id := range ids {
		if plan[id] != SplitSecretUnknown {
			return false
		}
		plan[id] = SplitSecretPlatformPair
	}
	return true
}

func splitMovedCredentials(ctx context.Context, tx *sql.Tx) ([]string, bool) {
	var ids []string
	directory, ok := splitDirectoryCredentialInTx(ctx, tx)
	if !ok {
		return nil, false
	}
	if directory != "" {
		ids = append(ids, directory)
	}
	var token string
	if tx.QueryRowContext(ctx, `SELECT coalesce(max(token_id),'') FROM main.platform_updates`).Scan(&token) != nil {
		return nil, false
	}
	if token != "" {
		var key splitTransferRow
		defer key.clear()
		if !splitUpdateToken(ctx, tx, token, &key) {
			return nil, false
		}
		ids = append(ids, token)
	}
	return ids, ctx.Err() == nil
}

// SplitMovedCredentials returns the keys besides the two platform pairs that
// move to the platform unchanged. The query-only combined snapshot is the only
// valid source. This is metadata and does not prove that a key opens.
func SplitMovedCredentials(ctx context.Context, source *sql.Tx) ([]string, error) {
	if !splitSourceReady(ctx, source, "sign_in_settings", SplitMovePlatform) {
		return nil, ErrConflict
	}
	ids, ok := splitMovedCredentials(ctx, source)
	if !ok {
		return nil, ErrConflict
	}
	return ids, nil
}

// Do not overlook a new direct reference even if it aliases a valid ID.
// This mirrors the schema coverage test, plus the semantic flow reference.
func splitSecretColumnsKnown(ctx context.Context, source *sql.Tx) bool {
	// Read the FK list once per table in this statement, not once per column.
	// Keep xinfo authoritative for spelling and count each matching column once.
	const query = `WITH tables AS (
		SELECT name FROM main.sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*'
	), secret_fks(tbl,col) AS MATERIALIZED (
		SELECT m.name,f."from" FROM tables m JOIN pragma_foreign_key_list(m.name,'main') f
		WHERE f."table"='secrets' COLLATE NOCASE
	)
	SELECT m.name,c.name FROM tables m JOIN pragma_table_xinfo(m.name,'main') c
		WHERE lower(c.name)='secret_id' OR lower(c.name) GLOB '*_secret_id'
		OR (m.name='sign_in_flows' AND c.name='credential_id')
		OR EXISTS(SELECT 1 FROM secret_fks f WHERE f.tbl=m.name AND f.col=c.name COLLATE NOCASE)`
	rows, err := source.QueryContext(ctx, query)
	if err != nil {
		return false
	}
	defer rows.Close()
	expected := map[[2]string]bool{{"internal_ca", "key_secret_id"}: true, {"console_certificate", "key_secret_id"}: true}
	for _, ref := range splitAuthorityOtherRefs() {
		expected[[2]string{ref.table, ref.column}] = true
	}
	for rows.Next() {
		var key [2]string
		if rows.Scan(&key[0], &key[1]) != nil || !expected[key] {
			return false
		}
		delete(expected, key)
	}
	return rows.Err() == nil && len(expected) == 0
}

// Count every row, including unreferenced ones. The source
// probe has no consumer FK; there must be exactly one claim in either column.
const splitSecretInventory = `SELECT id,(SELECT count(*) FROM main.secrets) FROM main.secrets
WHERE object_id='kek-check' AND purpose='kek-check'
	AND (SELECT count(*) FROM main.secrets WHERE object_id='kek-check' OR purpose='kek-check')=1
	AND NOT EXISTS(SELECT 1 FROM main.secrets WHERE typeof(id)<>'text' OR length(id)<>28
		OR instr(id,char(0))<>0 OR substr(id,1,4)<>'sec_' OR substr(id,5) GLOB '*[^0-9a-f]*'
		OR typeof(object_id)<>'text' OR object_id='' OR object_id<>trim(object_id) OR instr(object_id,char(0))<>0
		OR typeof(purpose)<>'text' OR purpose='' OR instr(purpose,char(0))<>0
		OR typeof(key_version)<>'integer' OR key_version NOT BETWEEN 1 AND 4294967295
		OR typeof(created_ms)<>'integer')`

// Each rule projects only the reference and the binding expected by its
// consumer. A LEFT JOIN is essential: dangling references must not disappear.
// Multiple uses of a single ID must independently match the same envelope.
func (plan SplitSecretPlan) checkReferences(ctx context.Context, source *sql.Tx, references string) bool {
	query := `WITH refs(sid,owner,purpose) AS (` + references + `)
		SELECT s.id FROM refs r LEFT JOIN main.secrets s ON typeof(r.sid)='text' AND s.id=r.sid
		AND typeof(r.owner)='text' AND s.object_id=r.owner AND s.purpose=r.purpose`
	rows, err := source.QueryContext(ctx, query)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil || (plan[id] != SplitSecretUnknown && plan[id] != SplitSecretTenant) {
			return false
		}
		plan[id] = SplitSecretTenant
	}
	return rows.Err() == nil
}

// Only compiled identifiers from splitAuthorityOtherRefs enter these rules.
// NULL owner deliberately refuses any populated unsupported slot, even when
// it points at an otherwise correctly bound tenant key. Notification channels
// and the heartbeat belong to the default tenant, the single sender they had
// before; never silently discard sign-in or update authority.
func splitSecretReference(table, column string) (string, bool) {
	from := ` FROM main.` + table + ` r`
	sid := `r.` + column
	present := ` WHERE ` + sid + `<>''`
	nonNull := ` WHERE ` + sid + ` IS NOT NULL`
	var owner, purpose, filter string
	switch table + "." + column {
	case "platform_updates.token_id":
		// The moved release token is seeded separately and never a tenant key.
		return `SELECT ` + sid + `,NULL,NULL` + from + nonNull + ` AND NOT EXISTS(SELECT 1 FROM main.secrets t
			WHERE t.id=r.token_id AND t.purpose='` + splitUpdatePurpose + `')`, true
	case "heartbeat_settings.url_secret_id":
		owner, purpose, filter = "'heartbeat'", "'heartbeat-url'", nonNull
	case "notification_secrets.secret_id":
		owner, purpose = "r.channel_id", "'notification_'||r.field"
	case "sign_in_settings.secret_id", "sign_in_settings.tested_secret_id", "sign_in_flows.credential_id":
		// Except the moved OIDC key (seeded separately) and SAML markers.
		exempt, _ := splitDirectoryExempt(table + "." + column)
		return `SELECT ` + sid + `,NULL,NULL` + from + present + ` AND ` + exempt + ` IS NOT 1`, true
	case "sign_in_settings.pending_secret_id", "ldap_sign_in.bind_secret_id", "tenant_ldap_sign_in.bind_secret_id":
		return `SELECT ` + sid + `,NULL,NULL` + from + present, true
	case "versions.key_secret_id":
		owner, purpose, filter = "r.order_id", "'certificate-key'", present
	case "acme_orders.key_secret_id":
		owner, purpose, filter = "r.id", "'certificate-key'", present
	case "adcs_requests.key_secret_id":
		owner, purpose, filter = "r.job_id", "'certificate-key'", present
	case "manual_certificate_requests.key_secret_id":
		owner, purpose = "r.id", "'certificate-key'"
	case "acmes_eab.secret_id":
		owner, purpose = "r.id", "'acme-server-eab'"
	case "scep_credentials.secret_id":
		owner = "r.id"
		purpose = `CASE r.kind WHEN 'ra' THEN 'scep-ra-key' WHEN 'challenge' THEN 'scep-challenge' WHEN 'intune' THEN 'scep-intune-key' END`
	case "ca_profiles.account_key_secret_id":
		owner, purpose, filter = `CASE WHEN r.source='acme' THEN r.id END`, "'acme-account-key'", present
	case "ca_profiles.eab_hmac_secret_id":
		owner, purpose, filter = `CASE WHEN r.source='acme' THEN r.id END`, "'acme-eab-hmac-key'", present
	case "dns_profiles.credential_secret_id":
		// Retiring a profile deletes its credential; only then there is none.
		owner, purpose, filter = "r.id", "'dns-credential'", ` WHERE r.retired_ms IS NULL OR `+sid+`<>''`
	case "secret_stores.credential_secret_id":
		owner, purpose = "r.id", "'secret-store-sign-in'"
	case "secret_store_credentials.secret_id":
		// It describes a credential of a DNS provider or a connection, which has
		// its owner in secrets, also after it was replaced.
		credential := ` FROM main.secrets c WHERE c.id=r.secret_id AND c.purpose IN ('dns-credential','device-token','supplied_secret'))`
		owner, purpose = `(SELECT c.object_id`+credential, `(SELECT c.purpose`+credential
	case "discovery_ssh_hosts.key_secret_id":
		owner, purpose = "r.id", "'discovery-ssh-key'"
	case "discovery_sources.ct_token_secret_id":
		owner = `CASE WHEN r.kind='ct_log' AND json_extract(r.settings,'$.provider')='cert_spotter'
			AND (SELECT count(*) FROM json_each(r.settings) WHERE lower(key)='provider')=1 THEN r.id END`
		purpose, filter = "'discovery-cert-spotter-token'", nonNull
	case "connection_profiles.auth_secret_id":
		owner, purpose, filter = "r.id", splitConnectionPurpose, present
	case "pending_connection_certificates.secret_id":
		owner = `CASE WHEN EXISTS(SELECT 1 FROM main.connection_profiles c WHERE c.id=r.connection_id
			AND c.auth_secret_id<>'' AND c.auth_secret_id<>r.secret_id AND c.credential_certificate_pem<>'') THEN r.connection_id END`
		purpose = "'certificate_assertion'"
	case "worker_operations.password_secret_id":
		owner, purpose, filter = `CASE WHEN r.delivery_id IS NOT NULL THEN r.id END`, "'worker-pfx-password'", nonNull
	case "issuing_ca_requests.key_secret_id", "issuing_ca_root_drafts.key_secret_id", "issuing_ca_generations.key_secret_id":
		owner = `(SELECT p.ca_profile_id FROM main.issuing_ca_profiles p JOIN main.ca_profiles c ON c.id=p.ca_profile_id
			WHERE p.ca_profile_id=r.ca_profile_id AND c.source='vernimp'`
		switch table {
		case "issuing_ca_requests":
			owner += ` AND p.kind='subordinate'`
		case "issuing_ca_root_drafts":
			owner += ` AND p.kind='root'`
		}
		owner += `)`
		purpose = "'issuing-ca-key'"
	case "issuing_ca_versions.key_secret_id":
		owner = `(SELECT g.ca_profile_id FROM main.issuing_ca_generations g WHERE g.id=r.generation_id AND g.key_secret_id=r.key_secret_id)`
		purpose = "'issuing-ca-key'"
	case "issuing_ca_crl_failures.key_secret_id", "issuing_ca_crl_restore_margin.key_secret_id":
		owner = `(SELECT min(g.ca_profile_id) FROM main.issuing_ca_generations g WHERE g.key_secret_id=r.key_secret_id`
		if table == "issuing_ca_crl_failures" {
			owner += ` AND g.ca_profile_id=r.ca_profile_id`
		}
		owner += ` HAVING count(DISTINCT g.ca_profile_id)=1)`
		purpose = "'issuing-ca-key'"
	default:
		return "", false
	}
	disposition, ok := SplitTablePlan(table)
	return `SELECT ` + sid + `,` + owner + `,` + purpose + from + filter,
		ok && (disposition == SplitKeepTenant || disposition == SplitHeartbeat || disposition == SplitNotifications)
}

// Fixed connection profiles use their own ID as the non-dialled host and
// port zero. A generated assertion has an accompanying public certificate.
// Never branch on an adapter name or treat an unknown scheme as a device.
const splitConnectionPurpose = `CASE
	WHEN EXISTS(SELECT 1 FROM main.worker_hosts w WHERE w.connection_id=r.id) THEN NULL
	WHEN typeof(r.credential_certificate_pem)<>'text' OR typeof(r.connection_config)<>'text' THEN NULL
	WHEN r.port BETWEEN 1 AND 65535 AND r.credential_certificate_pem='' AND r.connection_config IN ('{}','null') THEN 'device-token'
	WHEN r.host=r.id AND r.port=0 AND json_type(r.connection_config)='object'
		AND NOT EXISTS(SELECT 1 FROM json_each(r.connection_config) GROUP BY key HAVING count(*)>1 OR min(type)<>'text') THEN
		CASE WHEN r.credential_certificate_pem<>'' AND coalesce(json_extract(r.connection_config,'$.credential_kind'),'') IN ('','certificate_assertion') THEN 'certificate_assertion'
		WHEN r.credential_certificate_pem='' AND coalesce(json_extract(r.connection_config,'$.credential_kind'),'') IN ('','supplied_secret') THEN 'supplied_secret' END
	END`

// The same order/request and its version may legitimately reference the
// same key. They cannot disagree on the certificate or name different keys
// for one order. Empty references are retained after key retirement.
const splitLeafConflicts = `WITH requests(obj,sid,cert) AS (
	SELECT id,key_secret_id,certificate_id FROM main.acme_orders WHERE key_secret_id<>''
	UNION ALL SELECT id,key_secret_id,certificate_id FROM main.manual_certificate_requests
	UNION ALL SELECT r.job_id,r.key_secret_id,j.subject_id FROM main.adcs_requests r
		LEFT JOIN main.jobs j ON j.id=r.job_id AND j.kind='issue' AND j.subject_type='certificate' WHERE r.key_secret_id<>''
)
SELECT EXISTS(SELECT 1 FROM requests GROUP BY obj HAVING count(*)>1)
	OR EXISTS(SELECT 1 FROM requests r LEFT JOIN main.versions v ON v.order_id=r.obj
		WHERE typeof(r.cert)<>'text' OR r.cert='' OR (v.id IS NOT NULL AND (v.key_secret_id IS NOT r.sid OR v.certificate_id IS NOT r.cert)))
	OR EXISTS(SELECT 1 FROM main.manual_certificate_requests r LEFT JOIN main.versions v ON v.id=r.version_id
		WHERE r.version_id IS NOT NULL AND v.order_id IS NOT r.id)`
