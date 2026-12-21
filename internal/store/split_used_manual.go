package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
)

// A manual upload retains exactly one key. Both the request and its
// completed version must name it. The platform never selects this profile.
func (p splitLocalProfile) manualCount(table string) int {
	if p.manual {
		switch table {
		case "ca_profiles", "certificates", "manual_certificate_profiles", "manual_certificate_requests", "versions", "secrets":
			return 1
		}
	}
	return 0
}

// splitUsedManual validates only the relational evidence at H0=11, including
// when the confirming session has been consumed. The caller must authenticate
// the chain and the inventory, validate the CSR and chain against the approved
// staging anchor, and open the key on the correct ring at each transfer.
func splitUsedManual(ctx context.Context, tx *sql.Tx, actor string) bool {
	var cert, request, version, secret, name, names, first, last string
	if tx.QueryRowContext(ctx, splitManualRecord, actor, 11).Scan(
		&cert, &request, &version, &secret, &name, &names, &first, &last) != nil ||
		!splitAdminID(cert, "cert_") || !splitAdminID(request, "csr_") ||
		!splitAdminID(version, "ver_") || !splitAdminID(secret, "sec_") ||
		!splitLocalLoginDetail(first) || !splitLocalLoginDetail(last) ||
		!utf8.ValidString(name) || name != strings.TrimSpace(name) || strings.ContainsFunc(name, unicode.IsControl) {
		return false
	}
	var dns []string
	if json.Unmarshal([]byte(names), &dns) != nil || len(dns) != 1 || jsonString(dns) != names ||
		!namepolicy.ValidDNSName(dns[0]) || dns[0] != strings.ToLower(dns[0]) {
		return false
	}
	_, err := netip.ParseAddr(dns[0])
	return err != nil && ctx.Err() == nil
}

// Match exact event encodings, including member order, and all unselected
// options. One download between creation and upload, then a sign-out and a
// new login. No endpoint, secondary signer, additional grant or pending CSR.
const splitManualRecord = `SELECT c.id,r.id,v.id,s.id,c.name,c.names,i.detail,l.detail
	FROM main.certificates c
	JOIN main.ca_profiles a ON a.id=c.ca_profile_id
	JOIN main.manual_certificate_profiles p ON p.certificate_id=c.id
	JOIN main.manual_certificate_requests r ON r.certificate_id=p.certificate_id
	JOIN main.versions v ON v.id=r.version_id AND v.certificate_id=c.id AND v.order_id=r.id
	JOIN main.secrets s ON s.id=r.key_secret_id AND s.id=v.key_secret_id AND s.object_id=r.id
	JOIN main.audit_log i ON i.seq=6 AND i.action='session.sign_in' AND i.object_type='user' AND i.object_id=?1
	JOIN main.audit_log g ON g.seq=7 AND g.action='manual.csr.created' AND g.object_type='certificate' AND g.object_id=c.id
	JOIN main.audit_log d ON d.seq=8 AND d.action='manual.csr.downloaded' AND d.object_type='certificate' AND d.object_id=c.id
	JOIN main.audit_log u ON u.seq=9 AND u.action='version.manual_uploaded' AND u.object_type='certificate' AND u.object_id=c.id
	JOIN main.audit_log o ON o.seq=10 AND o.action='session.sign_out' AND o.object_type='user' AND o.object_id=?1
	JOIN main.audit_log l ON l.seq=11 AND l.action='session.sign_in' AND l.object_type='user' AND l.object_id=?1
	WHERE (SELECT count(DISTINCT e.hash) FROM main.audit_log e JOIN main.audit_log b ON b.seq=e.seq-1` + splitUsedEventChecks + `)=6
	AND o.detail='{}' AND g.detail=json_object('request',r.id)
	AND d.detail=json_object('format','pem','request',r.id)
	AND u.detail=json_object('chain_trust',r.chain_trust,'fingerprint',v.fingerprint,'request',r.id,
		'untrusted_acknowledged',json('false'),'version',v.id)
	AND typeof(c.id)='text' AND typeof(r.id)='text' AND typeof(v.id)='text' AND typeof(s.id)='text'
	AND a.id='manual-csr-staging' AND a.name='Manual CSR (staging)' AND a.environment='staging' AND a.source='manual'
	AND a.directory_url='' AND a.tls_roots_pem='' AND a.issuer_roots_pem='' AND a.contact_email=''
	AND a.account_url='' AND a.account_key_secret_id='' AND a.allow_loopback=0 AND a.abandoned_orders=0
	AND a.status='ok' AND a.status_detail='' AND a.catalogue_id='' AND a.eab_kid='' AND a.eab_hmac_secret_id='' AND a.eab_refused=0
	AND c.environment='staging' AND c.key_policy='ecdsa-p256' AND c.dns_profile_ids='null'
	AND typeof(c.name)='text' AND length(CAST(c.name AS BLOB)) BETWEEN 1 AND 80
	AND typeof(c.names)='text' AND length(CAST(c.names AS BLOB)) BETWEEN 1 AND 257
	AND c.renew_before_days=30 AND c.paused=0 AND c.archived=0 AND c.acme_preauthorized_only=0
	AND c.owner_team_id IS NULL AND c.template_id IS NULL AND c.template_version_id IS NULL AND c.identity IS NULL
	AND p.subject='{"commonName":"","organization":"","organizationalUnit":"","country":"","province":"","locality":""}'
	AND p.renewal_csr_cancelled_for IS NULL
	AND typeof(r.csr_der)='blob' AND length(r.csr_der)>0 AND r.chain_trust='environment_trusted' AND r.untrusted_acknowledged=0
	AND s.purpose='certificate-key' AND s.key_version=1 AND ` + splitEnvelopeShape + `
	AND typeof(a.created_ms)='integer' AND a.created_ms=c.created_ms AND c.created_ms>=i.ts_ms
	AND typeof(r.created_ms)='integer' AND r.created_ms BETWEEN c.created_ms AND s.created_ms AND s.created_ms<=g.ts_ms
	AND typeof(v.created_ms)='integer' AND v.created_ms BETWEEN d.ts_ms AND u.ts_ms AND v.received_ms=v.created_ms
	AND typeof(v.not_before_ms)='integer' AND typeof(v.not_after_ms)='integer'
	AND v.not_before_ms%1000=0 AND v.not_after_ms%1000=0
	AND v.not_before_ms<=v.created_ms AND v.not_after_ms-v.created_ms>30*86400000
	AND typeof(v.leaf_pem)='text' AND typeof(v.chain_pem)='text' AND v.leaf_pem<>'' AND v.chain_pem<>''
	AND typeof(v.serial)='text' AND length(v.serial) BETWEEN 1 AND 40 AND substr(v.serial,1,1)<>'0'
	AND instr(v.serial,char(0))=0 AND v.serial NOT GLOB '*[^0-9a-f]*'
	AND typeof(v.fingerprint)='text' AND length(v.fingerprint)=64 AND instr(v.fingerprint,char(0))=0
	AND v.fingerprint NOT GLOB '*[^0-9a-f]*' AND v.fingerprint<>hex(zeroblob(32))
	AND v.clock_disagreement_ms IS NULL AND v.clock_setback_ms IS NULL AND v.ca_date_ms IS NULL
	AND v.import_restriction='' AND v.import_binding_id='' AND v.early_replacement=0
	AND (SELECT count(*) FROM main.ca_profiles)=1 AND (SELECT count(*) FROM main.certificates)=1
	AND (SELECT count(*) FROM main.manual_certificate_profiles)=1 AND (SELECT count(*) FROM main.manual_certificate_requests)=1
	AND (SELECT count(*) FROM main.database_role)=1
	AND (SELECT count(*) FROM main.secrets WHERE purpose='certificate-key' OR object_id=r.id)=1
	AND (SELECT count(*) FROM main.secrets WHERE purpose='kek-check' AND object_id='kek-check')=1
	AND (SELECT count(*) FROM main.versions)=1 AND (SELECT count(*) FROM main.secrets)=
		(SELECT CASE role WHEN 'combined' THEN 4 WHEN 'tenant' THEN 2 END FROM main.database_role)
	AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
	AND NOT EXISTS(SELECT 1 FROM main.pragma_database_list WHERE name NOT IN ('main','temp'))`
