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

// Bounds on the manual inventory the local profile may carry. They cap the
// work of one check; a larger inventory is refused, not truncated.
const (
	splitManualMaxCertificates = 500
	splitManualMaxRequests     = 2000
)

// stockCount is what the manual and ACME stock add to a table.
// A manual certificate retains one key per uploaded request, and both the
// request and its version name it. Cancelled requests leave no rows and
// pending requests are refused. The platform never selects this profile.
func (p splitLocalProfile) stockCount(table string) int {
	n := p.acme[table]
	switch table {
	case "ca_profiles":
		return n + p.manualProfiles
	case "certificates", "manual_certificate_profiles":
		return n + p.manualCertificates
	case "manual_certificate_requests", "versions", "secrets":
		return n + p.manualVersions
	}
	return n
}

// splitManualHistory replays the actor's manual-certificate events in
// sequence order, as the monitor service writes them. It holds no row data:
// every element it derives is bound to rows in the same snapshot afterwards.
type splitManualHistory struct {
	certs    map[string]*splitManualCert
	order    []string
	requests map[string]*splitManualRequest
	uploaded []string
	versions map[string]string // version -> certificate
	seen     map[string]bool   // every request, version and download ID
}

type splitManualCert struct {
	ts, prev  int64 // creation event and its predecessor
	pending   string
	latest    string // last uploaded version
	cancelled string // renewal_csr_cancelled_for, empty for NULL
}

type splitManualRequest struct {
	cert, version, trust, fingerprint string
	previous                          string // the certificate's prior version, if any
	ts, prev, uploadTS, uploadPrev    int64
	ack, cancelled                    bool
}

func newSplitManualHistory() *splitManualHistory {
	return &splitManualHistory{certs: map[string]*splitManualCert{}, requests: map[string]*splitManualRequest{},
		versions: map[string]string{}, seen: map[string]bool{}}
}

func (h *splitManualHistory) empty() bool { return len(h.certs) == 0 && len(h.requests) == 0 }

// fresh claims a new ID for a request, version or download. IDs never repeat.
func (h *splitManualHistory) fresh(id, prefix string) bool {
	if !splitAdminID(id, prefix) || h.seen[id] {
		return false
	}
	h.seen[id] = true
	return true
}

// event applies one manual event by the profile's actor. The caller checked
// the hash link, outcome, actor, object type and timestamps' order.
func (h *splitManualHistory) event(action, cert, detail string, ts, prev int64) bool {
	if !splitAdminID(cert, "cert_") {
		return false
	}
	c := h.certs[cert]
	switch action {
	case "manual.csr.created":
		var d struct{ Request string }
		if json.Unmarshal([]byte(detail), &d) != nil || jsonString(map[string]any{"request": d.Request}) != detail ||
			!h.fresh(d.Request, "csr_") || len(h.requests) >= splitManualMaxRequests {
			return false
		}
		if c == nil {
			// CreateManual: the certificate, its profile and first request.
			if len(h.certs) >= splitManualMaxCertificates {
				return false
			}
			c = &splitManualCert{ts: ts, prev: prev}
			h.certs[cert] = c
			h.order = append(h.order, cert)
		} else if c.pending != "" {
			// GenerateCSR returns an existing pending request without an event.
			return false
		}
		c.pending = d.Request
		h.requests[d.Request] = &splitManualRequest{cert: cert, ts: ts, prev: prev}
	case "manual.csr.downloaded":
		var d struct{ Format, Request string }
		if json.Unmarshal([]byte(detail), &d) != nil || d.Format != "pem" ||
			jsonString(map[string]any{"format": d.Format, "request": d.Request}) != detail {
			return false
		}
		r := h.requests[d.Request]
		return c != nil && r != nil && r.cert == cert && !r.cancelled
	case "manual.csr.cancelled":
		var d struct{ Request string }
		if c == nil || json.Unmarshal([]byte(detail), &d) != nil ||
			jsonString(map[string]any{"request": d.Request}) != detail || c.pending == "" || c.pending != d.Request {
			return false
		}
		h.requests[d.Request].cancelled = true
		c.pending, c.cancelled = "", c.latest
	case "version.manual_uploaded":
		var d struct {
			ChainTrust            string `json:"chain_trust"`
			Fingerprint           string `json:"fingerprint"`
			Request               string `json:"request"`
			UntrustedAcknowledged bool   `json:"untrusted_acknowledged"`
			Version               string `json:"version"`
		}
		if c == nil || json.Unmarshal([]byte(detail), &d) != nil || jsonString(map[string]any{
			"chain_trust": d.ChainTrust, "fingerprint": d.Fingerprint, "request": d.Request,
			"untrusted_acknowledged": d.UntrustedAcknowledged, "version": d.Version}) != detail ||
			c.pending == "" || c.pending != d.Request || !h.fresh(d.Version, "ver_") {
			return false
		}
		r := h.requests[d.Request]
		r.version, r.trust, r.fingerprint, r.ack = d.Version, d.ChainTrust, d.Fingerprint, d.UntrustedAcknowledged
		r.uploadTS, r.uploadPrev, r.previous = ts, prev, c.latest
		c.pending, c.latest, c.cancelled = "", d.Version, ""
		h.versions[d.Version] = cert
		h.uploaded = append(h.uploaded, d.Request)
	case "version.downloaded":
		// Public material only. A private export consumes an approval and a
		// re-authentication; that history is not part of this profile.
		var d struct {
			Approval string `json:"approval"`
			Download string `json:"download"`
			Format   string `json:"format"`
			Legacy   bool   `json:"legacy"`
			Version  string `json:"version"`
		}
		if c == nil || json.Unmarshal([]byte(detail), &d) != nil || d.Approval != "" || d.Legacy ||
			jsonString(map[string]any{"approval": "", "download": d.Download, "format": d.Format,
				"legacy": false, "version": d.Version}) != detail || h.versions[d.Version] != cert ||
			!h.fresh(d.Download, "download_") {
			return false
		}
		switch d.Format {
		case "certificate", "chain", "fullchain", "der":
		default:
			return false
		}
	default:
		return false
	}
	return true
}

// splitManualCertificateRow pins every column of a manual certificate, its
// CA profile and its manual profile to the values CreateManual writes.
// Paused, archived, renamed, linked and team-owned certificates are refused.
const splitManualCertificateRow = `SELECT c.name,c.names,c.environment,p.subject FROM main.certificates c
	JOIN main.ca_profiles a ON a.id=c.ca_profile_id
	JOIN main.manual_certificate_profiles p ON p.certificate_id=c.id
	WHERE c.id=?1 COLLATE BINARY AND typeof(c.id)='text'
	AND c.environment IN ('lab','staging','production')
	AND a.id='manual-csr-'||c.environment AND a.name='Manual CSR ('||c.environment||')'
	AND a.environment=c.environment AND a.source='manual'
	AND a.directory_url='' AND a.tls_roots_pem='' AND a.issuer_roots_pem='' AND a.contact_email=''
	AND a.account_url='' AND a.account_key_secret_id='' AND a.allow_loopback=0 AND a.abandoned_orders=0
	AND a.status='ok' AND a.status_detail='' AND a.catalogue_id='' AND a.eab_kid='' AND a.eab_hmac_secret_id='' AND a.eab_refused=0
	AND typeof(a.created_ms)='integer' AND (?4=0 OR a.created_ms=c.created_ms) AND a.created_ms<=c.created_ms
	AND c.key_policy IN ('ecdsa-p256','rsa-3072') AND c.dns_profile_ids='null'
	AND typeof(c.name)='text' AND length(CAST(c.name AS BLOB)) BETWEEN 1 AND 80
	AND typeof(c.names)='text' AND length(CAST(c.names AS BLOB)) BETWEEN 1 AND 26000
	AND typeof(c.renew_before_days)='integer' AND c.renew_before_days BETWEEN 1 AND 365
	AND c.paused=0 AND c.archived=0 AND c.acme_preauthorized_only=0
	AND c.owner_team_id IS NULL AND c.template_id IS NULL AND c.template_version_id IS NULL AND c.identity IS NULL
	AND typeof(c.created_ms)='integer' AND c.created_ms BETWEEN ?2 AND ?3
	AND typeof(p.subject)='text' AND length(CAST(p.subject AS BLOB))<=2048
	AND p.renewal_csr_cancelled_for IS nullif(?5,'') COLLATE BINARY`

// splitManualRequestRow binds one uploaded request to its version and key
// envelope and to the upload event's detail. CreateVersion records the
// upload time as received_ms and keeps created_ms strictly increasing per
// certificate, so a renewal may carry created_ms past the upload event. The trust result must be one
// Upload can record for the certificate's environment: a lab or staging
// upload proves the configured anchor, a production upload records the
// system-root verdict and any acknowledgement.
const splitManualRequestRow = `SELECT EXISTS(SELECT 1 FROM main.manual_certificate_requests r
	JOIN main.certificates c ON c.id=r.certificate_id
	JOIN main.versions v ON v.id=r.version_id AND v.certificate_id=c.id AND v.order_id=r.id
	JOIN main.secrets s ON s.id=r.key_secret_id AND s.id=v.key_secret_id AND s.object_id=r.id
	WHERE r.id=?1 COLLATE BINARY AND c.id=?2 COLLATE BINARY AND v.id=?3 COLLATE BINARY
	AND typeof(r.id)='text' AND typeof(v.id)='text' AND typeof(s.id)='text'
	AND length(s.id)=28 AND substr(s.id,1,4)='sec_' AND substr(s.id,5) NOT GLOB '*[^0-9a-f]*'
	AND r.chain_trust=?4 COLLATE BINARY AND r.untrusted_acknowledged=?5 AND v.fingerprint=?6 COLLATE BINARY
	AND ((c.environment IN ('lab','staging') AND r.chain_trust='environment_trusted' AND r.untrusted_acknowledged=0)
		OR (c.environment='production' AND ((r.chain_trust='system_trusted' AND r.untrusted_acknowledged=0)
		OR (r.chain_trust IN ('untrusted','system_roots_unavailable') AND r.untrusted_acknowledged=1))))
	AND typeof(r.csr_der)='blob' AND length(r.csr_der)>0
	AND s.purpose='certificate-key' AND s.key_version=1 AND ` + splitEnvelopeShape + `
	AND typeof(r.created_ms)='integer' AND r.created_ms>=c.created_ms AND r.created_ms>=?7
	AND r.created_ms<=s.created_ms AND s.created_ms<=?8
	AND typeof(v.received_ms)='integer' AND v.received_ms BETWEEN ?9 AND ?10
	AND typeof(v.created_ms)='integer' AND v.created_ms=max(v.received_ms,
		coalesce((SELECT p.created_ms+1 FROM main.versions p WHERE p.id=?11 COLLATE BINARY
		AND p.certificate_id=c.id AND typeof(p.created_ms)='integer'),0))
	AND (?11='' OR EXISTS(SELECT 1 FROM main.versions p WHERE p.id=?11 COLLATE BINARY AND p.certificate_id=c.id))
	AND typeof(v.not_before_ms)='integer' AND typeof(v.not_after_ms)='integer'
	AND v.not_before_ms%1000=0 AND v.not_after_ms%1000=0
	AND v.not_before_ms<=v.received_ms AND v.received_ms<v.not_after_ms
	AND typeof(v.leaf_pem)='text' AND typeof(v.chain_pem)='text' AND v.leaf_pem<>'' AND v.chain_pem<>''
	AND typeof(v.serial)='text' AND length(v.serial) BETWEEN 1 AND 40 AND substr(v.serial,1,1)<>'0'
	AND instr(v.serial,char(0))=0 AND v.serial NOT GLOB '*[^0-9a-f]*'
	AND typeof(v.fingerprint)='text' AND length(v.fingerprint)=64 AND instr(v.fingerprint,char(0))=0
	AND v.fingerprint NOT GLOB '*[^0-9a-f]*' AND v.fingerprint<>hex(zeroblob(32))
	AND v.clock_disagreement_ms IS NULL AND v.clock_setback_ms IS NULL AND v.ca_date_ms IS NULL
	AND v.import_restriction='' AND v.import_binding_id='' AND v.early_replacement=0)`

// splitManualTotals ties the manual cardinalities to the replayed history so
// rows outside it, a shared key, a stray CSR or a shadowing object block.
// stockTotals checks the tables the manual and ACME stock share.
const splitManualTotals = `SELECT (SELECT count(*) FROM main.ca_profiles WHERE source='manual')=?1
	AND (SELECT count(*) FROM main.certificates c JOIN main.ca_profiles a ON a.id=c.ca_profile_id WHERE a.source='manual')=?2
	AND (SELECT count(*) FROM main.manual_certificate_profiles)=?2
	AND (SELECT count(*) FROM main.manual_certificate_requests)=?3
	AND (SELECT count(*) FROM main.versions v JOIN main.manual_certificate_requests r ON r.id=v.order_id)=?3
	AND NOT EXISTS(SELECT 1 FROM main.manual_certificate_requests WHERE version_id IS NULL)
	AND (SELECT count(*) FROM main.secrets WHERE object_id IN (SELECT id FROM main.manual_certificate_requests))=?3
	AND (SELECT count(DISTINCT key_secret_id) FROM main.manual_certificate_requests)=?3
	AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
	AND NOT EXISTS(SELECT 1 FROM main.pragma_database_list WHERE name NOT IN ('main','temp'))`

// rows validates the relational evidence for the replayed history, including
// when the confirming session has been consumed. The caller must authenticate
// the chain and inventory, validate each CSR, leaf and chain against the key
// and the recorded trust decision, and open each key on the correct ring at
// every transfer. It never re-evaluates historical trust at the current time.
func (h *splitManualHistory) rows(ctx context.Context, tx *sql.Tx, p *splitLocalProfile) bool {
	for _, r := range h.requests {
		if !r.cancelled && r.version == "" {
			return false // A pending CSR is not part of this profile.
		}
	}
	envs := map[string]bool{}
	for _, id := range h.order {
		c := h.certs[id]
		var name, names, env, subject string
		if tx.QueryRowContext(ctx, splitManualCertificateRow, id, c.prev, c.ts, 0, c.cancelled).
			Scan(&name, &names, &env, &subject) != nil || !splitManualName(name) {
			return false
		}
		list, ok := splitManualNames(names)
		if !ok || !splitManualSubject(subject, list) {
			return false
		}
		if !envs[env] {
			// CreateManual inserts the CA profile with the first certificate.
			envs[env] = true
			if !inactiveCheck(ctx, tx, `SELECT EXISTS(`+splitManualCertificateRow+`)`, id, c.prev, c.ts, 1, c.cancelled) {
				return false
			}
		}
	}
	for _, id := range h.uploaded {
		r := h.requests[id]
		if !inactiveCheck(ctx, tx, splitManualRequestRow, id, r.cert, r.version, r.trust, r.ack, r.fingerprint,
			r.prev, r.ts, r.uploadPrev, r.uploadTS, r.previous) {
			return false
		}
	}
	p.manualProfiles, p.manualCertificates, p.manualVersions = len(envs), len(h.order), len(h.uploaded)
	return inactiveCheck(ctx, tx, splitManualTotals, len(envs), len(h.order), len(h.uploaded)) && ctx.Err() == nil
}

func splitManualName(name string) bool {
	return utf8.ValidString(name) && name != "" && name == strings.TrimSpace(name) &&
		!strings.ContainsFunc(name, unicode.IsControl)
}

// splitManualNames accepts the canonical list normalizeNames produces:
// lowercase DNS names, leftmost wildcards over a dotted name, and canonical
// unzoned IP addresses, distinct and in request order. Anything the store
// cannot re-derive is refused rather than interpreted.
func splitManualNames(raw string) ([]string, bool) {
	var names []string
	if json.Unmarshal([]byte(raw), &names) != nil || len(names) == 0 || len(names) > 100 || jsonString(names) != raw {
		return nil, false
	}
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if seen[name] || name != strings.ToLower(name) {
			return nil, false
		}
		seen[name] = true
		if ip, err := netip.ParseAddr(name); err == nil {
			if ip.Zone() != "" || ip.Unmap().String() != name {
				return nil, false
			}
			continue
		}
		base, wildcard := strings.CutPrefix(name, "*.")
		if !namepolicy.ValidDNSName(base) || wildcard && !strings.Contains(base, ".") {
			return nil, false
		}
		if _, err := netip.ParseAddr(base); err == nil {
			return nil, false
		}
	}
	return names, true
}

// splitManualSubject mirrors Subject.validate and its JSON encoding, field
// order included, so duplicate or unknown members cannot hide in the row.
func splitManualSubject(raw string, names []string) bool {
	var s struct {
		CommonName         string `json:"commonName"`
		Organization       string `json:"organization"`
		OrganizationalUnit string `json:"organizationalUnit"`
		Country            string `json:"country"`
		Province           string `json:"province"`
		Locality           string `json:"locality"`
	}
	if json.Unmarshal([]byte(raw), &s) != nil || jsonString(s) != raw {
		return false
	}
	for _, v := range []string{s.CommonName, s.Organization, s.OrganizationalUnit, s.Country, s.Province, s.Locality} {
		if len(v) > 128 || v != strings.TrimSpace(v) || !utf8.ValidString(v) || strings.ContainsFunc(v, unicode.IsControl) {
			return false
		}
	}
	if s.Country != "" && (len(s.Country) != 2 || s.Country[0] < 'A' || s.Country[0] > 'Z' || s.Country[1] < 'A' || s.Country[1] > 'Z') {
		return false
	}
	if s.CommonName == "" {
		return true
	}
	for _, name := range names {
		if name == s.CommonName {
			return true
		}
	}
	return false
}
