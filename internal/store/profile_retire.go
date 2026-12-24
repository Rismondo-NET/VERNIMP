package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// ProfileUse names what still needs a CA or DNS profile.
type ProfileUse struct {
	Certificates []ProfileCertificate // those that are not removed from inventory
	SCEPProfiles []string
	Teams        []string
	Reissue      string // the other CA of a reissue that has not ended
}

// ProfileCertificate is a certificate that needs a profile. NotAfter is set
// where it matters how long.
type ProfileCertificate struct {
	ID, Name string
	NotAfter time.Time
}

// GetProfileUse reads it. typ is "ca_profile" or "dns_profile".
func GetProfileUse(ctx context.Context, q Querier, typ, id string) (ProfileUse, error) {
	var use ProfileUse
	certificates := `SELECT id,name,0 FROM certificates WHERE ca_profile_id=? AND archived=0 ORDER BY name`
	scep := `SELECT name FROM scep_profiles WHERE ca_id=? ORDER BY name`
	teams := `SELECT t.name FROM team_ca_profiles a JOIN teams t ON t.id=a.team_id WHERE a.ca_profile_id=? ORDER BY t.name`
	if typ == "dns_profile" {
		certificates = `SELECT id,name,0 FROM certificates WHERE archived=0 AND EXISTS(SELECT 1 FROM json_each(dns_profile_ids) WHERE value=?) ORDER BY name`
		scep = `SELECT name FROM scep_profiles WHERE EXISTS(SELECT 1 FROM json_each(policy,'$.dnsProfileIds') WHERE value=?) ORDER BY name`
		teams = `SELECT t.name FROM team_dns_profiles a JOIN teams t ON t.id=a.team_id WHERE a.dns_profile_id=? ORDER BY t.name`
	}
	var err error
	if use.Certificates, err = profileCertificates(ctx, q, certificates, id); err != nil {
		return use, err
	}
	for _, read := range []struct {
		out   *[]string
		query string
	}{{&use.SCEPProfiles, scep}, {&use.Teams, teams}} {
		if *read.out, err = profileNames(ctx, q, read.query, id); err != nil {
			return use, err
		}
	}
	if typ == "ca_profile" {
		names, err := profileNames(ctx, q, `SELECT COALESCE(p.name,'a selection of certificates') FROM ca_reissues r LEFT JOIN ca_profiles p
			ON p.id=CASE WHEN r.ca_profile_id=?1 THEN r.target_ca_profile_id ELSE r.ca_profile_id END
			WHERE r.state IN ('running','paused') AND ?1 IN (r.ca_profile_id,r.target_ca_profile_id)`, id)
		if err != nil {
			return use, err
		}
		if len(names) != 0 {
			use.Reissue = names[0]
		}
	}
	return use, nil
}

func profileNames(ctx context.Context, q Querier, query, id string) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

func profileCertificates(ctx context.Context, q Querier, query string, args ...any) ([]ProfileCertificate, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProfileCertificate
	for rows.Next() {
		var c ProfileCertificate
		var ms int64
		if err := rows.Scan(&c.ID, &c.Name, &ms); err != nil {
			return nil, err
		}
		if ms != 0 {
			c.NotAfter = T(ms)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RevocableACMECertificates lists the certificates with a valid version that
// only the ACME account of this CA profile can still revoke, the longest valid
// one first. A version whose revocation was requested is not among them.
func RevocableACMECertificates(ctx context.Context, q Querier, caProfileID string, now time.Time) ([]ProfileCertificate, error) {
	return profileCertificates(ctx, q, `SELECT c.id,c.name,max(v.not_after_ms) FROM versions v
		JOIN certificates c ON c.id=v.certificate_id
		JOIN acme_orders o ON o.id=v.order_id AND o.certificate_id=v.certificate_id
		JOIN ca_profiles ca ON ca.id=o.ca_profile_id
		WHERE ca.id=? AND o.state='valid' AND ca.account_url<>'' AND o.account_url=ca.account_url AND ca.account_key_secret_id<>'' AND v.not_after_ms>?
		AND NOT EXISTS(SELECT 1 FROM acme_revocations r WHERE r.fingerprint=v.fingerprint)
		GROUP BY c.id ORDER BY 3 DESC,2`, caProfileID, Ms(now))
}

// ProfilesWithHistory lists the CA and DNS profiles that records refer to. They
// can be retired but not deleted. A certificate for an outside key has no DNS
// profile: its list is a JSON null, which json_each gives as one empty value.
func ProfilesWithHistory(ctx context.Context, q Querier) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT ca_profile_id FROM (SELECT ca_profile_id FROM certificates UNION SELECT value FROM certificates,json_each(dns_profile_ids)
		UNION SELECT ca_profile_id FROM versions
		UNION SELECT ca_profile_id FROM acme_orders UNION SELECT ca_profile_id FROM adcs_requests UNION SELECT dns_profile_id FROM dns_records
		UNION SELECT ca_profile_id FROM ca_reissues UNION SELECT target_ca_profile_id FROM ca_reissues
		UNION SELECT ca_profile_id FROM certificate_templates
		UNION SELECT id FROM ca_profiles WHERE account_url<>'' OR account_key_secret_id<>'' OR abandoned_orders<>0) WHERE ca_profile_id IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// NamesOfDNSProfile lists the names of all certificates that use a DNS profile.
func NamesOfDNSProfile(ctx context.Context, q Querier, id string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT n.value FROM certificates c,json_each(c.dns_profile_ids) p,json_each(c.names) n WHERE p.value=? ORDER BY 1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// ProfileLeftRecord is a DNS record that an order left at a DNS provider.
type ProfileLeftRecord struct{ Name, Value, Certificate, JobID string }

// ProfileLeftRecords lists the records only this DNS profile can remove.
func ProfileLeftRecords(ctx context.Context, q Querier, dnsProfileID string) ([]ProfileLeftRecord, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT rtrim(r.name,'.'),r.value,c.name,o.job_id FROM dns_records r
		JOIN acme_orders o ON o.id=r.order_id JOIN certificates c ON c.id=o.certificate_id
		WHERE r.dns_profile_id=? AND r.state<>'removed' ORDER BY 3,1,2`, dnsProfileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProfileLeftRecord
	for rows.Next() {
		var r ProfileLeftRecord
		if err := rows.Scan(&r.Name, &r.Value, &r.Certificate, &r.JobID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RetiredError says that a CA or a DNS provider takes no new work, and what to
// do instead.
type RetiredError struct {
	Name  string
	Since time.Time
}

func (e *RetiredError) Error() string {
	return fmt.Sprintf("%s was retired on %s and can no longer be used. Choose another one, or add a new one", e.Name, e.Since.UTC().Format("2006-01-02"))
}

// ForWork refuses a retired CA.
func (p CAProfile) ForWork() error { return forWork(p.Name, p.Retired) }

// ForWork refuses a retired DNS provider.
func (p DNSProfile) ForWork() error { return forWork(p.Name, p.Retired) }

func forWork(name string, retired time.Time) error {
	if retired.IsZero() {
		return nil
	}
	return &RetiredError{name, retired}
}

// CAForWork is GetCAProfile for everything that leads to a certificate. It is
// the one place that says whether a CA may be used for that, so every issuance
// gets its CA here, and so does every form that names one. Revocation,
// revocation lists and the delivery of a stored version go on after a CA was
// retired and use GetCAProfile. A CA of VERNIMP is not retired as a profile: it
// signs with its active generation or not at all.
func CAForWork(ctx context.Context, q Querier, id string) (CAProfile, error) {
	p, err := GetCAProfile(ctx, q, id)
	if err == nil {
		err = p.ForWork()
	}
	return p, err
}

// DNSForWork is CAForWork for a DNS provider.
func DNSForWork(ctx context.Context, q Querier, id string) (DNSProfile, error) {
	p, err := GetDNSProfile(ctx, q, id)
	if err == nil {
		err = p.ForWork()
	}
	return p, err
}

// ProfileRecordsRemoved closes the records of a DNS profile that a person
// removed at the provider.
func ProfileRecordsRemoved(ctx context.Context, tx *sql.Tx, dnsProfileID string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE dns_records SET state='removed',updated_ms=? WHERE dns_profile_id=? AND state<>'removed'`, Ms(now), dnsProfileID)
	return err
}

// RetireDNSProfile ends the use of a DNS profile and deletes its credential,
// with copies that were replaced before. The status stops all use at once, also
// in places that know nothing of retirement.
func RetireDNSProfile(ctx context.Context, tx *sql.Tx, id, purpose string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `UPDATE dns_profiles SET retired_ms=?,credential_secret_id='',status='credential_rejected',status_detail='Retired' WHERE id=?`, Ms(now), id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE object_id=? AND purpose=?`, id, purpose)
	return err
}

// RetireCAProfile is RetireDNSProfile for a CA profile: its ACME account, its
// EAB credential and the agents it issued through.
func RetireCAProfile(ctx context.Context, tx *sql.Tx, id, accountPurpose, eabPurpose string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `UPDATE ca_profiles SET retired_ms=?,account_url='',account_key_secret_id='',eab_kid='',eab_hmac_secret_id='',eab_refused=0,
		status='credential_rejected',status_detail='Retired' WHERE id=?`, Ms(now), id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM adcs_profile_agents WHERE ca_profile_id=?`, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE object_id=? AND purpose IN (?,?)`, id, accountPurpose, eabPurpose)
	return err
}

// OpenAlertConditions lists the conditions with an open alert on one object.
func OpenAlertConditions(ctx context.Context, q Querier, objectType, objectID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT condition FROM alerts WHERE object_type=? AND object_id=? AND state='open' ORDER BY condition`, objectType, objectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ProfileNameRetired reports whether the CA or DNS profile of this name is retired.
func ProfileNameRetired(ctx context.Context, q Querier, dns bool, name string) (retired bool, err error) {
	query := `SELECT EXISTS(SELECT 1 FROM ca_profiles WHERE name=? AND retired_ms IS NOT NULL)`
	if dns {
		query = `SELECT EXISTS(SELECT 1 FROM dns_profiles WHERE name=? AND retired_ms IS NOT NULL)`
	}
	err = q.QueryRowContext(ctx, query, name).Scan(&retired)
	return retired, err
}
