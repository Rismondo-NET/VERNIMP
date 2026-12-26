package store

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// Category is where a certificate is shown and counted. Each is in exactly one.
type Category string

const (
	Services Category = "services" // servers and services, and everything that is not surely a device
	Devices  Category = "devices"  // clients and devices
)

// Why a certificate that a device got through a profile is shown with the
// servers and services. A purpose stands for itself, see pki.Purpose.
const (
	KeptNotIssued    = "not_issued"
	KeptOnSystem     = "system"
	KeptRegistration = "registration"
	KeptConsole      = "console"
	KeptWatched      = "watched"
)

// CategoryFacts is what decides about the category of one certificate.
type CategoryFacts struct {
	Protocol     string      // scep or est, empty when no such profile issued it
	Purpose      pki.Purpose // of the current version, empty without one
	OnSystem     bool        // delivered to a system, or a service on one uses it
	Registration bool        // devices of a profile enroll with it
	Console      bool        // the console answers with it
	Watched      bool        // a watched address belongs to it
}

// Decide is the only rule for the category. Lists, counts, search, reports,
// messages and exports ask for its result and have none of their own. What is
// not known to be a device stays with the servers and services, where a problem
// is seen first.
func (f CategoryFacts) Decide() (category Category, reason string) {
	switch {
	case f.Protocol == "":
		return Services, ""
	case f.Purpose == "":
		return Services, KeptNotIssued
	case f.OnSystem:
		return Services, KeptOnSystem
	case f.Registration:
		return Services, KeptRegistration
	case f.Console:
		return Services, KeptConsole
	case f.Watched:
		return Services, KeptWatched
	case f.Purpose != pki.PurposeClient:
		return Services, string(f.Purpose)
	}
	return Devices, ""
}

// Enrolled is a certificate that a device got through a SCEP or EST profile.
type Enrolled struct {
	Category    Category
	Reason      string // why it is with the servers and services
	Protocol    string
	ProfileID   string
	ProfileName string
	// Report is what Intune said to the last report about it: "", pending, sent
	// or failed. Sent means accepted, not that a device has the certificate.
	Report string
}

// Categories decides about several certificates at once, about all of them for
// nil. One that no profile issued has no entry and is a service, see CategoryOf.
//
// The newest version that may be used decides. A renewal that is pending or
// withheld changes nothing, one that arrived can change the category. An ended
// version still decides, and after a version is deleted the newest that is left.
func Categories(ctx context.Context, q Querier, ids []string) (map[string]Enrolled, error) {
	rows, err := q.QueryContext(ctx, `WITH enrolled AS MATERIALIZED (
			SELECT certificate_id id,min(rowid) first FROM scep_requests
			WHERE certificate_id IS NOT NULL AND (?1 IS NULL OR certificate_id IN (SELECT value FROM json_each(?1))) GROUP BY certificate_id),
		used AS MATERIALIZED (
			SELECT json_extract(u.value,'$.fingerprint') fingerprint FROM worker_hosts h, json_each(COALESCE(NULLIF(h.certificates_in_use,''),'[]')) u
			WHERE h.state='active' AND h.deleted_ms IS NULL AND json_array_length(u.value,'$.places')>0)
		SELECT c.id,p.id,p.name,COALESCE(NULLIF(json_extract(p.policy,'$.protocol'),''),'scep'),
			COALESCE((SELECT n.report_state FROM scep_requests n WHERE n.certificate_id=c.id AND n.state='issued' ORDER BY n.created_ms DESC,n.rowid DESC LIMIT 1),''),
			v.id IS NOT NULL,v.purpose,CASE WHEN v.purpose IS NULL THEN v.leaf_pem END,
			EXISTS(SELECT 1 FROM bindings WHERE certificate_id=c.id)
				OR EXISTS(SELECT 1 FROM versions WHERE certificate_id=c.id AND fingerprint IN (SELECT fingerprint FROM used)),
			c.id IN (SELECT json_extract(policy,'$.registrationCertificateId') FROM scep_profiles WHERE json_extract(policy,'$.registrationCertificateId') IS NOT NULL),
			EXISTS(SELECT 1 FROM versions WHERE certificate_id=c.id AND (id IN (SELECT version_id FROM console_selections) OR fingerprint IN (SELECT fingerprint FROM console_selections))),
			EXISTS(SELECT 1 FROM monitored_endpoints WHERE certificate_id=c.id)
		FROM enrolled e CROSS JOIN certificates c ON c.id=e.id JOIN scep_requests r ON r.rowid=e.first JOIN scep_profiles p ON p.id=r.profile_id
		LEFT JOIN versions v ON v.id=`+CurrentVersionID, categoryIDs(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Enrolled{}
	for rows.Next() {
		var id string
		var e Enrolled
		var f CategoryFacts
		var issued bool
		var purpose, leaf sql.NullString
		if err := rows.Scan(&id, &e.ProfileID, &e.ProfileName, &e.Protocol, &e.Report, &issued, &purpose, &leaf, &f.OnSystem, &f.Registration, &f.Console, &f.Watched); err != nil {
			return nil, err
		}
		f.Protocol, f.Registration = e.Protocol, f.Registration || RegistrationOnly(id)
		if f.Purpose = pki.Purpose(purpose.String); issued && f.Purpose == "" {
			f.Purpose = pki.PurposeOfPEM(leaf.String)
		}
		e.Category, e.Reason = f.Decide()
		out[id] = e
	}
	return out, rows.Err()
}

func categoryIDs(ids []string) any {
	if ids == nil {
		return nil
	}
	return jsonString(ids)
}

// CategoryOf is the category of one certificate in the answer of Categories.
func CategoryOf(all map[string]Enrolled, id string) Category {
	if e, ok := all[id]; ok {
		return e.Category
	}
	return Services
}

const (
	purposeStep  = 200 // versions in one transaction
	purposeSteps = 20  // transactions in one pass
)

// FillPurposes reads the purpose of versions from before migration 0170. Each
// step is a short transaction of its own, so nothing waits for all of them, and
// a pass without such a version writes nothing.
func FillPurposes(ctx context.Context, db *DB) error {
	for range purposeSteps {
		read, err := versionsWithoutPurpose(ctx, db.SQL())
		if err != nil || len(read) == 0 {
			return err
		}
		if err := db.Tx(ctx, func(tx *sql.Tx) error {
			for id, purpose := range read {
				if _, err := tx.ExecContext(ctx, `UPDATE versions SET purpose=? WHERE id=? AND purpose IS NULL`, string(purpose), id); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func versionsWithoutPurpose(ctx context.Context, q Querier) (map[string]pki.Purpose, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,leaf_pem FROM versions WHERE purpose IS NULL LIMIT ?`, purposeStep)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]pki.Purpose{}
	for rows.Next() {
		var id, leaf string
		if err := rows.Scan(&id, &leaf); err != nil {
			return nil, err
		}
		out[id] = pki.PurposeOfPEM(leaf)
	}
	return out, rows.Err()
}
