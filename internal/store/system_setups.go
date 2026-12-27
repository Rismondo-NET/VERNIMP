package store

import (
	"context"
	"encoding/json"
	"time"
)

// States of a system setup. A draft waits for the confirmation of its review;
// an open one still has steps to do or to watch.
const (
	SetupDraft    = "draft"
	SetupOpen     = "open"
	SetupFinished = "finished"
)

// SetupPlace is one place that shall receive the certificate.
type SetupPlace struct {
	Kind      string            `json:"kind"`
	Params    map[string]string `json:"params"`
	Endpoints []Endpoint        `json:"endpoints"`
	// BindingID and ConsumerID are set once the place is paired. A pairing that
	// is gone later was removed by somebody and is not made again.
	BindingID  string `json:"bindingId,omitempty"`
	ConsumerID string `json:"consumerId,omitempty"`
	// Replaced is what the review said is lost here. Only the server writes it.
	Replaced *Replaced `json:"replaced,omitempty"`
	// KeepsKey is the key policy of the certificate there, if the place takes no
	// other key. It counts also where nothing is lost. Only the server writes it.
	KeepsKey string `json:"keepsKey,omitempty"`
	// Before is the certificate that an option of the place names, for a kind
	// whose binding covers several services. Only the server writes it.
	Before *SetupBefore `json:"before,omitempty"`
	// Window is the maintenance window that the last confirmed review showed for
	// the place, as BindingInput.Window. Only the server writes it.
	Window string `json:"window,omitempty"`
}

// SetupBefore is a certificate that services of a computer use and that a
// delivery replaces, as the last inspection had it when the plan was saved. It
// stays the same afterwards, so a review does not change with each inspection.
type SetupBefore struct {
	Name     string    `json:"name"`
	Issuer   string    `json:"issuer"`
	NotAfter time.Time `json:"notAfter"`
	// Names are its DNS names. The agent reports only some; then MoreNames is set.
	Names     []string `json:"names"`
	MoreNames bool     `json:"moreNames"`
	// UsedBy use it now, by their settings. CanChange do not, and can take the new
	// one by themselves.
	UsedBy    []SetupService `json:"usedBy"`
	CanChange []SetupService `json:"canChange"`
}

// SetupService is one service that a delivery can change. All of it is part of
// what a person agrees to.
type SetupService struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"` // front, hub, send or mail
	Name  string `json:"name"`
	Ports []int  `json:"ports"`
	// Named: its settings name the certificate by issuer and subject. VERNIMP does
	// not change that, so the new one needs the same.
	Named bool `json:"named"`
}

// KeyOnComputer is the value of SetupPlan.KeyOn.
const KeyOnComputer = "computer"

// SetupPlan is what the person chose. Either CertificateID names a certificate
// that exists, or the names and profiles describe a new one. With an existing
// one Names are those the system uses today.
type SetupPlan struct {
	Places        []SetupPlace `json:"places"`
	CertificateID string       `json:"certificateId,omitempty"`
	Names         []string     `json:"names,omitempty"`
	CAProfileID   string       `json:"caProfileId,omitempty"`
	DNSProfileIDs []string     `json:"dnsProfileIds,omitempty"`
	// KeyOn is KeyOnComputer if the computer makes the private key of the new
	// certificate and keeps it. Otherwise VERNIMP makes it.
	KeyOn string `json:"keyOn,omitempty"`
	// Unattended asks for the standing approval of renewal and delivery where
	// production needs one.
	Unattended bool `json:"unattended"`
}

// SetupProblem is why a step was refused.
type SetupProblem struct {
	Step     string         `json:"step,omitempty"`
	Place    int            `json:"place"`
	Message  string         `json:"message,omitempty"`
	Code     string         `json:"code,omitempty"`
	Evidence map[string]any `json:"evidence,omitempty"`
}

// SystemSetup is one run of "Secure a system".
type SystemSetup struct {
	ID, AuthorID, OwnerTeamID, ConnectionProfileID, CertificateID string
	Plan                                                          SetupPlan
	State                                                         string
	Problem                                                       SetupProblem
	Created, Updated                                              time.Time
}

const setupCols = `id,author_id,owner_team_id,connection_profile_id,certificate_id,plan,state,problem,created_ms,updated_ms`

func scanSetup(r interface{ Scan(...any) error }) (SystemSetup, error) {
	var s SystemSetup
	var plan, problem string
	var created, updated int64
	err := r.Scan(&s.ID, &s.AuthorID, &s.OwnerTeamID, &s.ConnectionProfileID, &s.CertificateID, &plan, &s.State, &problem, &created, &updated)
	if err != nil {
		return s, err
	}
	s.Created, s.Updated = T(created), T(updated)
	if err := json.Unmarshal([]byte(plan), &s.Plan); err != nil {
		return s, err
	}
	return s, json.Unmarshal([]byte(problem), &s.Problem)
}

// CreateSystemSetup stores a new draft.
func CreateSystemSetup(ctx context.Context, q Querier, s SystemSetup) error {
	_, err := q.ExecContext(ctx, `INSERT INTO system_setups(`+setupCols+`) VALUES(?,?,?,?,?,?,?,'{}',?,?)`,
		s.ID, s.AuthorID, s.OwnerTeamID, s.ConnectionProfileID, s.CertificateID, jsonString(s.Plan), s.State, Ms(s.Created), Ms(s.Updated))
	return mapUnique(err)
}

// GetSystemSetup reads one setup.
func GetSystemSetup(ctx context.Context, q Querier, id string) (SystemSetup, error) {
	s, err := scanSetup(q.QueryRowContext(ctx, `SELECT `+setupCols+` FROM system_setups WHERE id=?`, id))
	return s, notFound(err)
}

// ListUnfinishedSetups returns drafts and open setups, newest first.
func ListUnfinishedSetups(ctx context.Context, q Querier) ([]SystemSetup, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+setupCols+` FROM system_setups WHERE state<>'finished' ORDER BY updated_ms DESC,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SystemSetup
	for rows.Next() {
		s, err := scanSetup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// UpdateSystemSetup saves the author, plan, state and problem. The certificate
// has its own rule, see SetSetupCertificate.
func UpdateSystemSetup(ctx context.Context, q Querier, s SystemSetup) error {
	r, err := q.ExecContext(ctx, `UPDATE system_setups SET author_id=?,owner_team_id=?,connection_profile_id=?,plan=?,state=?,problem=?,updated_ms=? WHERE id=?`,
		s.AuthorID, s.OwnerTeamID, s.ConnectionProfileID, jsonString(s.Plan), s.State, jsonString(s.Problem), Ms(s.Updated), s.ID)
	return changedOne(r, err)
}

// SetSetupCertificate records the certificate of an open setup that has none.
func SetSetupCertificate(ctx context.Context, q Querier, id, certificateID string) error {
	r, err := q.ExecContext(ctx, `UPDATE system_setups SET certificate_id=? WHERE id=? AND state='open' AND certificate_id=''`, certificateID, id)
	return changedOne(r, err)
}

// DeleteSystemSetup removes the plan. Everything that was created stays.
func DeleteSystemSetup(ctx context.Context, q Querier, id string) error {
	r, err := q.ExecContext(ctx, `DELETE FROM system_setups WHERE id=?`, id)
	return changedOne(r, err)
}

// KnownLeaf is a certificate this database holds a copy of.
type KnownLeaf struct{ Fingerprint, PEM, CertificateID string }

// KnownLeaves finds copies of the certificates with these fingerprints: own
// versions first, then what a scan saw.
func KnownLeaves(ctx context.Context, q Querier, fingerprints []string) ([]KnownLeaf, error) {
	rows, err := q.QueryContext(ctx, `SELECT v.fingerprint,v.leaf_pem,v.certificate_id FROM versions v JOIN json_each(?1) w ON v.fingerprint=w.value
		UNION ALL
		SELECT s.fingerprint,s.chain_pem,'' FROM discovery_sightings s WHERE s.fingerprint IN (SELECT value FROM json_each(?1)) GROUP BY s.fingerprint`, jsonString(fingerprints))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KnownLeaf
	for rows.Next() {
		var l KnownLeaf
		if err := rows.Scan(&l.Fingerprint, &l.PEM, &l.CertificateID); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}
