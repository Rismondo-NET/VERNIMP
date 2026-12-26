package store

import (
	"context"
	"encoding/json"
	"slices"
	"time"
)

const CASourceADCS = "adcs-agent"

// MaxADCSAgents bounds the agents of one AD CS profile.
const MaxADCSAgents = 8

// ADCSProfile holds the enrollment settings for an agent-backed CA profile.
type ADCSProfile struct {
	// HostID is the agent chosen with the CA. An approval that names no agent
	// covers it alone, so it does not follow the order of HostIDs.
	HostID string `json:"-"`
	// HostIDs are the agents in the order they are used.
	HostIDs            []string `json:"hostIds"`
	CAConfig           string   `json:"caConfig"`
	Template           string   `json:"template"`
	AllowedNames       []string `json:"allowedNames"`
	AllowedSuffixes    []string `json:"allowedSuffixes"`
	RenewalDays        int      `json:"renewalDays"`
	AllowClientAuth    bool     `json:"allowClientAuth"`
	EnrollmentRevision int      `json:"-"`
}

func GetADCSProfile(ctx context.Context, q Querier, id string) (ADCSProfile, error) {
	var p ADCSProfile
	var names, suffixes string
	err := q.QueryRowContext(ctx, `SELECT host_id,ca_config,template,allowed_names,allowed_suffixes,renewal_days,allow_client_auth,enrollment_revision
		FROM adcs_profiles WHERE ca_profile_id=?`, id).
		Scan(&p.HostID, &p.CAConfig, &p.Template, &names, &suffixes, &p.RenewalDays, &p.AllowClientAuth, &p.EnrollmentRevision)
	if err != nil {
		return p, notFound(err)
	}
	if err = json.Unmarshal([]byte(names), &p.AllowedNames); err != nil {
		return p, err
	}
	if err = json.Unmarshal([]byte(suffixes), &p.AllowedSuffixes); err != nil {
		return p, err
	}
	if p.HostIDs, err = ADCSAgents(ctx, q, id); err == nil && len(p.HostIDs) == 0 {
		p.HostIDs = []string{p.HostID}
	}
	return p, err
}

// ADCSAgents lists the agents of a profile in the order they are used.
func ADCSAgents(ctx context.Context, q Querier, id string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT host_id FROM adcs_profile_agents WHERE ca_profile_id=? ORDER BY position`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, err
		}
		out = append(out, host)
	}
	return out, rows.Err()
}

// PutADCSProfile stores the profile and replaces its agents. HostID defaults to
// the first agent. Another agent alone starts no new enrollment revision: it
// cannot change a certificate that the CA issued with unsuitable settings.
func PutADCSProfile(ctx context.Context, q Querier, id string, p ADCSProfile, rootsChanged bool) error {
	if p.HostID == "" && len(p.HostIDs) > 0 {
		p.HostID = p.HostIDs[0]
	}
	if len(p.HostIDs) == 0 {
		p.HostIDs = []string{p.HostID}
	}
	current, err := ADCSAgents(ctx, q, id)
	if err != nil {
		return err
	}
	names, _ := json.Marshal(append([]string{}, p.AllowedNames...))
	suffixes, _ := json.Marshal(append([]string{}, p.AllowedSuffixes...))
	_, err = q.ExecContext(ctx, `INSERT INTO adcs_profiles(ca_profile_id,host_id,ca_config,template,allowed_names,allowed_suffixes,renewal_days,allow_client_auth)
		VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(ca_profile_id) DO UPDATE SET host_id=excluded.host_id,ca_config=excluded.ca_config,template=excluded.template,
		allowed_names=excluded.allowed_names,allowed_suffixes=excluded.allowed_suffixes,renewal_days=excluded.renewal_days,allow_client_auth=excluded.allow_client_auth,
		enrollment_revision=enrollment_revision +
			(? OR (host_id,ca_config,template,allowed_names,allowed_suffixes,allow_client_auth) <>
			 (excluded.host_id,excluded.ca_config,excluded.template,excluded.allowed_names,excluded.allowed_suffixes,excluded.allow_client_auth))`,
		id, p.HostID, p.CAConfig, p.Template, string(names), string(suffixes), p.RenewalDays, p.AllowClientAuth, rootsChanged)
	if err != nil || slices.Equal(current, p.HostIDs) {
		return err
	}
	if _, err := q.ExecContext(ctx, `DELETE FROM adcs_profile_agents WHERE ca_profile_id=?`, id); err != nil {
		return err
	}
	for i, host := range p.HostIDs {
		if _, err := q.ExecContext(ctx, `INSERT INTO adcs_profile_agents(ca_profile_id,host_id,position) VALUES(?,?,?)`, id, host, i); err != nil {
			return err
		}
	}
	return nil
}

type ADCSStatus struct {
	// StartedAt records intent, before an agent can have contacted the CA.
	StartedAt *time.Time `json:"startedAt,omitempty"`
	// HostID and HostName are the agent that holds the request.
	HostID      string `json:"hostId,omitempty"`
	HostName    string `json:"hostName,omitempty"`
	State       string `json:"state"`
	RequestID   int32  `json:"requestId,omitempty"`
	Disposition string `json:"disposition,omitempty"`
	JobID       string `json:"jobId"`
	CanRecover  bool   `json:"canRecover,omitempty"`
	CandidateID bool   `json:"requestIdEnteredByOperator,omitempty"`
	// Device marks the request of a SCEP or EST device, which is never
	// submitted again.
	Device bool `json:"device,omitempty"`
	// CloseCase says why an administrator can close the request of a device.
	CloseCase string `json:"closeCase,omitempty"`
}

// ADCSDeviceVersion is the request with which a SCEP or EST device got a version
// from an AD CS CA. VERNIMP cannot revoke there, so an administrator revokes at
// the CA and records it on this request.
type ADCSDeviceVersion struct {
	ProfileID string `json:"profileId"`
	ID        string `json:"id"`
	RequestID int32  `json:"requestId,omitempty"` // at the CA
	Revoked   bool   `json:"revoked,omitempty"`
}

// ADCSDeviceVersions returns the requests of a certificate by version ID. It has
// no limit, unlike the history of a profile.
func ADCSDeviceVersions(ctx context.Context, q Querier, certificateID string) (map[string]*ADCSDeviceVersion, error) {
	rows, err := q.QueryContext(ctx, `SELECT q.version_id,q.profile_id,q.id,r.request_id,r.revoked_ms IS NOT NULL
		FROM scep_requests q JOIN adcs_requests r ON r.job_id=q.job_id WHERE q.certificate_id=? AND q.state='issued'`, certificateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*ADCSDeviceVersion{}
	for rows.Next() {
		var version string
		var v ADCSDeviceVersion
		if err := rows.Scan(&version, &v.ProfileID, &v.ID, &v.RequestID, &v.Revoked); err != nil {
			return nil, err
		}
		out[version] = &v
	}
	return out, rows.Err()
}

// A stopped order may still own the request at the CA even if a newer job failed.
const outstandingADCSJob = `SELECT r.job_id FROM adcs_requests r JOIN jobs j ON j.id=r.job_id
	WHERE j.subject_id=?1 AND j.kind='issue' AND j.state IN ('failed','needs_attention')
	AND r.state IN ('submitting','pending','unknown','parked') ORDER BY r.rowid LIMIT 1`

func OutstandingADCSJob(ctx context.Context, q Querier, certificateID string) (string, error) {
	var id string
	err := q.QueryRowContext(ctx, `SELECT COALESCE((`+outstandingADCSJob+`),'')`, certificateID).Scan(&id)
	return id, err
}

func LatestADCSStatus(ctx context.Context, q Querier, certificateID string) (*ADCSStatus, error) {
	var out ADCSStatus
	var started int64
	err := q.QueryRowContext(ctx, `SELECT r.submitted_ms,r.state,r.request_id,r.disposition,r.job_id,
		(r.state IN ('unknown','parked') AND r.request_id=0 OR r.operator_request_id=1) AND j.state IN ('failed','needs_attention'),
		r.operator_request_id=1,json_extract(j.params,'$.scep_profile') IS NOT NULL,COALESCE(r.host_id,''),COALESCE(NULLIF(h.display_name,''),h.hostname,'')
		FROM adcs_requests r JOIN jobs j ON j.id=r.job_id LEFT JOIN worker_hosts h ON h.id=r.host_id WHERE j.subject_id=?1
		ORDER BY j.state IN ('queued','running') DESC,r.job_id=(`+outstandingADCSJob+`) DESC,r.rowid DESC LIMIT 1`, certificateID).
		Scan(&started, &out.State, &out.RequestID, &out.Disposition, &out.JobID, &out.CanRecover, &out.CandidateID, &out.Device, &out.HostID, &out.HostName)
	if err != nil {
		return nil, notFound(err)
	}
	at := T(started)
	out.StartedAt = &at
	return &out, nil
}
