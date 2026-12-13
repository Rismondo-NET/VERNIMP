package store

import (
	"context"
	"encoding/json"
)

const CASourceADCS = "adcs-agent"

// ADCSProfile holds the enrollment settings for an agent-backed CA profile.
type ADCSProfile struct {
	HostID             string   `json:"hostId"`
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
	err = json.Unmarshal([]byte(suffixes), &p.AllowedSuffixes)
	return p, err
}

func PutADCSProfile(ctx context.Context, q Querier, id string, p ADCSProfile, rootsChanged bool) error {
	names, _ := json.Marshal(append([]string{}, p.AllowedNames...))
	suffixes, _ := json.Marshal(append([]string{}, p.AllowedSuffixes...))
	_, err := q.ExecContext(ctx, `INSERT INTO adcs_profiles(ca_profile_id,host_id,ca_config,template,allowed_names,allowed_suffixes,renewal_days,allow_client_auth)
		VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(ca_profile_id) DO UPDATE SET host_id=excluded.host_id,ca_config=excluded.ca_config,template=excluded.template,
		allowed_names=excluded.allowed_names,allowed_suffixes=excluded.allowed_suffixes,renewal_days=excluded.renewal_days,allow_client_auth=excluded.allow_client_auth,
		enrollment_revision=enrollment_revision +
			(? OR (host_id,ca_config,template,allowed_names,allowed_suffixes,allow_client_auth) <>
			 (excluded.host_id,excluded.ca_config,excluded.template,excluded.allowed_names,excluded.allowed_suffixes,excluded.allow_client_auth))`,
		id, p.HostID, p.CAConfig, p.Template, string(names), string(suffixes), p.RenewalDays, p.AllowClientAuth, rootsChanged)
	return err
}

type ADCSStatus struct {
	State       string `json:"state"`
	RequestID   int32  `json:"requestId,omitempty"`
	Disposition string `json:"disposition,omitempty"`
	JobID       string `json:"jobId"`
	CanRecover  bool   `json:"canRecover,omitempty"`
	CandidateID bool   `json:"requestIdEnteredByOperator,omitempty"`
}

func LatestADCSStatus(ctx context.Context, q Querier, certificateID string) (*ADCSStatus, error) {
	var out ADCSStatus
	err := q.QueryRowContext(ctx, `SELECT r.state,r.request_id,r.disposition,r.job_id,
		(r.state IN ('unknown','parked') AND r.request_id=0 OR r.operator_request_id=1) AND j.state IN ('failed','needs_attention'),
		r.operator_request_id=1
		FROM adcs_requests r JOIN jobs j ON j.id=r.job_id WHERE j.subject_id=?
		ORDER BY r.rowid DESC LIMIT 1`, certificateID).
		Scan(&out.State, &out.RequestID, &out.Disposition, &out.JobID, &out.CanRecover, &out.CandidateID)
	if err != nil {
		return nil, notFound(err)
	}
	return &out, nil
}
