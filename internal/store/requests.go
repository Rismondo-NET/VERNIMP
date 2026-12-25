package store

import (
	"context"
	"encoding/json"
	"time"
)

const (
	RequestNew    = "new_certificate"
	RequestRenew  = "renew"
	RequestRevoke = "revoke"

	RequestSubmitted = "submitted"
	RequestApproved  = "approved"
	RequestRejected  = "rejected"
	RequestRunning   = "running"
	RequestDone      = "done"
	RequestFailed    = "failed"
)

type RequestInput struct {
	CertificateID     string   `json:"certificateId"`
	CertificateName   string   `json:"certificateName"`
	VersionID         string   `json:"versionId"`
	Names             []string `json:"names"`
	CAProfileID       string   `json:"caProfileId"`
	DNSProfileIDs     []string `json:"dnsProfileIds"`
	ConsumerID        string   `json:"consumerId"`
	ConsumerName      string   `json:"consumerName,omitempty"`
	ConnectionID      string   `json:"connectionId,omitempty"`
	TemplateID        string   `json:"templateId,omitempty"`
	TemplateVersionID string   `json:"templateVersionId,omitempty"`
	KeyPolicy         string   `json:"keyPolicy,omitempty"`
	Preauthorized     bool     `json:"preauthorized,omitempty"`
}

type CertificateRequest struct {
	Progress, BindingID, DeliveryID                   string
	ID, RequesterID, TeamID, Kind, State, Environment string
	Production                                        bool
	Input                                             RequestInput
	CSR                                               []byte
	ReviewerID, ActingTeamID, ApprovalID              string
	JobID, ResultVersionID, Reason                    string
	Created, Updated                                  time.Time
	RequesterName                                     string
	RequesterHasTeamGrant                             bool
	// PolicyVersion is the version of its VERNIMP CA's policy. The approval of a
	// request is given under the one that its reviewer saw.
	PolicyVersion string
}

const requestCols = `id,requester_id,team_id,kind,state,environment,production,input,
	COALESCE(reviewer_id,''),COALESCE(acting_team_id,''),approval_id,job_id,result_version_id,reason,created_ms,updated_ms,
	COALESCE((SELECT COALESCE(NULLIF(u.display_name,''),u.username) FROM users u WHERE u.id=certificate_requests.requester_id),'Unknown account'),
	COALESCE((SELECT json_array(p.progress,p.binding_id,p.deployment_id) FROM request_progress p
 JOIN consumers c ON c.id=p.consumer_id JOIN certificates cert ON cert.id=p.certificate_id
 WHERE p.request_id=certificate_requests.id AND p.issue_job_id=certificate_requests.job_id
 AND c.owner_team_id=certificate_requests.team_id AND cert.owner_team_id=certificate_requests.team_id
 AND c.connection_profile_id=p.connection_id
 AND p.certificate_id=json_extract(certificate_requests.input,'$.certificateId')
 AND p.consumer_id=json_extract(certificate_requests.input,'$.consumerId')
 AND p.connection_id=json_extract(certificate_requests.input,'$.connectionId')
 AND (certificate_requests.result_version_id='' OR p.version_id=certificate_requests.result_version_id)),
 (SELECT json_array('changed','','') FROM request_links WHERE request_id=certificate_requests.id),'[]'),
 EXISTS (SELECT 1 FROM users u JOIN team_member_sources m ON m.team_id=certificate_requests.team_id
		WHERE u.id=certificate_requests.requester_id AND u.disabled=0 AND ` + teamMemberSQL + `),
	COALESCE((SELECT v.id FROM issuing_ca_policy_versions v WHERE v.ca_profile_id=COALESCE(
		(SELECT ca_profile_id FROM certificates WHERE id=json_extract(certificate_requests.input,'$.certificateId')),
		json_extract(certificate_requests.input,'$.caProfileId')) ORDER BY v.revision DESC LIMIT 1),'')`

func scanRequest(row interface{ Scan(...any) error }) (CertificateRequest, error) {
	var req CertificateRequest
	var input, progress string
	var created, updated int64
	err := row.Scan(&req.ID, &req.RequesterID, &req.TeamID, &req.Kind, &req.State, &req.Environment, &req.Production, &input,
		&req.ReviewerID, &req.ActingTeamID, &req.ApprovalID, &req.JobID, &req.ResultVersionID, &req.Reason, &created, &updated,
		&req.RequesterName, &progress, &req.RequesterHasTeamGrant, &req.PolicyVersion)
	if err != nil {
		return req, notFound(err)
	}
	req.Created, req.Updated = T(created), T(updated)
	if err := json.Unmarshal([]byte(input), &req.Input); err != nil {
		return req, err
	}
	if req.Input.ConsumerID != "" && req.State == RequestDone {
		var p [3]string
		if err := json.Unmarshal([]byte(progress), &p); err != nil {
			return req, err
		}
		req.Progress, req.BindingID, req.DeliveryID = p[0], p[1], p[2]
		if req.Progress == "" {
			req.Progress = "issued"
		}
	}
	return req, nil
}

func GetCertificateRequest(ctx context.Context, q Querier, id string) (CertificateRequest, error) {
	return scanRequest(q.QueryRowContext(ctx, `SELECT `+requestCols+` FROM certificate_requests WHERE id=?`, id))
}

func RequestCSR(ctx context.Context, q Querier, id string) ([]byte, error) {
	var der []byte
	err := q.QueryRowContext(ctx, `SELECT csr_der FROM certificate_requests WHERE id=?`, id).Scan(&der)
	return der, notFound(err)
}

func SetCertificatePublicCSR(ctx context.Context, q Querier, certID string, der []byte) error {
	_, err := q.ExecContext(ctx, `INSERT INTO certificate_public_csrs(certificate_id,der) VALUES(?,?)`, certID, der)
	return err
}

// ReplaceCertificatePublicCSR is for a client that enrolls again with another
// key. The caller has checked that no order can still use the previous CSR.
func ReplaceCertificatePublicCSR(ctx context.Context, q Querier, certID string, der []byte) error {
	_, err := q.ExecContext(ctx, `INSERT INTO certificate_public_csrs(certificate_id,der) VALUES(?,?)
		ON CONFLICT(certificate_id) DO UPDATE SET der=excluded.der`, certID, der)
	return err
}

// HasCertificatePublicCSR checks custody before first issuance without reading the CSR.
func HasCertificatePublicCSR(ctx context.Context, q Querier, certID string) (bool, error) {
	held, err := PublicCSRHolders(ctx, q, []string{certID})
	return held[certID], err
}

// PublicCSRHolders is HasCertificatePublicCSR for several certificates.
func PublicCSRHolders(ctx context.Context, q Querier, certIDs []string) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT certificate_id FROM certificate_public_csrs WHERE certificate_id IN (SELECT value FROM json_each(?))`, jsonString(certIDs))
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

func CertificatePublicCSR(ctx context.Context, q Querier, certID string) ([]byte, error) {
	var der []byte
	err := q.QueryRowContext(ctx, `SELECT der FROM certificate_public_csrs WHERE certificate_id=?`, certID).Scan(&der)
	return der, notFound(err)
}

func PortalVersionByJob(ctx context.Context, q Querier, jobID string) (Version, error) {
	v, err := GetVersionByOrder(ctx, q, jobID)
	if err != ErrNotFound {
		return v, err
	}
	var orderID string
	if err := q.QueryRowContext(ctx, `SELECT o.id FROM acme_orders o JOIN versions v ON v.order_id=o.id WHERE o.job_id=?`, jobID).Scan(&orderID); err != nil {
		return v, notFound(err)
	}
	return GetVersionByOrder(ctx, q, orderID)
}

func CountOpenRequests(ctx context.Context, q Querier, requester string) (int, error) {
	var count int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM certificate_requests WHERE requester_id=? AND state IN ('submitted','approved','running')`, requester).Scan(&count)
	return count, err
}

func InsertCertificateRequest(ctx context.Context, q Querier, req CertificateRequest) error {
	_, err := q.ExecContext(ctx, `INSERT INTO certificate_requests(id,requester_id,team_id,kind,state,environment,production,input,csr_der,created_ms,updated_ms)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, req.ID, req.RequesterID, req.TeamID, req.Kind, req.State, req.Environment,
		req.Production, jsonString(req.Input), req.CSR, Ms(req.Created), Ms(req.Updated))
	return mapUnique(err)
}

func UpdateCertificateRequest(ctx context.Context, q Querier, req CertificateRequest, previous string) error {
	res, err := q.ExecContext(ctx, `UPDATE certificate_requests SET state=?,reviewer_id=NULLIF(?,''),acting_team_id=NULLIF(?,''),approval_id=?,
		result_version_id=?,reason=?,updated_ms=? WHERE id=? AND state=? AND job_id=?`, req.State, req.ReviewerID, req.ActingTeamID, req.ApprovalID,
		req.ResultVersionID, req.Reason, Ms(req.Updated), req.ID, previous, req.JobID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return ErrConflict
	}
	return err
}

// requestVisible selects what a person who is not a global administrator sees: their
// own requests, and those of the teams they review.
const requestVisible = `(requester_id=? OR (production=0 AND team_id IN (SELECT value FROM json_each(?))))`

// ListCertificateRequests limits visible rows in the query, before ordering.
func ListCertificateRequests(ctx context.Context, q Querier, requester string, reviewTeams []string, globalAdmin bool) ([]CertificateRequest, error) {
	return listCertificateRequests(ctx, q, `? OR `+requestVisible+`
		ORDER BY created_ms DESC,id DESC`, globalAdmin, requester, jsonString(reviewTeams))
}

// CountRequestsToReview counts the requests that wait for the decision of this
// person. Nobody decides about a request of their own.
func CountRequestsToReview(ctx context.Context, q Querier, person string, reviewTeams []string, globalAdmin bool) (n int, err error) {
	err = q.QueryRowContext(ctx, `SELECT COUNT(*) FROM certificate_requests WHERE state='submitted' AND requester_id<>? AND (? OR `+requestVisible+`)`,
		person, globalAdmin, person, jsonString(reviewTeams)).Scan(&n)
	return n, err
}

func RunningCertificateRequests(ctx context.Context, q Querier) ([]CertificateRequest, error) {
	// A failed request may observe its own job again. It cannot be
	// dispatched a second time because the job ID is already recorded.
	return listCertificateRequests(ctx, q, `(state IN ('approved','running') OR
 (state='failed' AND job_id<>'' AND EXISTS (SELECT 1 FROM jobs j
  WHERE j.id=certificate_requests.job_id AND j.subject_id=json_extract(certificate_requests.input,'$.certificateId')
  AND j.state IN ('queued','running','succeeded'))))
 ORDER BY updated_ms,id LIMIT 50`)
}

func listCertificateRequests(ctx context.Context, q Querier, where string, args ...any) ([]CertificateRequest, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+requestCols+` FROM certificate_requests WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CertificateRequest{}
	for rows.Next() {
		req, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, req)
	}
	return out, rows.Err()
}

// OpenRequests are the requests that still want a certificate from a CA.
func OpenRequests(ctx context.Context, q Querier, caID string) ([]CertificateRequest, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+requestCols+` FROM certificate_requests
		WHERE state IN ('submitted','approved','running') AND kind<>'revoke'
			AND COALESCE((SELECT ca_profile_id FROM certificates WHERE id=json_extract(input,'$.certificateId')),json_extract(input,'$.caProfileId'))=? ORDER BY created_ms,id`, caID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CertificateRequest
	for rows.Next() {
		req, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, req)
	}
	return out, rows.Err()
}
