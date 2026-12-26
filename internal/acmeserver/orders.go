package acmeserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type Order struct {
	ID          string       `json:"id"`
	ProfileID   string       `json:"profileId"`
	AccountID   string       `json:"accountId"`
	Identifiers []identifier `json:"identifiers"`
	Status      string       `json:"status"`
	Created     time.Time    `json:"createdAt"`
	Expires     time.Time    `json:"expires"`
	Problem     *Problem     `json:"error,omitempty"`
	VersionID   string       `json:"versionId,omitempty"`
	NotBefore   *time.Time   `json:"notBefore,omitempty"`
	NotAfter    *time.Time   `json:"notAfter,omitempty"`
	csrHash     string
}

const orderColumns = "id,profile_id,account_id,identifiers,created_ms,expires_ms,not_before_ms,not_after_ms,COALESCE(version_id,''),COALESCE(csr_hash,'')"

func scanOrder(row interface{ Scan(...any) error }, extra ...any) (Order, error) {
	var o Order
	var ids string
	var created, expires int64
	var before, after sql.NullInt64
	dest := []any{&o.ID, &o.ProfileID, &o.AccountID, &ids, &created, &expires, &before, &after, &o.VersionID, &o.csrHash}
	if err := row.Scan(append(dest, extra...)...); err != nil {
		return o, notFound(err)
	}
	if err := json.Unmarshal([]byte(ids), &o.Identifiers); err != nil {
		return o, err
	}
	o.Created, o.Expires = store.T(created), store.T(expires)
	if before.Valid {
		v := store.T(before.Int64)
		o.NotBefore = &v
	}
	if after.Valid {
		v := store.T(after.Int64)
		o.NotAfter = &v
	}
	return o, nil
}

func getOrder(ctx context.Context, q store.Querier, profile, id string) (Order, error) {
	return scanOrder(q.QueryRowContext(ctx, "SELECT "+orderColumns+" FROM acmes_orders WHERE profile_id=? AND id=?", profile, id))
}

func (s *Server) ownedOrder(r signedRequest, id string) (Order, error) {
	o, err := getOrder(r.ctx, r.tx, r.profile.ID, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && o.AccountID != r.account.ID) {
		return o, unauthorized
	}
	return o, err
}

func (s *Server) newOrder(r signedRequest) (response, error) {
	var in struct {
		Identifiers []identifier `json:"identifiers"`
		NotBefore   *time.Time   `json:"notBefore"`
		NotAfter    *time.Time   `json:"notAfter"`
	}
	if err := strictJSON(r.payload, &in); err != nil {
		return response{}, malformed("invalid new order payload")
	}
	if err := s.requireWork(r.ctx, r.tx); err != nil {
		return response{}, err
	}
	if err := s.checkEnvironment(r.ctx, r.tx, r.profile); err != nil {
		return response{}, err
	}
	grant, err := s.enrollmentGrant(r.ctx, r.tx, r.profile, r.account.EABID)
	if err != nil {
		return response{}, err
	}
	now := s.now()
	if err := checkLimit(r.ctx, r.tx, "orders", r.profile, r.account.ID, now); err != nil {
		return response{}, err
	}
	if err := checkLimit(r.ctx, r.tx, "validations", r.profile, r.account.ID, now); err != nil {
		return response{}, err
	}
	ids, ok := normalizeIdentifiers(in.Identifiers)
	if !ok {
		return response{}, problem(400, "rejectedIdentifier", "provide unique supported DNS or IP identifiers")
	}
	p := r.profile
	if slices.ContainsFunc(ids, func(id identifier) bool { return !p.allows(id) || len(offeredChallenges(p, id)) == 0 }) {
		return response{}, problem(400, "rejectedIdentifier", "an identifier is outside this profile's policy")
	}
	names := leafRequest(parsedCSR{IDs: ids}, p.ValidityDays, nil, nil, r.account.ID)
	if err := s.ca.CheckEnrollmentNames(r.ctx, r.tx, p.CAID, grant, names.DNSNames, names.IPAddresses); err != nil {
		if errors.Is(err, issuingca.ErrCSRPolicy) {
			return response{}, problem(400, "rejectedIdentifier", "an identifier is outside the issuing CA's policy")
		}
		return response{}, err
	}
	start := now
	if in.NotBefore != nil {
		start = in.NotBefore.UTC()
		if start.Before(now.Add(-5*time.Minute)) || start.After(now.Add(time.Hour)) {
			return response{}, malformed("the requested notBefore is outside the permitted window")
		}
	}
	if in.NotAfter != nil && (!in.NotAfter.After(maxTime(now, start)) || in.NotAfter.After(start.Add(time.Duration(p.ValidityDays)*24*time.Hour))) {
		return response{}, malformed("the requested validity is outside the profile's limit")
	}
	o := Order{ID: store.NewID("aco"), ProfileID: p.ID, AccountID: r.account.ID, Identifiers: ids, Created: now, Expires: now.Add(orderLifetime),
		NotBefore: in.NotBefore, NotAfter: in.NotAfter}
	if _, err := r.tx.ExecContext(r.ctx, `INSERT INTO acmes_orders(id,profile_id,account_id,identifiers,created_ms,expires_ms,not_before_ms,not_after_ms)
  VALUES(?,?,?,?,?,?,?,?)`, o.ID, p.ID, o.AccountID, store.JSONString(ids), store.Ms(now), store.Ms(o.Expires), optionalMS(o.NotBefore), optionalMS(o.NotAfter)); err != nil {
		return response{}, err
	}
	for _, id := range ids {
		aid := store.NewID("aza")
		if _, err := r.tx.ExecContext(r.ctx, "INSERT INTO acmes_authorizations(id,order_id,identifier_type,identifier_value) VALUES(?,?,?,?)",
			aid, o.ID, id.Type, id.Value); err != nil {
			return response{}, err
		}
		for _, typ := range offeredChallenges(p, id) {
			if _, err := r.tx.ExecContext(r.ctx, "INSERT INTO acmes_challenges(id,authorization_id,type,token) VALUES(?,?,?,?)",
				store.NewID("ach"), aid, typ, randomToken()); err != nil {
				return response{}, err
			}
		}
	}
	if err := s.event(r.ctx, r.tx, o.AccountID, "acme.order_created", "acme_order", o.ID, map[string]any{"profile": p.ID, "identifiers": ids}); err != nil {
		return response{}, err
	}
	out, err := s.orderResponse(r, o)
	out.status = 201
	return out, err
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func optionalMS(t *time.Time) any {
	if t == nil {
		return nil
	}
	return store.Ms(*t)
}

func checkLimit(ctx context.Context, q store.Querier, kind string, p Profile, account string, now time.Time) error {
	var statement string
	var profileLimit, accountLimit int
	switch kind {
	case "orders":
		statement = `SELECT COUNT(*),COUNT(CASE WHEN account_id=? THEN 1 END) FROM acmes_orders WHERE profile_id=? AND created_ms>?`
		profileLimit, accountLimit = p.ProfileOrdersPerHour, p.AccountOrdersPerHour
	case "validations":
		statement = `SELECT COUNT(*),COUNT(CASE WHEN account_id=? THEN 1 END) FROM acmes_validation_failures WHERE profile_id=? AND failed_ms>?`
		profileLimit, accountLimit = p.ProfileFailuresPerHour, p.AccountFailuresPerHour
	default:
		return errors.New("unknown ACME rate limit")
	}
	var all, own int
	if err := q.QueryRowContext(ctx, statement, account, p.ID, store.Ms(now.Add(-time.Hour))).Scan(&all, &own); err != nil {
		return err
	}
	if all >= profileLimit || own >= accountLimit {
		return rateLimited
	}
	return nil
}

type authorization struct {
	id, order   string
	identifier  identifier
	deactivated bool
	challenges  []challenge
}

type challenge struct {
	id, auth, kind, token, job, status string
	keyAuthorization                   string
	validated                          *time.Time
	failure                            *Problem
}

func orderAuths(ctx context.Context, q store.Querier, orderID string) ([]authorization, error) {
	return readAuths(ctx, q, "a.order_id=?", orderID)
}

// readAuths reads authorizations with their challenges. Where is written in the source.
func readAuths(ctx context.Context, q store.Querier, where string, args ...any) ([]authorization, error) {
	rows, err := q.QueryContext(ctx, `SELECT a.order_id,a.id,a.identifier_type,a.identifier_value,a.deactivated,
  c.id,c.type,c.token,COALESCE(c.job_id,''),COALESCE(c.key_authorization,''),c.validated_ms,
  COALESCE(j.state,''),COALESCE(j.last_error,'')
  FROM acmes_authorizations a JOIN acmes_challenges c ON c.authorization_id=a.id
  LEFT JOIN jobs j ON j.id=c.job_id WHERE `+where+` ORDER BY a.rowid,c.rowid`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []authorization
	for rows.Next() {
		var a authorization
		var c challenge
		var validated sql.NullInt64
		var state, lastError string
		err := rows.Scan(&a.order, &a.id, &a.identifier.Type, &a.identifier.Value, &a.deactivated, &c.id, &c.kind, &c.token, &c.job,
			&c.keyAuthorization, &validated, &state, &lastError)
		if err != nil {
			return nil, err
		}
		c.auth = a.id
		c.status = "pending"
		switch {
		case validated.Valid:
			v := store.T(validated.Int64)
			c.validated, c.status = &v, "valid"
		case state == engine.JobFailed || state == engine.JobNeedsAttention || state == engine.JobCancelled:
			c.status = "invalid"
			if lastError == "" {
				lastError = "the validation job ended before proving control"
			}
			c.failure = problem(400, "incorrectResponse", lastError)
		case c.job != "":
			c.status = "processing"
		}
		if len(out) == 0 || out[len(out)-1].id != a.id {
			out = append(out, a)
		}
		out[len(out)-1].challenges = append(out[len(out)-1].challenges, c)
	}
	return out, rows.Err()
}

func (a authorization) state(expired bool) (string, *Problem) {
	switch {
	case a.deactivated:
		return "deactivated", nil
	case expired:
		return "expired", nil
	}
	for _, c := range a.challenges {
		if c.status == "valid" {
			return "valid", nil
		}
	}
	for _, c := range a.challenges {
		if c.status == "invalid" {
			return "invalid", c.failure
		}
	}
	return "pending", nil
}

func (s *Server) orderState(o *Order, auths []authorization) {
	if o.VersionID != "" {
		o.Status = "valid"
		return
	}
	if !s.now().Before(o.Expires) {
		o.Status, o.Problem = "invalid", problem(403, "unauthorized", "the order expired")
		return
	}
	o.Status = "ready"
	if len(auths) != len(o.Identifiers) {
		o.Status = "invalid"
		return
	}
	for _, a := range auths {
		status, p := a.state(false)
		switch status {
		case "deactivated", "expired":
			o.Status, o.Problem = "invalid", problem(403, "unauthorized", "an authorization is no longer active")
			return
		case "invalid":
			o.Status, o.Problem = "invalid", p
			return
		case "pending":
			o.Status = "pending"
		}
	}
}

func (s *Server) Orders(ctx context.Context, profile string) ([]Order, error) {
	if _, err := s.getProfile(ctx, s.db(), profile); err != nil {
		return nil, err
	}
	out := []Order{}
	err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := visitOrders(ctx, tx, profile, recentRows, func(_ int64, o Order) { out = append(out, o) }); err != nil {
			return err
		}
		for i := range out {
			auths, err := orderAuths(ctx, tx, out[i].ID)
			if err != nil {
				return err
			}
			s.orderState(&out[i], auths)
		}
		return nil
	})
	return out, err
}

// visitOrders reads the newest orders of a profile, or all of them with a limit of -1.
func visitOrders(ctx context.Context, q store.Querier, profile string, limit int, add func(int64, Order)) error {
	rows, err := q.QueryContext(ctx, "SELECT "+orderColumns+",rowid FROM acmes_orders WHERE profile_id=? ORDER BY created_ms DESC LIMIT ?", profile, limit)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key int64
		o, err := scanOrder(rows, &key)
		if err != nil {
			return err
		}
		add(key, o)
	}
	return rows.Err()
}

func (s *Server) orderResponse(r signedRequest, o Order) (response, error) {
	auths, err := orderAuths(r.ctx, r.tx, o.ID)
	if err != nil {
		return response{}, err
	}
	s.orderState(&o, auths)
	urls := make([]string, 0, len(auths))
	for _, a := range auths {
		urls = append(urls, r.base+"/authz/"+a.id)
	}
	body := map[string]any{"status": o.Status, "identifiers": o.Identifiers, "expires": o.Expires, "authorizations": urls, "finalize": r.base + "/finalize/" + o.ID}
	if o.NotBefore != nil {
		body["notBefore"] = o.NotBefore
	}
	if o.NotAfter != nil {
		body["notAfter"] = o.NotAfter
	}
	if o.VersionID != "" {
		body["certificate"] = r.base + "/certificate/" + o.ID
	}
	if o.Problem != nil {
		body["error"] = o.Problem
	}
	return response{status: 200, body: body, location: r.base + "/order/" + o.ID}, nil
}

func (s *Server) getOrderResponse(r signedRequest) (response, error) {
	if err := postAsGet(r); err != nil {
		return response{}, err
	}
	o, err := s.ownedOrder(r, r.id)
	if err != nil {
		return response{}, err
	}
	return s.orderResponse(r, o)
}

func (s *Server) accountOrders(r signedRequest) (response, error) {
	if err := postAsGet(r); err != nil {
		return response{}, err
	}
	if r.account.ID != r.id {
		return response{}, unauthorized
	}
	rows, err := r.tx.QueryContext(r.ctx, `SELECT id FROM acmes_orders WHERE profile_id=? AND account_id=? AND expires_ms>?
  ORDER BY created_ms DESC`, r.profile.ID, r.account.ID, store.Ms(s.now()))
	if err != nil {
		return response{}, err
	}
	defer rows.Close()
	urls := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return response{}, err
		}
		urls = append(urls, r.base+"/order/"+id)
	}
	return response{status: 200, body: map[string]any{"orders": urls}}, rows.Err()
}

func challengeView(base string, c challenge) map[string]any {
	v := map[string]any{"type": c.kind, "url": base + "/challenge/" + c.id, "token": c.token, "status": c.status}
	if c.failure != nil {
		v["error"] = c.failure
	}
	if c.validated != nil {
		v["validated"] = c.validated
	}
	return v
}

func (s *Server) authorizationResponse(r signedRequest) (response, error) {
	var oid string
	err := r.tx.QueryRowContext(r.ctx, "SELECT order_id FROM acmes_authorizations WHERE id=?", r.id).Scan(&oid)
	if errors.Is(err, sql.ErrNoRows) {
		return response{}, unauthorized
	}
	if err != nil {
		return response{}, err
	}
	o, err := s.ownedOrder(r, oid)
	if err != nil {
		return response{}, err
	}
	auths, err := orderAuths(r.ctx, r.tx, o.ID)
	if err != nil {
		return response{}, err
	}
	for _, a := range auths {
		if a.id != r.id {
			continue
		}
		expired := !s.now().Before(o.Expires)
		status, _ := a.state(expired)
		if len(r.payload) != 0 {
			var in struct {
				Status string `json:"status"`
			}
			if strictJSON(r.payload, &in) != nil || in.Status != "deactivated" {
				return response{}, malformed("invalid authorization update")
			}
			if !a.deactivated {
				if _, err := r.tx.ExecContext(r.ctx, "UPDATE acmes_authorizations SET deactivated=1 WHERE id=?", a.id); err != nil {
					return response{}, err
				}
				if err := s.event(r.ctx, r.tx, r.account.ID, "acme.authorization_deactivated", "acme_order", o.ID, map[string]any{"authorization": a.id}); err != nil {
					return response{}, err
				}
			}
			status = "deactivated"
		}
		id := a.identifier
		var wildcard bool
		if id.Type == "dns" {
			id.Value, wildcard = strings.CutPrefix(id.Value, "*.")
		}
		challenges := []map[string]any{}
		for _, c := range a.challenges {
			challenges = append(challenges, challengeView(r.base, c))
		}
		body := map[string]any{"identifier": id, "status": status, "challenges": challenges, "expires": o.Expires}
		if wildcard {
			body["wildcard"] = true
		}
		return response{status: 200, body: body}, nil
	}
	return response{}, unauthorized
}

func (s *Server) challengeResponse(r signedRequest) (response, error) {
	var oid string
	err := r.tx.QueryRowContext(r.ctx, `SELECT a.order_id FROM acmes_challenges c JOIN acmes_authorizations a ON a.id=c.authorization_id WHERE c.id=?`, r.id).Scan(&oid)
	if errors.Is(err, sql.ErrNoRows) {
		return response{}, unauthorized
	}
	if err != nil {
		return response{}, err
	}
	o, err := s.ownedOrder(r, oid)
	if err != nil {
		return response{}, err
	}
	auths, err := orderAuths(r.ctx, r.tx, o.ID)
	if err != nil {
		return response{}, err
	}
	for _, a := range auths {
		for _, c := range a.challenges {
			if c.id != r.id {
				continue
			}
			if len(r.payload) != 0 {
				if strictJSON(r.payload, &struct{}{}) != nil {
					return response{}, malformed("challenge acknowledgment must be an empty object")
				}
				if c.status == "pending" {
					status, _ := a.state(!s.now().Before(o.Expires))
					s.orderState(&o, auths)
					if status != "pending" || o.Status != "pending" {
						return response{}, unauthorized
					}
					if err := s.queueValidation(r, c); err != nil {
						return response{}, err
					}
					c.status = "processing"
				}
			}
			res := response{status: 200, body: challengeView(r.base, c), link: "<" + r.base + "/authz/" + a.id + ">;rel=\"up\""}
			if c.status == "processing" {
				res.retryAfter = "2"
			}
			return res, nil
		}
	}
	return response{}, unauthorized
}

func (s *Server) queueValidation(r signedRequest, c challenge) error {
	if err := s.requireWork(r.ctx, r.tx); err != nil {
		return err
	}
	if err := s.checkEnvironment(r.ctx, r.tx, r.profile); err != nil {
		return err
	}
	if _, err := s.enrollmentGrant(r.ctx, r.tx, r.profile, r.account.EABID); err != nil {
		return err
	}
	if err := checkLimit(r.ctx, r.tx, "validations", r.profile, r.account.ID, s.now()); err != nil {
		return err
	}
	var pending int
	if err := r.tx.QueryRowContext(r.ctx, `SELECT COUNT(*) FROM acmes_orders o
		JOIN acmes_authorizations a ON a.order_id=o.id JOIN acmes_challenges c ON c.authorization_id=a.id
		JOIN jobs j ON j.id=c.job_id WHERE o.account_id=? AND j.state IN ('queued','running')`, r.account.ID).Scan(&pending); err != nil {
		return err
	}
	if pending >= maxPendingValidations {
		return problem(429, "rateLimited", "this account already has too many pending validations")
	}
	job, _, err := s.engine.SubmitTx(r.ctx, r.tx, engine.JobSpec{Kind: validationKind, IdempotencyKey: "acme:validation:" + c.id,
		SubjectType: "acme_challenge", SubjectID: c.id, LockKey: "acme:account:" + r.account.ID, Actor: r.account.ID})
	if err != nil {
		return err
	}
	_, err = r.tx.ExecContext(r.ctx, "UPDATE acmes_challenges SET job_id=?,key_authorization=? WHERE id=?", job.ID, c.token+"."+r.thumb, c.id)
	return err
}
