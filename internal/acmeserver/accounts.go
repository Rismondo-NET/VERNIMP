package acmeserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type Account struct {
	ID         string    `json:"id"`
	ProfileID  string    `json:"profileId"`
	EABID      string    `json:"eabId"`
	Thumbprint string    `json:"thumbprint"`
	Status     string    `json:"status"`
	Contacts   []string  `json:"contacts"`
	Created    time.Time `json:"createdAt"`
	GrantView
	key jose.JSONWebKey
}

const accountCols = "id,profile_id,eab_id,thumbprint,status,contacts,created_ms,jwk"

func scanAccount(row interface{ Scan(...any) error }, extra ...any) (Account, error) {
	var a Account
	var contacts string
	var key []byte
	var created int64
	dest := []any{&a.ID, &a.ProfileID, &a.EABID, &a.Thumbprint, &a.Status, &contacts, &created, &key}
	if err := row.Scan(append(dest, extra...)...); err != nil {
		return a, notFound(err)
	}
	if err := json.Unmarshal(key, &a.key); err != nil {
		return a, err
	}
	if err := json.Unmarshal([]byte(contacts), &a.Contacts); err != nil {
		return a, err
	}
	a.Created = store.T(created)
	return a, nil
}

func getAccount(ctx context.Context, q store.Querier, profile, id string) (Account, error) {
	return scanAccount(q.QueryRowContext(ctx, "SELECT "+accountCols+" FROM acmes_accounts WHERE profile_id=? AND id=?", profile, id))
}

func (s *Server) Accounts(ctx context.Context, profile string) ([]Account, error) {
	if _, err := s.getProfile(ctx, s.db(), profile); err != nil {
		return nil, err
	}
	accounts := []Account{}
	err := s.visitAccounts(ctx, profile, recentRows, func(_ int64, a Account) { accounts = append(accounts, a) })
	return accounts, err
}

// recentRows is how many accounts or orders a list without a search returns.
const recentRows = 500

// visitAccounts reads the newest accounts of a profile, or all of them with a limit of -1.
func (s *Server) visitAccounts(ctx context.Context, profile string, limit int, add func(int64, Account)) error {
	rows, err := s.db().QueryContext(ctx, `SELECT a.id,a.profile_id,a.eab_id,a.thumbprint,a.status,a.contacts,a.created_ms,a.jwk,a.rowid,`+grantColumns+`
		FROM acmes_accounts a JOIN acmes_eab e ON e.id=a.eab_id
		LEFT JOIN approvals g ON g.id=e.enrollment_approval_id WHERE a.profile_id=? ORDER BY a.created_ms DESC LIMIT ?`, profile, limit)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key int64
		var grant approval.Approval
		var expires int64
		a, err := scanAccount(rows, &key, &grant.ID, &grant.State, &expires, &grant.SupersededBy)
		if err != nil {
			return err
		}
		grant.Expires = store.T(expires)
		a.GrantView = grantView(grant, s.now())
		add(key, a)
	}
	return rows.Err()
}

func accountView(base string, a Account) map[string]any {
	out := map[string]any{"status": a.Status, "orders": base + "/orders/" + a.ID}
	if a.Contacts != nil {
		out["contact"] = a.Contacts
	}
	return out
}

func (s *Server) newAccount(r signedRequest) (response, error) {
	var in struct {
		Contacts     []string        `json:"contact"`
		OnlyExisting bool            `json:"onlyReturnExisting"`
		Agreed       bool            `json:"termsOfServiceAgreed"`
		Binding      json.RawMessage `json:"externalAccountBinding"`
	}
	if err := strictJSON(r.payload, &in); err != nil {
		return response{}, malformed("invalid new account payload")
	}
	existing, err := scanAccount(r.tx.QueryRowContext(r.ctx, "SELECT "+accountCols+" FROM acmes_accounts WHERE profile_id=? AND thumbprint=?", r.profile.ID, r.thumb))
	if err == nil {
		if existing.Status != "valid" {
			return response{}, problem(401, "unauthorized", "this account was deactivated")
		}
		return response{status: 200, body: accountView(r.base, existing), location: r.base + "/account/" + existing.ID}, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return response{}, err
	}
	if in.OnlyExisting {
		return response{}, missingAccount
	}
	if err := s.requireWork(r.ctx, r.tx); err != nil {
		return response{}, err
	}
	if err := s.checkEnvironment(r.ctx, r.tx, r.profile); err != nil {
		return response{}, err
	}
	if err := validateContacts(in.Contacts); err != nil {
		return response{}, err
	}
	if len(in.Binding) == 0 || string(in.Binding) == "null" {
		return response{}, problem(400, "externalAccountRequired", "this profile requires External Account Binding")
	}
	eid, err := s.verifyEAB(r, in.Binding)
	if err != nil {
		return response{}, err
	}
	a := Account{ID: store.NewID("aca"), ProfileID: r.profile.ID, EABID: eid, Thumbprint: r.thumb, Status: "valid", Contacts: in.Contacts, Created: s.now()}
	key, err := json.Marshal(r.jwk.Public())
	if err != nil {
		return response{}, err
	}
	if _, err := r.tx.ExecContext(r.ctx, `INSERT INTO acmes_accounts(id,profile_id,eab_id,jwk,thumbprint,contacts,status,created_ms)
  VALUES(?,?,?,?,?,?,'valid',?)`, a.ID, a.ProfileID, eid, key, a.Thumbprint, store.JSONString(a.Contacts), store.Ms(a.Created)); err != nil {
		return response{}, err
	}
	err = s.event(r.ctx, r.tx, a.ID, "acme.account_created", "acme_account", a.ID, map[string]any{"profile": a.ProfileID, "eab": eid})
	return response{status: 201, body: accountView(r.base, a), location: r.base + "/account/" + a.ID}, err
}

func (s *Server) verifyEAB(r signedRequest, raw []byte) (string, error) {
	denied := problem(403, "unauthorized", "the EAB credential is invalid, revoked, already bound or outside this profile")
	j, err := parseJWS(raw, []jose.SignatureAlgorithm{jose.HS256})
	if err != nil {
		return "", denied
	}
	h := j.Signatures[0].Protected
	if !validEABHeader(h, r.base+"/new-account") {
		return "", denied
	}
	var ref string
	err = r.tx.QueryRowContext(r.ctx, `SELECT secret_id FROM acmes_eab e WHERE id=? AND profile_id=? AND revoked_ms IS NULL
  AND NOT EXISTS(SELECT 1 FROM acmes_accounts a WHERE a.eab_id=e.id)`, h.KeyID, r.profile.ID).Scan(&ref)
	if errors.Is(err, sql.ErrNoRows) {
		return "", denied
	}
	if err != nil {
		return "", err
	}
	secret, err := s.ca.Keys.Get(r.ctx, r.tx, ref, h.KeyID, eabPurpose)
	if err != nil {
		return "", err
	}
	defer secret.Zero()
	payload, err := j.Verify(secret.Reveal())
	if err != nil || uniqueObject(payload) != nil {
		return "", denied
	}
	var bound jose.JSONWebKey
	if err := json.Unmarshal(payload, &bound); err != nil {
		return "", denied
	}
	thumb, err := thumbprint(&bound)
	if err != nil || thumb != r.thumb {
		return "", denied
	}
	if _, err := s.enrollmentGrant(r.ctx, r.tx, r.profile, h.KeyID); err != nil {
		return "", err
	}
	return h.KeyID, nil
}

func validEABHeader(h jose.Header, endpoint string) bool {
	return h.KeyID != "" && h.Nonce == "" && h.JSONWebKey == nil && protectedURL(h) == endpoint
}

func validateContacts(contacts []string) error {
	if len(contacts) > 10 {
		return problem(400, "invalidContact", "provide at most ten contacts")
	}
	for _, contact := range contacts {
		u, err := url.Parse(contact)
		if err != nil || len(contact) > 320 || strings.ContainsAny(contact, "\r\n\x00") {
			return problem(400, "invalidContact", "invalid contact URI")
		}
		if u.Scheme != "mailto" {
			return problem(400, "unsupportedContact", "only mailto contacts are supported")
		}
		if u.Opaque == "" || !strings.Contains(u.Opaque, "@") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return problem(400, "invalidContact", "provide a mailto URI with one address")
		}
	}
	return nil
}

func (s *Server) updateAccount(r signedRequest) (response, error) {
	a := r.account
	if r.id != a.ID {
		return response{}, unauthorized
	}
	if len(r.payload) == 0 {
		return response{status: 200, body: accountView(r.base, a)}, nil
	}
	var in struct {
		Contacts *[]string `json:"contact"`
		Status   string    `json:"status"`
		Agreed   *bool     `json:"termsOfServiceAgreed"`
	}
	if err := strictJSON(r.payload, &in); err != nil || (in.Status != "" && in.Status != "deactivated") {
		return response{}, malformed("invalid account update")
	}
	if in.Status == "deactivated" {
		err := s.deactivateAccount(r.ctx, r.tx, a.ID, r.profile.ID, a.ID)
		a.Status = "deactivated"
		return response{status: 200, body: accountView(r.base, a)}, err
	}
	if in.Contacts != nil {
		a.Contacts = *in.Contacts
		if err := validateContacts(a.Contacts); err != nil {
			return response{}, err
		}
		if _, err := r.tx.ExecContext(r.ctx, "UPDATE acmes_accounts SET contacts=? WHERE id=?", store.JSONString(a.Contacts), a.ID); err != nil {
			return response{}, err
		}
		if err := s.event(r.ctx, r.tx, a.ID, "acme.account_updated", "acme_account", a.ID, nil); err != nil {
			return response{}, err
		}
	}
	return response{status: 200, body: accountView(r.base, a)}, nil
}

func (s *Server) DeactivateAccount(ctx context.Context, actor, profile, id string) error {
	return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error { return s.deactivateAccount(ctx, tx, actor, profile, id) })
}

func (s *Server) deactivateAccount(ctx context.Context, tx *sql.Tx, actor, profile, id string) error {
	a, err := getAccount(ctx, tx, profile, id)
	if err != nil {
		return err
	}
	if a.Status == "deactivated" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "UPDATE acmes_accounts SET status='deactivated' WHERE id=?", id); err != nil {
		return err
	}
	if err := deactivateOrders(ctx, tx, id); err != nil {
		return err
	}
	grant, err := s.currentEnrollmentGrant(ctx, tx, a.EABID)
	if err != nil {
		return err
	}
	if grant.State == approval.StateActive {
		if err := s.ca.Approvals.RevokeACMEEnrollment(ctx, tx, actor, grant.ID); err != nil {
			return err
		}
	}
	if err := s.ca.Audit.CloseAlert(ctx, tx, validationAlertObject, validationAlertID(profile, id), grantExpiryCondition); err != nil {
		return err
	}
	return s.event(ctx, tx, actor, "acme.account_deactivated", "acme_account", id, map[string]any{"profile": profile})
}

func deactivateOrders(ctx context.Context, tx *sql.Tx, account string) error {
	_, err := tx.ExecContext(ctx, `UPDATE acmes_authorizations SET deactivated=1 WHERE order_id IN
		(SELECT id FROM acmes_orders WHERE account_id=? AND version_id IS NULL)`, account)
	return err
}

func (s *Server) keyChange(r signedRequest) (response, error) {
	if err := s.requireWork(r.ctx, r.tx); err != nil {
		return response{}, err
	}
	inner, err := parseJWS(r.payload, accountAlgorithms)
	if err != nil {
		return response{}, err
	}
	h := inner.Signatures[0].Protected
	if h.KeyID != "" || h.Nonce != "" || h.JSONWebKey == nil || protectedURL(h) != r.base+"/key-change" {
		return response{}, malformed("invalid protected key change header")
	}
	next, err := thumbprint(h.JSONWebKey)
	if err != nil {
		return response{}, err
	}
	if next == r.thumb {
		return response{}, malformed("provide a different account key")
	}
	payload, err := inner.Verify(h.JSONWebKey.Key)
	if err != nil {
		return response{}, unauthorized
	}
	var in struct {
		Account string          `json:"account"`
		OldKey  json.RawMessage `json:"oldKey"`
	}
	if err := strictJSON(payload, &in); err != nil || in.Account != r.base+"/account/"+r.account.ID || uniqueObject(in.OldKey) != nil {
		return response{}, malformed("invalid key change payload")
	}
	var old jose.JSONWebKey
	if err := json.Unmarshal(in.OldKey, &old); err != nil {
		return response{}, malformed("invalid old account key")
	}
	oldHash, err := thumbprint(&old)
	if err != nil || oldHash != r.thumb {
		return response{}, unauthorized
	}
	var existing string
	err = r.tx.QueryRowContext(r.ctx, "SELECT id FROM acmes_accounts WHERE profile_id=? AND thumbprint=?", r.profile.ID, next).Scan(&existing)
	if err == nil {
		return response{body: problem(409, "badPublicKey", "this key already belongs to an account"), location: r.base + "/account/" + existing}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return response{}, err
	}
	raw, err := json.Marshal(h.JSONWebKey.Public())
	if err != nil {
		return response{}, err
	}
	if _, err := r.tx.ExecContext(r.ctx, "UPDATE acmes_accounts SET jwk=?,thumbprint=? WHERE id=?", raw, next, r.account.ID); err != nil {
		return response{}, err
	}
	// A queued proof is tied to the old key. Previously validated and unused
	// authorizations retain their state through account key rollover.
	if _, err := r.tx.ExecContext(r.ctx, `UPDATE acmes_authorizations SET deactivated=1 WHERE order_id IN
		(SELECT id FROM acmes_orders WHERE account_id=? AND version_id IS NULL)
		AND EXISTS(SELECT 1 FROM acmes_challenges WHERE authorization_id=acmes_authorizations.id AND job_id IS NOT NULL)
		AND NOT EXISTS(SELECT 1 FROM acmes_challenges WHERE authorization_id=acmes_authorizations.id AND validated_ms IS NOT NULL)`, r.account.ID); err != nil {
		return response{}, err
	}
	return response{status: 200, body: accountView(r.base, r.account)}, s.event(r.ctx, r.tx, r.account.ID, "acme.account_key_changed", "acme_account", r.account.ID, nil)
}
