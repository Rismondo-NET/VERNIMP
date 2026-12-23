// Package acmeserver serves policy-scoped ACME enrollment and keyless CSR
// signing backed by the local issuing CA.
package acmeserver

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const eabPurpose = "acme-server-eab"

var (
	ErrInput    = errors.New("invalid enrollment request")
	ErrConflict = errors.New("enrollment conflict")
)

// Options are set at wiring time. The validation transport is built
// separately so tests can point fixed ports at in-process doubles.
type Options struct {
	Origin                  string
	Validate                Validator
	ValidationConfigured    func() bool
	WorkHeld                func() (bool, error)
	Log                     *slog.Logger
	GrantWarningDays        int
	Addresses               *store.TenantAddresses // nil in a combined installation
	CurrentGrantWarningDays func() int
}

type Server struct {
	ca     *issuingca.Authority
	engine *engine.Engine
	opts   Options
	source *ratelimit.Limiter
	nonces nonceState
}

func New(ca *issuingca.Authority, eng *engine.Engine, opt Options) *Server {
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.GrantWarningDays <= 0 {
		opt.GrantWarningDays = 14
	}
	u, err := url.Parse(opt.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		opt.Origin = ""
	} else {
		opt.Origin = strings.TrimRight(opt.Origin, "/")
	}
	// The existing proof transport is private-only. Without a dedicated
	// tenant grant its intersection with public-only is empty. Disable the
	// whole transport (including resolver dials), even for persisted jobs.
	if scope := ca.Environments.TenantNetworks; scope != nil && !scope.Networks().Unrestricted() {
		opt.Validate = nil
		opt.ValidationConfigured = func() bool { return false }
	}
	s := &Server{ca: ca, engine: eng, opts: opt, source: &ratelimit.Limiter{Clock: ca.Clock, Burst: 120, Every: 200 * time.Millisecond, MaxKeys: 4096}}
	fillRandom(s.nonces.key[:])
	s.nonces.used = make(map[[32]byte]int64)
	eng.Register(validationKind, validationHandler{s})
	return s
}

func (s *Server) base(id string) string { return s.opts.Origin + "/acme/" + id }
func (s *Server) now() time.Time        { return s.ca.Clock.Now() }
func (s *Server) db() *sql.DB           { return s.ca.DB.SQL() }

func (s *Server) requireWork(ctx context.Context, q store.Querier) error {
	held, err := backup.Quarantined(ctx, q)
	if err != nil {
		return err
	}
	if !held && s.opts.WorkHeld != nil {
		held, err = s.opts.WorkHeld()
	}
	if err != nil {
		return err
	}
	if held {
		return pausedProblem
	}
	return nil
}

const profileColumns = "id,name,ca_id,environment,policy,activation_approval_id IS NULL"

func (s *Server) getProfile(ctx context.Context, q store.Querier, id string) (Profile, error) {
	return s.scanProfile(q.QueryRowContext(ctx, "SELECT "+profileColumns+" FROM acmes_profiles WHERE id=?", id))
}

func (s *Server) scanProfile(row interface{ Scan(...any) error }) (Profile, error) {
	var p Profile
	var id, name, caID, environment, policy string
	var unapproved bool
	err := row.Scan(&id, &name, &caID, &environment, &policy, &unapproved)
	if err != nil {
		return p, notFound(err)
	}
	if err := json.Unmarshal([]byte(policy), &p); err != nil {
		return p, err
	}
	p.ID, p.Name, p.CAID, p.Environment = id, name, caID, environment
	p.ActivationPending = p.Environment == store.EnvProduction && unapproved
	if s.opts.Origin != "" && !p.ActivationPending {
		p.Directory = s.base(id) + "/directory"
	}
	return p, nil
}

func (s *Server) Profiles(ctx context.Context) ([]Profile, error) {
	rows, err := s.db().QueryContext(ctx, "SELECT "+profileColumns+" FROM acmes_profiles ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	profiles := []Profile{}
	for rows.Next() {
		p, err := s.scanProfile(rows)
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, p)
	}
	return profiles, rows.Err()
}

func (s *Server) CreateProfile(ctx context.Context, actor string, p Profile) (Profile, error) {
	if s.opts.Origin == "" {
		return Profile{}, input("configure the HTTPS public_url before creating an ACME profile")
	}
	if err := p.validate(); err != nil {
		return Profile{}, input(err.Error())
	}
	p.ID = store.NewID("acp")
	var out Profile
	err := s.opts.Addresses.Create(ctx, store.RouteACMEProfile, store.PublicIDDigest(p.ID), func() error {
		var err error
		out, err = s.createProfile(ctx, actor, p)
		return err
	})
	return out, err
}

func (s *Server) createProfile(ctx context.Context, actor string, p Profile) (Profile, error) {
	var out Profile
	err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.requireWork(ctx, tx); err != nil {
			return err
		}
		ca, err := s.issuanceCA(ctx, tx, p.CAID)
		if errors.Is(err, store.ErrNotFound) {
			return input("choose an active VERNIMP issuing CA")
		}
		if err != nil {
			return err
		}
		policy, err := s.ca.LeafPolicy(ctx, tx, p.CAID)
		if err != nil {
			return err
		}
		if p.ValidityDays > policy.LeafValidityDays {
			return input("profile validity exceeds the issuing CA's leaf policy")
		}
		var duplicate bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM acmes_profiles WHERE name=?)", p.Name).Scan(&duplicate); err != nil {
			return err
		}
		if duplicate {
			return ErrConflict
		}
		p.Environment, p.Directory = ca.Environment, ""
		p.ActivationPending = ca.Environment == store.EnvProduction
		if _, err := tx.ExecContext(ctx, "INSERT INTO acmes_profiles(id,name,ca_id,environment,policy,created_by) VALUES(?,?,?,?,?,?)",
			p.ID, p.Name, p.CAID, p.Environment, store.JSONString(p), actor); err != nil {
			return err
		}
		out = p
		action := "acme.profile_prepared"
		if !p.ActivationPending {
			out.Directory = s.base(p.ID) + "/directory"
			action = "acme.profile_created"
		}
		return s.event(ctx, tx, actor, action, "acme_profile", p.ID, map[string]any{"ca_profile": p.CAID, "environment": p.Environment})
	})
	return out, err
}

func (s *Server) ProfileApprovalScope(ctx context.Context, q store.Querier, action, profile string) (approval.Scope, error) {
	p, err := s.getProfile(ctx, q, profile)
	if err != nil {
		return approval.Scope{}, err
	}
	return approval.Scope{Action: action, ACMEProfile: p.ID, CAProfile: p.CAID}, nil
}

func (s *Server) ActivateProfile(ctx context.Context, actor, profile string) (Profile, error) {
	var out Profile
	err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.requireWork(ctx, tx); err != nil {
			return err
		}
		p, err := s.getProfile(ctx, tx, profile)
		if err != nil {
			return err
		}
		if !p.ActivationPending {
			out = p
			return nil
		}
		if err := s.checkEnvironment(ctx, tx, p); err != nil {
			return err
		}
		sc := approval.Scope{Action: approval.ActionACMEActivate, ACMEProfile: p.ID, CAProfile: p.CAID}
		grant, err := s.ca.Approvals.Admit(ctx, tx, sc, actor, "acme:activate:"+p.ID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE acmes_profiles SET activation_approval_id=? WHERE id=?", grant, p.ID); err != nil {
			return err
		}
		p.ActivationPending, p.Directory = false, s.base(p.ID)+"/directory"
		out = p
		return s.event(ctx, tx, actor, "acme.profile_created", "acme_profile", p.ID, map[string]any{"ca_profile": p.CAID, "environment": p.Environment, "approval": grant})
	})
	return out, err
}

func (s *Server) issuanceCA(ctx context.Context, q store.Querier, id string) (store.CAProfile, error) {
	ca, err := store.GetCAProfile(ctx, q, id)
	if err != nil {
		return ca, err
	}
	if ca.Source != store.CASourceVernimp {
		return ca, store.ErrNotFound
	}
	if err := s.ca.Environments.CheckCAProfile(ctx, q, ca); err != nil {
		return ca, err
	}
	_, err = store.ActiveIssuingCAGeneration(ctx, q, id)
	return ca, err
}

func (s *Server) checkEnvironment(ctx context.Context, q store.Querier, p Profile) error {
	ca, err := s.issuanceCA(ctx, q, p.CAID)
	if errors.Is(err, authz.ErrEnvironment) {
		return problem(403, "unauthorized", "the issuing CA's trust environment changed; review its configuration")
	}
	if err != nil {
		return err
	}
	if ca.Environment != p.Environment {
		return problem(403, "unauthorized", "the issuing CA's environment changed; create a new profile and EAB credential")
	}
	return nil
}

type EABKey struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"createdAt"`
	Revoked   bool      `json:"revoked"`
	AccountID string    `json:"accountId,omitempty"`
	GrantView
}

func (s *Server) EABKeys(ctx context.Context, profile string) ([]EABKey, error) {
	if _, err := s.getProfile(ctx, s.db(), profile); err != nil {
		return nil, err
	}
	rows, err := s.db().QueryContext(ctx, `SELECT e.id,e.label,e.created_ms,e.revoked_ms IS NOT NULL OR COALESCE(g.state='revoked',0),
 COALESCE(a.id,''),`+grantColumns+`
 FROM acmes_eab e LEFT JOIN acmes_accounts a ON a.eab_id=e.id LEFT JOIN approvals g ON g.id=e.enrollment_approval_id
 WHERE e.profile_id=? ORDER BY e.created_ms DESC`, profile)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EABKey{}
	for rows.Next() {
		var key EABKey
		var created, expires int64
		var grant approval.Approval
		if err := rows.Scan(&key.ID, &key.Label, &created, &key.Revoked, &key.AccountID,
			&grant.ID, &grant.State, &expires, &grant.SupersededBy); err != nil {
			return nil, err
		}
		key.CreatedAt = store.T(created)
		grant.Expires = store.T(expires)
		key.GrantView = grantView(grant, s.now())
		out = append(out, key)
	}
	return out, rows.Err()
}

func (s *Server) CreateEAB(ctx context.Context, actor, profile, label string) (EABKey, vault.Secret, error) {
	return s.CreateEABWithDuration(ctx, actor, profile, label, 0)
}

func (s *Server) CreateEABWithDuration(ctx context.Context, actor, profile, label string, grantDays int) (EABKey, vault.Secret, error) {
	label = strings.TrimSpace(label)
	if label == "" || len(label) > 120 {
		return EABKey{}, vault.Secret{}, input("enter an EAB label of up to 120 bytes")
	}
	key := EABKey{ID: store.NewID("eab"), Label: label, CreatedAt: s.now()}
	raw := make([]byte, 32)
	fillRandom(raw)
	defer clear(raw)
	secret := vault.NewSecret(raw)
	err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.requireWork(ctx, tx); err != nil {
			return err
		}
		p, err := s.getProfile(ctx, tx, profile)
		if err != nil {
			return err
		}
		if err := s.checkEnvironment(ctx, tx, p); err != nil {
			return err
		}
		if p.ActivationPending {
			return input("activate the production ACME profile before creating EAB credentials")
		}
		if p.Environment == store.EnvProduction {
			key.GrantID, err = s.ca.Approvals.GrantACMEEnrollment(ctx, tx, actor, p.ID, p.CAID, key.ID, grantDays)
			if err != nil {
				return err
			}
		}
		ref, err := s.ca.Keys.Put(ctx, tx, key.ID, eabPurpose, secret)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO acmes_eab(id,profile_id,secret_id,label,created_ms,enrollment_approval_id) VALUES(?,?,?,?,?,NULLIF(?,''))",
			key.ID, profile, ref, label, store.Ms(key.CreatedAt), key.GrantID); err != nil {
			return err
		}
		if key.GrantID != "" {
			if err := saveEnrollmentGrant(ctx, tx, key.ID, key.GrantID); err != nil {
				return err
			}
			grant, err := s.ca.Approvals.Get(ctx, tx, key.GrantID)
			if err != nil {
				return err
			}
			key.GrantView = grantView(grant, s.now())
		}
		return s.event(ctx, tx, actor, "acme.eab_created", "acme_profile", profile, map[string]any{"eab": key.ID})
	})
	if err != nil {
		secret.Zero()
	}
	return key, secret, err
}

func (s *Server) RevokeEAB(ctx context.Context, actor, profile, id string) error {
	return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "UPDATE acmes_eab SET revoked_ms=? WHERE id=? AND profile_id=? AND revoked_ms IS NULL",
			store.Ms(s.now()), id, profile)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n == 0 {
			var present bool
			if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM acmes_eab WHERE id=? AND profile_id=?)", id, profile).Scan(&present); err != nil {
				return err
			}
			if !present {
				return store.ErrNotFound
			}
			return nil
		}
		var grant string
		if err := tx.QueryRowContext(ctx, "SELECT COALESCE(enrollment_approval_id,'') FROM acmes_eab WHERE id=?", id).Scan(&grant); err != nil {
			return err
		}
		if grant != "" {
			if err := s.ca.Approvals.RevokeACMEEnrollment(ctx, tx, actor, grant); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE acmes_accounts SET status='deactivated' WHERE eab_id=?", id); err != nil {
			return err
		}
		var account string
		err = tx.QueryRowContext(ctx, "SELECT id FROM acmes_accounts WHERE eab_id=?", id).Scan(&account)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if account != "" {
			if err := deactivateOrders(ctx, tx, account); err != nil {
				return err
			}
			if err := s.ca.Audit.CloseAlert(ctx, tx, validationAlertObject, validationAlertID(profile, account), grantExpiryCondition); err != nil {
				return err
			}
		}
		return s.event(ctx, tx, actor, "acme.eab_revoked", "acme_profile", profile, map[string]any{"eab": id})
	})
}

var encoding = base64.RawURLEncoding.Strict()

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

func input(detail string) error { return &inputError{detail} }

type inputError struct{ detail string }

func (e *inputError) Error() string { return e.detail }
func (e *inputError) Unwrap() error { return ErrInput }

func (s *Server) event(ctx context.Context, tx *sql.Tx, actor, action, object, id string, detail map[string]any) error {
	return s.ca.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: object, ObjectID: id, Detail: detail})
}

func (s *Server) auditRejectedOrder(ctx context.Context, actor, profile string) error {
	return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		return s.ca.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "acme.order_rejected", ObjectType: "acme_profile", ObjectID: profile,
			Outcome: audit.OutcomeDenied, Detail: map[string]any{"problem": "rejectedIdentifier"}})
	})
}
