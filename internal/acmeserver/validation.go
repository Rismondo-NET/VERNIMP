package acmeserver

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const validationKind = "acme_validate"
const validationStep = "observe_challenge"
const validationCondition = "acme_validation_failed"
const validationAlertObject = "acme_profile_account"
const maxPendingValidations = 8

type Proof struct {
	Type             string
	IdentifierType   string
	Identifier       string
	Token            string
	KeyAuthorization string
}

type Validator func(context.Context, Profile, Proof) error

type validationHandler struct{ s *Server }

func (h validationHandler) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: validationStep, Do: h.validate, Reconcile: h.reconcile}}
}

func (h validationHandler) Rejected(context.Context, engine.Job, string, *remote.Error) error {
	return nil
}

func (h validationHandler) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error) {
	// An invalid ACME challenge is terminal on the wire. The client can place a
	// fresh order, subject to the same account and profile limits.
	return nil, engine.ErrNotRetryable
}

func (h validationHandler) Finished(ctx context.Context, j engine.Job, _ string, cause error) error {
	if j.State == engine.JobSucceeded || cause == nil {
		return nil
	}
	return h.s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, o, _, err := h.challenge(ctx, tx, j)
		if err != nil || !h.s.now().Before(o.Expires) {
			return err
		}
		var recovered bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM acmes_orders later
			WHERE later.account_id=? AND later.version_id IS NOT NULL
			AND later.rowid>(SELECT rowid FROM acmes_orders WHERE id=?))`, o.AccountID, o.ID).Scan(&recovered); err != nil || recovered {
			return err
		}
		return h.s.ca.Audit.RaiseAlert(ctx, tx, validationAlertObject, validationAlertID(p.ID, o.AccountID), validationCondition, cause.Error())
	})
}

func validationAlertID(profile, account string) string { return profile + "/" + account }

func (s *Server) closeRecoveredValidationAlert(ctx context.Context, tx *sql.Tx, success Order) error {
	var stillFailing bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM acmes_orders later
		JOIN acmes_authorizations a ON a.order_id=later.id JOIN acmes_challenges c ON c.authorization_id=a.id
		JOIN jobs j ON j.id=c.job_id WHERE later.account_id=? AND later.expires_ms>? AND later.version_id IS NULL
		AND j.state IN ('failed','needs_attention') AND later.rowid>(SELECT rowid FROM acmes_orders WHERE id=?))`,
		success.AccountID, store.Ms(s.now()), success.ID).Scan(&stillFailing); err != nil || stillFailing {
		return err
	}
	return s.ca.Audit.CloseAlert(ctx, tx, validationAlertObject, validationAlertID(success.ProfileID, success.AccountID), validationCondition)
}

func (h validationHandler) reconcile(ctx context.Context, j engine.Job) (bool, error) {
	// A committed observation is authoritative. Otherwise the lost result was
	// a read, so a fresh gated observation has no external side effect.
	var valid bool
	err := h.s.db().QueryRowContext(ctx, "SELECT validated_ms IS NOT NULL FROM acmes_challenges WHERE id=? AND job_id=?", j.SubjectID, j.ID).Scan(&valid)
	return valid, err
}

func (h validationHandler) Gate(ctx context.Context, j engine.Job, _ string) error {
	_, _, err := h.admit(ctx, h.s.db(), j)
	return err
}

func (h validationHandler) challenge(ctx context.Context, q store.Querier, j engine.Job) (Profile, Order, Proof, error) {
	var profile, order string
	var proof Proof
	err := q.QueryRowContext(ctx, `SELECT o.profile_id,o.id,c.type,a.identifier_type,a.identifier_value,c.token,COALESCE(c.key_authorization,'')
  FROM acmes_challenges c JOIN acmes_authorizations a ON a.id=c.authorization_id JOIN acmes_orders o ON o.id=a.order_id
  WHERE c.id=? AND c.job_id=?`, j.SubjectID, j.ID).
		Scan(&profile, &order, &proof.Type, &proof.IdentifierType, &proof.Identifier, &proof.Token, &proof.KeyAuthorization)
	if err != nil {
		return Profile{}, Order{}, proof, notFound(err)
	}
	p, err := h.s.getProfile(ctx, q, profile)
	if err != nil {
		return p, Order{}, proof, err
	}
	o, err := getOrder(ctx, q, profile, order)
	return p, o, proof, err
}

func (h validationHandler) admit(ctx context.Context, q store.Querier, j engine.Job) (Profile, Proof, error) {
	s := h.s
	if err := s.requireWork(ctx, q); err != nil {
		return Profile{}, Proof{}, err
	}
	p, o, proof, err := h.challenge(ctx, q, j)
	if err != nil {
		return p, proof, err
	}
	if err := s.checkEnvironment(ctx, q, p); err != nil {
		return p, proof, remote.Errorf(remote.Terminal, "review the issuing CA's current environment")
	}
	a, err := getAccount(ctx, q, p.ID, o.AccountID)
	if err != nil {
		return p, proof, err
	}
	if a.Status != "valid" || proof.KeyAuthorization != proof.Token+"."+a.Thumbprint {
		return p, proof, remote.Errorf(remote.Terminal, "the enrollment account or challenge credential is no longer active")
	}
	if _, err := s.enrollmentGrant(ctx, q, p, a.EABID); err != nil {
		var denied *Problem
		if errors.As(err, &denied) {
			err = remote.Errorf(remote.Terminal, "%s", denied.Detail)
		}
		return p, proof, err
	}
	if !s.now().Before(o.Expires) {
		return p, proof, remote.Errorf(remote.Terminal, "the order expired")
	}
	var active bool
	if err := q.QueryRowContext(ctx, `SELECT a.deactivated=0 FROM acmes_authorizations a
  JOIN acmes_challenges c ON c.authorization_id=a.id WHERE c.id=?`, j.SubjectID).Scan(&active); err != nil {
		return p, proof, err
	}
	if !active {
		return p, proof, remote.Errorf(remote.Terminal, "the authorization was deactivated")
	}
	if err := checkLimit(ctx, q, "validations", p, o.AccountID, s.now()); err != nil {
		if errors.Is(err, rateLimited) {
			err = remote.Errorf(remote.Terminal, "the failed validation limit was reached; retry with a new order after the limit clears")
		}
		return p, proof, err
	}
	if s.opts.Validate == nil {
		return p, proof, remote.Errorf(remote.Terminal, "no validation transport was configured")
	}
	return p, proof, nil
}

func (h validationHandler) validate(ctx context.Context, j engine.Job) error {
	s := h.s
	p, proof, err := h.admit(ctx, s.db(), j)
	if err != nil {
		return err
	}
	call, cancel := clock.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	err = s.opts.Validate(call, p, proof)
	if err != nil {
		// Discard transport errors from the journal unless classified by the
		// validator with a fixed message. Peer URLs and response data are untrusted.
		failure, ok := remote.As(err)
		if !ok {
			failure = remote.Errorf(remote.Unknown, "the validation connection did not return a usable response")
		}
		recordErr := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO acmes_validation_failures(job_id,attempt,profile_id,account_id,failed_ms)
    SELECT j.id,st.attempts,o.profile_id,o.account_id,? FROM jobs j JOIN steps st ON st.job_id=j.id AND st.name=?
    JOIN acmes_challenges c ON c.job_id=j.id JOIN acmes_authorizations a ON a.id=c.authorization_id
    JOIN acmes_orders o ON o.id=a.order_id WHERE j.id=? ON CONFLICT(job_id,attempt) DO NOTHING`, store.Ms(s.now()), validationStep, j.ID)
			return err
		})
		if recordErr != nil {
			return recordErr
		}
		return failure
	}
	return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		// Revocation, expiry and key rollover during the network read invalidate
		// the observation before it becomes usable for finalize.
		if _, _, err := h.admit(ctx, tx, j); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE acmes_challenges SET validated_ms=? WHERE id=? AND job_id=?", store.Ms(s.now()), j.SubjectID, j.ID)
		return err
	})
}
