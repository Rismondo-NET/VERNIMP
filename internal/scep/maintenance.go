package scep

import (
	"context"
	"database/sql"
	"errors"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	grantCondition        = "scep_grant_expiring"
	registrationCondition = "scep_registration_certificate"
	refusedKept           = 200
	refusedKeptLife       = 30 * 24 * time.Hour
)

// Sweep renews registration authorities, ends requests nobody decided, warns
// about grants, trims refused requests and reads the profiles of Intune.
func (s *Server) Sweep(ctx context.Context) error {
	profiles, err := s.Profiles(ctx)
	if err != nil {
		return err
	}
	errs := []error{s.settle(ctx, "")}
	for _, p := range profiles {
		if p.Protocol == ProtocolSCEP {
			errs = append(errs, s.renewRA(ctx, p))
		}
	}
	errs = append(errs, s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.dropRetired(ctx, tx); err != nil {
			return err
		}
		now := s.now()
		if _, err := tx.ExecContext(ctx, "UPDATE scep_requests SET state='refused',fail_info=?,cause=?,material=NULL,updated_ms=? WHERE state='pending' AND created_ms<=?",
			string(wire.BadRequest), causeAbandoned, store.Ms(now), store.Ms(now.Add(-pendingLife))); err != nil {
			return err
		}
		// Earlier versions queued reports for manual approvals made after
		// connecting to Intune. Release those results without sending a report.
		if _, err := tx.ExecContext(ctx, "UPDATE scep_requests SET report_state='',material=NULL WHERE report_state='pending' AND decided_by<>''"); err != nil {
			return err
		}
		// A denied request can be approved as long as a waiting one lives.
		if _, err := tx.ExecContext(ctx, "UPDATE scep_requests SET material=NULL WHERE state='denied' AND material IS NOT NULL AND created_ms<=?", store.Ms(now.Add(-pendingLife))); err != nil {
			return err
		}
		for _, p := range profiles {
			if _, err := tx.ExecContext(ctx, `DELETE FROM scep_requests WHERE profile_id=?1 AND state='refused' AND certificate_id IS NULL AND (created_ms<=?2 OR id NOT IN (
				SELECT id FROM scep_requests WHERE profile_id=?1 AND state='refused' ORDER BY created_ms DESC,rowid DESC LIMIT ?3))`,
				p.ID, store.Ms(now.Add(-refusedKeptLife)), refusedKept); err != nil {
				return err
			}
			if err := errors.Join(s.warnGrant(ctx, tx, p), s.warnIntune(ctx, tx, p), s.warnRegistration(ctx, tx, p)); err != nil {
				return err
			}
		}
		return nil
	}))
	errs = append(errs, s.sweepProofs(ctx, profiles))
	for _, p := range profiles {
		if p.Authorization == AuthIntune {
			s.report(ctx, p, "")
		}
	}
	return errors.Join(errs...)
}

func (s *Server) renewRA(ctx context.Context, p Profile) error {
	if p.Environment == store.EnvProduction && p.GrantState != approval.StateActive {
		return nil // signing with a production CA needs the grant
	}
	due, err := s.raDue(ctx, s.db(), p)
	if errors.Is(err, store.ErrNotFound) {
		return nil // the CA has no active certificate
	}
	if err != nil || !due {
		return err
	}
	key, err := newRAKey()
	if err != nil {
		return err
	}
	err = s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.requireWork(ctx, tx); err != nil {
			return err
		}
		current, err := s.profile(ctx, tx, p.ID)
		if err != nil {
			return err
		}
		if _, err := s.admit(ctx, tx, current); err != nil {
			return err
		}
		if due, err := s.raDue(ctx, tx, current); err != nil || !due {
			return err
		}
		ca, err := s.issuer(ctx, tx, current)
		if err != nil {
			return err
		}
		return s.installRA(ctx, tx, "system", p.ID, ca, key)
	})
	var no *refusal
	if errors.Is(err, errHeld) || errors.As(err, &no) {
		return nil
	}
	return err
}

func (s *Server) dropRetired(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, "SELECT id,secret_id FROM scep_credentials WHERE kind='ra' AND retired_ms IS NOT NULL AND not_after_ms<=?", store.Ms(s.now()))
	if err != nil {
		return err
	}
	return s.dropRows(ctx, tx, rows, purposeRA)
}

func (s *Server) warnGrant(ctx context.Context, tx *sql.Tx, p Profile) error {
	days := 14
	if s.opts.GrantWarningDays != nil {
		if d := s.opts.GrantWarningDays(); d > 0 {
			days = d
		}
	}
	if !p.Enabled || p.GrantExpiresAt == nil || (p.GrantState != approval.StateActive && p.GrantState != approval.StateExpired) ||
		p.GrantExpiresAt.After(s.now().Add(time.Duration(days)*24*time.Hour)) {
		return s.ca.Audit.CloseAlert(ctx, tx, "scep_profile", p.ID, grantCondition)
	}
	message := p.Label() + " enrollment grant expires " + p.GrantExpiresAt.UTC().Format(time.RFC3339)
	if p.GrantState == approval.StateExpired {
		message = p.Label() + " enrollment grant expired " + p.GrantExpiresAt.UTC().Format(time.RFC3339)
	}
	var unchanged bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type='scep_profile' AND object_id=? AND condition=? AND state='open' AND message=?)`,
		p.ID, grantCondition, message).Scan(&unchanged); err != nil || unchanged {
		return err
	}
	return s.ca.Audit.RaiseAlert(ctx, tx, "scep_profile", p.ID, grantCondition, message)
}

// warnRegistration raises an alert when devices get no answer, or Windows
// devices refuse it, because of the chosen registration certificate.
func (s *Server) warnRegistration(ctx context.Context, tx *sql.Tx, p Profile) error {
	r := p.RegistrationCertificate
	if !p.Enabled || r == nil || (r.Problem == "" && !r.OtherIssuer) {
		return s.ca.Audit.CloseAlert(ctx, tx, "scep_profile", p.ID, registrationCondition)
	}
	message := p.Label() + " cannot use its registration certificate: " + r.Message
	if r.Problem == "" {
		message = p.Label() + " has a registration certificate from the previous CA certificate. Windows devices refuse new certificates until it is renewed"
	}
	var unchanged bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type='scep_profile' AND object_id=? AND condition=? AND state='open' AND message=?)`,
		p.ID, registrationCondition, message).Scan(&unchanged); err != nil || unchanged {
		return err
	}
	return s.ca.Audit.RaiseAlert(ctx, tx, "scep_profile", p.ID, registrationCondition, message)
}
