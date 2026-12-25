package issuingca

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/renewalwindow"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func chainExpiry(chain []*x509.Certificate) time.Time {
	expiry := chain[0].NotAfter
	for _, cert := range chain[1:] {
		if cert.NotAfter.Before(expiry) {
			expiry = cert.NotAfter
		}
	}
	return expiry
}

// ChainEnd is when a CA certificate or one of those above it expires.
func ChainEnd(end time.Time, chainPEM string) (time.Time, error) {
	if chainPEM == "" {
		return end, nil
	}
	chain, err := pki.ParseCertificatesPEM([]byte(chainPEM))
	if err != nil {
		return end, fmt.Errorf("the stored CA chain could not be read: %w", err)
	}
	if above := chainExpiry(chain); above.Before(end) {
		end = above
	}
	return end, nil
}

func (a *Authority) expiryStop(ctx context.Context, q store.Querier, g store.IssuingCAGeneration, end time.Time, why string) error {
	profile, err := store.GetCAProfile(ctx, q, g.CAProfileID)
	if err != nil {
		return err
	}
	policy, err := store.CurrentIssuingCAPolicy(ctx, q, g.CAProfileID)
	if err != nil {
		return err
	}
	expiry := end.UTC().Format(time.RFC3339)
	return &engine.Parked{
		Code: cause.IssuingCAExpiring, Reason: fmt.Sprintf("The chain for issuing CA %s expires at %s. %s.", profile.Name, expiry, why),
		Evidence: map[string]any{"caProfileId": profile.ID, "caName": profile.Name, "notAfter": expiry, "generation": g.ID, "policy": policy.ID},
	}
}

// CheckExpiry warns about active chains and the certificates of retired CAs.
func (a *Authority) CheckExpiry(ctx context.Context) error {
	candidates, err := store.IssuingCAExpiries(ctx, a.DB.SQL())
	if err != nil {
		return err
	}
	now := a.Clock.Now()
	var errs []error
	for _, candidate := range candidates {
		if err := a.checkExpiry(ctx, candidate, now); err != nil {
			errs = append(errs, fmt.Errorf("issuing CA %s: %w", candidate.ID, err))
		}
	}
	return errors.Join(errs...)
}

func (a *Authority) checkExpiry(ctx context.Context, candidate store.IssuingCAExpiry, now time.Time) error {
	if !candidate.Active {
		return a.checkRetirement(ctx, candidate)
	}
	end, notice, checkErr := expiryWindow(candidate)
	alertErr := a.DB.Tx(ctx, func(tx *sql.Tx) error {
		// A rotation may have replaced this generation since the scan.
		var active bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM issuing_ca_generations WHERE id=? AND active=1)`,
			candidate.GenerationID).Scan(&active)
		if err != nil || !active {
			return err
		}
		if checkErr != nil {
			return a.Audit.RaiseAlert(ctx, tx, "ca_profile", candidate.ID, cause.IssuingCAExpiryCheckFailed,
				fmt.Sprintf("VERNIMP could not check expiry for issuing CA %s. %v.", candidate.Name, checkErr))
		}
		if err := a.Audit.CloseAlert(ctx, tx, "ca_profile", candidate.ID, cause.IssuingCAExpiryCheckFailed); err != nil {
			return err
		}
		if now.Add(notice).Before(end) {
			return nil
		}
		expires := end.UTC().Format(time.RFC3339)
		return a.Audit.RaiseAlertWithEvidence(ctx, tx, "ca_profile", candidate.ID, cause.IssuingCAExpiring,
			fmt.Sprintf("The chain for issuing CA %s expires at %s.", candidate.Name, expires),
			map[string]any{"caName": candidate.Name, "notAfter": expires})
	})
	return errors.Join(checkErr, alertErr)
}

func (a *Authority) checkRetirement(ctx context.Context, candidate store.IssuingCAExpiry) error {
	return a.DB.Tx(ctx, func(tx *sql.Tx) error {
		retired, err := store.IssuingCAIsRetired(ctx, tx, candidate.ID)
		if err != nil || !retired {
			return err
		}
		ids, err := store.IssuingCACertificateIDs(ctx, tx, candidate.ID)
		if err != nil {
			return err
		}
		if err := a.Audit.CloseAlert(ctx, tx, "ca_profile", candidate.ID, cause.IssuingCAExpiring); err != nil {
			return err
		}
		if err := a.Audit.CloseAlert(ctx, tx, "ca_profile", candidate.ID, cause.IssuingCAExpiryCheckFailed); err != nil {
			return err
		}
		message := fmt.Sprintf("Issuing CA %s retired without a successor. Create a replacement certificate with an active CA.", candidate.Name)
		for _, id := range ids {
			if err := a.Audit.RaiseAlert(ctx, tx, "certificate", id, cause.IssuingCARetired, message); err != nil {
				return err
			}
		}
		return nil
	})
}

func expiryWindow(candidate store.IssuingCAExpiry) (time.Time, time.Duration, error) {
	var policy Policy
	if err := json.Unmarshal([]byte(candidate.Policy), &policy); err != nil {
		return time.Time{}, 0, fmt.Errorf("the stored CA policy could not be read: %w", err)
	}
	if err := policy.Validate(); err != nil {
		return time.Time{}, 0, fmt.Errorf("the stored CA policy is invalid: %w", err)
	}
	days := policy.ExpiryNoticeDays
	if days == 0 {
		days = 30
	}
	validity := time.Duration(policy.LeafValidityDays) * day
	notice := max(time.Duration(days)*day, renewalwindow.Headroom(validity, 0), renewalwindow.Headroom(validity, candidate.RenewBeforeDays))
	end, err := ChainEnd(candidate.NotAfter, candidate.ChainPEM)
	return end, notice, err
}
