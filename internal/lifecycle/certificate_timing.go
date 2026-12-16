package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The limits of the form that creates each kind of certificate.
const (
	maxRenewBeforeDays       = 60
	maxManualRenewBeforeDays = 365
)

// SetRenewalTiming changes how many days before expiry a certificate renews,
// or with zero returns it to automatic timing. A certificate signed by hand
// has no automatic timing: the days say when its next CSR is prepared. The
// same people may as for SetPaused.
//
// Nothing is ordered here. The scheduler computes the start from these days at
// its next pass and orders under the usual approval rules, so a start that has
// already passed is due at once. current is what the administrator saw.
func (a Acting) SetRenewalTiming(ctx context.Context, id string, current, days int) error {
	ctx, err := a.allowOwnedWork(ctx, authz.Manage, owned("certificate", id))
	if err != nil {
		return err
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		c, err := store.GetCertificate(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		source, err := acmeserver.CertificateSource(ctx, tx, id)
		if err != nil {
			return err
		}
		if source.Source != "" {
			return conflictf("renewal is managed by the ACME client or CSR requester")
		}
		if err := requireUnarchived(ctx, tx, id); err != nil {
			return err
		}
		if c.RenewBeforeDays != current {
			now := "automatic"
			if c.RenewBeforeDays > 0 {
				now = fmt.Sprintf("%d days before expiry", c.RenewBeforeDays)
			}
			return conflictf("another administrator changed the renewal timing to %s. Review it and try again", now)
		}
		// Checked against the version this transaction sees, after the causes
		// that make any number pointless.
		if err := a.s.checkRenewalTiming(ctx, tx, c, days); err != nil {
			return err
		}
		if days == current {
			return nil
		}
		if err := store.SetCertificateRenewBefore(ctx, tx, id, current, days); err != nil {
			return err
		}
		detail := map[string]any{"renewBeforeDays": days, "previousRenewBeforeDays": current}
		if c.OwnerTeamID != "" {
			detail["ownerTeamId"] = c.OwnerTeamID
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "certificate.renewal_timing_set", ObjectType: "certificate", ObjectID: id, Detail: detail})
	})
}

// checkRenewalTiming refuses days the scheduler would not follow. It keeps
// every renewal within bounds of the lifetime and falls back to automatic
// timing for a number outside them, which nobody asked for here.
func (s *Service) checkRenewalTiming(ctx context.Context, q store.Querier, c store.Certificate, days int) error {
	id := c.ID
	ca, err := store.GetCAProfile(ctx, q, c.CAProfileID)
	if err != nil {
		return err
	}
	if ca.Source == store.CASourceManual {
		if days < 1 || days > maxManualRenewBeforeDays {
			return invalid("choose 1 to %d days before expiry", maxManualRenewBeforeDays)
		}
		return nil
	}
	if days < 0 || days > maxRenewBeforeDays {
		return invalid("choose automatic timing or 1 to %d days before expiry", maxRenewBeforeDays)
	}
	if days == 0 {
		return nil
	}
	v, err := store.LatestVersion(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil // The lifetime is known once the CA has issued.
	}
	if err != nil {
		return err
	}
	ordered, err := orderedAt(ctx, q, v)
	if err != nil {
		return err
	}
	disagree := !v.ClockDisagreement.IsZero() || clockDisagrees(ordered, v.NotBefore, v.NotAfter)
	setback := !v.ClockSetback.IsZero() || s.Clock.Now().Before(ordered.Add(-clockStepTolerance))
	_, bounded, _ := fractionPlan(v.NotBefore, v.NotAfter, ordered, disagree, setback)
	const day = 24 * time.Hour
	low, high := 0, 0
	for d := 1; d <= maxRenewBeforeDays; d++ {
		if t := v.NotAfter.Add(-time.Duration(d) * day); bounded(t).Equal(t) {
			if low == 0 {
				low = d
			}
			high = d
		}
	}
	valid := int(v.NotAfter.Sub(v.NotBefore) / day)
	switch {
	case low == 0 && bounded(v.NotAfter.Add(-maxRenewBeforeDays*day)).Before(v.NotAfter.Add(-maxRenewBeforeDays*day)):
		// Long-lived: its last sixth is longer than the days offered here.
		return invalid("this certificate is valid for %d days and renews earlier than %d days before expiry. Use automatic timing", valid, maxRenewBeforeDays)
	case low == 0:
		return invalid("this certificate lives too short for a number of days. Use automatic timing")
	case low == high && days != low:
		return invalid("choose %d days before expiry or automatic timing. The certificate's lifetime allows no other number", low)
	case days < low || days > high:
		return invalid("choose %d to %d days before expiry. This certificate is valid for %d days", low, high, valid)
	}
	return nil
}
