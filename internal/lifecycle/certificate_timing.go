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

const maxRenewBeforeDays = 365

// RenewalTimingRange describes whole days before expiry, not the zero value
// that selects automatic timing. Manual CSR preparation always needs days.
type RenewalTimingRange struct {
	Min           int    `json:"min"`
	Max           int    `json:"max"`
	AutomaticOnly bool   `json:"automaticOnly"`
	Reason        string `json:"reason,omitempty"`
}

// UnissuedRenewalRange applies before the first issuance and to manual CSR
// preparation, which is independent of the issued lifetime.
func UnissuedRenewalRange() RenewalTimingRange {
	return RenewalTimingRange{Min: 1, Max: maxRenewBeforeDays}
}

// Round both ends inward: a partial day of required headroom counts as a
// whole day, but a partial day available before expiry does not.
func overrideRange(v store.Version, ordered time.Time, disagree, setback bool) (RenewalTimingRange, time.Time) {
	const day = 24 * time.Hour
	floor, ceiling := overrideBounds(v, ordered, disagree, setback)
	low := int((v.NotAfter.Sub(ceiling) + day - 1) / day)
	high := min(maxRenewBeforeDays, int(v.NotAfter.Sub(floor)/day))
	if low > high {
		reason := "The renewal window is too short for a whole number of days. Use automatic timing."
		if low > maxRenewBeforeDays {
			reason = fmt.Sprintf("Renewal must start more than %d days before expiry. Use automatic timing.", maxRenewBeforeDays)
		}
		return RenewalTimingRange{AutomaticOnly: true, Reason: reason}, floor
	}
	return RenewalTimingRange{Min: low, Max: high}, floor
}

func (r RenewalTimingRange) allows(days int) bool {
	return !r.AutomaticOnly && days >= r.Min && days <= r.Max
}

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
			return conflictf("renewal is managed by the ACME, SCEP or EST client or the CSR requester")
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
	ca, err := store.GetCAProfile(ctx, q, c.CAProfileID)
	if err != nil {
		return err
	}
	if ca.Source == store.CASourceManual {
		if !UnissuedRenewalRange().allows(days) {
			return invalid("choose 1 to %d days before expiry", maxRenewBeforeDays)
		}
		return nil
	}
	return s.checkManagedTiming(ctx, q, c.ID, days)
}

func (s *Service) checkManagedTiming(ctx context.Context, q store.Querier, id string, days int) error {
	if days == 0 {
		return nil
	}
	v, err := store.LatestVersion(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) {
		if !UnissuedRenewalRange().allows(days) {
			return invalid("choose automatic timing or 1 to %d days before expiry", maxRenewBeforeDays)
		}
		return nil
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
	r, _ := overrideRange(v, ordered, disagree, setback)
	switch {
	case r.allows(days):
		return nil
	case r.AutomaticOnly:
		return invalid("%s", r.Reason)
	case r.Min == r.Max:
		return invalid("choose %d days before expiry or automatic timing", r.Min)
	default:
		return invalid("choose %d to %d days before expiry. This certificate is valid for %d days", r.Min, r.Max, int(v.NotAfter.Sub(v.NotBefore)/(24*time.Hour)))
	}
}
