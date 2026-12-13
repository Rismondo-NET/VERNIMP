package acme

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ReserveDelegatedDNS protects DNS accounts with limited TXT slots. A base
// name and its wildcard can occupy both. Tests pass an empty order ID.
// The process reservation spans the check and publication. After a restart
// the intent journal still protects the values while validation is pending.
// Include the challenge alias as well for orders journaled by older releases.
func (s *Issuer) ReserveDelegatedDNS(ctx context.Context, orderID string, names ...string) (func(), error) {
	if len(names) == 0 {
		return func() {}, nil
	}
	slices.Sort(names)
	names = slices.Compact(names)
	acquired := 0
	release := func() {
		for _, name := range names[:acquired] {
			s.delegated.Delete(name)
		}
	}
	busy := func() (func(), error) {
		release()
		return nil, &engine.Wait{After: s.spread(), Reason: "Another DNS test or order is using this delegated account. Wait for validation to finish."}
	}
	for _, name := range names {
		if _, held := s.delegated.LoadOrStore(name, struct{}{}); held {
			return busy()
		}
		acquired++
	}
	pending, err := s.delegationPending(ctx, orderID, names)
	if err != nil {
		release()
		return nil, remote.New(remote.Retryable, "check delegated DNS account usage", err)
	}
	if pending {
		return busy()
	}
	return release, nil
}

func (s *Issuer) delegationPending(ctx context.Context, orderID string, names []string) (bool, error) {
	// Before delegated owners were journaled, an unverified CNAME was
	// recorded as its challenge alias. Compare the registered account only
	// if the credential predates the order. Replacements can occur between
	// reading a profile and recording intent, even in the same millisecond.
	type alias struct {
		profile, name, credential string
	}
	var aliases []alias
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT DISTINCT r.name, p.id, p.provider, p.credential_secret_id,
			COALESCE(k.created_ms < o.created_ms, 0)
		FROM acme_orders o JOIN dns_records r ON r.order_id=o.id
		JOIN dns_profiles p ON p.id=r.dns_profile_id
		LEFT JOIN secrets k ON k.id=p.credential_secret_id
		WHERE r.order_id<>? AND r.state IN ('planned','created') AND o.state IN ('creating','open')`, orderID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var a alias
		var provider string
		var original bool
		if err := rows.Scan(&a.name, &a.profile, &provider, &a.credential, &original); err != nil {
			return false, err
		}
		if slices.Contains(names, a.name) {
			return true, nil
		}
		if def, err := s.DNS.Lookup(provider); err != nil {
			return false, err
		} else if def.Delegated && strings.HasPrefix(a.name, "_acme-challenge.") {
			if !original {
				return true, nil
			}
			aliases = append(aliases, a)
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	for _, a := range aliases {
		p, err := store.GetDNSProfile(ctx, s.DB.SQL(), a.profile)
		if err != nil {
			return false, err
		}
		lookup := s.DNSPlanProfile(ctx, p).Delegation
		if lookup == nil || p.CredentialSecretID != a.credential {
			return true, nil
		}
		if owner, ok := lookup(a.name); !ok || slices.Contains(names, owner) {
			return true, nil
		}
	}
	return false, nil
}

// DNSPausedUntil shares the engine's durable host pauses with manual tests
// and the cleanup sweep, neither of which has a running engine step.
func (s *Issuer) DNSPausedUntil(ctx context.Context, prov dnsprovider.Provider) (time.Time, error) {
	pauses := engine.Engine{DB: s.DB, Clock: s.Clock}
	var latest time.Time
	for _, host := range prov.Hosts() {
		until, err := pauses.PausedUntil(ctx, host)
		if err != nil {
			return time.Time{}, err
		}
		if until.After(latest) {
			latest = until
		}
	}
	return latest, nil
}

// PauseDNS persists a provider throttle and returns the effective deadline,
// including a longer pause that another request may already have recorded.
func (s *Issuer) PauseDNS(ctx context.Context, failure error) (time.Time, error) {
	e, ok := remote.As(failure)
	if !ok || e.Host == "" {
		return time.Time{}, nil
	}
	if e.Kind != remote.RateLimited && !(e.RetryAfter > 0 && (e.Kind == remote.Unknown || e.Kind == remote.Retryable)) {
		return time.Time{}, nil
	}
	pauses := engine.Engine{DB: s.DB, Clock: s.Clock}
	until := s.Clock.Now().Add(max(s.spread(), e.RetryAfter))
	if err := pauses.PauseHost(ctx, e.Host, until, "DNS provider requested a retry delay"); err != nil {
		return time.Time{}, err
	}
	return pauses.PausedUntil(ctx, e.Host)
}
