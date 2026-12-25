package lifecycle

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	foundCertificate = "found_certificate"
	// foundWarnings: while so many alerts about certificates that end soon are
	// open, no other one opens. The same counts for those that have ended.
	foundWarnings = 20
	// foundEnded is how long after its end a certificate can still open an
	// alert. Networks are full of devices whose certificate ended years ago.
	foundEnded = 31 * 24 * time.Hour
	// foundPlaces is how many places an alert names.
	foundPlaces = 3
	foundEvery  = 5 * time.Minute
)

// watchFoundCertificates looks at what the scans found, after each run of a
// scan and every few minutes.
func (s *Service) watchFoundCertificates(ctx context.Context, policy store.Policy) error {
	if s.Discovery == nil {
		return nil
	}
	now := s.Clock.Now()
	if !s.Discovery.TakeScanned() && now.Before(s.nextFoundWatch) && s.nextFoundWatch.Sub(now) <= foundEvery {
		return nil
	}
	s.nextFoundWatch = now.Add(foundEvery)
	// The alert about a computer comes first, so that there is no second one here.
	if err := s.DB.Tx(ctx, func(tx *sql.Tx) error { return s.unmanagedExpiry(ctx, tx, policy, now) }); err != nil {
		return err
	}
	return s.foundExpiry(ctx, policy, now)
}

// foundExpiry warns once per certificate that places on the network served at
// their last check and that nothing renews or warns about. It writes only if an
// alert changes.
func (s *Service) foundExpiry(ctx context.Context, policy store.Policy, now time.Time) error {
	if s.Discovery == nil {
		return nil
	}
	s.foundWatch.Lock()
	defer s.foundWatch.Unlock()
	q := s.DB.SQL()
	found, err := s.unwatched(ctx, q, policy)
	if err != nil {
		return err
	}
	alerts, err := store.ListAlertsByState(ctx, q, "open")
	if err != nil {
		return err
	}
	open := map[string]store.Alert{}
	for _, a := range alerts {
		if a.ObjectType == foundCertificate {
			open[a.ObjectID] = a
		}
	}
	// The next one to end comes first, and the last one that ended. An alert
	// that is open stays until its reason is gone.
	var soon, ended []discovery.Found
	for _, f := range found {
		if f.NotAfter.After(now) {
			soon = append(soon, f)
		} else if open[f.Fingerprint].ID != "" || !f.NotAfter.Before(now.Add(-foundEnded)) {
			ended = append(ended, f)
		}
	}
	order := func(a, b discovery.Found) int {
		return cmp.Or(a.NotAfter.Compare(b.NotAfter), strings.Compare(a.Fingerprint, b.Fingerprint))
	}
	slices.SortFunc(soon, order)
	slices.SortFunc(ended, func(a, b discovery.Found) int { return order(b, a) })
	var changed []foundAlert
	closing := maps.Clone(open)
	for _, list := range [][]discovery.Found{soon, ended} {
		room := foundWarnings
		for _, f := range list {
			if open[f.Fingerprint].ID != "" {
				room--
			}
		}
		all := len(list)
		shown := slices.DeleteFunc(list, func(f discovery.Found) bool {
			if open[f.Fingerprint].ID != "" {
				return false
			}
			room--
			return room < 0
		})
		others := all - len(shown)
		for _, f := range shown {
			delete(closing, f.Fingerprint)
			a, ok := open[f.Fingerprint]
			w := foundWarning(f, now, others)
			others = 0 // the first one tells about them
			if !ok || w.message != a.Message || w.evidence["ended"] != (a.RenewalEvidence["ended"] == true) {
				changed = append(changed, w)
			}
		}
	}
	if len(closing)+len(changed) == 0 {
		return nil
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		for fingerprint := range closing {
			if err := s.Audit.CloseAlert(ctx, tx, foundCertificate, fingerprint, cause.FoundExpiring); err != nil {
				return err
			}
		}
		for _, w := range changed {
			if err := s.Audit.RaiseAlertEpisode(ctx, tx, foundCertificate, w.fingerprint, cause.FoundExpiring, w.message, w.evidence); err != nil {
				return err
			}
			if err := store.SetAlertEvidence(ctx, tx, foundCertificate, w.fingerprint, cause.FoundExpiring, w.evidence); err != nil {
				return err
			}
		}
		return nil
	})
}

type foundAlert struct {
	fingerprint, message string
	evidence             map[string]any
}

// foundWarning is the alert about one certificate. others is how many more
// certificates like it have none.
func foundWarning(f discovery.Found, now time.Time, others int) foundAlert {
	var names []string
	for _, p := range f.Places {
		names = append(names, net.JoinHostPort(p.Host, strconv.Itoa(p.Port)))
	}
	if more := len(names) - foundPlaces; more > 0 {
		names = append(names[:foundPlaces], fmt.Sprintf("%d more", more))
	}
	places := names[0]
	if n := len(names) - 1; n > 0 {
		places = strings.Join(names[:n], ", ") + " and " + names[n]
	}
	latest, count, ended := f.Places[0], len(f.Places), !f.NotAfter.After(now)
	name, end, checked := cmp.Or(plainName(f.Name), latest.Host), f.NotAfter.UTC().Format(time.RFC3339), latest.LastSeen.UTC().Format(time.RFC3339)
	return foundAlert{f.Fingerprint, cause.FoundSentence(name, end, ended, checked, places, count, others),
		map[string]any{"certificateName": name, "expires_at": end, "places": places, "checked_at": checked, "sighting": latest.ID,
			"ended": ended, "count": count, "others": others}}
}

// unwatched are the due certificates of the network that nobody else warns
// about: no open alert about a computer or of a watched service, and no choice.
// That a watched service looks at the place is not enough. It plans its checks
// by the certificate it saw itself, and its next one can be a month away.
func (s *Service) unwatched(ctx context.Context, q store.Querier, policy store.Policy) ([]discovery.Found, error) {
	found, err := s.Discovery.Ending(ctx, func(life time.Duration) time.Duration { return policy.ExpiryNotice(life, false) })
	if err != nil || len(found) == 0 {
		return nil, err
	}
	choices, err := store.HostCertificateChoices(ctx, q)
	if err != nil {
		return nil, err
	}
	elsewhere, err := foundElsewhere(ctx, q, choices, found)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT substr(condition,length(?1)+1) FROM alerts WHERE state='open' AND object_type='worker_host' AND substr(condition,1,length(?1))=?1
		UNION SELECT o.fingerprint FROM alerts a JOIN monitored_endpoints e ON e.id=a.object_id JOIN monitor_observations o ON o.observation_id=(
			SELECT MAX(observation_id) FROM monitor_observations WHERE endpoint_id=e.id AND revision=e.revision AND status='observed')
			WHERE a.state='open' AND a.object_type='monitored_endpoint' AND a.condition IN (?2,?3)`, unmanagedExpiring, cause.DiscoveryExpiring, cause.DiscoveryExpired)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	warned := map[string]bool{}
	for rows.Next() {
		var fingerprint string
		if err := rows.Scan(&fingerprint); err != nil {
			return nil, err
		}
		warned[fingerprint] = true
	}
	return slices.DeleteFunc(found, func(f discovery.Found) bool {
		return warned[f.Fingerprint] || len(elsewhere[f.Fingerprint]) > 0
	}), rows.Err()
}

// coversNetwork: a choice about one computer or service says nothing about what
// a scan finds.
func coversNetwork(c store.HostCertificateChoice) bool {
	return c.HostID == "" && (c.Covers == store.CoversCertificate || c.Covers == store.CoversIssuer)
}

// foundElsewhere are the choices that cover each found certificate.
func foundElsewhere(ctx context.Context, q store.Querier, choices []store.HostCertificateChoice, found []discovery.Found) (map[string][]store.HostCertificateChoice, error) {
	out := map[string][]store.HostCertificateChoice{}
	issuers := map[string]string{} // by the full name of the issuer
	for _, f := range found {
		for _, c := range choices {
			if !coversNetwork(c) {
				continue
			}
			value := f.Fingerprint
			if c.Covers == store.CoversIssuer {
				var ok bool
				if value, ok = issuers[f.Issuer]; !ok {
					x, err := discovery.GetSighting(ctx, q, f.Sighting)
					if err != nil {
						return nil, err
					}
					value = x.IssuerName()
					issuers[f.Issuer] = value
				}
			}
			if c.Value == value {
				out[f.Fingerprint] = append(out[f.Fingerprint], c)
			}
		}
	}
	return out, nil
}
