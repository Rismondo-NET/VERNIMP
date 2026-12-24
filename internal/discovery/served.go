package discovery

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/leafnames"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// servedFor is how long the last check of a place counts. A schedule may be up
// to 30 days long.
const servedFor = 31 * 24 * time.Hour

// notServing notes that a place on the network was asked and showed no other
// certificate than this one, or none if it is empty.
func notServing(ctx context.Context, q store.Querier, place, fingerprint string) error {
	_, err := q.ExecContext(ctx, `UPDATE discovery_sightings SET serving=0 WHERE source_id=? AND place=? AND serving=1 AND fingerprint<>?`, NetworkSource, place, fingerprint)
	return err
}

// Found is a certificate that VERNIMP does not hold and that was seen on the
// network.
type Found struct {
	Fingerprint, Name string
	// Issuer is the full name of the issuer, Sighting one record of the certificate.
	Issuer, Sighting string
	NotAfter         time.Time
	// Places are the sightings where it was the last answer, the newest first.
	Places []Sighting
}

// unheld selects what the network showed since a time and VERNIMP does not
// hold. One in the archive is not held: nothing renews it.
const unheld = ` FROM discovery_sightings s WHERE source_id='` + NetworkSource + `' AND last_seen_ms>=?
	AND NOT EXISTS(SELECT 1 FROM versions v JOIN certificates c ON c.id=v.certificate_id WHERE v.fingerprint=s.fingerprint AND c.archived=0)`

// Ending lists the certificates that were the last answer of a place, that end
// within the notice for their lifetime or have ended, and that VERNIMP does not
// hold. A place counts while an active scan or watched service covers it.
func (s *Service) Ending(ctx context.Context, notice func(life time.Duration) time.Duration) ([]Found, error) {
	now := s.Clock.Now()
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT `+sightingColumns+`,'',1`+unheld+` AND serving=1 AND unixepoch(json_extract(facts,'$.notAfter'))*1000<=?
		ORDER BY last_seen_ms DESC,id`, store.Ms(now.Add(-servedFor)), store.Ms(now.Add(notice(0))))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var due []Sighting
	for rows.Next() {
		x, err := readSighting(rows)
		if err != nil {
			return nil, err
		}
		if x.NotAfter.Before(now.Add(notice(x.NotAfter.Sub(x.NotBefore)))) {
			due = append(due, x)
		}
	}
	// Mostly nothing is due.
	if err := errors.Join(rows.Err(), rows.Close()); err != nil || len(due) == 0 {
		return nil, err
	}
	covered, err := s.coveredPlaces(ctx)
	if err != nil {
		return nil, err
	}
	delivered, err := s.deliveredPlaces(ctx)
	if err != nil {
		return nil, err
	}
	index := map[string]int{}
	var out []Found
	for _, x := range due {
		// VERNIMP delivered another certificate there since. The next check sees it.
		replaced := slices.ContainsFunc(delivered[placeKey(x.Host, x.Port, x.SNI)], func(p deliveredPlace) bool {
			return p.fingerprint != x.Fingerprint && p.boundAt.After(x.LastSeen)
		})
		if replaced || !covered[x.Place] {
			continue
		}
		i, ok := index[x.Fingerprint]
		if !ok {
			i = len(out)
			index[x.Fingerprint] = i
			out = append(out, Found{Fingerprint: x.Fingerprint, Name: append(x.Names, x.Host)[0], Issuer: x.Issuer, Sighting: x.ID, NotAfter: x.NotAfter})
		}
		out[i].Places = append(out[i].Places, x)
	}
	return out, nil
}

// coveredPlaces are the places of the active scans and watched services.
func (s *Service) coveredPlaces(ctx context.Context) (map[string]bool, error) {
	jobs, err := s.ScanJobs(ctx)
	if err != nil {
		return nil, err
	}
	covered := map[string]bool{}
	for _, job := range jobs {
		if job.Paused {
			continue
		}
		endpoints, err := job.endpoints()
		if err != nil {
			return nil, err
		}
		for _, e := range endpoints {
			covered[e.place()] = true
		}
	}
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT host,port,protocol,sni FROM monitored_endpoints WHERE paused=0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var host, protocol, sni string
		var port int
		if err := rows.Scan(&host, &port, &protocol, &sni); err != nil {
			return nil, err
		}
		place, _ := probePlace(host, port, protocol, sni)
		covered[place] = true
	}
	return covered, rows.Err()
}

// Unheld lists the certificates that the network showed lately and that VERNIMP
// does not hold, whether they still are the last answer or not: all, or only
// these fingerprints.
func (s *Service) Unheld(ctx context.Context, all bool, fingerprints []string) ([]Found, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT fingerprint,COALESCE(json_extract(facts,'$.names[0]'),host),json_extract(facts,'$.issuer'),id,max(last_seen_ms)`+unheld+`
		AND (? OR fingerprint IN (SELECT value FROM json_each(?))) GROUP BY fingerprint`, store.Ms(s.Clock.Now().Add(-servedFor)), all, store.JSONString(fingerprints))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Found
	for rows.Next() {
		var x Found
		var seen int64
		if err := rows.Scan(&x.Fingerprint, &x.Name, &x.Issuer, &x.Sighting, &seen); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// IssuerName is the name of the issuer as an agent reports it, so that one
// choice about an issuer covers what agents and scans find. It is empty if the
// certificate has none that a choice can name.
func (x Sighting) IssuerName() string {
	certs, err := pki.ParseCertificatesPEM([]byte(x.ChainPEM))
	if err != nil || len(certs) == 0 {
		return ""
	}
	if name := deploy.IssuerName(certs[0]); leafnames.ValidIssuer(name) {
		return name
	}
	return ""
}
