package discovery

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type MatchCandidate struct {
	CertificateID string `json:"certificateId"`
	VersionID     string `json:"versionId,omitempty"`
	Name          string `json:"name"`
	// Archived: VERNIMP keeps the certificate and does not renew it.
	Archived bool `json:"archived,omitempty"`
	imported bool
}

type Match struct {
	Status       string           `json:"status"`
	Rule         string           `json:"rule,omitempty"`
	Certificates []MatchCandidate `json:"certificates"`
}

type ctVersionIdentity struct {
	tbs            string
	precertificate bool
}

const ctMatchEquivalent = "precertificate_tbs"

type matchIndex struct {
	fingerprints map[string][]MatchCandidate
	ctVersions   map[ctVersionIdentity][]MatchCandidate
	names        map[string][]MatchCandidate
	claims       map[string]MatchCandidate
	keys         keyIndex
}

func dnsNameKey(names []string) string {
	normal := make([]string, 0, len(names))
	for _, name := range names {
		normal = append(normal, strings.ToLower(strings.TrimSuffix(name, ".")))
	}
	slices.Sort(normal)
	return store.JSONString(slices.Compact(normal))
}

// SameNames compares the complete normalized set of names.
func SameNames(a, b []string) bool {
	return len(a) > 0 && len(b) > 0 && dnsNameKey(a) == dnsNameKey(b)
}

func loadMatches(ctx context.Context, q store.Querier) (matchIndex, error) {
	m := matchIndex{
		fingerprints: map[string][]MatchCandidate{},
		ctVersions:   map[ctVersionIdentity][]MatchCandidate{},
		names:        map[string][]MatchCandidate{}, keys: keyIndex{},
	}
	certs, err := store.ListCertificates(ctx, q)
	if err != nil {
		return m, err
	}
	for _, c := range certs {
		// Exact historical fingerprints and keys still identify real deployments.
		// Names alone must not tie a new sighting to an archived definition.
		if c.Archived {
			continue
		}
		key := dnsNameKey(c.Names)
		m.names[key] = append(m.names[key], MatchCandidate{CertificateID: c.ID, Name: c.Name})
	}
	if m.claims, err = claimedBy(ctx, q); err != nil {
		return m, err
	}
	rows, err := q.QueryContext(ctx, `SELECT v.id,v.certificate_id,c.name,v.fingerprint,v.leaf_pem,i.version_id IS NOT NULL,c.archived
		FROM versions v JOIN certificates c ON c.id=v.certificate_id LEFT JOIN discovery_imports i ON i.version_id=v.id
		ORDER BY c.id,v.created_ms DESC,v.id`)
	if err != nil {
		return m, err
	}
	defer rows.Close()
	for rows.Next() {
		var c MatchCandidate
		var fingerprint, pem string
		if err := rows.Scan(&c.VersionID, &c.CertificateID, &c.Name, &fingerprint, &pem, &c.imported, &c.Archived); err != nil {
			return m, err
		}
		certs, err := pki.ParseCertificatesPEM([]byte(pem))
		if err != nil {
			return m, err
		}
		leaf := certs[0]
		identity := ctVersionIdentity{ctTBS(leaf), IsPrecertificate(leaf)}
		m.keys.add(pki.SPKIFingerprint(leaf), fingerprint)
		m.fingerprints[fingerprint] = append(m.fingerprints[fingerprint], c)
		if identity.tbs != "" {
			m.ctVersions[identity] = append(m.ctVersions[identity], c)
		}
	}
	return m, rows.Err()
}

func (m matchIndex) match(x Sighting) Match {
	if exact := m.fingerprints[x.Fingerprint]; len(exact) > 0 {
		return Match{"matched", "fingerprint", exact}
	}
	if same := m.ctVersions[ctVersionIdentity{x.ctTBS, !x.Precertificate}]; len(same) > 0 {
		return Match{"matched", ctMatchEquivalent, same}
	}
	if len(x.Names) > 0 {
		if candidates := m.names[dnsNameKey(x.Names)]; len(candidates) > 0 {
			return Match{"candidate", "names", candidates}
		}
	}
	// The administrator chose other names when this certificate was taken over.
	if c, ok := m.claims[x.ID]; ok {
		return Match{"candidate", "claim", []MatchCandidate{c}}
	}
	return Match{Status: "unmanaged", Certificates: []MatchCandidate{}}
}

func (m matchIndex) ctHeldMatch(x Sighting) (rule, origin string) {
	matches := m.fingerprints[x.Fingerprint]
	rule = "fingerprint"
	if len(matches) == 0 {
		matches = m.ctVersions[ctVersionIdentity{x.ctTBS, !x.Precertificate}]
		rule = ctMatchEquivalent
	}
	if len(matches) == 0 {
		return "", ""
	}
	for _, version := range matches {
		if !version.imported {
			return rule, "issued"
		}
	}
	return rule, "discovery_import"
}

// MatchSighting checks again inside a transaction before adopting a sighting.
func MatchSighting(ctx context.Context, q store.Querier, x Sighting) (Match, error) {
	index, err := loadMatches(ctx, q)
	if err != nil {
		return Match{}, err
	}
	return index.match(x), nil
}

type deliveredPlace struct {
	binding, fingerprint string
	boundAt              time.Time
}

type endpointKey struct {
	host, sni string
	port      int
}

func placeKey(host string, port int, sni string) endpointKey {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if sni == "" {
		sni = host
	}
	return endpointKey{host: host, sni: strings.ToLower(strings.TrimSuffix(sni, ".")), port: port}
}

func (s *Service) deliveredPlaces(ctx context.Context) (map[endpointKey][]deliveredPlace, error) {
	db := s.DB.SQL()
	consumers, err := store.ListConsumers(ctx, db)
	if err != nil {
		return nil, err
	}
	deployments, err := store.ListDeployments(ctx, db, "")
	if err != nil {
		return nil, err
	}
	out := map[endpointKey][]deliveredPlace{}
	for _, consumer := range consumers {
		bindings, err := store.ListConsumerBindings(ctx, db, consumer.ID)
		if err != nil {
			return nil, err
		}
		for _, b := range bindings {
			if len(b.Endpoints) == 0 || s.Adapters.ReadBackOnly(consumer.Adapter, b.Kind, b.Params) {
				continue
			}
			d, p, ok, err := deploy.CurrentPlace(deployments, b.ConsumerID, b.CertificateID, b.ID,
				func(id string) ([]store.DeploymentBinding, error) { return store.ListDeploymentBindings(ctx, db, id) })
			if err != nil {
				return nil, err
			}
			if !ok || (p.State != store.BindBound && p.State != store.BindVerified) || d.Bound.IsZero() {
				continue
			}
			v, err := store.GetVersion(ctx, db, d.VersionID)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			for _, ep := range b.Endpoints {
				if slices.Contains(p.Endpoints, ep) {
					key := placeKey(ep.Host, ep.Port, ep.SNI)
					out[key] = append(out[key], deliveredPlace{b.ID, v.Fingerprint, d.Bound})
				}
			}
		}
	}
	return out, nil
}

func (x *Sighting) assessDelivery(delivered map[endpointKey][]deliveredPlace) {
	if x.SourceID != NetworkSource || x.Host == "" || x.Port == 0 || !x.latestAtPlace {
		return
	}
	for _, p := range delivered[placeKey(x.Host, x.Port, x.SNI)] {
		if !x.LastSeen.Before(p.boundAt) && x.Fingerprint != p.fingerprint {
			x.Findings = append(x.Findings, cause.Cause{Code: cause.DiscoveryDeliveredMismatch, Evidence: map[string]any{
				"bindingId": p.binding, "expectedFingerprint": p.fingerprint, "servedFingerprint": x.Fingerprint, "endpoint": x.Place,
			}})
		}
	}
}
