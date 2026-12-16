package httpapi

import (
	"context"
	"crypto/x509"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type caChangePlan struct {
	ID           string              `json:"id"`
	Name         string              `json:"name"`
	Environment  string              `json:"environment"`
	AsOf         time.Time           `json:"asOf"`
	Incomplete   bool                `json:"incomplete"`
	Generations  []changeGeneration  `json:"generations"`
	Certificates []changeCertificate `json:"certificates"`
	Services     []changeService     `json:"services"`
}

type changeCA struct {
	Subject     string    `json:"subject"`
	Fingerprint string    `json:"fingerprint"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
}

type changeGeneration struct {
	ID         string     `json:"id"`
	ProfileID  string     `json:"profileId"`
	Name       string     `json:"name"`
	Kind       string     `json:"kind"`
	Generation int        `json:"generation"`
	Active     bool       `json:"active"`
	Chain      []changeCA `json:"chain"`
	Incomplete bool       `json:"incomplete"`
	CRLNext    time.Time  `json:"crlNextUpdate"`
	ServeUntil *string    `json:"serveUntil,omitempty"`
}

type changeCertificate struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	ProfileID string          `json:"profileId"`
	Paused    bool            `json:"paused"`
	Archived  bool            `json:"archived"`
	Versions  []changeVersion `json:"versions"`
}

type changeVersion struct {
	ID           string    `json:"id"`
	Number       int       `json:"number"`
	GenerationID string    `json:"generationId,omitempty"`
	Fingerprint  string    `json:"fingerprint"`
	NotBefore    time.Time `json:"notBefore"`
	NotAfter     time.Time `json:"notAfter"`
	Revoked      bool      `json:"revoked"`
}

type changeService struct {
	CertificateID         string  `json:"certificateId,omitempty"`
	ConsumerID            string  `json:"consumerId,omitempty"`
	BindingID             string  `json:"bindingId,omitempty"`
	IntendedVersionID     string  `json:"intendedVersionId,omitempty"`
	MonitorID             string  `json:"monitorId,omitempty"`
	IntervalSeconds       int     `json:"intervalSeconds,omitempty"`
	Name                  string  `json:"name"`
	Paused                bool    `json:"paused"`
	Host                  string  `json:"host,omitempty"`
	Port                  int     `json:"port,omitempty"`
	SNI                   string  `json:"sni,omitempty"`
	Problem               string  `json:"problem,omitempty"`
	ConfiguredAt          *string `json:"configuredAt,omitempty"`
	ConfiguredFingerprint *string `json:"configuredFingerprint,omitempty"`
	CheckedAt             *string `json:"checkedAt,omitempty"`
	Fingerprint           string  `json:"fingerprint,omitempty"`
	NotAfter              string  `json:"notAfter,omitempty"`
	ChainResult           string  `json:"chainResult,omitempty"`
	NameMatch             *bool   `json:"nameMatch,omitempty"`
}

// Only the CA certificate and the ordered parent chain accepted at activation
// identify descendants. Issuer strings and the probe's set of roots do not.
func planGenerations(rows []store.CAPlanGeneration, selected string) ([]changeGeneration, bool) {
	var all []changeGeneration
	fingerprints := map[string]bool{}
	incomplete := false
	for _, g := range rows {
		v := changeGeneration{ID: g.ID, ProfileID: g.ProfileID, Name: g.Name, Kind: g.Kind, Generation: g.Generation, Active: g.Active, CRLNext: g.CRLNext, ServeUntil: stamp(g.ServeUntil), Chain: []changeCA{}}
		cert, err := x509.ParseCertificate(g.DER)
		if err != nil || !cert.IsCA {
			v.Incomplete = true
		} else {
			v.Chain = append(v.Chain, planCA(cert))
			if g.ProfileID == selected {
				fingerprints[v.Chain[0].Fingerprint] = true
			}
		}
		if g.Kind == store.IssuingSubordinate {
			parents, err := pki.ParseCertificatesPEM([]byte(g.ChainPEM))
			if err != nil || len(parents) == 0 {
				v.Incomplete = true
			}
			for _, parent := range parents {
				if !parent.IsCA {
					v.Incomplete = true
					break
				}
				v.Chain = append(v.Chain, planCA(parent))
			}
		}
		incomplete = incomplete || v.Incomplete
		all = append(all, v)
	}
	return affectedGenerations(all, selected, fingerprints), incomplete
}

func affectedGenerations(all []changeGeneration, selected string, fingerprints map[string]bool) []changeGeneration {
	out := []changeGeneration{}
	for _, g := range all {
		if g.ProfileID == selected || slices.ContainsFunc(g.Chain, func(c changeCA) bool { return fingerprints[c.Fingerprint] }) {
			out = append(out, g)
		}
	}
	return out
}

func planCA(c *x509.Certificate) changeCA {
	return changeCA{Subject: c.Subject.String(), Fingerprint: pki.Fingerprint(c), NotBefore: c.NotBefore, NotAfter: c.NotAfter}
}

func (s *Server) caChangePlan(c *call) (int, any, error) {
	ctx := c.r.Context()
	if !authz.Allow(authz.Role(c.user.Role), authz.Read) || !authz.VisibleOwner(ctx, "") {
		return failed(errForbidden)
	}
	// Pin one WAL snapshot for the issuer, inventory and probe evidence.
	// ReadOnly avoids reserving the writer lock for this potentially large plan.
	q, err := s.Service.DB.SQL().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return failed(err)
	}
	defer q.Rollback()
	if _, err := store.IssuingCAKind(ctx, q, c.id()); err != nil {
		return failed(err)
	}
	ca, err := store.GetCAProfile(ctx, q, c.id())
	if err != nil {
		return failed(err)
	}
	sn, err := s.snapshotFrom(ctx, q)
	if err != nil {
		return failed(err)
	}
	rows, err := store.CAPlanGenerations(ctx, q)
	if err != nil {
		return failed(err)
	}
	signers, err := store.CAPlanSigners(ctx, q)
	if err != nil {
		return failed(err)
	}
	out := caChangePlan{ID: ca.ID, Name: ca.Name, Environment: ca.Environment, AsOf: sn.now, Certificates: []changeCertificate{}, Services: []changeService{}}
	out.Generations, out.Incomplete = planGenerations(rows, ca.ID)
	profiles := map[string]bool{ca.ID: true}
	generations := map[string]bool{}
	for _, g := range out.Generations {
		generations[g.ID] = true
		// A retired chain alone does not make a new generation a descendant.
		if g.Active {
			profiles[g.ProfileID] = true
		}
	}
	visible := map[string]bool{}
	leaves := map[string]bool{}
	for _, cert := range sn.certificates {
		if cert.Archived && (c.user.Role != string(authz.Admin) || approval.IsMCP(ctx)) {
			continue
		}
		item := changeCertificate{ID: cert.ID, Name: cert.Name, ProfileID: cert.CAProfileID, Paused: cert.Paused, Archived: cert.Archived, Versions: []changeVersion{}}
		member := profiles[cert.CAProfileID]
		versions := sn.versions[cert.ID]
		for i, v := range versions {
			signer := ""
			if generations[signers[v.ID]] {
				signer = signers[v.ID]
				member = true
				if len(v.Fingerprint) == 64 {
					leaves[v.Fingerprint] = true
				}
			}
			item.Versions = append(item.Versions, changeVersion{ID: v.ID, Number: len(versions) - i, GenerationID: signer, Fingerprint: v.Fingerprint, NotBefore: v.NotBefore, NotAfter: v.NotAfter, Revoked: sn.revoked[v.Fingerprint]})
		}
		if member {
			visible[cert.ID] = true
			out.Certificates = append(out.Certificates, item)
		}
	}
	slices.SortFunc(out.Certificates, func(a, b changeCertificate) int { return strings.Compare(a.Name, b.Name) })
	for _, cert := range out.Certificates {
		bindings, err := store.ListCertificateBindings(ctx, q, cert.ID)
		if err != nil {
			return failed(err)
		}
		for _, b := range bindings {
			consumer, ok := sn.consumers[b.ConsumerID]
			if !ok || consumer.Removed {
				continue
			}
			services, err := s.planBinding(ctx, q, sn, b, consumer)
			if err != nil {
				return failed(err)
			}
			out.Services = append(out.Services, services...)
		}
	}
	monitors, err := store.CAPlanMonitors(ctx, q)
	if err != nil {
		return failed(err)
	}
	for _, m := range monitors {
		if !visible[m.CertificateID] && !(m.Status == "observed" && leaves[m.Fingerprint]) {
			continue
		}
		svc := changeService{MonitorID: m.ID, Name: m.Name, Host: m.Host, Port: m.Port, SNI: m.SNI, IntervalSeconds: m.IntervalSeconds, Paused: m.Paused, CheckedAt: stamp(m.Checked)}
		if visible[m.CertificateID] {
			svc.CertificateID = m.CertificateID
		}
		if m.Status == "observed" {
			svc.Fingerprint, svc.ChainResult, svc.NotAfter = m.Fingerprint, m.ChainResult, m.Expiry
			if m.NameMatch.Valid {
				svc.NameMatch = &m.NameMatch.Bool
			}
		} else if m.Status != "" {
			svc.Problem = "failed"
		}
		out.Services = append(out.Services, svc)
	}
	return ok(out)
}

func (s *Server) planBinding(ctx context.Context, q store.Querier, sn *snapshot, b store.Binding, consumer store.Consumer) ([]changeService, error) {
	base := changeService{CertificateID: b.CertificateID, ConsumerID: consumer.ID, BindingID: b.ID, Name: consumer.Name + " · " + b.Kind, Paused: consumer.Paused}
	adapter, err := s.Service.Adapters.Get(consumer.Adapter)
	if err != nil {
		return nil, err
	}
	kind, known := adapter.Manifest().BindingKind(b.Kind)
	if known {
		base.Name = consumer.Name + " · " + kind.Description
	}
	d, p, found, err := deploy.CurrentPlace(sn.deployments, b.ConsumerID, b.CertificateID, b.ID, func(id string) ([]store.DeploymentBinding, error) { return sn.places[id], nil })
	if err != nil {
		return nil, err
	}
	eps, _, err := bindingEndpoints(ctx, q, sn, b, kind)
	if err != nil {
		return nil, err
	}
	switch {
	case !found:
		base.Problem = "no_delivery"
	case d.SupersededBy != "" || p.SupersededBy != "" || d.State == "superseded":
		base.Problem = "superseded"
	case d.State == "rolling_back" || d.State == "rolled_back" || p.State == "restoring" || p.State == "restored" || d.RollbackJobID != "":
		base.Problem = "rollback"
	default:
		base.IntendedVersionID = d.VersionID
		if p.ConfiguredFP != "" || !p.ConfiguredRead.IsZero() {
			base.ConfiguredAt, base.ConfiguredFingerprint = stamp(p.ConfiguredRead), &p.ConfiguredFP
		}
	}
	if len(eps) == 0 {
		if base.Problem == "" {
			base.Problem = "no_endpoint"
		}
		return []changeService{base}, nil
	}
	var out []changeService
	for _, e := range eps {
		svc := base
		svc.Host, svc.Port, svc.SNI = e.Host, e.Port, e.SNI
		if svc.Problem == "" {
			svc.CheckedAt = e.CheckedAt
			if e.Error != "" || (e.ChainResult != nil && *e.ChainResult == "unreachable") {
				svc.Problem = "failed"
			} else if e.ServedFingerprint != nil {
				svc.Fingerprint, svc.NameMatch = *e.ServedFingerprint, e.NameMatch
				if e.ChainResult != nil {
					svc.ChainResult = *e.ChainResult
				}
				if e.ServedNotAfter != nil {
					svc.NotAfter = *e.ServedNotAfter
				}
			}
		}
		out = append(out, svc)
	}
	return out, nil
}
