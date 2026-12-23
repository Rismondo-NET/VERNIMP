package lifecycle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type RevisionPlan struct {
	Review                    string               `json:"review"`
	Issuer                    string               `json:"issuer"`
	IssuerEnvironment         string               `json:"issuerEnvironment"`
	PreviousIssuerEnvironment string               `json:"previousIssuerEnvironment"`
	Environment               string               `json:"environment"`
	Names                     []string             `json:"names"`
	Standing                  *approval.PriorGrant `json:"standing,omitempty"`
	Bindings                  []RevisionBinding    `json:"bindings"`
}

type RevisionBinding struct {
	ID          string   `json:"id"`
	Consumer    string   `json:"consumer"`
	Kind        string   `json:"kind"`
	Environment string   `json:"environment"`
	Production  bool     `json:"production"`
	ReceivesKey bool     `json:"receivesKey"`
	NameProblem bool     `json:"nameProblem"`
	KeyProblem  bool     `json:"keyProblem"`
	Uncovered   []string `json:"uncovered,omitempty"`
}

// ReviseCertificate previews a complete managed definition. A nonempty review
// commits only the paused definition and provenance, never an order or pairing.
func (a Acting) ReviseCertificate(ctx context.Context, id string, in CertificateInput, review string) (RevisionPlan, string, error) {
	var plan RevisionPlan
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return plan, "", err
	}
	s := a.s
	q := s.DB.SQL()
	if err := requireGlobalAdministrator(ctx, q, a.who.ID); err != nil {
		return plan, "", err
	}
	old, err := replacementSource(ctx, q, id)
	if err != nil {
		return plan, "", err
	}
	if old.OwnerTeamID != in.OwnerTeamID {
		return plan, "", conflictf("the owner changed. Reload the certificate")
	}
	original, err := store.GetCAProfile(ctx, q, old.CAProfileID)
	if err != nil {
		return plan, "", err
	}
	if original.Source == store.CASourceManual || in.ACMEPreauthorizedOnly {
		return plan, "", invalid("use the dedicated creation flow for this certificate")
	}
	if in.KeyPolicy == "" || in.Environment == "" {
		return plan, "", invalid("choose a key and an environment")
	}
	if err := s.checkManagedTiming(ctx, q, old.ID, in.RenewBeforeDays); err != nil {
		return plan, "", err
	}
	if slices.Index(environmentOrder, in.Environment) < slices.Index(environmentOrder, old.Environment) {
		return plan, "", invalid("keep the certificate environment or choose a higher one")
	}
	ca, err := store.GetCAProfile(ctx, q, in.CAProfileID)
	if err != nil {
		return plan, "", err
	}
	if slices.Index(environmentOrder, ca.Environment) < slices.Index(environmentOrder, original.Environment) {
		return plan, "", invalid("choose an issuer in the current issuer environment or higher")
	}
	if old.Identity != nil {
		if in.Identity == nil {
			return plan, "", invalid("review all SANs and the common name")
		}
		identity := *in.Identity
		identity.Subject = old.Identity.Subject
		in.Identity = &identity
	}
	if _, err := store.FindCertificateByName(ctx, q, in.Name); err == nil {
		return plan, "", conflictf("choose an unused name for the revision")
	} else if !errors.Is(err, store.ErrNotFound) {
		return plan, "", err
	}
	in.replacementOf = &old
	var dnsPlan any
	save := func(ctx context.Context, actor, kind, newID string, detail map[string]any, insert func(*sql.Tx) error) error {
		dnsPlan = detail["dns_plan"]
		if review == "" {
			return nil
		}
		return s.created(ctx, actor, kind, newID, detail, func(tx *sql.Tx) error {
			if err := s.checkRestoreIn(ctx, tx); err != nil {
				return err
			}
			if err := insert(tx); err != nil {
				return err
			}
			next, err := store.GetCertificate(ctx, tx, newID)
			if err != nil {
				return err
			}
			current, err := s.revisionPlan(ctx, tx, old, next, dnsPlan)
			if err != nil {
				return err
			}
			if current.Review != review {
				return conflictf("the revision, issuer, bindings or approvals changed. Review the revision again")
			}
			if err := store.LinkCertificateRevision(ctx, tx, id, newID); err != nil {
				return err
			}
			detail["caProfileId"], detail["keyPolicy"], detail["renewBeforeDays"] = next.CAProfileID, next.KeyPolicy, next.RenewBeforeDays
			return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "certificate.revision_prepared", ObjectType: "certificate", ObjectID: id,
				Detail: map[string]any{"revision": newID, "caProfileId": next.CAProfileID, "environment": next.Environment, "names": next.Names,
					"keyPolicy": next.KeyPolicy, "renewBeforeDays": next.RenewBeforeDays, "dns_profiles": next.DNSProfileIDs}})
		})
	}
	next, err := s.prepareCertificate(ctx, a.who.ID, "", in, save)
	if err != nil {
		return plan, "", err
	}
	if review != "" {
		return plan, next.ID, nil
	}
	plan, err = s.revisionPlan(ctx, q, old, next, dnsPlan)
	return plan, "", err
}

func (s *Service) revisionPlan(ctx context.Context, q store.Querier, old, next store.Certificate, dnsPlan any) (RevisionPlan, error) {
	plan := RevisionPlan{Environment: next.Environment, Names: next.Names, Bindings: []RevisionBinding{}}
	before, err := store.GetCAProfile(ctx, q, old.CAProfileID)
	if err != nil {
		return plan, err
	}
	after, err := store.GetCAProfile(ctx, q, next.CAProfileID)
	if err != nil {
		return plan, err
	}
	plan.PreviousIssuerEnvironment, plan.IssuerEnvironment, plan.Issuer = before.Environment, after.Environment, after.Name
	scope, standing, err := approval.StandingReplacement(ctx, q, old, s.Clock.Now())
	if err != nil {
		return plan, err
	}
	plan.Standing = standing
	bindings, err := store.ListCertificateBindings(ctx, q, old.ID)
	if err != nil {
		return plan, err
	}
	for _, b := range bindings {
		consumer, err := store.GetConsumer(ctx, q, b.ConsumerID)
		if err != nil {
			return plan, err
		}
		adapter, err := s.Adapters.Get(consumer.Adapter)
		if err != nil {
			return plan, err
		}
		sc := approval.Scope{Consumer: b.ConsumerID, Connection: consumer.ConnectionProfileID}
		if err := workerPairScopeOn(ctx, q, &sc); err != nil {
			return plan, err
		}
		production, err := approval.ProductionObjects(ctx, q, sc)
		if err != nil {
			return plan, err
		}
		place := adapters.Binding{Kind: b.Kind, Params: b.Params}
		impact := RevisionBinding{ID: b.ID, Consumer: consumer.Name, Kind: b.Kind, Environment: consumer.Environment,
			Production:  next.Environment == store.EnvProduction || len(production) > 0,
			ReceivesKey: adapter.Manifest().Capabilities.ReceivesPrivateKey,
			NameProblem: checkPlaceCertificateNames(adapter, place, next) != nil,
			KeyProblem:  checkPlaceCertificateKey(adapter, place, next) != nil}
		for _, endpoint := range b.Endpoints {
			host := strings.TrimSuffix(endpoint.SNI, ".")
			if host == "" {
				host = strings.TrimSuffix(endpoint.Host, ".")
			}
			if !revisionCovers(next.Names, host) && !slices.Contains(impact.Uncovered, host) {
				impact.Uncovered = append(impact.Uncovered, host)
			}
		}
		plan.Bindings = append(plan.Bindings, impact)
	}
	// Bind review to the normalized draft, the original, its grant and actual
	// pairing data. IDs and timestamps for the new row are allocated on save.
	next.ID, next.Created = "", time.Time{}
	// CA profile settings may change independently of this definition.
	issuerSettings := []string{after.Source, after.DirectoryURL, after.TLSRootsPEM, after.IssuerRootsPEM, after.ContactEmail}
	digest := sha256.Sum256([]byte(store.JSONString([]any{old, next, issuerSettings, dnsPlan, bindings, scope, plan})))
	plan.Review = fmt.Sprintf("%x", digest)
	return plan, nil
}

func revisionCovers(names []string, host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return slices.Contains(names, ip.String())
	}
	return slices.ContainsFunc(names, func(pattern string) bool { return namepolicy.MatchesDNSPattern(host, pattern) })
}
