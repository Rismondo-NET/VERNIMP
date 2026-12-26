package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type IssuingCAInput struct {
	Name        string `json:"name"`
	Environment string `json:"environment,omitempty"`
	issuingca.Policy
}

func (a Acting) CreateIssuingRoot(ctx context.Context, in IssuingCAInput) (string, error) {
	return a.createIssuingCA(ctx, in, store.IssuingRoot)
}

func (a Acting) createIssuingCA(ctx context.Context, in IssuingCAInput, kind string) (string, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return "", err
	}
	s := a.s
	if in.Environment == "" || kind == store.IssuingSubordinate {
		in.Environment = store.EnvProduction
	}
	if err := errors.Join(checkName(in.Name), checkEnvironment(in.Environment)); err != nil {
		return "", err
	}
	in.Policy.SetDefaults(in.Name)
	if in.AllowKerberosLogon {
		return "", invalid("enable Kerberos and smart-card logon in the CA's template settings after creating it")
	}
	if kind == store.IssuingSubordinate {
		in.CAValidityDays = 0 // The signer sets the lifetime of a subordinate.
	}
	if err := s.IssuingCA.ValidatePolicy(in.Policy); err != nil {
		return "", invalid("%v", err)
	}
	p := store.CAProfile{ID: store.NewID("ca"), Name: in.Name, Source: store.CASourceVernimp, Environment: in.Environment, Created: s.Clock.Now()}
	active := kind == store.IssuingRoot && p.Environment != store.EnvProduction
	var prepared issuingca.PreparedCAKey
	if active || kind == store.IssuingSubordinate {
		var err error
		prepared, err = s.IssuingCA.PrepareCAKey(in.KeyPolicy)
		if err != nil {
			return "", err
		}
	}
	err := s.Addresses.Create(ctx, store.RouteIssuingCA, store.PublicIDDigest(p.ID), func() error {
		return s.created(ctx, a.who.ID, "ca_profile", p.ID,
			map[string]any{"name": p.Name, "environment": p.Environment, "source": p.Source, "active": active, "kind": kind},
			func(tx *sql.Tx) error {
				if kind == store.IssuingSubordinate {
					return s.IssuingCA.CreateSubordinate(ctx, tx, p, in.Policy, prepared)
				}
				if err := s.IssuingCA.CreateRoot(ctx, tx, p, in.Policy); err != nil {
					return err
				}
				if !active {
					return nil // an approved activation is a separate action on this draft
				}
				return s.activateRoot(ctx, tx, a.who.ID, p.ID, prepared)
			})
	})
	if errors.Is(err, issuingca.ErrPublicationInUse) {
		return "", conflictf("%v", err)
	}
	return p.ID, err
}

func (a Acting) ActivateIssuingRoot(ctx context.Context, id, fingerprint string) (IssuingCA, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return IssuingCA{}, err
	}
	s := a.s
	kind, err := store.IssuingCAKind(ctx, s.DB.SQL(), id)
	if err != nil {
		return IssuingCA{}, err
	}
	if kind != store.IssuingRoot {
		return IssuingCA{}, conflictf("%v", issuingca.ErrSubordinateNeedsCertificate)
	}
	if _, err := store.ActiveIssuingCAGeneration(ctx, s.DB.SQL(), id); !errors.Is(err, store.ErrNotFound) {
		if err != nil {
			return IssuingCA{}, err
		}
		return s.issuingCAInfo(ctx, id)
	}
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), id)
	if err != nil {
		return IssuingCA{}, err
	}
	if ca.Environment == store.EnvProduction {
		err := s.issuingCATx(ctx, id, func(tx *sql.Tx) error {
			if _, err := store.ActiveIssuingCAGeneration(ctx, tx, id); !errors.Is(err, store.ErrNotFound) {
				return err
			}
			return a.activateReviewedRoot(ctx, tx, id, issuingca.Renewal{Fingerprint: fingerprint})
		})
		if err != nil {
			return IssuingCA{}, rootActivationError(err)
		}
		return s.issuingCAInfo(ctx, id)
	}
	scope := issuingCAActivationScope(id)
	if err := s.require(ctx, scope); err != nil {
		return IssuingCA{}, err
	}
	policy, err := s.IssuingCA.Policy(ctx, id)
	if err != nil {
		return IssuingCA{}, err
	}
	prepared, err := s.IssuingCA.PrepareCAKey(policy.KeyPolicy)
	if err != nil {
		return IssuingCA{}, err
	}
	err = s.issuingCATx(ctx, id, func(tx *sql.Tx) error {
		if _, err := store.ActiveIssuingCAGeneration(ctx, tx, id); !errors.Is(err, store.ErrNotFound) {
			return err // a repeat after a lost response returns the committed activation
		}
		if _, err := s.Approvals.Admit(ctx, tx, scope, a.who.ID, "ca_profile:"+id); err != nil {
			return err
		}
		return s.activateRoot(ctx, tx, a.who.ID, id, prepared)
	})
	if errors.Is(err, issuingca.ErrPublicationInUse) {
		return IssuingCA{}, conflictf("%v", err)
	}
	if err != nil {
		return IssuingCA{}, err
	}
	return s.issuingCAInfo(ctx, id)
}

func issuingCAActivationScope(id string) approval.Scope {
	return approval.Scope{Action: approval.ActionCAActivate, CAProfile: id}
}

func (s *Service) activateRoot(ctx context.Context, tx *sql.Tx, actor, id string, prepared issuingca.PreparedCAKey) error {
	if err := s.IssuingCA.ActivateRoot(ctx, tx, id, prepared); err != nil {
		return err
	}
	return s.recordIssuingActivation(ctx, tx, actor, id, nil)
}

// IssuingCA is the public state of an issuing CA profile.
type IssuingCA struct {
	ID                   string                `json:"id"`
	Name                 string                `json:"name"`
	Environment          string                `json:"environment"`
	Kind                 string                `json:"kind"`
	Status               string                `json:"status"`
	ActiveGeneration     int                   `json:"activeGeneration,omitempty"`
	PendingGeneration    int                   `json:"pendingGeneration,omitempty"`
	Generations          []IssuingCAGeneration `json:"generations"`
	NotAfter             *time.Time            `json:"notAfter,omitempty"`
	CRLNumber            int64                 `json:"crlNumber,omitempty"`
	CRLNext              *time.Time            `json:"crlNextUpdate,omitempty"`
	CRLThis              *time.Time            `json:"crlThisUpdate,omitempty"`
	CRLPublicationParked bool                  `json:"crlPublicationParked,omitempty"`
	Draft                string                `json:"draft,omitempty"` // what can be discarded: ca or renewal
	RetiredAt            *time.Time            `json:"retiredAt,omitempty"`
	// Restored and Unpublished are given for a retired CA only.
	Restored    bool                    `json:"restored,omitempty"`
	Unpublished []UnpublishedGeneration `json:"unpublished,omitempty"`
	Policy      issuingca.Policy        `json:"policy"`
}

func (a Acting) GetIssuingCA(ctx context.Context, id string) (IssuingCA, error) {
	if err := a.allow(authz.Read); err != nil {
		return IssuingCA{}, err
	}
	return a.s.issuingCAInfo(ctx, id)
}

func (s *Service) issuingCAInfo(ctx context.Context, id string) (IssuingCA, error) {
	q := s.DB.SQL()
	p, err := store.GetCAProfile(ctx, q, id)
	if err != nil {
		return IssuingCA{}, err
	}
	info := IssuingCA{ID: p.ID, Name: p.Name, Environment: p.Environment, Status: "pending_activation"}
	info.Kind, err = store.IssuingCAKind(ctx, q, id)
	if err != nil {
		return IssuingCA{}, err
	}
	if info.Kind == store.IssuingSubordinate {
		info.Status = "waiting_for_signed_certificate"
	}
	info.Policy, err = s.IssuingCA.Policy(ctx, id)
	if err != nil {
		return IssuingCA{}, err
	}
	if err := s.populateIssuingCAGenerations(ctx, &info); err != nil {
		return IssuingCA{}, err
	}
	if !p.Retired.IsZero() {
		if err := s.describeRetired(ctx, q, p, &info); err != nil {
			return IssuingCA{}, err
		}
	}
	if info.Draft, err = store.IssuingCADraftKind(ctx, q, id); err != nil {
		return IssuingCA{}, err
	}
	info.CRLPublicationParked, err = store.IssuingCRLPublicationParked(ctx, q, id)
	return info, err
}
