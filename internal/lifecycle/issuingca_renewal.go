package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (a Acting) RenewIssuingCA(ctx context.Context, id string, in issuingca.Renewal) (IssuingCA, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return IssuingCA{}, err
	}
	if in.ExpectedGeneration <= 0 {
		return IssuingCA{}, invalid("expectedGeneration must be the current generation number")
	}
	s := a.s
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), id)
	if err != nil {
		return IssuingCA{}, err
	}
	kind, err := store.IssuingCAKind(ctx, s.DB.SQL(), id)
	if err != nil {
		return IssuingCA{}, err
	}
	if kind == store.IssuingRoot && ca.Environment == store.EnvProduction {
		err := s.issuingCATx(ctx, id, func(tx *sql.Tx) error {
			return a.activateReviewedRoot(ctx, tx, id, in)
		})
		if err != nil {
			return IssuingCA{}, rootActivationError(err)
		}
		return s.issuingCAInfo(ctx, id)
	}
	var prepared issuingca.PreparedCAKey
	if !in.ReuseKey {
		policy, err := s.IssuingCA.Policy(ctx, id)
		if err != nil {
			return IssuingCA{}, err
		}
		prepared, err = s.IssuingCA.PrepareCAKey(policy.KeyPolicy)
		if err != nil {
			return IssuingCA{}, err
		}
	}
	err = s.issuingCATx(ctx, id, func(tx *sql.Tx) error {
		admit := func() error {
			_, err := s.Approvals.Admit(ctx, tx, issuingCAActivationScope(id), a.who.ID, "ca_profile:"+id)
			return err
		}
		kind, err := s.IssuingCA.Renew(ctx, tx, id, in, prepared, admit)
		if err != nil {
			return err
		}
		if kind == store.IssuingRoot {
			return s.recordIssuingActivation(ctx, tx, a.who.ID, id, map[string]any{"reuse_key": in.ReuseKey})
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "issuing_ca.csr_prepared", ObjectType: "ca_profile", ObjectID: id,
			Detail: map[string]any{"generation": in.ExpectedGeneration + 1, "reuse_key": in.ReuseKey}})
	})
	switch {
	case errors.Is(err, issuingca.ErrRenewalPolicy):
		return IssuingCA{}, invalid("%v", err)
	case errors.Is(err, issuingca.ErrRenewalConflict), errors.Is(err, issuingca.ErrPublicationInUse):
		return IssuingCA{}, conflictf("%v", err)
	case err != nil:
		return IssuingCA{}, err
	default:
		return s.issuingCAInfo(ctx, id)
	}
}

// IssuingCAGeneration describes each currently published certificate and CRL.
type IssuingCAGeneration struct {
	Generation        int        `json:"generation"`
	SerialNumber      string     `json:"serialNumber"`
	Active            bool       `json:"active"`
	IssuerURL         string     `json:"issuerUrl"`
	CRLURL            string     `json:"crlUrl"`
	CertificatePath   string     `json:"certificatePath"`
	CRLPath           string     `json:"crlPath"`
	NotAfter          time.Time  `json:"notAfter"`
	CRLNumber         int64      `json:"crlNumber"`
	CRLThis           time.Time  `json:"crlThisUpdate"`
	CRLNext           time.Time  `json:"crlNextUpdate"`
	LastLeafExpiresAt *time.Time `json:"lastLeafExpiresAt,omitempty"`
	ServeUntil        *time.Time `json:"serveUntil,omitempty"`
}

func (s *Service) populateIssuingCAGenerations(ctx context.Context, info *IssuingCA) error {
	q := s.DB.SQL()
	gens, err := store.IssuingCAPublications(ctx, q, info.ID, s.Clock.Now())
	if err != nil {
		return err
	}
	info.Generations = make([]IssuingCAGeneration, 0, len(gens))
	for _, g := range gens {
		base := "/pki/" + g.ID
		serial, err := serialNumber(g.CertDER)
		if err != nil {
			return err
		}
		view := IssuingCAGeneration{Generation: g.Generation, SerialNumber: serial, Active: g.Active, IssuerURL: g.IssuerURL, CRLURL: g.CRLURL,
			CertificatePath: base + ".crt", CRLPath: base + ".crl", NotAfter: g.NotAfter,
			CRLNumber: g.CRLNumber, CRLThis: g.CRLThis, CRLNext: g.CRLNext}
		if !g.LastLeafExpiry.IsZero() {
			view.LastLeafExpiresAt = &g.LastLeafExpiry
		}
		if !g.ServeUntil.IsZero() {
			view.ServeUntil = &g.ServeUntil
		}
		info.Generations = append(info.Generations, view)
		if g.Active {
			info.Status, info.ActiveGeneration, info.NotAfter = "active", g.Generation, &g.NotAfter
			info.CRLNumber, info.CRLThis, info.CRLNext = g.CRLNumber, &g.CRLThis, &g.CRLNext
			info.Policy.CRLURL, info.Policy.IssuerURL = g.CRLURL, g.IssuerURL
		}
	}
	if info.Kind == store.IssuingSubordinate {
		n, err := store.IssuingCARequestGeneration(ctx, q, info.ID)
		if err != nil {
			return err
		}
		if n > info.ActiveGeneration {
			info.PendingGeneration = n
		}
	}
	return nil
}
