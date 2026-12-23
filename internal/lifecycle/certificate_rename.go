package lifecycle

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CertificateRename is one change of a certificate's display name.
type CertificateRename struct {
	CertificateID string `json:"certificateId"`
	// Current is the name the administrator saw. When someone else renamed
	// the certificate since, nothing changes.
	Current string `json:"currentName"`
	Name    string `json:"name"`
	// ApprovalScopeHash is the preview of the standing approval the
	// administrator confirmed to give again under the new name. Without it a
	// rename that would end a standing approval is refused.
	ApprovalScopeHash string `json:"approvalScopeHash"`
}

// RenameCertificate changes the display name of a certificate. A global
// administrator or a manager of its owner team may, as for SetPaused.
//
// The name is a label in VERNIMP. The certificate keeps its id, DNS names,
// versions, bindings, renewal schedule and audit history, and nothing is
// ordered or written to a target.
//
// A standing approval names the certificate. Someone who may give that
// approval confirms it together with the rename, and both change in one
// transaction. For everybody else the rename is refused, because unattended
// renewal would otherwise stop without anybody having decided that.
func (a Acting) RenameCertificate(ctx context.Context, in CertificateRename) error {
	ctx, err := a.allowRename(ctx, in)
	if err != nil {
		return err
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		// Rights first: somebody who lost access in the meantime learns
		// nothing about this certificate or about which names are taken.
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		c, err := checkRename(ctx, tx, in)
		if err != nil {
			return err
		}
		if in.Name == c.Name {
			return nil
		}
		reissued, err := a.s.Approvals.RenameCertificate(ctx, tx, a.who.ID, c.ID, in.ApprovalScopeHash, func() error {
			return store.RenameCertificate(ctx, tx, c.ID, in.Current, in.Name)
		})
		switch {
		case errors.Is(err, store.ErrConflict):
			return nameTaken(in.Name)
		case errors.Is(err, approval.ErrStandingNamesCertificate):
			return conflictf("a standing approval for unattended renewal or delivery names this certificate, so a new name needs that approval to be given again. Only a global administrator can do this, in one step under Rename on the certificate page")
		case errors.Is(err, approval.ErrStandingRevived):
			return conflictf("an earlier standing approval names %q and would cover this certificate again. Revoke that approval under Approvals, or choose a different name", in.Name)
		case err != nil:
			return err
		}
		detail := map[string]any{"name": in.Name, "previous_name": c.Name}
		if c.OwnerTeamID != "" {
			detail["ownerTeamId"] = c.OwnerTeamID
		}
		if reissued.Replacement != "" {
			detail["previous_approval"], detail["approval"] = reissued.Previous, reissued.Replacement
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "certificate.renamed", ObjectType: "certificate", ObjectID: c.ID, Detail: detail})
	})
}

// CheckCertificateRename says whether RenameCertificate would refuse, and
// changes nothing: nobody is asked to confirm a rename that cannot be made.
// RenameCertificate checks again in its own transaction.
func (a Acting) CheckCertificateRename(ctx context.Context, in CertificateRename) error {
	ctx, err := a.allowRename(ctx, in)
	if err != nil {
		return err
	}
	q := a.s.DB.SQL()
	c, err := checkRename(ctx, q, in)
	if err != nil || in.ApprovalScopeHash == "" {
		return err
	}
	hash, _, err := approval.StandingReplacement(ctx, q, c, a.s.Clock.Now())
	if err == nil && hash != in.ApprovalScopeHash {
		return conflictf("the standing approval changed since you opened this. Review it again")
	}
	return err
}

func (a Acting) allowRename(ctx context.Context, in CertificateRename) (context.Context, error) {
	if in.ApprovalScopeHash != "" {
		// Giving the standing approval again needs the right to give one.
		if err := a.allow(authz.Manage); err != nil {
			return ctx, err
		}
	}
	ctx, err := a.allowOwnedWork(ctx, authz.Manage, owned("certificate", in.CertificateID))
	if err != nil {
		return ctx, err
	}
	return ctx, checkName(in.Name)
}

func checkRename(ctx context.Context, q store.Querier, in CertificateRename) (store.Certificate, error) {
	c, err := store.GetCertificate(ctx, q, in.CertificateID)
	if err != nil {
		return c, err
	}
	if c.Deleted {
		return c, errDeleted()
	}
	source, err := acmeserver.CertificateSource(ctx, q, c.ID)
	if err != nil {
		return c, err
	}
	if source.Source != "" {
		return c, conflictf("VERNIMP generates the name for ACME, SCEP and EST client enrollments and external CSR certificates. This name cannot be changed")
	}
	if c.Name != in.Current {
		return c, conflictf("another administrator renamed this certificate to %q. Review the new name and try again", c.Name)
	}
	// Asked before anybody confirms, so that a taken name costs no sign-in.
	// The unique index still decides when the name is written.
	var taken bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM certificates WHERE name=? AND id<>?)`, in.Name, c.ID).Scan(&taken); err != nil {
		return c, err
	}
	if taken {
		return c, nameTaken(in.Name)
	}
	return c, nil
}

func nameTaken(name string) error {
	return conflictf("another certificate is already named %q. Choose a different name", name)
}
