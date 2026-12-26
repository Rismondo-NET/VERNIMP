package lifecycle

import (
	"context"
	"database/sql"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

type TemplateAssignment struct {
	CertificateIDs []string `json:"certificateIds"`
	TemplateID     string   `json:"templateId"`
	VersionID      string   `json:"templateVersionId"`
}

func templateAssignmentScope(ctx context.Context, q store.Querier, caID string, in TemplateAssignment) (approval.Scope, []store.Certificate, error) {
	sc := approval.Scope{Action: approval.ActionTemplateAssign, CAProfile: caID, TemplateVersionID: in.VersionID}
	if len(in.CertificateIDs) == 0 || len(in.CertificateIDs) > 100 {
		return sc, nil, invalid("choose between 1 and 100 certificates")
	}
	ca, err := store.GetCAProfile(ctx, q, caID)
	if err != nil {
		return sc, nil, err
	}
	if ca.Source != store.CASourceVernimp && ca.Source != store.CASourceACME {
		return sc, nil, invalid("this CA source uses its existing certificate settings")
	}
	if in.TemplateID == "" || (in.TemplateID == templates.DefaultID) != (in.VersionID == "") {
		return sc, nil, invalid("choose CA defaults or a specific template version")
	}
	targetID := in.TemplateID
	if targetID == templates.DefaultID {
		targetID = ""
	}
	sc.Certificates = slices.Clone(in.CertificateIDs)
	slices.Sort(sc.Certificates)
	if len(slices.Compact(slices.Clone(sc.Certificates))) != len(sc.Certificates) {
		return sc, nil, invalid("choose distinct certificates")
	}
	var pins []store.Certificate
	for _, certificateID := range sc.Certificates {
		c, err := store.GetCertificate(ctx, q, certificateID)
		if err != nil {
			return sc, nil, err
		}
		if c.Deleted {
			return sc, nil, errDeleted()
		}
		if c.CAProfileID != caID {
			return sc, nil, invalid("all certificates must belong to this CA profile")
		}
		source, err := acmeserver.CertificateSource(ctx, q, c.ID)
		if err != nil {
			return sc, nil, err
		}
		if source.Source != "" {
			return sc, nil, invalid("externally enrolled certificates use the CA profile policy")
		}
		if custody, err := store.CertificateKeyCustody(ctx, q, c.ID); err != nil {
			return sc, nil, err
		} else if custody.ConnectionID != "" {
			return sc, nil, invalid("the private key of %s is made on the computer that uses it. Add a new certificate with the other template", c.Name)
		} else if custody.Elsewhere {
			return sc, nil, invalid("externally enrolled certificates use the CA profile policy")
		}
		if c.TemplateVersionID == in.VersionID {
			if c.TemplateID != targetID {
				return sc, nil, invalid("the template version does not belong to the selected template")
			}
			continue
		}
		var active bool
		if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE subject_type='certificate'
			AND subject_id=? AND kind='issue' AND state IN ('queued','running','needs_attention'))`, c.ID).Scan(&active); err != nil {
			return sc, nil, err
		}
		if active {
			return sc, nil, conflictf("finish or cancel the issuance job for %s before changing its template", c.Name)
		}
		if c.Identity == nil {
			i, err := normalizeCertificateNames(pki.Identity{}, c.Names, true)
			if err != nil {
				return sc, nil, invalid("%s: %v", c.Name, err)
			}
			c.Identity = &i
		}
		alreadyAssigned := c.TemplateID == targetID
		c.TemplateID, c.TemplateVersionID = targetID, in.VersionID
		if err := checkCertificateIdentity(ctx, q, ca, &c, alreadyAssigned); err != nil {
			return sc, nil, err
		}
		pins = append(pins, c)
	}
	return sc, pins, nil
}

func (a Acting) AssignCertificateTemplates(ctx context.Context, caID string, in TemplateAssignment) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		sc, pins, err := templateAssignmentScope(ctx, tx, caID, in)
		if err != nil || len(pins) == 0 {
			return err
		}
		op := store.NewID("tpa")
		if _, err := s.Approvals.Admit(ctx, tx, sc, a.who.ID, op); err != nil {
			return err
		}
		for _, cert := range pins {
			if err := store.UpdateCertificatePin(ctx, tx, cert); err != nil {
				return err
			}
			detail := map[string]any{"ca_profile": caID, "template": in.TemplateID, "template_version": in.VersionID, "operation": op}
			if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "certificate.template_assigned",
				ObjectType: "certificate", ObjectID: cert.ID, Detail: detail}); err != nil {
				return err
			}
		}
		return nil
	})
}

func templateLogonScope(ctx context.Context, q store.Querier, caID string) (approval.Scope, error) {
	sc := approval.Scope{Action: approval.ActionCATemplateLogon, CAProfile: caID}
	ca, err := store.GetCAProfile(ctx, q, caID)
	if err != nil {
		return sc, err
	}
	if ca.Source != store.CASourceVernimp {
		return sc, invalid("choose a VERNIMP CA")
	}
	return sc, nil
}

func (a Acting) EnableCATemplateLogon(ctx context.Context, caID string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		sc, err := templateLogonScope(ctx, tx, caID)
		if err != nil {
			return err
		}
		ca, err := store.GetCAProfile(ctx, tx, caID)
		if err != nil {
			return err
		}
		if err := s.Environments.CheckCAProfile(ctx, tx, ca); err != nil {
			return err
		}
		p, err := s.IssuingCA.LeafPolicy(ctx, tx, caID)
		if err != nil || p.AllowKerberosLogon {
			return err
		}
		if _, err := s.Approvals.Admit(ctx, tx, sc, a.who.ID, "ca_template_logon:"+caID); err != nil {
			return err
		}
		if err := s.IssuingCA.EnableTemplateLogon(ctx, tx, caID, a.who.ID); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "ca_profile.template_logon_enabled", ObjectType: "ca_profile", ObjectID: caID})
	})
}
