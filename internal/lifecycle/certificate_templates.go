package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

type CertificateTemplateInput struct {
	Name              string `json:"name"`
	ExpectedVersionID string `json:"expectedVersionId"`
	templates.Policy
}

// Only managed ACME leaves offer the additional sizes. A named template
// selects an explicit subset, which stays pinned to its saved version.
func managedLeafKeyPolicies(source string) []pki.KeyPolicy {
	keys := pki.StandardLeafKeyPolicies()
	if source == store.CASourceACME {
		keys = append(keys, pki.RSA4096, pki.ECDSAP384, pki.RSA2048)
	}
	return keys
}

func defaultCertificateTemplate(ctx context.Context, q store.Querier, ca store.CAProfile) (store.CertificateTemplate, error) {
	t := store.CertificateTemplate{ID: templates.DefaultID, CAProfileID: ca.ID, Name: "CA defaults", Policy: templates.Policy{
		KeyPolicies:   managedLeafKeyPolicies(ca.Source),
		SANTypes:      []pki.SANType{pki.SANDNS},
		AllowWildcard: true,
	}}
	if ca.Source == store.CASourceVernimp {
		var policy issuingca.Policy
		data, err := store.IssuingCAPolicy(ctx, q, ca.ID)
		if err != nil {
			return t, err
		}
		if err := json.Unmarshal([]byte(data), &policy); err != nil {
			return t, err
		}
		if len(policy.AllowedNamePatterns) == 0 {
			t.SANTypes = append(t.SANTypes, pki.SANIP)
		}
	}
	return t, nil
}

func (a Acting) ListCertificateTemplates(ctx context.Context, caID string) ([]store.CertificateTemplate, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, err
	}
	q := a.s.DB.SQL()
	ca, err := store.GetCAProfile(ctx, q, caID)
	if err != nil {
		return nil, err
	}
	fallback, err := defaultCertificateTemplate(ctx, q, ca)
	if err != nil {
		return nil, err
	}
	items, err := store.ListCertificateTemplates(ctx, q, caID)
	return append([]store.CertificateTemplate{fallback}, items...), err
}

func (a Acting) GetCertificateTemplate(ctx context.Context, caID, id string) (store.CertificateTemplate, error) {
	if err := a.allow(authz.Read); err != nil {
		return store.CertificateTemplate{}, err
	}
	q := a.s.DB.SQL()
	if id == templates.DefaultID {
		ca, err := store.GetCAProfile(ctx, q, caID)
		if err != nil {
			return store.CertificateTemplate{}, err
		}
		return defaultCertificateTemplate(ctx, q, ca)
	}
	return store.GetCertificateTemplate(ctx, q, caID, id)
}

func (a Acting) SaveCertificateTemplate(ctx context.Context, caID, id string, in CertificateTemplateInput) (store.CertificateTemplate, error) {
	t := store.CertificateTemplate{ID: id, CAProfileID: caID, Name: in.Name, Policy: in.Policy}
	if err := a.allow(authz.Manage); err != nil {
		return t, err
	}
	if id == templates.DefaultID || strings.EqualFold(in.Name, "CA defaults") {
		return t, invalid("CA defaults are reserved for the implicit template")
	}
	if err := checkName(in.Name); err != nil {
		return t, err
	}
	creating := id == ""
	action := "certificate_template.updated"
	if creating {
		t.ID = store.NewID("tpl")
		action = "certificate_template.created"
	} else if in.ExpectedVersionID == "" {
		return t, invalid("provide the template version you are editing")
	}
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		ca, err := store.GetCAProfile(ctx, tx, caID)
		if err != nil {
			return err
		}
		if err := refuseRetired(ca.Name, ca.Retired); err != nil {
			return err
		}
		if err := in.Validate(managedLeafKeyPolicies(ca.Source)); err != nil {
			return invalid("%s", err)
		}
		if !creating {
			current, err := store.GetCertificateTemplate(ctx, tx, caID, id)
			if err != nil {
				return err
			}
			if in.ExpectedVersionID != current.VersionID {
				return conflictf("the template changed while you were editing. Reopen it to review the current version before saving")
			}
		}
		switch ca.Source {
		case store.CASourceVernimp:
			if in.ACMEProfile != "" || in.ADCSTemplate != "" || len(in.ExtendedKeyUsages) == 0 || len(in.KeyUsages) == 0 {
				return invalid("choose leaf key usages and extended key usages for a VERNIMP CA template")
			}
			if err := a.s.IssuingCA.ValidateTemplatePolicy(ctx, tx, caID, in.Policy); err != nil {
				return invalid("%v", err)
			}
		case store.CASourceACME:
			if in.ACMEProfile == "" || in.ADCSTemplate != "" || len(in.SubjectFields) > 0 ||
				slices.Contains(in.SANTypes, pki.SANIP) || len(in.ExtendedKeyUsages) > 0 || len(in.KeyUsages) > 0 || in.ValidityDays != 0 {
				return invalid("ACME templates need a directory profile name and may restrict DNS SANs and key policies")
			}
		case store.CASourceADCS:
			if in.ADCSTemplate == "" || in.ACMEProfile != "" {
				return invalid("enter the AD CS template name")
			}
		default:
			return invalid("this CA source uses its default template")
		}
		if creating {
			err = store.CreateCertificateTemplate(ctx, tx, t)
		} else {
			err = store.UpdateCertificateTemplate(ctx, tx, t)
		}
		if err != nil {
			return err
		}
		t, err = store.GetCertificateTemplate(ctx, tx, caID, t.ID)
		if err != nil {
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: action, ObjectType: "certificate_template", ObjectID: t.ID,
			Detail: map[string]any{"ca_profile": caID, "name": t.Name, "policy": t.Policy, "template_version": t.VersionID}})
	})
	return t, err
}

func (a Acting) DeleteCertificateTemplate(ctx context.Context, caID, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	if id == templates.DefaultID {
		return invalid("CA defaults are reserved for the implicit template")
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.DeleteCertificateTemplate(ctx, tx, caID, id); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return conflictf("this template is assigned to certificates. Change their template before deleting it")
			}
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "certificate_template.deleted", ObjectType: "certificate_template",
			ObjectID: id, Detail: map[string]any{"ca_profile": caID}})
	})
}

func certificateIdentity(in CertificateInput, ca store.CAProfile, c *store.Certificate) error {
	if in.TemplateID != templates.DefaultID {
		c.TemplateID = in.TemplateID
	}
	if in.TemplateVersionID != "" && c.TemplateID == "" {
		return invalid("choose a named template for a template version")
	}
	c.TemplateVersionID = in.TemplateVersionID
	if in.Identity == nil && c.TemplateID == "" {
		var err error
		c.Names, err = certificateNames(in.Names)
		return err
	}
	if ca.Source != store.CASourceVernimp && ca.Source != store.CASourceACME {
		return invalid("this CA source uses its existing certificate name settings")
	}
	var i pki.Identity
	if in.Identity != nil {
		i = *in.Identity
	}
	if i.SANs != nil && in.Names != nil {
		return invalid("give names or sans")
	}
	i, err := normalizeCertificateNames(i, in.Names, in.Identity == nil)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	c.Identity = &i
	for _, san := range i.SANs {
		c.Names = append(c.Names, san.Value)
	}
	return nil
}

func normalizeCertificateNames(i pki.Identity, names []string, legacyCommonName bool) (pki.Identity, error) {
	for _, name := range names {
		i.SANs = append(i.SANs, pki.SAN{Type: pki.SANDNS, Value: name})
	}
	i, err := templates.NormalizeIdentity(i)
	if err == nil && legacyCommonName && len(i.SANs[0].Value) <= 64 {
		i.CommonName = i.SANs[0].Value
	}
	return i, err
}

func checkCertificateIdentity(ctx context.Context, q store.Querier, ca store.CAProfile, c *store.Certificate, alreadyAssigned bool) error {
	if c.Identity == nil {
		return nil
	}
	var t store.CertificateTemplate
	var err error
	if c.TemplateID == "" {
		t, err = defaultCertificateTemplate(ctx, q, ca)
	} else {
		t, err = store.GetCertificateTemplate(ctx, q, c.CAProfileID, c.TemplateID)
		if errors.Is(err, store.ErrNotFound) {
			err = &templates.Refusal{Reason: "template_not_found", Field: "templateId", Message: "Choose a certificate template from this CA profile."}
		}
	}
	if err == nil && c.TemplateVersionID != "" && c.TemplateVersionID != t.VersionID {
		return conflictf("the template version changed. Review the current version and submit again")
	}
	if err == nil {
		if alreadyAssigned {
			t.Disabled = false
		}
		err = t.Check(*c.Identity, pki.KeyPolicy(c.KeyPolicy))
	}
	var refusal *templates.Refusal
	if errors.As(err, &refusal) {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err == nil {
		c.TemplateVersionID = t.VersionID
	}
	return err
}
