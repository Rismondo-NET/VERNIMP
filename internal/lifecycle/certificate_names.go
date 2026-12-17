package lifecycle

import (
	"context"
	"reflect"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ReplaceCertificateNames prepares a separate, paused definition. The source
// remains usable for delivery and rollback while its replacement is reviewed.
func (a Acting) ReplaceCertificateNames(ctx context.Context, id, ownerTeamID, name string, names []string, commonName *string) (store.Certificate, error) {
	var zero store.Certificate
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return zero, err
	}
	old, err := replacementSource(ctx, a.s.DB.SQL(), id)
	if err != nil {
		return zero, err
	}
	if old.OwnerTeamID != ownerTeamID {
		return zero, conflictf("the owner team changed. Reload the certificate and review its owner")
	}
	if len(names) == 0 || len(names) > 100 {
		return zero, invalid("enter between 1 and 100 DNS names")
	}
	if name == old.Name {
		return zero, invalid("choose a new certificate name so you can still find the original")
	}
	in := CertificateInput{Name: name, Names: names, OwnerTeamID: old.OwnerTeamID, Environment: old.Environment,
		CAProfileID: old.CAProfileID, DNSProfileIDs: old.DNSProfileIDs, KeyPolicy: old.KeyPolicy,
		RenewBeforeDays: old.RenewBeforeDays, TemplateID: old.TemplateID, TemplateVersionID: old.TemplateVersionID, replacementOf: &old}
	if old.Identity != nil {
		if commonName == nil {
			return zero, invalid("review the common name. Choose one of the new names or leave it empty")
		}
		// Editing DNS names must not drop an IP address, the subject or the
		// template version. Normalization and template policy run on the result.
		in.Identity = &pki.Identity{Subject: old.Identity.Subject, CommonName: *commonName}
		in.Names = nil
		for _, dns := range names {
			in.Identity.SANs = append(in.Identity.SANs, pki.SAN{Type: pki.SANDNS, Value: dns})
		}
		for _, san := range old.Identity.SANs {
			if san.Type != pki.SANDNS {
				in.Identity.SANs = append(in.Identity.SANs, san)
			}
		}
	} else if commonName != nil {
		return zero, invalid("this certificate uses the first DNS name as its default common name")
	}
	return a.s.doCreateCertificate(ctx, a.who.ID, "", in)
}

func replacementSource(ctx context.Context, q store.Querier, id string) (store.Certificate, error) {
	c, err := store.GetCertificate(ctx, q, id)
	if err != nil {
		return c, err
	}
	if c.Deleted {
		return c, errDeleted()
	}
	if c.Archived {
		return c, conflictf("restore this certificate from Archived certificates before preparing a replacement")
	}
	src, err := acmeserver.CertificateSource(ctx, q, id)
	if err != nil {
		return c, err
	}
	external, err := store.HasCertificatePublicCSR(ctx, q, id)
	if err != nil {
		return c, err
	}
	if src.Source != "" || external {
		return c, conflictf("request the corrected names from the enrolling client or submit a new CSR")
	}
	if c.ACMEPreauthorizedOnly {
		return c, conflictf("this certificate relies on existing CA authorizations. Choose New certificate to review validation for the new names")
	}
	return c, nil
}

func checkReplacement(ctx context.Context, q store.Querier, old, next store.Certificate) error {
	current, err := replacementSource(ctx, q, old.ID)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(old, current) {
		return conflictf("the original certificate changed. Reload it and review the settings")
	}
	before, after := slices.Clone(old.Names), slices.Clone(next.Names)
	slices.Sort(before)
	slices.Sort(after)
	if slices.Equal(before, after) && old.CAProfileID == next.CAProfileID &&
		slices.Equal(old.DNSProfileIDs, next.DNSProfileIDs) && old.KeyPolicy == next.KeyPolicy &&
		old.RenewBeforeDays == next.RenewBeforeDays && old.Environment == next.Environment &&
		old.TemplateID == next.TemplateID && old.TemplateVersionID == next.TemplateVersionID &&
		((old.Identity == nil && next.Identity == nil) || (old.Identity != nil && next.Identity != nil &&
			old.Identity.CommonName == next.Identity.CommonName)) {
		return invalid("use Rename to change only the display name. To create a revision, change at least one certificate setting")
	}
	return nil
}
