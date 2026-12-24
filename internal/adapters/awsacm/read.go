package awsacm

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

type certificate struct {
	arn, fingerprint string
	leaf             *x509.Certificate
	chain            []*x509.Certificate // as ACM returns it, without the leaf
}

type certificateSummary struct {
	ARN        string `json:"CertificateArn"`
	Type       string
	DomainName string
	Names      []string `json:"SubjectAlternativeNameSummaries"`
	NotAfter   json.Number
}

func (a *Adapter) list(ctx context.Context, t adapters.Target, visit func(certificateSummary) error) error {
	list := listInput{MaxItems: 100}
	list.Includes.KeyTypes = []string{"RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"}
	seen := map[string]bool{}
	for range 40 {
		var page struct {
			Certificates []certificateSummary `json:"CertificateSummaryList"`
			NextToken    string
		}
		if err := a.acm(ctx, t, listCertificates, list, &page); err != nil {
			return err
		}
		if page.Certificates == nil {
			return badResponse()
		}
		for _, cert := range page.Certificates {
			if !scopedARN(t, cert.ARN) {
				return badResponse()
			}
			if err := visit(cert); err != nil {
				return err
			}
		}
		if page.NextToken == "" {
			return nil
		}
		if seen[page.NextToken] || len(page.NextToken) > 4096 {
			return badResponse()
		}
		seen[page.NextToken] = true
		list.NextToken = page.NextToken
	}
	return problem(remote.Terminal, "acm_response_invalid", "The ACM certificate list exceeded its pagination limit.")
}

func (a *Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	out := adapters.Inventory{Bindings: map[string][]string{}}
	err := a.list(ctx, t, func(c certificateSummary) error {
		b := adapters.Binding{Kind: Kind, Params: map[string]string{ParamARN: c.ARN}}
		if a.slots != nil && t.ConnectionID != "" {
			slot, err := a.slots.ACMSlotByARN(ctx, t.ConnectionID, c.ARN)
			if err != nil {
				return slotStorage()
			}
			if slot != "" {
				b.Params = map[string]string{ParamSlot: slot}
			}
		}
		p := adapters.InventoryPlace{Binding: b.Key(), Name: cmp.Or(b.Params[ParamSlot], c.ARN), Subject: c.DomainName, DNSNames: c.Names, Managed: c.Type == "IMPORTED"}
		if !p.Managed {
			p.Cause = &adapters.InventoryIssue{Code: "acm_certificate_not_imported", Severity: "info", Summary: "Amazon issued this certificate and renews it. VERNIMP can replace only an imported one."}
		}
		if exp, err := c.NotAfter.Float64(); err == nil && exp > 0 {
			p.NotAfter = time.Unix(int64(exp), 0).UTC()
		}
		out.Places = append(out.Places, p)
		return nil
	})
	return out, err
}

func (a *Adapter) selected(ctx context.Context, t adapters.Target, b adapters.Binding, adopt bool) (certificate, error) {
	if err := a.CheckBinding(b); err != nil {
		return certificate{}, remote.New(remote.Terminal, "invalid ACM binding", err)
	}
	arn := b.Params[ParamARN]
	if arn == "" {
		return a.locateSlot(ctx, t, b, adopt)
	}
	if err := a.checkExplicitARN(ctx, t, arn); err != nil {
		return certificate{}, err
	}
	return a.selectedARN(ctx, t, arn)
}

func (a *Adapter) checkExplicitARN(ctx context.Context, t adapters.Target, arn string) error {
	if !scopedARN(t, arn) {
		return problem(remote.Conflict, "acm_account_changed", "The certificate ARN belongs to a different account or region than the ACM profile.")
	}
	refused := func() error {
		return problem(remote.Conflict, "acm_arn_owned_by_slot", "This ARN belongs to a VERNIMP slot. Use the existing slot to read back or deliver its certificate.")
	}
	if a.slots != nil && t.ConnectionID != "" {
		slot, err := a.slots.ACMSlotByARN(ctx, t.ConnectionID, arn)
		if err != nil {
			return slotStorage()
		}
		if slot != "" {
			return refused()
		}
	}
	// A first import may already have reached ACM before its local ARN was
	// known. A direct ARN binding must not bypass that slot's unresolved intent.
	var response struct{ Tags []tag }
	if err := a.acm(ctx, t, listTags, arnInput{arn}, &response); err != nil {
		return err
	}
	if response.Tags == nil {
		return badResponse()
	}
	for _, entry := range response.Tags {
		if entry.Key == slotTag {
			return refused()
		}
	}
	return nil
}

func (a *Adapter) selectedARN(ctx context.Context, t adapters.Target, arn string) (certificate, error) {
	if !scopedARN(t, arn) {
		return certificate{}, problem(remote.Conflict, "acm_account_changed", "The certificate ARN belongs to a different account or region than the ACM profile.")
	}

	var description struct {
		Certificate struct {
			ARN          string `json:"CertificateArn"`
			Type, Serial string
			NotAfter     json.Number
		}
	}
	if err := a.acm(ctx, t, describeCertificate, arnInput{arn}, &description); err != nil {
		return certificate{}, err
	}
	c := description.Certificate
	if c.ARN != arn || c.Type == "" {
		return certificate{}, badResponse()
	}
	if c.Type != "IMPORTED" {
		return certificate{}, problem(remote.Conflict, "acm_certificate_not_imported", "ACM can replace only an imported certificate. Select an imported ARN or create a new slot.")
	}
	var public struct{ Certificate, CertificateChain string }
	if err := a.acm(ctx, t, getCertificate, arnInput{arn}, &public); err != nil {
		return certificate{}, err
	}
	certs, err := pki.ParseCertificatesPEM([]byte(public.Certificate))
	serial, serialOK := new(big.Int).SetString(strings.ReplaceAll(c.Serial, ":", ""), 16)
	exp, expErr := c.NotAfter.Float64()
	if err != nil || len(certs) != 1 || !serialOK || expErr != nil || exp <= 0 ||
		certs[0].SerialNumber.Cmp(serial) != 0 || certs[0].NotAfter.Unix() != int64(exp) {
		return certificate{}, badResponse()
	}
	chain := []*x509.Certificate{}
	if public.CertificateChain != "" {
		if chain, err = pki.ParseCertificatesPEM([]byte(public.CertificateChain)); err != nil {
			return certificate{}, badResponse()
		}
	}
	return certificate{arn: arn, fingerprint: pki.Fingerprint(certs[0]), leaf: certs[0], chain: chain}, nil
}

func (a *Adapter) locateSlot(ctx context.Context, t adapters.Target, b adapters.Binding, adopt bool) (certificate, error) {
	if a.slots == nil || t.ConnectionID == "" {
		return certificate{}, problem(remote.Terminal, "acm_slot_unavailable", "The connection has no durable ACM slot store.")
	}
	slot := b.Params[ParamSlot]
	tagValue, arn, pendingFingerprint, err := a.slots.ACMSlot(ctx, t.ConnectionID, slot)
	if err != nil {
		return certificate{}, slotStorage()
	}
	if arn != "" {
		return a.selectedARN(ctx, t, arn)
	}
	want, err := a.slotTag(ctx, t, slot)
	if err != nil {
		return certificate{}, err
	}
	if tagValue != "" && tagValue != want {
		return certificate{}, problem(remote.Conflict, "acm_slot_unavailable", "The saved ACM slot belongs to a different instance. Review the saved connection and slot.")
	}
	// A restored database may predate the first import. Check the same tag
	// before planning a new ARN or recording a new import intent.
	arn, err = a.findSlotARN(ctx, t, want)
	if err != nil {
		return certificate{}, err
	}
	if arn == "" {
		if pendingFingerprint == "" {
			return certificate{}, nil
		}
		return certificate{}, problem(remote.Unknown, "acm_import_unconfirmed", "ACM has not shown the pending import for this instance's slot. VERNIMP will only read back the outcome.")
	}
	observed, err := a.selectedARN(ctx, t, arn)
	if err != nil {
		return certificate{}, err
	}
	if pendingFingerprint != "" {
		if observed.fingerprint != pendingFingerprint {
			return certificate{}, problem(remote.Unknown, "acm_slot_ambiguous", "The tagged ACM certificate does not match the pending import. Review the ARN in AWS before retrying.")
		}
		if err := a.slots.ResolveACMSlot(ctx, t.ConnectionID, slot, want, arn); err != nil {
			return certificate{}, slotStorage()
		}
		return observed, nil
	}

	known, err := a.slots.ACMSlotHasFingerprint(ctx, t.ConnectionID, b.Kind, b.Params, observed.fingerprint)
	if err != nil {
		return certificate{}, slotStorage()
	}
	if !known {
		return certificate{}, problem(remote.Unknown, "acm_slot_ambiguous", "The tagged ACM certificate does not match any saved version for this slot's paired certificate. Review the ARN in AWS before retrying.")
	}
	if adopt {
		if err := a.slots.AdoptACMSlot(ctx, t.ConnectionID, slot, want, arn); err != nil {
			return certificate{}, slotStorage()
		}
	}
	return observed, nil
}

func (a *Adapter) findSlotARN(ctx context.Context, t adapters.Target, want string) (string, error) {
	var arn string
	err := a.list(ctx, t, func(c certificateSummary) error {
		var got struct{ Tags []tag }
		if err := a.acm(ctx, t, listTags, arnInput{c.ARN}, &got); err != nil {
			return err
		}
		if got.Tags == nil {
			return badResponse()
		}
		for _, entry := range got.Tags {
			if entry.Key != slotTag || entry.Value != want {
				continue
			}
			if arn != "" && arn != c.ARN {
				return problem(remote.Unknown, "acm_slot_ambiguous", "More than one ACM certificate has this instance's slot tag. Review the ARNs in AWS before retrying.")
			}
			arn = c.ARN
		}
		return nil
	})
	return arn, err
}

func (a *Adapter) slotTag(ctx context.Context, t adapters.Target, slot string) (string, error) {
	instance, err := a.slots.ACMInstanceID(ctx, t.ConnectionID, slot)
	if err != nil || instance == "" || t.ConnectionID == "" {
		return "", slotStorage()
	}
	return instance + "/" + t.ConnectionID + "/" + slot, nil
}

func slotStorage() error {
	return problem(remote.Retryable, "acm_slot_unavailable", "The ACM slot intent or resolved ARN could not be read or recorded.")
}
