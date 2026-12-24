package awsacm

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func (a *Adapter) Upload(ctx context.Context, t adapters.Target, b adapters.Binding, change adapters.Change, r adapters.Request) error {
	fp, err := a.Stage(ctx, t, r)
	if err != nil {
		return err
	}
	if change.To != fp {
		return unsupported()
	}
	current, err := a.selected(ctx, t, b, true)
	if err != nil {
		return err
	}
	if current.fingerprint == fp && !change.RepairChain {
		return nil
	}
	if current.fingerprint != change.From {
		return problem(remote.Conflict, "acm_selection_changed", "The current ACM certificate changed after planning. Review the selected ARN and certificate before retrying.")
	}
	if current.arn != "" {
		if err := checkReimport(current.leaf, r.Bundle.Leaf, change.Restoring); err != nil {
			return err
		}
	}
	key, err := pki.ParsePKCS8(r.Key)
	if err != nil || pki.KeyMatchesCertificate(key, r.Bundle.Leaf) != nil || r.Key.Len() > 5120 {
		return problem(remote.Terminal, "version_key_unavailable", "ACM needs the matching unencrypted private key, up to 5,120 bytes.")
	}
	in := importInput{
		ARN: current.arn, Certificate: pki.EncodeCertificatesPEM(r.Bundle.Leaf),
		PrivateKey: r.Key.Reveal(), CertificateChain: pki.EncodeCertificatesPEM(r.Bundle.Chain...),
	}
	slot, value := b.Params[ParamSlot], ""
	if in.ARN == "" {
		value, err = a.slotTag(ctx, t, slot)
		if err != nil {
			return err
		}
		in.Tags = []tag{{Key: slotTag, Value: value}}
	}
	// Complete sign-in before recording an import intent. A failed STS exchange
	// cannot leave a first-import slot with an uncertain ACM outcome.
	if _, err := a.session(ctx, t); err != nil {
		return err
	}
	if in.ARN == "" {
		started, err := a.slots.BeginACMSlot(ctx, t.ConnectionID, slot, value, fp)
		if err != nil {
			return slotStorage()
		}
		if !started {
			return problem(remote.Unknown, "acm_import_unconfirmed", "An ACM import intent already exists for this slot. VERNIMP will read back its outcome.")
		}
	}
	var out struct {
		ARN string `json:"CertificateArn"`
	}
	if err := a.acm(ctx, t, importCertificate, in, &out); err != nil {
		if in.ARN == "" && remote.KindOf(err) != remote.Unknown {
			if releaseErr := a.slots.RejectACMSlot(ctx, t.ConnectionID, slot, value); releaseErr != nil {
				return problem(remote.Unknown, "acm_slot_unavailable", "The refusal for the pending ACM slot could not be recorded.")
			}
		}
		return err
	}
	if !scopedARN(t, out.ARN) || (in.ARN != "" && in.ARN != out.ARN) {
		return unanswered(true)
	}
	if in.ARN == "" {
		if err := a.slots.ResolveACMSlot(ctx, t.ConnectionID, slot, value, out.ARN); err != nil {
			return problem(remote.Unknown, "acm_slot_unavailable", "ACM accepted the import but the returned ARN could not be recorded.")
		}
	}
	return nil
}
