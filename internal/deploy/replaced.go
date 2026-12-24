package deploy

import (
	"bytes"
	"context"
	"crypto/x509"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Replaced reads which certificate a first delivery to a place replaces for
// good, so that a person can agree to exactly that before anything is saved. It
// is nil if nothing is lost: a rollback can restore what is there, or it is
// VERNIMP's own. keepsKey is the key of what is there, if the place takes no
// other. It changes nothing.
func (d *Deployer) Replaced(ctx context.Context, connectionID, certificateID string, place adapters.Binding) (lost *store.Replaced, keepsKey string, err error) {
	p, err := store.GetConnectionProfile(ctx, d.DB.SQL(), connectionID)
	if err != nil {
		return nil, "", err
	}
	a, err := d.Adapters.Get(p.Adapter)
	if err != nil {
		return nil, "", err
	}
	if _, atomic := a.(adapters.AtomicBindingAdapter); !atomic || a.Manifest().Capabilities.LossyRollbackNotice == "" {
		return nil, "", nil
	}
	err = d.reading(ctx, connectionID, func(a adapters.Adapter, t adapters.Target) error {
		var versions []store.Version
		if certificateID != "" {
			var err error
			if versions, err = store.ListVersions(ctx, d.DB.SQL(), certificateID); err != nil {
				return remote.New(remote.Retryable, "list versions", err)
			}
		}
		st, err := a.ReadBack(ctx, t, "", []adapters.Binding{place})
		if err != nil {
			return err
		}
		r := replacedAt(connectionID, a, place.Key(), st)
		holds := func(versions []store.Version) bool {
			return slices.ContainsFunc(r.Current, func(name string) bool { return d.retainedFingerprint(ctx, a, versions, name) != "" })
		}
		if err := st.Refused[place.Key()]; err != nil && !holds(versions[:min(1, len(versions))]) {
			return err // the newest version is not there, so this place has to change
		}
		if kind, _ := a.Manifest().BindingKind(place.Kind); kind.KeepsKey != "" && st.Leaves[place.Key()] != nil {
			keepsKey = string(pki.KeyPolicyOf(st.Leaves[place.Key()].PublicKey))
		}
		if !holds(versions) && !d.expiredVersion(versions, r.Fingerprint) {
			lost = r
		}
		return nil
	})
	return lost, keepsKey, err
}

func replacedAt(connectionID string, a adapters.Adapter, key string, st adapters.State) *store.Replaced {
	r := &store.Replaced{ConnectionID: connectionID, Key: key, Current: slices.Clone(st.Bindings[key]), Fingerprint: st.Fingerprints[key], Notice: a.Manifest().Capabilities.LossyRollbackNotice}
	slices.Sort(r.Current)
	if leaf := st.Leaves[key]; leaf != nil {
		r.Issuer, r.Names, r.NotAfter = IssuerName(leaf), leaf.DNSNames, leaf.NotAfter.UTC()
		r.SelfSigned = bytes.Equal(leaf.RawIssuer, leaf.RawSubject)
	}
	return r
}

// IssuerName is the one name that people know an issuer by, as an agent reports it.
func IssuerName(leaf *x509.Certificate) string {
	switch {
	case leaf.Issuer.CommonName != "":
		return leaf.Issuer.CommonName
	case len(leaf.Issuer.Organization) != 0:
		return leaf.Issuer.Organization[0]
	}
	return leaf.Issuer.String()
}

// agreedLoss says who agreed to lose what this place of the plan replaces: with
// the receipt of a preview, or before the pairing was saved. Both are for
// exactly what is there now. Otherwise the delivery stops and says what is.
func (d *Deployer) agreedLoss(ctx context.Context, job engine.Job, s subject, t adapters.Target, b store.Binding, p adapters.Place, token string, receipts map[string]string) (string, error) {
	if receipts[b.ID] == token {
		return job.Params[ParamLossyActor], nil
	}
	now := store.Replaced{ConnectionID: s.conn.ID, Key: p.Key, Current: p.Current, Fingerprint: *p.LossyBaseline, Notice: s.adapter.Manifest().Capabilities.LossyRollbackNotice}
	if b.Replaced.Token() == now.Token() && b.Replaced.Actor != "" {
		return b.Replaced.Actor, nil
	}
	st, err := s.adapter.ReadBack(ctx, t, "", []adapters.Binding{{Kind: b.Kind, Params: b.Params}})
	if err != nil {
		return "", err
	}
	return "", LossNotAgreed(b.ID, replacedAt(s.conn.ID, s.adapter, p.Key, st))
}

// LossNotAgreed stops a delivery, or the saving of one, until a person agrees to
// lose the certificate that is in the place now.
func LossNotAgreed(bindingID string, r *store.Replaced) *engine.Parked {
	parked := acknowledgementRequired(bindingID)
	parked.Evidence["replaced"], parked.Evidence["confirm"] = r, r.Token()
	return parked
}

// NotAgreed is what a delivery that LossNotAgreed stopped found in the place.
func NotAgreed(job engine.Job, bindingID string) *store.Replaced {
	if job.CauseCode != cause.LossyRollbackAcknowledgementRequired || job.CauseEvidence["binding"] != bindingID || job.CauseEvidence["replaced"] == nil {
		return nil
	}
	var r *store.Replaced
	store.DecodeJSON(store.JSONString(job.CauseEvidence["replaced"]), &r)
	return r
}
