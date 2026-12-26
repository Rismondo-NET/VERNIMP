package lifecycle

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (a Acting) TestIssuingAddresses(ctx context.Context, id string, in issuingca.AddressTest) (issuingca.AddressReport, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return issuingca.AddressReport{}, err
	}
	if in.Generation < 1 {
		return issuingca.AddressReport{}, invalid("choose a generation on the CA page")
	}
	if in.DraftFingerprint != "" {
		digest, err := hex.DecodeString(in.DraftFingerprint)
		if err != nil || len(digest) != 32 {
			return issuingca.AddressReport{}, invalid("use the SHA-256 fingerprint from the activation review")
		}
		in.DraftFingerprint = hex.EncodeToString(digest)
	}
	report, err := a.s.IssuingCA.TestAddresses(ctx, a.s.Guard, a.who.ID, id, in)
	if errors.Is(err, issuingca.ErrActivationDraft) {
		return report, conflictf("the CA draft changed. Open the activation review again")
	}
	return report, err
}

func (a Acting) RetryIssuingCRL(ctx context.Context, id string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := store.IssuingCAKind(ctx, tx, id); err != nil {
			return err
		}
		count, err := store.RetryParkedIssuingCRLs(ctx, tx, id)
		if err != nil || count == 0 {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "issuing_ca.crl_retry_requested",
			ObjectType: "ca_profile", ObjectID: id, Detail: map[string]any{"keys": count}})
	})
}
