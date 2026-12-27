package acme

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func addressRefusal(e *remote.Error, key, id string) error {
	e.Msg, e.Err = "issuance destination refused locally", netguard.Refusal(e.Err)
	reason := "destination"
	switch e.Err {
	case netguard.ErrLoopback:
		reason = "loopback"
	case netguard.ErrAddressOutside:
		reason = "lab_networks"
	case netguard.ErrPublicOnly:
		reason = "public_only"
	case netguard.ErrPrivateOnly:
		reason = "private_only"
	case netguard.ErrAddressPin:
		reason = "private_directory"
	case netguard.ErrBlockedAddress:
		reason = "blocked"
	}
	return cause.With(e, cause.IssuanceAddressRefused, map[string]any{key: id, "reason": reason})
}

// Keep the alert tied to this failure even after another job starts. Persist
// only known steps, causes and profile routing facts. The engine has not yet
// committed the terminal state when the alert observer builds its message.
func (s *Issuer) raiseIssuanceAlert(ctx context.Context, certID string, job engine.Job, step string, failure error) error {
	message := fmt.Sprintf("step %s: %v", step, failure)
	facts := map[string]any{"orderJob": job.ID}
	switch step {
	case stepAccount, stepOrder, stepAuthorize, stepValidate, stepFinalize, stepDownload, stepCleanup:
		facts["orderStep"] = step
	}
	switch job.CauseCode {
	case cause.CAAForbidden, cause.DeviceRefused, cause.DeviceRateLimited, cause.SecretStoreUnreachable:
		facts["orderCause"] = job.CauseCode
	case cause.IssuanceAddressRefused, cause.CredentialRejected, cause.DNSProviderAuth, cause.DNSKeyRejected,
		cause.DNSProviderUnreachable, cause.DNSProviderUnavailable:
		facts["orderCause"] = job.CauseCode
		ev := map[string]any{}
		for _, key := range []string{"dnsProfileId", "caProfileId"} {
			if id, _ := job.CauseEvidence[key].(string); id != "" {
				ev[key] = id
			}
		}
		if len(ev) == 1 {
			if job.CauseCode == cause.IssuanceAddressRefused {
				ev["reason"] = job.CauseEvidence["reason"]
			}
			for _, key := range []string{"dnsProfile", "caProfile"} {
				if name, _ := job.CauseEvidence[key].(string); name != "" {
					ev[key] = name
				}
			}
			// The CA client knows only the ID of its profile.
			if id, _ := ev["caProfileId"].(string); id != "" && ev["caProfile"] == nil {
				if ca, err := store.GetCAProfile(ctx, s.DB.SQL(), id); err == nil {
					ev["caProfile"] = ca.Name
				}
			}
			message = cause.Sentence(cause.Cause{Code: job.CauseCode, Evidence: ev}, false)
			facts["profileCause"], facts["profileEvidence"] = job.CauseCode, ev
		}
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.Audit.RaiseAlertWithEvidence(ctx, tx, "certificate", certID, ConditionIssuance, message, facts); err != nil {
			return err
		}
		return store.SetAlertEvidence(ctx, tx, "certificate", certID, ConditionIssuance, facts)
	})
}
