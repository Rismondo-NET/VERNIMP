package acme

import (
	"context"
	"errors"
	"fmt"

	legoacme "github.com/go-acme/lego/v4/acme"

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

// challengeRefused is the evidence of an order whose challenge the CA checked
// and rejected. The step alone proves nothing: a gate can stop it before it runs.
const challengeRefused = "challengeRefused"

// refusedChallenge attaches that fact. A cause that is already known says more,
// and a CAA record is not corrected at the challenge.
func refusedChallenge(err error, ch legoacme.Challenge) error {
	var known cause.Causer
	if ch.Status != legoacme.StatusInvalid || errors.As(err, &known) || (ch.Error != nil && ch.Error.Type == errNS+"caa") {
		return err
	}
	return cause.With(err, cause.DeviceRefused, map[string]any{challengeRefused: true})
}

// refusedOrder is the problem of an order that turned invalid while the CA
// validated it. The order does not say why, only its authorizations do.
func (c *client) refusedOrder(so legoacme.ExtendedOrder, authorizations []string) error {
	err := c.orderProblem(so)
	for _, u := range authorizations {
		a, readErr := c.authorization(u)
		if readErr != nil {
			return err // without the answer nothing is claimed
		}
		for _, ch := range a.Challenges {
			if ch.Status == legoacme.StatusInvalid {
				return refusedChallenge(err, ch)
			}
		}
	}
	return err
}

// Keep the alert tied to this failure even after another job starts. Persist
// only confirmed causes and profile routing facts. The engine has not yet
// committed the terminal state when the alert observer builds its message.
func (s *Issuer) raiseIssuanceAlert(ctx context.Context, certID string, job engine.Job, step string, failure error) error {
	message := fmt.Sprintf("step %s: %v", step, failure)
	facts := map[string]any{}
	switch job.CauseCode {
	case cause.CAAForbidden, cause.DeviceRateLimited, cause.SecretStoreUnreachable:
		facts["orderCause"] = job.CauseCode
	case cause.DeviceRefused:
		if job.CauseEvidence[challengeRefused] == true {
			facts["orderCause"], facts[challengeRefused] = job.CauseCode, true
		}
	case cause.IssuanceAddressRefused, cause.CredentialRejected, cause.DNSProviderAuth, cause.DNSKeyRejected,
		cause.DNSProviderUnreachable, cause.DNSProviderUnavailable:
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
	return s.Audit.RaiseIssuanceFailure(ctx, s.DB.SQL(), certID, job.ID, message, facts)
}
