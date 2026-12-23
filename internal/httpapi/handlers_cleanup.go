package httpapi

import (
	"encoding/json"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

// retentionChange is a policy with the review that showed what it affects.
type retentionChange struct {
	Policy lifecycle.RetentionPolicy `json:"policy"`
	Review string                    `json:"review"`
}

// confirmed is what a person confirms: the standing approval to delete expired
// production certificates after these periods.
func (r retentionChange) confirmed() any {
	return struct {
		Purpose string `json:"purpose"`
		retentionChange
	}{"retention.change", r}
}

// cleanupReport previews what the schedules delete, and shows what they did.
func (s *Server) cleanupReport(c *call) (int, any, error) {
	ctx := c.r.Context()
	expired, err := s.as(c).ExpiredCertificates(ctx)
	if err != nil {
		return failed(err)
	}
	history, err := s.as(c).HistoryRetention(ctx)
	if err != nil {
		return failed(err)
	}
	return ok(struct {
		Certificates lifecycle.ExpiredReport `json:"certificates"`
		History      lifecycle.HistoryReport `json:"history"`
	}{expired, history})
}

// reviewCleanup says what a policy would delete. It changes nothing.
func (s *Server) reviewCleanup(c *call) (int, any, error) {
	if approval.IsMCP(c.r.Context()) {
		return failed(errForbidden)
	}
	var in struct {
		Policy *lifecycle.RetentionPolicy `json:"policy"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Policy == nil {
		return failed(fmt.Errorf("%w: policy is required", errBadRequest))
	}
	out, err := s.as(c).ReviewRetention(c.r.Context(), *in.Policy)
	if err != nil {
		return failed(err)
	}
	return ok(out)
}

func (s *Server) setCleanup(c *call) (int, any, error) {
	ctx := c.r.Context()
	if c.token == "" || approval.IsMCP(ctx) {
		return failed(errForbidden)
	}
	var in struct {
		confirmation
		Certificates *retentionChange `json:"certificates"`
		// null keeps them without limit, so a missing value has to differ.
		HistoryDays json.RawMessage `json:"historyDays"`
	}
	defer func() { in.OwnPassword.value.Zero() }()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if (in.Certificates == nil) == (in.HistoryDays == nil) {
		return failed(fmt.Errorf("%w: change either certificates or historyDays", errBadRequest))
	}
	if in.HistoryDays != nil {
		var days *int
		if err := json.Unmarshal(in.HistoryDays, &days); err != nil {
			return failed(fmt.Errorf("%w: historyDays is a number of days or null", errBadRequest))
		}
		if err := s.as(c).SetHistoryRetention(ctx, days); err != nil {
			return failed(err)
		}
		return s.cleanupReport(c)
	}
	confirm, err := s.as(c).RetentionNeedsConfirmation(ctx, in.Certificates.Policy)
	if err != nil {
		return failed(err)
	}
	if confirm {
		if err := s.as(c).CheckRetention(ctx, in.Certificates.Policy, in.Certificates.Review); err != nil {
			return failed(err)
		}
		if ctx, err = s.actionConfirmation(c, in.OwnPassword, in.ReauthID, authn.PurposeAdministration, "retention.change", in.Certificates.confirmed()); err != nil {
			return failed(err)
		}
	}
	if err := s.as(c).SetRetention(ctx, in.Certificates.Policy, in.Certificates.Review); err != nil {
		return failed(err)
	}
	return s.cleanupReport(c)
}

// reauthCleanup sends a directory user to sign in again for exactly this
// policy.
func (s *Server) reauthCleanup(c *call) (int, any, error) {
	var in retentionChange
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	if err := s.as(c).CheckRetention(c.r.Context(), in.Policy, in.Review); err != nil {
		return failed(err)
	}
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	departure, err := f.StartConfirmation(c.r.Context(), authn.PurposeAdministration, c.user, c.token, in.confirmed())
	return s.leaveToConfirm(c, departure, err)
}

// eraseExpiredKeys spends the single-use approval that names the certificate
// and each of these versions.
func (s *Server) eraseExpiredKeys(c *call) (int, any, error) {
	ctx := c.r.Context()
	if c.token == "" || approval.IsMCP(ctx) {
		return failed(errForbidden)
	}
	var in struct {
		VersionIDs []string `json:"versionIds"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	erased, err := s.as(c).EraseExpiredKeys(ctx, c.id(), in.VersionIDs)
	if err != nil {
		return failed(err)
	}
	return ok(map[string]int{"erased": erased})
}
