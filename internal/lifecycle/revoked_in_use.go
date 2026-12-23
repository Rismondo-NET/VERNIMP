package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// checkRevokedInUse opens an alert for each certificate with a revoked version
// that a service still uses. It ends when a check or a completed delivery shows
// another version there, or when the binding is gone. Nobody closes it by hand.
func (s *Service) checkRevokedInUse(ctx context.Context) error {
	q := s.DB.SQL()
	places, err := store.RevokedInUse(ctx, q, "")
	if err != nil {
		return err
	}
	used := map[string][]store.RevokedPlace{}
	for _, p := range places {
		used[p.CertificateID] = append(used[p.CertificateID], p)
	}
	open, err := s.certificateAlerts(ctx, cause.RevokedInUse)
	if err != nil {
		return err
	}
	var errs []error
	for id, at := range used {
		message := revokedInUseMessage(at)
		if open[id] == message {
			continue
		}
		evidence := map[string]any{"bindings": len(at)}
		errs = append(errs, s.DB.Tx(ctx, func(tx *sql.Tx) error {
			if err := s.Audit.RaiseAlertEpisode(ctx, tx, "certificate", id, cause.RevokedInUse, message, evidence); err != nil {
				return err
			}
			return store.SetAlertEvidence(ctx, tx, "certificate", id, cause.RevokedInUse, evidence)
		}))
	}
	for id := range open {
		if len(used[id]) == 0 {
			errs = append(errs, s.Audit.CloseAlert(ctx, q, "certificate", id, cause.RevokedInUse))
		}
	}
	return errors.Join(errs...)
}

// revokedInUseMessage counts the bindings of each version. It names none: not
// everybody who sees the certificate may see every consumer.
func revokedInUseMessage(at []store.RevokedPlace) string {
	var numbers []int
	count := map[int]int{}
	for _, p := range at { // sorted by version
		if count[p.Version]++; count[p.Version] == 1 {
			numbers = append(numbers, p.Version)
		}
	}
	const next = ". Reissue the certificate and deliver the new version."
	var parts []string
	for _, n := range numbers {
		plural := "s"
		if count[n] == 1 {
			plural = ""
		}
		parts = append(parts, fmt.Sprintf("version %d at %d binding%s", n, count[n], plural))
	}
	if len(numbers) == 1 {
		return fmt.Sprintf("Version %d is revoked and still in use%s", numbers[0], strings.TrimPrefix(parts[0], fmt.Sprintf("version %d", numbers[0]))) + next
	}
	return "Revoked versions are still in use: " + strings.Join(parts, ", ") + next
}
