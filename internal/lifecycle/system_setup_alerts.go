package lifecycle

import (
	"context"
	"errors"
	"time"

	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// setupPatience keeps the alert away while the person who started a setup is
// still giving the approvals.
const setupPatience = time.Minute

// alertWaitingSetups keeps one alert for each setup that waits for an approval,
// so that whoever can give it hears of it. It closes once the setup goes on.
func (s *Service) alertWaitingSetups(ctx context.Context) error {
	db := s.DB.SQL()
	all, err := store.ListUnfinishedSetups(ctx, db)
	if err != nil {
		return err
	}
	open, err := store.OpenAlertMessages(ctx, db, "system_setup", causes.SetupWaits)
	if err != nil {
		return err
	}
	var errs []error
	scheduleOf := Schedules(ctx, db)
	for _, setup := range all {
		if setup.State != store.SetupOpen {
			continue
		}
		status, _, err := s.setupStatus(ctx, setup, scheduleOf)
		if err != nil {
			errs = append(errs, err)
			delete(open, setup.ID) // not known, so the alert stays as it is
			continue
		}
		if status.Needs != "approval" || s.Clock.Now().Sub(setup.Updated) < setupPatience {
			continue
		}
		facts := map[string]any{"system": status.Connection.Name, "certificateName": status.CertificateName}
		if u, err := store.GetUser(ctx, db, setup.AuthorID); err == nil {
			facts["person"] = u.Name()
		}
		message := causes.Sentence(causes.Cause{Code: causes.SetupWaits, Evidence: facts}, false)
		if open[setup.ID] != message {
			errs = append(errs, s.Audit.RaiseAlertWithEvidence(ctx, db, "system_setup", setup.ID, causes.SetupWaits, message, facts))
		}
		delete(open, setup.ID)
	}
	for id := range open {
		errs = append(errs, s.Audit.CloseAlert(ctx, db, "system_setup", id, causes.SetupWaits))
	}
	return errors.Join(errs...)
}
