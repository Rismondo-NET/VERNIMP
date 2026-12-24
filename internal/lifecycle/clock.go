package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ConditionClockOffset is the one alert of a CA profile whose time and this
// server's differ by more than matters, or whose renewals are paused because of
// the order dates.
const ConditionClockOffset = causes.ClockOffset

// clockState is what one pass of the scheduler found for the certificates of one
// CA profile.
type clockState struct {
	ahead, behind time.Duration // the largest differences that matter
	ignored       time.Duration // the largest of a reading that is not used
	paused        map[string]int
	why           map[string]map[string]any // the evidence of the first of each
	unconfirmed   bool
}

// clockStops is the order in which the reasons for a pause are reported.
var clockStops = []string{acme.ClockStopImplausible, acme.ClockStopLate, acme.ClockStopRepeated, acme.ClockStopLimit}

func noteClock(all map[string]*clockState, c store.Certificate, check acme.ClockCheck) {
	s := all[c.CAProfileID]
	if s == nil {
		s = &clockState{paused: map[string]int{}, why: map[string]map[string]any{}}
		all[c.CAProfileID] = s
	}
	s.unconfirmed = s.unconfirmed || check.Unconfirmed
	offset := check.Estimate.Offset()
	if check.Ahead {
		s.ahead = max(s.ahead, offset)
	}
	if check.Behind {
		s.behind = min(s.behind, offset)
	}
	if check.Accuses && check.Distrust == acme.ClockContradicted && offset.Abs() > s.ignored.Abs() {
		s.ignored = offset
	}
	if check.Stop != "" {
		if s.paused[check.Stop] == 0 {
			s.why[check.Stop] = check.Evidence()
		}
		s.paused[check.Stop]++
	}
}

// clockAlerts keeps the clock alert of every CA profile as the pass found it. An
// alert whose evidence has only grown old stays; one that has been disproved, or
// whose clock has been set back since, closes. An alert that would say what it
// already says is left as it is.
func (s *Service) clockAlerts(ctx context.Context, all map[string]*clockState) error {
	db := s.DB.SQL()
	profiles, err := store.ListCAProfiles(ctx, db)
	if err != nil {
		return err
	}
	rows, err := db.QueryContext(ctx, `SELECT object_id,message FROM alerts
		WHERE object_type='ca_profile' AND condition=? AND state='open'`, ConditionClockOffset)
	if err != nil {
		return err
	}
	said := map[string]string{}
	for rows.Next() {
		var id, message string
		if err := rows.Scan(&id, &message); err != nil {
			rows.Close()
			return err
		}
		said[id] = message
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	var errs []error
	for _, ca := range profiles {
		st := all[ca.ID]
		if st == nil {
			st = &clockState{}
		}
		var parts []string
		evidence := map[string]any{}
		difference := func(d time.Duration) string {
			evidence["difference"], evidence["offsetSeconds"] = acme.About(d), int64(d/time.Second)
			return acme.About(d)
		}
		direction := func(d time.Duration) string {
			if d < 0 {
				return "behind"
			}
			return "ahead"
		}
		for _, d := range []time.Duration{st.ahead, st.behind} {
			if d != 0 {
				parts = append(parts, "This server's clock differs from the CA's by about "+difference(d)+". This server is "+direction(d)+"; renewal runs on the CA's time until the clock is corrected.")
				break
			}
		}
		if d := st.ignored; d != 0 {
			parts = append(parts, "The CA's Date header says this server is "+direction(d)+" by about "+difference(d)+
				", but the CA's own certificate dates contradict it, so the header is not used and renewal follows this server's clock. Check the time of this server and of the CA.")
		}
		count := 0
		for _, reason := range clockStops {
			n := st.paused[reason]
			if n == 0 {
				continue
			}
			if count == 0 {
				for k, v := range st.why[reason] {
					evidence[k] = v
				}
			}
			count += n
			parts = append(parts, causes.Sentence(causes.Cause{Code: causes.ClockOffset, Evidence: st.why[reason]}, false)+
				fmt.Sprintf(" Certificates paused for this: %d.", n))
		}
		evidence["pausedCertificates"] = count
		message := strings.Join(parts, " ")
		switch {
		case message != "" && message != said[ca.ID]:
			errs = append(errs, s.DB.Tx(ctx, func(tx *sql.Tx) error {
				if err := s.Audit.RaiseAlertWithEvidence(ctx, tx, "ca_profile", ca.ID, ConditionClockOffset, message, evidence); err != nil {
					return err
				}
				// The console words the alert by its reason, as the message about it does.
				return store.SetAlertEvidence(ctx, tx, "ca_profile", ca.ID, ConditionClockOffset, evidence)
			}))
		case message == "" && !st.unconfirmed && said[ca.ID] != "":
			errs = append(errs, s.Audit.CloseAlert(ctx, db, "ca_profile", ca.ID, ConditionClockOffset))
		}
	}
	return errors.Join(errs...)
}

// endClockPause withdraws the parked renewal of a version once the clock allows
// ordering again and no renewal is due: there is then nothing for a person to
// attend to, and the renewal is submitted anew when its time comes.
func (s *Service) endClockPause(ctx context.Context, c store.Certificate, v store.Version) error {
	// Most passes have no parked renewal. Avoid decoding the certificate's
	// complete issuance history to find out.
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT id,idempotency_key FROM jobs
		WHERE kind=? AND subject_id=? AND state=? AND cause_code=? ORDER BY rowid DESC`,
		acme.Kind, c.ID, engine.JobNeedsAttention, causes.ClockOffset)
	if err != nil {
		return err
	}
	prefix := fmt.Sprintf("issue:%s:after:%s:", c.ID, v.ID)
	var ids []string
	for rows.Next() {
		var id, key string
		if err := rows.Scan(&id, &key); err != nil {
			rows.Close()
			return err
		}
		if strings.HasPrefix(key, prefix) {
			ids = append(ids, id)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	if plan, err := s.RenewalPlan(ctx, c, v); err != nil || !plan.idle(s.Clock.Now()) {
		return err // something changed since the pass read it
	}
	for _, id := range ids {
		if err := s.Engine.Cancel(ctx, id, "system", "the clock allows renewal again; it is ordered when it is due"); err != nil {
			return err
		}
	}
	return nil
}
