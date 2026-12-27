package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/windowscrl"
)

const (
	adcsListKind = "read_adcs_crl"
	listUnknown  = cause.ADCSListUnknown
	changedList  = "Review the current issuer and list addresses on the CA page."
)

// All counts and pages span the whole profile, even across a key rollover.
type ADCSRevocationList struct {
	ADCSListSource
	OtherSources []ADCSListSource `json:"otherSources,omitempty"`
	windowscrl.Page
}
type ADCSListSource struct {
	Key          string       `json:"key,omitempty"`
	Enabled      bool         `json:"enabled"`
	Review       string       `json:"review,omitempty"`
	NeedsReview  bool         `json:"needsReview,omitempty"`
	Signer       string       `json:"signer,omitempty"`
	Base         string       `json:"base,omitempty"`
	Delta        string       `json:"delta,omitempty"`
	Unread       []string     `json:"unread,omitempty"`
	Problem      string       `json:"problem,omitempty"`
	Number       string       `json:"number,omitempty"`
	BaseNumber   string       `json:"baseNumber,omitempty"`
	DeltaMissing bool         `json:"deltaMissing,omitempty"`
	Read         *time.Time   `json:"read,omitempty"`
	Published    *time.Time   `json:"published,omitempty"`
	NextUpdate   *time.Time   `json:"nextUpdate,omitempty"`
	NextRead     *time.Time   `json:"nextRead,omitempty"`
	UnknownSince *time.Time   `json:"unknownSince,omitempty"`
	FailedSince  *time.Time   `json:"failedSince,omitempty"`
	Lower        *lowerReview `json:"lower,omitempty"`
}
type lowerReview struct {
	Kind     string `json:"kind"`
	Previous string `json:"previous"`
	Number   string `json:"number"`
	Digest   string `json:"digest"`
	Review   string `json:"review"`
}

func listSource(src windowscrl.Source, s windowscrl.Status, now time.Time) ADCSListSource {
	if src.BaseReview == s.BaseReview {
		src = src.WithDelta(s.Freshest)
	}
	out := ADCSListSource{Key: src.Key, Enabled: s.Enabled, Base: src.Base, Delta: src.Delta, Unread: src.Unread, Review: src.Review, Problem: src.Problem}
	if src.Signer != nil {
		out.Signer = pki.Fingerprint(src.Signer)
	}
	if !s.Enabled {
		return out
	}
	out.NextRead = &s.Due
	if !s.Read.IsZero() {
		out.Number, out.BaseNumber = s.Checkpoint.Base.Number, s.Checkpoint.Base.Number
		out.Read, out.Published, out.NextUpdate = &s.Read, &s.Published, &s.Expires
		if !s.Delta.IsZero() && now.Before(s.DeltaExpires) {
			out.Number, out.Published, out.NextUpdate = s.Checkpoint.Delta.Number, &s.Delta, &s.DeltaExpires
		} else {
			out.DeltaMissing = len(s.Freshest) > 0
		}
	}
	if !s.Failed.IsZero() {
		out.FailedSince = &s.Failed
	}
	if at := s.UnknownAt(now); !at.IsZero() {
		out.UnknownSince = &at
	}
	if src.BaseReview != s.BaseReview {
		out.NeedsReview = true
		if out.Problem == "" {
			out.Problem = changedList
		}
		return out
	}
	out.NeedsReview = src.Delta != "" && src.Review != s.Review
	out.Problem = s.Problem
	if s.Lower != nil && !out.NeedsReview {
		prev := s.Checkpoint.Base.Number
		if s.Lower.Kind == "delta" {
			prev = s.Checkpoint.Delta.Number
		}
		out.Lower = &lowerReview{s.Lower.Kind, prev, s.Lower.Number, s.Lower.Digest, s.LowerReview()}
	}
	return out
}

func (a Acting) ADCSRevocationList(ctx context.Context, id string, offset int) (ADCSRevocationList, error) {
	var out ADCSRevocationList
	if err := a.allow(authz.Manage); err != nil {
		return out, err
	}
	s := a.s
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		ca, err := store.GetCAProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		now := s.Clock.Now()
		sources, err := windowscrl.Discover(ctx, tx, ca, now)
		if err != nil {
			return err
		}
		states, err := windowscrl.Load(ctx, tx, id)
		if err != nil {
			return err
		}
		for i, src := range sources {
			row := listSource(src, states[src.Key], now)
			delete(states, src.Key)
			if i == 0 {
				out.ADCSListSource = row
			} else {
				out.OtherSources = append(out.OtherSources, row)
			}
		}
		// Even when trust or the last issued version disappeared, the old
		// schedule must still be visible and possible to turn off.
		for key, state := range states {
			if state.Enabled {
				out.OtherSources = append(out.OtherSources, listSource(windowscrl.Source{Key: key, Problem: changedList}, state, now))
			}
		}
		out.Page, err = windowscrl.Versions(ctx, tx, id, now, "", offset)
		return err
	})
	return out, err
}

type ADCSListChange struct {
	Enabled                  bool
	Key, Review, AcceptLower string
	ReadNow                  bool
}

func (a Acting) SetADCSRevocationList(ctx context.Context, id string, in ADCSListChange) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		ca, err := store.GetCAProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if ca.Source != store.CASourceADCS || !ca.Retired.IsZero() {
			return store.ErrNotFound
		}
		states, err := windowscrl.Load(ctx, tx, id)
		if err != nil {
			return err
		}
		now := s.Clock.Now()
		event := audit.Event{Actor: a.who.ID, Action: "ca_profile.revocation_list", ObjectType: "ca_profile", ObjectID: id, Detail: map[string]any{"enabled": in.Enabled}}
		if !in.Enabled {
			if in.AcceptLower != "" || in.ReadNow {
				return conflictf("%s", changedList)
			}
			if in.Key == "" {
				for k, st := range states {
					if st.Enabled {
						if in.Key != "" {
							return conflictf("Choose the CA key to turn off.")
						}
						in.Key = k
					}
				}
			}
			if !states[in.Key].Enabled {
				return nil
			}
			_, err = tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET enabled=0,ticket=?,problem='',lower_candidate='null',accepted_lower='null',
        read_ms=NULL,published_ms=NULL,expires_ms=NULL,delta_ms=NULL,delta_expires_ms=NULL,failed_ms=NULL
        WHERE ca_profile_id=? AND signer=?`, store.NewID("crl"), id, in.Key)
		} else {
			if err := s.checkRestoreIn(ctx, tx); err != nil {
				return err
			}
			sources, err := windowscrl.Discover(ctx, tx, ca, now)
			if err != nil {
				return err
			}
			var src windowscrl.Source
			for _, candidate := range sources {
				st := states[candidate.Key]
				if candidate.BaseReview == st.BaseReview {
					candidate = candidate.WithDelta(st.Freshest)
				}
				if candidate.Review == in.Review {
					src = candidate
					break
				}
			}
			if in.Review == "" || src.Key == "" || in.Key != "" && src.Key != in.Key {
				return conflictf("%s", changedList)
			}
			in.Key = src.Key
			st := states[src.Key]
			same := st.Enabled && st.BaseReview == src.BaseReview
			switch {
			case in.AcceptLower != "":
				if !same || in.ReadNow || st.LowerReview() != in.AcceptLower || listSource(src, st, now).NeedsReview {
					return conflictf("Review the lower number again before accepting it.")
				}
				event.Action = "ca_profile.revocation_list.accept_lower"
				event.Detail["previous"] = st.Checkpoint
				event.Detail["accepted"] = st.Lower
				_, err = tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET due_ms=?,ticket=?,accepted_lower=lower_candidate,lower_candidate='null'
             WHERE ca_profile_id=? AND signer=?`, store.Ms(now), store.NewID("crl"), id, src.Key)
			case in.ReadNow:
				if !same {
					return conflictf("%s", changedList)
				}
				event.Action = "ca_profile.revocation_list.read_now"
				// Keep the existing ticket. A queued or in-flight read suffices.
				_, err = tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET due_ms=? WHERE ca_profile_id=? AND signer=?`, store.Ms(now), id, src.Key)
			case same && st.Review == src.Review:
				return nil
			default:
				event.Detail["review"] = src.Review
				_, err = tx.ExecContext(ctx, `INSERT INTO adcs_revocation_lists(ca_profile_id,signer,base_review,review,enabled,ticket,due_ms,started_ms)
             VALUES(?,?,?,?,1,?,?,?) ON CONFLICT(ca_profile_id,signer) DO UPDATE SET enabled=1,base_review=excluded.base_review,review=excluded.review,
             ticket=excluded.ticket,due_ms=excluded.due_ms,started_ms=excluded.started_ms,lower_candidate='null',accepted_lower='null',
             freshest=CASE WHEN base_review=excluded.base_review THEN freshest ELSE '[]' END`,
					id, src.Key, src.BaseReview, src.Review, store.NewID("crl"), store.Ms(now), store.Ms(now))
			}
			if err != nil {
				return err
			}
		}
		if err != nil {
			return err
		}
		event.Detail["signer"] = in.Key
		if err = s.syncListWarning(ctx, tx, id); err != nil {
			return err
		}
		if err := s.syncListUse(ctx, tx); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, event)
	})
}

type adcsListReader struct{ s *Service }

func (s *Service) RegisterADCSListReader() {
	s.Engine.RegisterObserver(adcsListKind, adcsListReader{s})
}

// The ticket persists until the result commits. Repeated scheduler passes or
// a crash after a successful read cannot produce another request for it.
func (s *Service) scheduleADCSLists(ctx context.Context) error {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT l.ca_profile_id,l.ticket FROM adcs_revocation_lists l
 JOIN ca_profiles c ON c.id=l.ca_profile_id WHERE l.enabled=1 AND c.retired_ms IS NULL AND l.due_ms<=?`, store.Ms(s.Clock.Now()))
	if err != nil {
		return err
	}
	defer rows.Close()
	var jobs []engine.JobSpec
	for rows.Next() {
		var id, ticket string
		if err := rows.Scan(&id, &ticket); err != nil {
			return err
		}
		jobs = append(jobs, engine.JobSpec{Kind: adcsListKind, SubjectType: "ca_profile", SubjectID: id, LockKey: "adcs-list:" + id,
			IdempotencyKey: "adcs-list:" + ticket, Params: map[string]string{"ticket": ticket}, Actor: "system"})
	}
	if err = rows.Err(); err != nil {
		return err
	}
	var errs []error
	for _, job := range jobs {
		existing, created, err := s.Engine.Submit(ctx, job)
		// An operator cancellation can end a queued job without calling
		// Finished. Consume its ticket so the next observation can run.
		if err == nil && !created && existing.State == engine.JobCancelled {
			err = (adcsListReader{s}).record(ctx, existing, nil, errors.New("The scheduled read was cancelled."))
		}
		errs = append(errs, err)
	}
	return errors.Join(append(errs, s.syncListUse(ctx, s.DB.SQL()))...)
}

func (h adcsListReader) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "read_revocation_list", Do: h.read}}
}

func (h adcsListReader) Gate(ctx context.Context, _ engine.Job, _ string) error {
	return h.s.checkRestore(ctx)
}
func (adcsListReader) Rejected(context.Context, engine.Job, string, *remote.Error) error { return nil }
func (adcsListReader) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error) {
	return nil, nil
}
func (h adcsListReader) Finished(ctx context.Context, j engine.Job, _ string, runErr error) error {
	if runErr == nil {
		return nil
	}
	return h.record(ctx, j, nil, errors.New("Check the server and its access to the list."))
}

func listInput(ctx context.Context, q store.Querier, j engine.Job, now time.Time) (store.CAProfile, windowscrl.Source, windowscrl.Status, error) {
	var src windowscrl.Source
	var state windowscrl.Status
	ca, err := store.GetCAProfile(ctx, q, j.SubjectID)
	if err != nil || !ca.Retired.IsZero() {
		return ca, src, state, err
	}
	states, err := windowscrl.Load(ctx, q, ca.ID)
	if err != nil {
		return ca, src, state, err
	}
	for _, candidate := range states {
		if candidate.Enabled && candidate.Ticket == j.Params["ticket"] {
			state = candidate
			break
		}
	}
	if !state.Enabled {
		return ca, src, state, nil
	}
	sources, err := windowscrl.Discover(ctx, q, ca, now)
	if err != nil {
		return ca, src, state, err
	}
	for _, candidate := range sources {
		if candidate.Key != state.Key || candidate.BaseReview != state.BaseReview {
			continue
		}
		src = candidate
		proposed := candidate.WithDelta(state.Freshest)
		if proposed.Review == state.Review {
			src = proposed
		}
		break
	}
	return ca, src, state, nil
}

func (h adcsListReader) read(ctx context.Context, j engine.Job) error {
	s := h.s
	ca, src, state, err := listInput(ctx, s.DB.SQL(), j, s.Clock.Now())
	if err != nil || !state.Enabled {
		return err
	}
	if src.Base == "" {
		return h.record(ctx, j, nil, errors.New(changedList))
	}
	snap, err := src.Read(ctx, s.Clock, s.Guard, s.Environments.DevicePolicy(ca.Environment, false), state.Checkpoint, state.Accepted)
	return h.record(ctx, j, snap, err)
}

func (h adcsListReader) record(ctx context.Context, j engine.Job, snap *windowscrl.Snapshot, readErr error) error {
	s := h.s
	id := j.SubjectID
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := s.Clock.Now()
		_, src, state, err := listInput(ctx, tx, j, now)
		if err != nil || !state.Enabled {
			return err
		}
		if src.Base == "" {
			snap, readErr = nil, errors.New(changedList)
		}
		if snap != nil {
			if now.Before(snap.BasePublished) || !now.Before(snap.BaseExpires) {
				snap, readErr = nil, errors.New("Check the server clock and publish a current full list.")
			} else if snap.HasDelta && (now.Before(snap.ThisUpdate) || !now.Before(snap.NextUpdate)) {
				snap.HasDelta = false
				snap.Entries = snap.BaseEntries
				snap.Checkpoint.Delta = state.Checkpoint.Delta
				readErr = errors.New("Publish a current delta file alongside the full list.")
			}
		}
		var lower *windowscrl.LowerNumber
		problem := ""
		if readErr != nil {
			errors.As(readErr, &lower)
			problem = readErr.Error()
			if !strings.HasSuffix(problem, ".") {
				problem = strings.ToUpper(problem[:1]) + problem[1:] + "."
				if lower != nil {
					problem += " Confirm the restored list number with the CA administrator."
				} else if !strings.Contains(readErr.Error(), ". ") && !strings.HasPrefix(problem, "Check ") && !strings.HasPrefix(problem, "Review ") {
					problem += " Verify the file on the CA and copy it to the address shown here."
				}
			}
			if state.Failed.IsZero() {
				state.Failed = now
			}
		} else {
			state.Failed = time.Time{}
		}
		if snap != nil {
			// A temporary delta outage must not undo an unexpired release
			// or lose a hold already seen on this very same base.
			keepDelta := !snap.HasDelta && state.Checkpoint.Base == snap.Checkpoint.Base && now.Before(state.DeltaExpires)
			if err := windowscrl.SaveEvidence(ctx, tx, id, src, snap, keepDelta); err != nil {
				return err
			}
			state.Read, state.Published, state.Expires = now, snap.BasePublished, snap.BaseExpires
			state.Checkpoint, state.Freshest = snap.Checkpoint, snap.Freshest
			if snap.HasDelta {
				state.Delta, state.DeltaExpires = snap.ThisUpdate, snap.NextUpdate
			} else if !keepDelta {
				state.Delta, state.DeltaExpires = time.Time{}, time.Time{}
			}
		}
		expiry := state.Expires
		if !state.DeltaExpires.IsZero() && now.Before(state.DeltaExpires) {
			expiry = state.DeltaExpires
		}
		wait := min(time.Hour, max(time.Minute, expiry.Sub(now)/2))
		if problem != "" {
			wait = spaced(10*time.Minute, j.ID, 0)
		}
		due := now.Add(wait)
		if expiry.After(now) && expiry.Before(due) {
			due = expiry
		}
		_, err = tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET problem=?,failed_ms=?,due_ms=?,ticket=?,read_ms=?,published_ms=?,expires_ms=?,
     delta_ms=?,delta_expires_ms=?,checkpoint=?,freshest=?,lower_candidate=?,accepted_lower='null' WHERE ticket=?`,
			problem, store.NullMs(state.Failed), store.Ms(due), store.NewID("crl"), store.NullMs(state.Read), store.NullMs(state.Published), store.NullMs(state.Expires),
			store.NullMs(state.Delta), store.NullMs(state.DeltaExpires), store.JSONString(state.Checkpoint), store.JSONString(state.Freshest), store.JSONString(lower), state.Ticket)
		if err != nil {
			return err
		}
		if err := s.syncListWarning(ctx, tx, id); err != nil {
			return err
		}
		return s.syncListUse(ctx, tx)
	})
}

// A recovery on one key must not clear a warning for another.
func (s *Service) syncListWarning(ctx context.Context, tx *sql.Tx, id string) error {
	var failed bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM adcs_revocation_lists WHERE ca_profile_id=? AND enabled=1 AND problem<>'')`, id).Scan(&failed)
	if err != nil {
		return err
	}
	if !failed {
		return s.Audit.CloseAlert(ctx, tx, "ca_profile", id, listUnknown)
	}
	open, err := store.OpenObjectAlerts(ctx, tx, "ca_profile", id)
	if err != nil || slices.Contains(open, listUnknown) {
		return err
	}
	return s.Audit.RaiseAlertEpisode(ctx, tx, "ca_profile", id, listUnknown, "A Windows CA list could not be read. Open Revocation list to check the address and the last signed results.", nil)
}

func (s *Service) syncListUse(ctx context.Context, q store.Querier) error {
	ids, err := store.ADCSListsInUse(ctx, q, s.Clock.Now())
	if err != nil {
		return err
	}
	rows, err := q.QueryContext(ctx, `SELECT object_id FROM alerts WHERE object_type='ca_profile' AND condition=? AND state='open'`, cause.ADCSListInUse)
	if err != nil {
		return err
	}
	defer rows.Close()
	open := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		open[id] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if open[id] {
			delete(open, id)
			continue
		}
		if err := s.Audit.RaiseAlertEpisode(ctx, q, "ca_profile", id, cause.ADCSListInUse, "A certificate still in use appears on this Windows CA’s revocation list. Check the affected versions and replace them.", nil); err != nil {
			return err
		}
	}
	for id := range open {
		if err := s.Audit.CloseAlert(ctx, q, "ca_profile", id, cause.ADCSListInUse); err != nil {
			return err
		}
	}
	return nil
}
