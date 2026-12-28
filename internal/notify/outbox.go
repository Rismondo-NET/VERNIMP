package notify

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	unknownAttemptLimit   = 5
	transientAttemptLimit = 12
	deliveryBatch         = 4
)

type OutboxEntry struct {
	ID          string     `json:"id"`
	ChannelID   string     `json:"channel_id"`
	ChannelName string     `json:"channel_name"`
	Event       string     `json:"event"`
	EventID     string     `json:"event_id"`
	State       string     `json:"state"`
	Attempts    int        `json:"attempts"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	NextAt      *time.Time `json:"next_at,omitempty"`
	Result      *Result    `json:"result,omitempty"`
}

type finishedAttempt struct {
	a attempt
	r Result
}

type attempt struct {
	id             string
	actor          string
	unknownRepeats int
	tries          int
	channel        string
	m              Message
}

func (s *Service) Outbox(ctx context.Context, limit int) ([]OutboxEntry, error) {
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > 500 {
		return nil, invalid("limit", "must be between 1 and 500")
	}
	return s.outbox(ctx, `ORDER BY created_ms DESC,rowid DESC LIMIT ?`, limit)
}

// ChannelActivity returns the latest result and current queue activity for
// each channel, including a retry even when a later message has finished.
// A cancellation is neither an attempt nor work still in the queue.
func (s *Service) ChannelActivity(ctx context.Context) ([]OutboxEntry, error) {
	return s.outbox(ctx, `WHERE rowid IN (
		SELECT id FROM (
			SELECT rowid AS id, row_number() OVER (
				PARTITION BY channel_id,state IN ('pending','sending')
				ORDER BY updated_ms DESC,rowid DESC) AS position
			FROM notification_outbox WHERE state<>'cancelled' AND (state<>'pending' OR next_ms IS NOT NULL)
		) WHERE position=1
		UNION
		SELECT id FROM (
			SELECT rowid AS id, row_number() OVER (PARTITION BY channel_id ORDER BY next_ms,rowid) AS position
			FROM notification_outbox WHERE state IN ('retrying','unknown') AND next_ms IS NOT NULL
		) WHERE position=1
	) ORDER BY updated_ms DESC,rowid DESC`)
}

// outbox reads the entries a clause written in the source selects.
func (s *Service) outbox(ctx context.Context, clause string, args ...any) ([]OutboxEntry, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `SELECT notification_outbox.id,channel_id,channel_name,event,event_id,state,attempts,created_ms,updated_ms,next_ms,result
 FROM notification_outbox `+clause, args...)
	if err != nil {
		return nil, err
	}
	return listRows(rows, func(r rowScanner) (OutboxEntry, error) {
		var o OutboxEntry
		var created, updated int64
		var next sql.NullInt64
		var raw string
		if err := r.Scan(&o.ID, &o.ChannelID, &o.ChannelName, &o.Event, &o.EventID, &o.State, &o.Attempts, &created, &updated, &next, &raw); err != nil {
			return o, err
		}
		o.CreatedAt, o.UpdatedAt = store.T(created), store.T(updated)
		if next.Valid {
			t := store.T(next.Int64)
			o.NextAt = &t
		}
		if raw != "{}" {
			var result Result
			if err := json.Unmarshal([]byte(raw), &result); err != nil {
				return o, err
			}
			o.Result = &result
		}
		return o, nil
	})
}

func (s *Service) queue(ctx context.Context, tx *sql.Tx, channel, actor string, m Message) (string, error) {
	m.ID = store.NewID("nmsg")
	payload, err := jsonText(m)
	if err != nil {
		return "", err
	}
	now := store.Ms(s.clk.Now())
	var next any = now
	if m.Event == Test {
		next = nil
	} // a test initiated by a person is never run by the scheduler
	_, err = tx.ExecContext(ctx, `INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,next_ms,updated_ms)
 SELECT ?,id,name,?,?,?,?,'pending',?,?,? FROM notification_channels WHERE id=? AND deleted=0 ON CONFLICT(channel_id,event_id) DO NOTHING`, m.ID, m.Event, m.EventID, payload, actor, now, next, now, channel)
	return m.ID, err
}

func attemptRow(row rowScanner) (attempt, error) {
	var a attempt
	var body string
	if err := row.Scan(&a.id, &a.channel, &a.actor, &a.tries, &a.unknownRepeats, &body); err != nil {
		return a, notFound(err)
	}
	err := json.Unmarshal([]byte(body), &a.m)
	return a, err
}

const attemptCols = `id,channel_id,actor,attempts,unknown_repeats,payload`

// claim starts an attempt. A group that was just formed has been checked.
func (s *Service) claim(ctx context.Context, tx *sql.Tx, id string, checked bool) (attempt, profile, error) {
	if !checked {
		if _, ok, err := s.eligible(ctx, tx, id, false); err != nil {
			return attempt{}, profile{}, err
		} else if !ok {
			return attempt{}, profile{}, s.withdraw(ctx, tx, id)
		}
	}
	a, err := attemptRow(tx.QueryRowContext(ctx, `UPDATE notification_outbox
 SET state='sending', attempts=attempts+1,unknown_repeats=unknown_repeats+(state='unknown'),next_ms=NULL,updated_ms=?
 WHERE id=? AND state IN ('pending','retrying','unknown') RETURNING `+attemptCols, store.Ms(s.clk.Now()), id))
	if err != nil {
		return a, profile{}, err
	}
	if err := s.sendAudit(ctx, tx, a, "intended", Result{}); err != nil {
		return a, profile{}, err
	}
	p, err := s.loadProfile(ctx, tx, a.channel, nil)
	if err != nil {
		// The failure is local and no network I/O took place. Record only the
		// classification; a vault error or corrupt settings may contain private data.
		r := Result{}.failed(Parked, "configuration", "notification_configuration_failed", "The channel settings or secrets could not be opened.")
		_, err = s.finishTx(ctx, tx, a, r)
		return attempt{}, profile{}, err
	}
	return a, p, nil
}

// withdraw ends a message that no longer qualifies.
func (s *Service) withdraw(ctx context.Context, tx *sql.Tx, id string) error {
	err := stopWaiting(ctx, tx, s.clk.Now(), "notification_route_changed", "The alert or routing scope changed before delivery.", `id=?`, id)
	if err != nil {
		return err
	}
	return s.releaseGroup(ctx, tx, id)
}

func (s *Service) sendAudit(ctx context.Context, tx *sql.Tx, a attempt, state string, r Result) error {
	outcome := audit.OutcomeFailed
	if state == Sent || state == "intended" {
		outcome = audit.OutcomeOK
	}
	if state == Unknown {
		outcome = Unknown
	}
	detail := map[string]any{"event": a.m.Event, "event_id": a.m.EventID, "message_id": a.id, "attempt": a.tries, "state": state}
	if a.m.Report != nil {
		detail["customer_report"], detail["period"] = a.m.Report.ID, a.m.Report.Period
	}
	if a.unknownRepeats > 0 {
		detail["possible_duplicate"] = true
	}
	if r.Cause != nil {
		detail["cause_code"] = r.Cause.Code
	}
	action := "notification.send.outcome"
	if state == "intended" {
		action = "notification.send.intended"
	}
	return s.aud.AppendTx(ctx, tx, audit.Event{Actor: a.actor, Action: action, ObjectType: "notification_channel", ObjectID: a.channel, Outcome: outcome, Detail: detail})
}

func retryWait(id string, tries int) time.Duration {
	i := min(max(tries-1, 0), 6)
	base := 30 * time.Second << i
	hash := sha256.Sum256([]byte(id + ":" + strconv.Itoa(tries)))
	return base + time.Duration(float64(base)/4*float64(binary.BigEndian.Uint32(hash[:4]))/float64(uint64(1)<<32))
}

func (s *Service) finishTx(ctx context.Context, tx *sql.Tx, a attempt, r Result) (Result, error) {
	now := s.clk.Now()
	auditState := r.State
	var deleted bool
	var kind string
	if err := tx.QueryRowContext(ctx, `SELECT deleted,kind FROM notification_channels WHERE id=?`, a.channel).Scan(&deleted, &kind); err != nil {
		return r, err
	}
	var next any
	retries := !deleted && a.m.Event != Test
	switch r.State {
	case Unknown:
		// Preserve the legacy SMTP/webhook contract of one replay with the
		// original ID. Channels without that contract park ambiguous sends.
		// A customer must not get a report twice: an operator decides on it.
		_, replay := s.kind(kind).(interface{ replaysUnknown() })
		if retries && replay && a.m.Event != CustomerReport && a.unknownRepeats == 0 && a.tries < unknownAttemptLimit {
			next = store.Ms(now.Add(retryWait(a.id, a.tries)))
		}
	case Retrying:
		if retries && a.unknownRepeats == 0 && a.tries < transientAttemptLimit {
			wait := now.Add(retryWait(a.id, a.tries))
			if r.retryAt.After(wait) {
				wait = r.retryAt
			}
			next = store.Ms(wait)
		} else {
			r.State = Parked
			auditState = Parked
		}
	}
	raw, err := jsonText(r)
	if err != nil {
		return r, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET state=?,next_ms=?,updated_ms=?,result=? WHERE id=? AND state='sending'`, r.State, next, store.Ms(now), raw, a.id)
	if err != nil {
		return r, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return r, err
	}
	if err := s.sendAudit(ctx, tx, a, auditState, r); err != nil {
		return r, err
	}
	if !deleted && (r.State == Sent || r.State == Unknown) && a.m.Cause != nil && a.m.Cause.Code == conditionSilent {
		if err := recordSilence(ctx, tx, a, now); err != nil {
			return r, err
		}
	}
	if r.State == Sent && a.m.Event == Failure {
		if err := scheduleReminders(ctx, tx, now, "?", a.id); err != nil {
			return r, err
		}
	}
	if a.m.Report != nil {
		if err := s.settleReport(ctx, tx, a, r); err != nil {
			return r, err
		}
	}
	if a.m.Group != nil {
		if err := s.settleGroups(ctx, tx); err != nil {
			return r, err
		}
	}
	if r.State == Sent && a.m.Event == Summary {
		if err := recordSummaryAccepted(ctx, tx, a); err != nil {
			return r, err
		}
	}
	if deleted || (a.m.Object != nil && a.m.Object.Type == "notification_channel" && a.m.Event != Test) {
		return r, nil
	}
	if r.State == Sent {
		return r, s.aud.CloseAlert(ctx, tx, "notification_channel", a.channel, ConditionFailed)
	}
	if a.m.Report != nil {
		return r, nil // The report has its own alert.
	}
	if next == nil && r.Cause != nil && a.m.Event != Test {
		return r, s.aud.RaiseAlertEpisode(ctx, tx, "notification_channel", a.channel, ConditionFailed, r.Cause.Summary, map[string]any{"delivery_cause": r.Cause.Code})
	}
	return r, nil
}

func (s *Service) deliver(ctx context.Context, a attempt, p profile) (Result, error) {
	limit := sendTimeout
	if a.m.Report != nil {
		limit = reportTimeout
	}
	ctx, stop := clock.WithTimeout(ctx, limit)
	r := s.attempt(ctx, &p, &a.m)
	stop()
	for field, secret := range p.secrets {
		secret.Zero()
		delete(p.secrets, field)
	}
	return s.recordOutcome(ctx, finishedAttempt{a, r})
}

func (s *Service) attempt(ctx context.Context, p *profile, m *Message) (r Result) {
	var failed error
	defer func() {
		if failed != nil {
			r = Result{}.failed(Unknown, "accepted", "notification_outcome_unknown", "Sending ended with an internal error before it was recorded whether the channel accepted this message.")
		}
	}()
	defer processwork.Contain(ctx, &failed)
	if m.Report != nil {
		if r, ready := s.addReport(ctx, p, m); !ready {
			return r // The document could not be written. Nothing was sent.
		}
	}
	m.server = s.installation
	if m.Overview != nil {
		if err := s.addOverview(p, m); err != nil {
			return Result{}.failed(Parked, "message", "notification_message_invalid", "The summary could not be written and was not sent.")
		}
	}
	k := s.kind(p.Kind)
	if k == nil || validateProfile(*p, k) != nil {
		return Result{}.failed(Parked, "configuration", "notification_configuration_failed", "The channel settings or secrets are invalid.")
	}
	return k.send(ctx, s.wire, *p, *m)
}

func (s *Service) recordOutcome(ctx context.Context, f finishedAttempt) (Result, error) {
	save, cancel := clock.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	r := f.r
	err := s.db.Tx(save, func(tx *sql.Tx) error {
		var err error
		r, err = s.finishTx(save, tx, f.a, f.r)
		return err
	})
	s.finishedMu.Lock()
	defer s.finishedMu.Unlock()
	if err != nil {
		// Keep a known outcome in memory while the database is unavailable.
		// A later tick retries the write, never the already accepted send.
		if s.finished == nil {
			s.finished = make(map[string]finishedAttempt)
		}
		s.finished[f.a.id] = f
	} else {
		delete(s.finished, f.a.id)
	}
	return r, err
}

func (s *Service) flushOutcomes(ctx context.Context) error {
	s.finishedMu.Lock()
	pending := make([]finishedAttempt, 0, len(s.finished))
	for _, f := range s.finished {
		pending = append(pending, f)
	}
	s.finishedMu.Unlock()
	for _, f := range pending {
		if _, err := s.recordOutcome(ctx, f); err != nil {
			return err
		}
	}
	return nil
}

// TestChannel creates an intent and sends a single marked message, returning the
// exact transport facts. Incomplete tests are not unexpectedly sent on restart.
func (s *Service) TestChannel(ctx context.Context, actor, id string) (Result, error) {
	return s.test(ctx, actor, id, func(_ context.Context, _ *sql.Tx, c Channel) (Message, error) {
		o := Object{Type: "notification_channel", ID: c.ID, Name: c.Name}
		return Message{Version: 1, Event: Test, EventID: store.NewID("ntest"), OccurredAt: s.clk.Now().UTC(), Object: &o,
			Subject: "VERNIMP TEST: " + o.Name, NextAction: "This is a test notification. No action is required.", URL: s.link(o)}, nil
	})
}

func (s *Service) test(ctx context.Context, actor, id string, message func(context.Context, *sql.Tx, Channel) (Message, error)) (Result, error) {
	if err := s.ensureRecovered(ctx); err != nil {
		return Result{}, err
	}
	var a attempt
	var p profile
	var local Result
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		if paused, err := backup.Quarantined(ctx, tx); err != nil {
			return err
		} else if paused {
			return backup.QuarantineError()
		}
		c, err := s.channel(ctx, tx, id)
		if err != nil {
			return err
		}
		m, err := message(ctx, tx, c)
		if err != nil {
			return err
		}
		msg, err := s.queue(ctx, tx, id, actor, m)
		if err != nil {
			return err
		}
		a, p, err = s.claim(ctx, tx, msg, false)
		if err == nil && a.id == "" {
			var raw string
			err = tx.QueryRowContext(ctx, `SELECT result FROM notification_outbox WHERE id=?`, msg).Scan(&raw)
			if err == nil {
				err = json.Unmarshal([]byte(raw), &local)
			}
		}
		return err
	})
	if err != nil || a.id == "" {
		return local, err
	}
	return s.deliver(ctx, a, p)
}

func (s *Service) recover(ctx context.Context) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		return s.recoverSending(ctx, tx, `WHERE state='sending'`)
	})
}

func (s *Service) recoverSending(ctx context.Context, tx *sql.Tx, where string, args ...any) error {
	rows, err := tx.QueryContext(ctx, `SELECT `+attemptCols+` FROM notification_outbox `+where, args...)
	if err != nil {
		return err
	}
	items, err := listRows(rows, attemptRow)
	if err != nil {
		return err
	}
	for _, a := range items {
		r := Result{}.failed(Unknown, "accepted", "notification_outcome_unknown", "The server restarted before it recorded whether the channel accepted this message.")
		if _, err := s.finishTx(ctx, tx, a, r); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ensureRecovered(ctx context.Context) error {
	s.recoveryMu.Lock()
	defer s.recoveryMu.Unlock()
	if s.recovered {
		return nil
	}
	if err := s.recover(ctx); err != nil {
		return err
	}
	s.recovered = true
	return nil
}

// Tick evaluates due summaries and performs one bounded batch of due sends.
func (s *Service) Tick(ctx context.Context) error {
	if s.UpdateWork != nil {
		release, allowed := s.UpdateWork()
		if !allowed {
			return nil
		}
		defer release()
	}
	select {
	case s.tickToken <- struct{}{}:
		defer func() { <-s.tickToken }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if paused, err := backup.Quarantined(ctx, s.db.SQL()); paused || err != nil {
		return err
	}
	if err := s.ensureRecovered(ctx); err != nil {
		return err
	}
	if err := s.flushOutcomes(ctx); err != nil {
		return err
	}
	if err := s.schedule(ctx); err != nil {
		return err
	}
	if err := s.runReports(ctx); err != nil {
		return err
	}
	type work struct {
		a attempt
		p profile
	}
	var batch []work
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		now := s.clk.Now()
		// A future retry is normal. A future result proves that the clock
		// moved back. Preserve the wait and its attempt count exactly once.
		if _, err := tx.ExecContext(ctx, `UPDATE notification_outbox
			SET next_ms=?+max(0,next_ms-updated_ms),updated_ms=?
			WHERE next_ms IS NOT NULL AND updated_ms>? AND
				(state IN ('retrying','unknown') OR (state='pending' AND next_ms=updated_ms))`,
			store.Ms(now), store.Ms(now), store.Ms(now.Add(clock.StepTolerance))); err != nil {
			return err
		}
		// A channel change can end a group between ticks.
		if err := s.settleGroups(ctx, tx); err != nil {
			return err
		}
		if err := s.releaseDeferred(ctx, tx, now); err != nil {
			return err
		}
		if err := s.releaseReminders(ctx, tx, now); err != nil {
			return err
		}
		if err := pruneHistory(ctx, tx, now); err != nil {
			return err
		}
		// Each channel is checked once, however many messages wait there.
		rows, err := tx.QueryContext(ctx, `WITH due AS MATERIALIZED (SELECT channel_id,min(rowid) AS oldest FROM notification_outbox WHERE next_ms<=? GROUP BY channel_id)
 SELECT oldest FROM due d WHERE EXISTS(SELECT 1 FROM notification_channels c WHERE c.id=d.channel_id AND c.deleted=0)
   AND NOT EXISTS(SELECT 1 FROM notification_outbox a WHERE a.channel_id=d.channel_id AND a.state='sending')
 ORDER BY oldest LIMIT ?`, store.Ms(s.clk.Now()), deliveryBatch)
		if err != nil {
			return err
		}
		rowIDs, err := listRows(rows, func(r rowScanner) (v int64, e error) { e = r.Scan(&v); return })
		if err != nil {
			return err
		}
		for _, rowID := range rowIDs {
			var id string
			if err := tx.QueryRowContext(ctx, `SELECT id FROM notification_outbox WHERE rowid=?`, rowID).Scan(&id); err != nil {
				return err
			}
			send, err := s.group(ctx, tx, id)
			if err != nil {
				return err
			}
			a, p, err := s.claim(ctx, tx, send, send != id)
			if err != nil {
				return err
			}
			if a.id != "" {
				batch = append(batch, work{a, p})
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	errs := make([]error, len(batch))
	var wg sync.WaitGroup
	for i, w := range batch {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer processwork.Contain(ctx, &errs[i])
			_, errs[i] = s.deliver(ctx, w.a, w.p)
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}
