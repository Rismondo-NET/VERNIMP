// Package engine runs durable jobs made of steps. Before a side effect a step
// records its intent; afterwards its outcome. A step whose outcome is unknown
// (including a process that died in between) is reconciled by reading back
// before anything is repeated.
//
// The engine knows nothing about what a step does: no certificate authority, no
// DNS provider, no target type. Handlers supply that.
package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Job states.
const (
	JobQueued         = "queued"
	JobRunning        = "running"
	JobSucceeded      = "succeeded"
	JobFailed         = "failed"
	JobNeedsAttention = "needs_attention"
	JobCancelled      = "cancelled"
)

// Step states.
const (
	StepPending  = "pending"
	StepIntended = "intended"
	StepUnknown  = "unknown"
	StepRetry    = "retry"
	StepWaiting  = "waiting"
	StepDone     = "succeeded"
	StepFailed   = "failed_terminal"
)

// Outcomes written to the journal.
const (
	OutcomeSucceeded = "succeeded"
	OutcomeRetryable = "failed_retryable"
	OutcomeTerminal  = "failed_terminal"
	OutcomeUnknown   = "unknown"
	OutcomeObserved  = "observed"
	OutcomeWaiting   = "waiting"
)

// ErrCrashed is returned by Tick when the crash hook stopped execution. Nothing
// further is written, as if the process had died at that point.
var ErrCrashed = errors.New("engine: simulated crash")

// ErrReconciledIncomplete says read-back established the selection at every
// affected place, but the step's intended change is incomplete.
var ErrReconciledIncomplete = errors.New("engine: read-back observed an incomplete change")

// ErrPreviousSelection records the incomplete case where no place changed.
var ErrPreviousSelection = fmt.Errorf("%w: previous selection remained", ErrReconciledIncomplete)

// ErrNotRetryable is returned when a job is not in a state to be retried.
var ErrNotRetryable = errors.New("engine: only failed or parked jobs can be retried")

// Job is a persisted unit of work.
type Job struct {
	ID, Kind, IdempotencyKey        string
	SubjectType, SubjectID, LockKey string
	State                           string
	Params                          map[string]string
	Attempt                         int
	NextRun                         time.Time
	LastError                       string
	Created, Updated                time.Time
	Priority                        int
	// ApprovalID is the approval under which the job acts on production
	// objects; empty when none was needed.
	ApprovalID string
	// CauseCode and CauseEvidence say why the job failed, was parked, or is
	// queued on an explicitly coded wait (see internal/cause).
	CauseCode     string
	CauseEvidence map[string]any
	// Yielded is set while the job waits and other jobs with its lock key may run
	// before it, see Yielding.
	Yielded bool
}

// JobSpec describes a job to submit. Jobs with the same LockKey never run
// together; they run in submission order, a higher Priority first.
type JobSpec struct {
	Kind, IdempotencyKey            string
	SubjectType, SubjectID, LockKey string
	Params                          map[string]string
	Actor                           string
	Priority                        int
	// Admit, when set, runs in the transaction that creates the job, and only
	// when the job is new. It returns the approval the job runs under, and an
	// error to refuse: nothing is stored then. This is where an approval is spent
	// together with the intent that uses it.
	Admit func(ctx context.Context, tx *sql.Tx, jobID string) (approvalID string, err error)
	// ParkOnRefusal stores a non-runnable job when admission returns *Parked.
	// An admission callback returning *Parked must not have made any change.
	ParkOnRefusal bool
}

// Parked is returned by a handler's Gate to stop a job without failing it: the
// job waits as needs_attention until a person retries it, and its steps are left
// as they were, so nothing is repeated or lost.
type Parked struct {
	Reason string
	// Code and Evidence say why in the terms of internal/cause; without a code the
	// job is parked for "the work stopped".
	Code     string
	Evidence map[string]any
}

func (p *Parked) Error() string { return p.Reason }

// Cause implements cause.Causer.
func (p *Parked) Cause() causes.Cause {
	if p.Code == "" {
		return causes.Cause{Code: causes.Parked}
	}
	return causes.Cause{Code: p.Code, Evidence: p.Evidence}
}

// Step is one stage of a job. Do must be safe to call again after Reconcile
// returned false.
type Step struct {
	Name string
	Do   func(ctx context.Context, job Job) error
	// Reconcile reads back after an unknown outcome without changing the
	// external system. It must honor the connection policy even when Gate
	// refused a write. true: the effect is complete. false: Do may run once
	// permitted. ErrReconciledIncomplete also confirms the observed state.
	// A nil callback means Do is safe to repeat.
	Reconcile func(ctx context.Context, job Job) (bool, error)
	// ReadBackAllowed governs an optional read after the last attempt, or
	// whether a terminal refusal still permits read-back. Nil permits only
	// ordinary recovery, including recovery under a refusal.
	ReadBackAllowed func(ctx context.Context, job Job, exhausted bool) (bool, error)
	// Hosts names the host:port pairs the step calls, so that a rate-limit
	// pause for one host holds back only steps that use it.
	Hosts func(ctx context.Context, job Job) ([]string, error)
}

// Handler implements one job kind.
type Handler interface {
	Steps(job Job) []Step
	// Gate decides whether a new attempt can run. A terminal refusal can
	// still permit a read-back of an earlier attempt.
	Gate(ctx context.Context, job Job, step string) error
	// Rejected is told that a step's credential was refused.
	Rejected(ctx context.Context, job Job, step string, cause *remote.Error) error
	// Finished is told that the job reached succeeded, failed or needs_attention.
	Finished(ctx context.Context, job Job, step string, cause error) error
	// Retrying prepares an operator retry and returns steps to start afresh.
	// Other unfinished steps are reconciled before they act again.
	Retrying(ctx context.Context, tx *sql.Tx, job Job) ([]string, error)
}

// Wait is returned by a step that has nothing to do yet. It is not a failure.
type Wait struct {
	After  time.Duration
	Reason string
	// Free waits are not counted against the poll limit, because the job cannot
	// end them itself: an operator's pause, or a name that another order holds.
	Free bool
	// Fresh waits end with new questions: the next pass asks the target again and
	// uses no answer from before the wait.
	Fresh bool
}

func (w *Wait) Error() string { return "waiting: " + w.Reason }

// Policy bounds retries.
type Policy struct {
	MaxAttempts  int
	BaseDelay    time.Duration
	MaxDelay     time.Duration
	Jitter       float64 // fraction of the delay, 0..1
	PollInterval time.Duration
	MaxPolls     int
}

// DefaultPolicy is used when a field is zero.
var DefaultPolicy = Policy{MaxAttempts: 8, BaseDelay: 5 * time.Second, MaxDelay: 15 * time.Minute, Jitter: 0.2, PollInterval: 2 * time.Second, MaxPolls: 300}

// Backoff is the delay after the given number of failures.
func (p Policy) Backoff(failures int, random float64) time.Duration {
	d := p.BaseDelay
	for i := 1; i < failures && d < p.MaxDelay; i++ {
		d *= 2
	}
	d = min(d, p.MaxDelay)
	return d + time.Duration((random*2-1)*p.Jitter*float64(d))
}

// CrashPoint is where the crash hook may stop execution.
type CrashPoint string

// Crash points around a side effect.
const (
	AfterIntent   CrashPoint = "after-intent"
	BeforeOutcome CrashPoint = "before-outcome"
)

// Engine runs jobs.
type Engine struct {
	DB          *store.DB
	Clock       clock.Clock
	Audit       *audit.Writer
	Log         *slog.Logger
	Policy      Policy
	Concurrency int // jobs with different lock keys run at once, default 4
	// CanRun is an optional system-wide dispatch gate set before use. An error
	// or a false result stops dispatch, including recovery of running jobs.
	CanRun func(context.Context) (bool, error)
	// Permit is asked with the objects a job names before the job is stored,
	// retried or cancelled, for the one who does it, and before each of its
	// steps for the one who last asked for it. Nil allows everything.
	Permit func(ctx context.Context, q store.Querier, actor string, named ...string) error
	// Crash is a test hook: returning true abandons execution at that point.
	Crash func(kind, step string, at CrashPoint) bool
	// Random returns [0,1) for jitter.
	Random func() float64

	share      *processwork.Share
	passLimit  time.Duration // processwork.PassLimit, except in tests
	handlers   map[string]Handler
	mu         sync.Mutex
	observes   map[string]bool       // kinds that only look, see RegisterObserver
	inflight   map[string]runningJob // by job ID, the jobs running in this process
	readLocks  map[string]bool       // synchronous reads that hold a job lock key
	running    sync.WaitGroup
	retryClock retryClock
}

// New builds an engine.
func New(db *store.DB, clk clock.Clock, aud *audit.Writer, log *slog.Logger) *Engine {
	return NewWithBudget(db, clk, aud, log, new(processwork.Budget))
}

// NewWithBudget registers one cell with the daemon's job and device limits.
func NewWithBudget(db *store.DB, clk clock.Clock, aud *audit.Writer, log *slog.Logger, budget *processwork.Budget) *Engine {
	return &Engine{DB: db, Clock: clk, Audit: aud, Log: log, Policy: DefaultPolicy, Concurrency: processwork.Capacity, share: budget.Register(), passLimit: processwork.PassLimit,
		Random: rand.Float64, handlers: map[string]Handler{}, observes: map[string]bool{}, inflight: map[string]runningJob{}}
}

// Register adds the handler of a job kind.
func (e *Engine) Register(kind string, h Handler) { e.handlers[kind] = h }

// RegisterObserver adds the handler of a job kind that only looks at something
// and changes nothing outside. Such jobs have their own places and never take
// one from a renewal, a delivery or any other work.
func (e *Engine) RegisterObserver(kind string, h Handler) {
	e.Register(kind, h)
	e.observes[kind] = true
}

type runningJob struct {
	lock string
	lane processwork.Lane
}

func (e *Engine) lane(kind string) processwork.Lane {
	if e.observes[kind] {
		return processwork.Observe
	}
	return processwork.Work
}

const jobCols = `id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,attempt,next_run_ms,last_error,created_ms,updated_ms,priority,approval_id,cause_code,cause_evidence,yielded`

func scanJob(r interface{ Scan(...any) error }) (Job, error) {
	var j Job
	var params, evidence string
	var next, created, updated int64
	if err := r.Scan(&j.ID, &j.Kind, &j.IdempotencyKey, &j.SubjectType, &j.SubjectID, &j.LockKey, &j.State, &params, &j.Attempt, &next, &j.LastError, &created, &updated, &j.Priority, &j.ApprovalID, &j.CauseCode, &evidence, &j.Yielded); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return j, store.ErrNotFound
		}
		return j, err
	}
	if err := json.Unmarshal([]byte(params), &j.Params); err != nil {
		return j, fmt.Errorf("engine: job %s params: %w", j.ID, err)
	}
	_ = json.Unmarshal([]byte(evidence), &j.CauseEvidence)
	j.NextRun, j.Created, j.Updated = store.T(next), store.T(created), store.T(updated)
	return j, nil
}

// JobIn loads one job through q, for a decision made inside a transaction or by
// a handler that holds no Engine.
func JobIn(ctx context.Context, q store.Querier, id string) (Job, error) {
	return scanJob(q.QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE id=?`, id))
}

// JobsIn is JobIn for several jobs. One that is gone is missing.
func JobsIn(ctx context.Context, q store.Querier, ids []string) (map[string]Job, error) {
	jobs, err := queryJobs(ctx, q, `WHERE id IN (SELECT value FROM json_each(?))`, store.JSONString(ids))
	out := make(map[string]Job, len(jobs))
	for _, j := range jobs {
		out[j.ID] = j
	}
	return out, err
}

// Job loads one job.
func (e *Engine) Job(ctx context.Context, id string) (Job, error) {
	return scanJob(e.DB.SQL().QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE id=?`, id))
}

// JobByKey loads the job with an idempotency key.
func (e *Engine) JobByKey(ctx context.Context, key string) (Job, error) {
	return scanJob(e.DB.SQL().QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE idempotency_key=?`, key))
}

func (e *Engine) query(ctx context.Context, where string, args ...any) ([]Job, error) {
	return queryJobs(ctx, e.DB.SQL(), where, args...)
}

func queryJobs(ctx context.Context, q store.Querier, where string, args ...any) ([]Job, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+jobCols+` FROM jobs `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// Jobs lists jobs, newest first.
func (e *Engine) Jobs(ctx context.Context) ([]Job, error) {
	return e.query(ctx, `ORDER BY rowid DESC LIMIT 500`)
}

// JobsAt loads the jobs with these row numbers, in the order given.
func (e *Engine) JobsAt(ctx context.Context, rows []int64) ([]Job, error) {
	return e.query(ctx, `JOIN (SELECT key AS place,value AS number FROM json_each(?)) wanted ON wanted.number=jobs.rowid ORDER BY wanted.place`, store.JSONString(rows))
}

// JobsOf lists every job of one kind about one subject, newest first. It has no
// row cap: decisions about a subject must see all of its jobs.
func (e *Engine) JobsOf(ctx context.Context, kind, subjectID string) ([]Job, error) {
	return e.JobsOfIn(ctx, e.DB.SQL(), kind, subjectID)
}

// JobsOfIn reads the jobs of a subject within the caller's transaction.
func (e *Engine) JobsOfIn(ctx context.Context, q store.Querier, kind, subjectID string) ([]Job, error) {
	return queryJobs(ctx, q, `WHERE kind=? AND subject_id=? ORDER BY rowid DESC`, kind, subjectID)
}

// LatestJobOf loads the most recent job of one kind about a subject.
func (e *Engine) LatestJobOf(ctx context.Context, kind, subjectID string) (Job, error) {
	return scanJob(e.DB.SQL().QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE kind=? AND subject_id=? ORDER BY rowid DESC LIMIT 1`, kind, subjectID))
}

// CurrentJobOfIn prefers work in progress, including retries of older jobs.
// Otherwise it returns the preferred job if present, or the last submission.
func CurrentJobOfIn(ctx context.Context, q store.Querier, kind, subjectID, preferredID string) (Job, error) {
	return scanJob(q.QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE kind=? AND subject_id=?
		ORDER BY state IN ('queued','running') DESC,id=? DESC,rowid DESC LIMIT 1`, kind, subjectID, preferredID))
}

// Park moves a job that failed for good to needs_attention, where it waits for a
// person and can be retried.
func (e *Engine) Park(ctx context.Context, jobID, actor, reason string) error {
	return e.DB.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE jobs SET state='needs_attention',last_error=?,updated_ms=? WHERE id=? AND state='failed'`,
			reason, store.Ms(e.Clock.Now()), jobID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		return e.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "job.parked", ObjectType: "job", ObjectID: jobID, Detail: map[string]any{"reason": reason}})
	})
}

// Active lists queued and running jobs in the order in which jobs that share a
// lock key run: the one already started, then by priority, then by age.
func (e *Engine) Active(ctx context.Context) ([]Job, error) {
	return e.query(ctx, `WHERE state IN ('queued','running') ORDER BY (state='running') DESC, priority DESC, rowid`)
}

// Submit persists a job. A second submission with the same idempotency key
// returns the existing job and false.
func (e *Engine) Submit(ctx context.Context, spec JobSpec) (Job, bool, error) {
	var j Job
	var created bool
	err := e.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		j, created, err = e.SubmitTx(ctx, tx, spec)
		return err
	})
	return j, created, err
}

// SubmitTx is Submit inside the caller's transaction, so that a job and the
// rows that refer to it are stored together or not at all.
func (e *Engine) SubmitTx(ctx context.Context, tx *sql.Tx, spec JobSpec) (Job, bool, error) {
	if spec.IdempotencyKey == "" || spec.Kind == "" {
		return Job{}, false, errors.New("engine: kind and idempotency key are required")
	}
	if spec.Params == nil {
		spec.Params = map[string]string{}
	}
	params, err := json.Marshal(spec.Params)
	if err != nil {
		return Job{}, false, err
	}
	id := store.NewID("job")
	now := store.Ms(e.Clock.Now())
	res, err := tx.ExecContext(ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,attempt,next_run_ms,last_error,created_ms,updated_ms,priority) VALUES(?,?,?,?,?,?,'queued',?,0,?,'',?,?,?) ON CONFLICT(idempotency_key) DO NOTHING`,
		id, spec.Kind, spec.IdempotencyKey, spec.SubjectType, spec.SubjectID, spec.LockKey, string(params), now, now, now, spec.Priority)
	if err != nil {
		return Job{}, false, err
	}
	n, _ := res.RowsAffected()
	created := n == 1
	if created {
		if err := e.permit(ctx, tx, spec.Actor, spec.SubjectID, string(params)); err != nil {
			return Job{}, false, err
		}
		if spec.Admit != nil {
			approval, err := spec.Admit(ctx, tx, id)
			if err != nil {
				var parked *Parked
				if !spec.ParkOnRefusal || !errors.As(err, &parked) {
					return Job{}, false, err
				}
				c := parked.Cause()
				if _, err := tx.ExecContext(ctx, `UPDATE jobs SET state='needs_attention',last_error=?,cause_code=?,cause_evidence=? WHERE id=?`, parked.Reason, c.Code, store.JSONString(c.Evidence), id); err != nil {
					return Job{}, false, err
				}
			} else if _, err := tx.ExecContext(ctx, `UPDATE jobs SET approval_id=? WHERE id=?`, approval, id); err != nil {
				return Job{}, false, err
			}
		}
		actor := spec.Actor
		if actor == "" {
			actor = "system"
		}
		if err := e.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "job.submitted", ObjectType: "job", ObjectID: id,
			Detail: audit.MCPDetail(ctx, map[string]any{"kind": spec.Kind, "subject_type": spec.SubjectType, "subject_id": spec.SubjectID})}); err != nil {
			return Job{}, false, err
		}
	}
	j, err := scanJob(tx.QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE idempotency_key=?`, spec.IdempotencyKey))
	return j, created, err
}

func (e *Engine) permit(ctx context.Context, q store.Querier, actor, subject, params string) error {
	if e.Permit == nil {
		return nil
	}
	if actor == "" {
		actor = "system"
	}
	return e.Permit(ctx, q, actor, subject, params)
}

type requesterKey struct{}

// Requester is who last asked for the job whose step runs in ctx. It is empty
// where nothing is asked (Engine.Permit is nil).
func Requester(ctx context.Context) string {
	actor, _ := ctx.Value(requesterKey{}).(string)
	return actor
}

// permitted asks Permit again before a step: the right of whoever asked for
// the job may have ended since.
func (e *Engine) permitted(ctx context.Context, job Job) error {
	params, err := json.Marshal(job.Params)
	if err != nil {
		return err
	}
	return e.Permit(ctx, e.DB.SQL(), Requester(ctx), job.SubjectID, string(params))
}

// StepRecord is the persisted state of one step.
type StepRecord struct {
	Name, State, IdempotencyKey, Outcome, Error string
	Seq, Attempts, Polls                        int
	Intent, Finished, NextRun                   time.Time
}

// Steps returns the persisted steps of a job in order.
func (e *Engine) Steps(ctx context.Context, jobID string) ([]StepRecord, error) {
	rows, err := e.DB.SQL().QueryContext(ctx, `SELECT name,state,idempotency_key,outcome,error,seq,attempts,polls,intent_ms,outcome_ms,next_run_ms FROM steps WHERE job_id=? ORDER BY seq`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StepRecord
	for rows.Next() {
		var s StepRecord
		var intent, done sql.NullInt64
		var next int64
		if err := rows.Scan(&s.Name, &s.State, &s.IdempotencyKey, &s.Outcome, &s.Error, &s.Seq, &s.Attempts, &s.Polls, &intent, &done, &next); err != nil {
			return nil, err
		}
		s.Intent, s.Finished = store.FromNullMs(intent), store.FromNullMs(done)
		if next > 0 {
			s.NextRun = store.T(next)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (e *Engine) step(ctx context.Context, job Job, seq int, name string) (StepRecord, error) {
	_, err := e.DB.SQL().ExecContext(ctx, `INSERT INTO steps(job_id,seq,name,state,idempotency_key) VALUES(?,?,?,'pending',?) ON CONFLICT(job_id,name) DO NOTHING`,
		job.ID, seq, name, job.IdempotencyKey+"/"+name)
	if err != nil {
		return StepRecord{}, err
	}
	all, err := e.Steps(ctx, job.ID)
	if err != nil {
		return StepRecord{}, err
	}
	for _, s := range all {
		if s.Name == name {
			return s, nil
		}
	}
	return StepRecord{}, store.ErrNotFound
}

// record writes a step's state and a journal line in one transaction.
func (e *Engine) record(ctx context.Context, job Job, s StepRecord, event, outcome, detail string) error {
	return e.DB.Tx(ctx, func(tx *sql.Tx) error {
		return e.recordIn(ctx, tx, job, s, event, outcome, detail)
	})
}

func (e *Engine) recordIn(ctx context.Context, tx *sql.Tx, job Job, s StepRecord, event, outcome, detail string) error {
	var next int64
	if !s.NextRun.IsZero() {
		next = store.Ms(s.NextRun)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE steps SET state=?,attempts=?,polls=?,intent_ms=?,outcome=?,outcome_ms=?,next_run_ms=?,error=? WHERE job_id=? AND name=?`,
		s.State, s.Attempts, s.Polls, store.NullMs(s.Intent), s.Outcome, store.NullMs(s.Finished), next, s.Error, job.ID, s.Name); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO journal(job_id,step,attempt,event,outcome,idempotency_key,detail,at_ms) VALUES(?,?,?,?,?,?,?,?)`,
		job.ID, s.Name, s.Attempts, event, outcome, s.IdempotencyKey, detail, store.Ms(e.Clock.Now()))
	return err
}

// JournalLine is one entry of the intent/outcome journal.
type JournalLine struct {
	Step, Event, Outcome, Detail string
	Attempt                      int
	At                           time.Time
}

// Journal returns the journal of a job.
func (e *Engine) Journal(ctx context.Context, jobID string) ([]JournalLine, error) {
	rows, err := e.DB.SQL().QueryContext(ctx, `SELECT step,event,outcome,detail,attempt,at_ms FROM journal WHERE job_id=? ORDER BY id`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []JournalLine
	for rows.Next() {
		var l JournalLine
		var at int64
		if err := rows.Scan(&l.Step, &l.Event, &l.Outcome, &l.Detail, &l.Attempt, &at); err != nil {
			return nil, err
		}
		l.At = store.T(at)
		out = append(out, l)
	}
	return out, rows.Err()
}

// PauseHost holds back every step that calls host until the given time.
func (e *Engine) PauseHost(ctx context.Context, host string, until time.Time, reason string) error {
	// Move older pauses before merging a delay measured on a new clock.
	c := &e.retryClock
	c.mu.Lock()
	defer c.mu.Unlock()
	if base := clock.Base(e.Clock); c.base.IsZero() {
		c.base = base
	} else if base.Sub(c.base).Abs() > clock.StepTolerance {
		if _, err := e.retryScheduleLocked(ctx); err != nil {
			return err
		}
	}
	_, err := e.DB.SQL().ExecContext(ctx, `INSERT INTO host_pauses(host,until_ms,reason) VALUES(?,?,?)
		ON CONFLICT(host) DO UPDATE SET until_ms=MAX(until_ms,excluded.until_ms), reason=excluded.reason`, host, store.Ms(until), reason)
	return err
}

// PausedUntil returns the end of a host's pause, or the zero time.
func (e *Engine) PausedUntil(ctx context.Context, host string) (time.Time, error) {
	return e.PausedUntilIn(ctx, e.DB.SQL(), host)
}

// PausedUntilIn is PausedUntil inside a transaction of the caller.
func (e *Engine) PausedUntilIn(ctx context.Context, q store.Querier, host string) (time.Time, error) {
	var ms int64
	err := q.QueryRowContext(ctx, `SELECT until_ms FROM host_pauses WHERE host=?`, host).Scan(&ms)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	if t := store.T(ms); t.After(e.Clock.Now()) {
		return t, nil
	}
	return time.Time{}, nil
}

// due returns the jobs that may run now: queued (or left running by a dead
// process), due, and not behind an older job with the same lock key.
// Interrupted jobs come first, then by priority and by the time they became due.
func (e *Engine) due(ctx context.Context) ([]Job, error) {
	if e.CanRun != nil {
		if allowed, err := e.CanRun(ctx); err != nil || !allowed {
			return nil, err
		}
	}
	active, err := e.retrySchedule(ctx)
	if err != nil {
		return nil, err
	}
	order, err := e.queueOf(ctx, active)
	if err != nil {
		return nil, err
	}
	now := e.Clock.Now()
	taken := map[string]bool{}
	var out []Job
	e.mu.Lock()
	defer e.mu.Unlock()
	// A job that is running in this process holds its lock key even while its
	// row says queued between two of its passes.
	for _, r := range e.inflight {
		if r.lock != "" {
			taken[r.lock] = true
		}
	}
	for key := range e.readLocks {
		taken[key] = true
	}
	running := func(id string) bool { _, ok := e.inflight[id]; return ok }
	for _, j := range order.order(active, taken, now, running) {
		if !running(j.ID) && !j.NextRun.After(now) {
			out = append(out, j)
		}
	}
	// Who has waited longest goes first. In the order of submission, old jobs
	// that look again every minute would keep a newer one from ever starting.
	slices.SortStableFunc(out, func(a, b Job) int {
		if (a.State == JobRunning) != (b.State == JobRunning) {
			if a.State == JobRunning {
				return -1
			}
			return 1
		}
		if a.Priority != b.Priority {
			return b.Priority - a.Priority
		}
		return a.NextRun.Compare(b.NextRun)
	})
	return out, nil
}

// NextDue returns the earliest time at which an active job may run.
func (e *Engine) NextDue(ctx context.Context) (time.Time, bool, error) {
	active, err := e.retrySchedule(ctx)
	if err != nil {
		return time.Time{}, false, err
	}
	order, err := e.queueOf(ctx, active)
	if err != nil {
		return time.Time{}, false, err
	}
	var next time.Time
	for _, j := range order.order(active, nil, e.Clock.Now(), func(string) bool { return false }) {
		if next.IsZero() || j.NextRun.Before(next) {
			next = j.NextRun
		}
	}
	return next, !next.IsZero(), nil
}

// Tick starts the jobs that are due and not already running, as many as the
// concurrency allows, and returns how many it started. With Concurrency above 1
// the jobs run in their own goroutines and Tick does not wait for them: one slow
// job holds up no pass, and a job that fails does not keep the others from
// starting. With Concurrency 1 each job runs to the end of its pass inside Tick,
// which is what tests that drive the engine by hand rely on.
func (e *Engine) Tick(ctx context.Context) (int, error) {
	jobs, err := e.due(ctx)
	for _, l := range []processwork.Lane{processwork.Work, processwork.Observe} {
		if !slices.ContainsFunc(jobs, func(j Job) bool { return e.lane(j.Kind) == l }) {
			e.share.Withdraw(l)
		}
	}
	if err != nil {
		return 0, err
	}
	workers := max(e.Concurrency, 1)
	var errs []error
	started := 0
	for _, j := range jobs {
		lane := e.lane(j.Kind)
		e.mu.Lock()
		full := e.inLane(lane) >= workers
		_, alreadyRunning := e.inflight[j.ID]
		busy := alreadyRunning || e.lockHeld(j.LockKey)
		var place *processwork.Place
		if !full && !busy {
			if place = e.share.Try(e.Clock, lane); place != nil {
				e.inflight[j.ID] = runningJob{j.LockKey, lane}
			} else {
				full = true
			}
		}
		e.mu.Unlock()
		if full || busy {
			continue
		}
		started++
		if workers == 1 {
			if err := e.runAdmitted(ctx, j, place); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		e.running.Add(1)
		ctx := processwork.Owner(ctx) // the job outlives this pass and has a limit of its own
		go func() {
			defer e.running.Done()
			if err := e.runAdmitted(ctx, j, place); err != nil && ctx.Err() == nil {
				e.Log.Error("job pass failed", "job", j.ID, "kind", j.Kind, "error", err.Error())
			}
		}()
	}
	return started, errors.Join(errs...)
}

// Keep cleanup scoped to one job, even for inline ticks. Release admission
// after runSafely's device unlock and before the worker signals completion.
func (e *Engine) runAdmitted(ctx context.Context, j Job, place *processwork.Place) error {
	defer func() {
		e.mu.Lock()
		place.Leave()
		delete(e.inflight, j.ID)
		e.mu.Unlock()
	}()
	return e.runSafely(ctx, j)
}

// inLane requires e.mu.
func (e *Engine) inLane(l processwork.Lane) (n int) {
	for _, r := range e.inflight {
		if r.lane == l {
			n++
		}
	}
	return n
}

// TryReadLock reserves the same lock used by a job for a synchronous read.
// The caller must release it, including on failure.
func (e *Engine) TryReadLock(key string) (release func(), ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if key == "" || e.lockHeld(key) {
		return nil, false
	}
	if e.readLocks == nil {
		e.readLocks = make(map[string]bool)
	}
	e.readLocks[key] = true
	return func() {
		e.mu.Lock()
		delete(e.readLocks, key)
		e.mu.Unlock()
	}, true
}

// lockHeld requires e.mu.
func (e *Engine) lockHeld(key string) bool {
	if key == "" {
		return false
	}
	if e.readLocks[key] {
		return true
	}
	for _, r := range e.inflight {
		if r.lock == key {
			return true
		}
	}
	return false
}

// Wait blocks until the jobs started by Tick have stopped. Shutdown cancels the
// context first; the jobs leave their open intents for the next start.
func (e *Engine) Wait() { e.running.Wait() }

// Stop releases this engine's share. The caller must first join its tickers.
func (e *Engine) Stop() {
	e.Wait()
	e.share.Close()
}

// Running reports how many jobs are running in this process.
func (e *Engine) Running() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.inflight)
}

// runSafely runs one pass of a job. A panic in a handler or step is the job's
// failure, not the process's: the job is parked for a person with the panic as
// its cause, and its open intent is reconciled when it is retried.
//
// A part of a pass that ended the same way in its own goroutine counts as
// failed there (processwork.Contain). Either way one alert names the job until
// a pass of it ends without a panic.
func (e *Engine) runSafely(ctx context.Context, j Job) (err error) {
	ctx, unlock := e.share.Begin(ctx)
	defer unlock()
	ctx, stop := processwork.Limit(ctx, e.passLimit)
	defer stop()
	ctx, panicked := processwork.Watch(ctx)
	defer func() {
		p := panicked()
		if r := recover(); r != nil {
			p = processwork.Recovered(r)
			err = e.finishAfterPanic(context.WithoutCancel(ctx), e.handlers[j.Kind], j, fmt.Errorf("the job panicked: %w", p))
		}
		e.reportPanic(context.WithoutCancel(ctx), j, p)
	}()
	return e.run(ctx, j)
}

// ConditionPassPanicked is the alert of work that ended with an internal error.
const ConditionPassPanicked = "pass_panicked"

func (e *Engine) reportPanic(ctx context.Context, j Job, p *processwork.Panic) {
	defer processwork.Contain(ctx, nil)
	var err error
	if p != nil {
		e.Log.Error("job panicked", "job", j.ID, "kind", j.Kind, "error", p.What, "stack", p.Stack)
		err = e.Audit.RaiseAlert(ctx, e.DB.SQL(), "job", j.ID, ConditionPassPanicked,
			"A job of the kind "+j.Kind+" ended with an internal error. What it did before is recorded, and nothing it left open counts as done. The log of the service has the place.")
	} else {
		var open bool
		if err = e.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type='job' AND object_id=? AND condition=? AND state='open')`, j.ID, ConditionPassPanicked).Scan(&open); err == nil && open {
			err = e.Audit.CloseAlert(ctx, e.DB.SQL(), "job", j.ID, ConditionPassPanicked)
		}
	}
	if err != nil {
		e.Log.Error("the alert about a job with an internal error could not be saved", "job", j.ID, "error", err.Error())
	}
}

// RunDue ticks until no job is due.
func (e *Engine) RunDue(ctx context.Context) error {
	for range 1000 {
		n, err := e.Tick(ctx)
		if err != nil || n == 0 {
			return err
		}
	}
	return errors.New("engine: jobs keep becoming due; refusing to spin")
}

func (e *Engine) setJob(ctx context.Context, j Job, state string, next time.Time, lastError string, ev *audit.Event) error {
	j.State, j.NextRun, j.LastError = state, next, lastError
	return e.DB.Tx(ctx, func(tx *sql.Tx) error {
		j.Updated = e.Clock.Now()
		return recordJobIn(ctx, tx, e.Audit, j, ev)
	})
}

func recordJobIn(ctx context.Context, tx *sql.Tx, writer *audit.Writer, j Job, ev *audit.Event) error {
	// Keep the cause on terminal results and explicitly coded waits.
	if j.State != JobFailed && j.State != JobNeedsAttention && j.State != JobQueued {
		j.CauseCode, j.CauseEvidence = "", nil
	}
	if j.CauseCode == "" {
		j.CauseEvidence = nil
	}
	evidence, _ := json.Marshal(j.CauseEvidence)
	if j.CauseEvidence == nil {
		evidence = []byte("{}")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE jobs SET state=?,next_run_ms=?,last_error=?,updated_ms=?,cause_code=?,cause_evidence=?,yielded=? WHERE id=?`,
		j.State, store.Ms(j.NextRun), j.LastError, store.Ms(j.Updated), j.CauseCode, string(evidence), j.Yielded && j.State == JobQueued, j.ID); err != nil {
		return err
	}
	if ev == nil {
		return nil
	}
	return writer.AppendTx(ctx, tx, *ev)
}

func jobOutcome(j Job, actor, step, outcome string) *audit.Event {
	return &audit.Event{Actor: actor, Action: "job." + j.State, ObjectType: "job", ObjectID: j.ID, Outcome: outcome,
		Detail: map[string]any{"kind": j.Kind, "step": step, "error": j.LastError}}
}

// ParkJobIn records the normal job park and its audit event in the caller's
// transaction. The caller holds the job's device lock and records the handler's
// finished state in that transaction too.
func ParkJobIn(ctx context.Context, tx *sql.Tx, writer *audit.Writer, now time.Time, j Job, actor, step string, why *Parked) error {
	j.State, j.NextRun, j.LastError, j.Updated = JobNeedsAttention, now, why.Reason, now
	c := why.Cause()
	j.CauseCode, j.CauseEvidence = c.Code, c.Evidence
	return recordJobIn(ctx, tx, writer, j, jobOutcome(j, actor, step, audit.OutcomeFailed))
}

func (e *Engine) finish(ctx context.Context, h Handler, j Job, step, state string, cause error) error {
	if state == JobFailed {
		var unresolved bool
		if err := e.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM steps WHERE job_id=? AND state IN (?,?))`,
			j.ID, StepIntended, StepUnknown).Scan(&unresolved); err != nil {
			return err
		}
		if unresolved {
			state = JobNeedsAttention
		}
	}
	msg, outcome := "", audit.OutcomeOK
	if cause != nil {
		msg, outcome = cause.Error(), audit.OutcomeFailed
	}
	j.State, j.LastError = state, msg
	if cause != nil {
		c := causes.Of(cause)
		ev, _ := json.Marshal(c.Evidence)
		if c.Evidence == nil {
			ev = []byte("{}")
		}
		if _, err := e.DB.SQL().ExecContext(ctx, `UPDATE jobs SET cause_code=?,cause_evidence=? WHERE id=?`, c.Code, string(ev), j.ID); err != nil {
			return err
		}
		j.CauseCode, j.CauseEvidence = c.Code, c.Evidence
	}
	if h != nil {
		// Before the job is marked finished, so that a crash repeats it.
		if err := h.Finished(ctx, j, step, cause); err != nil {
			return fmt.Errorf("engine: finishing job %s: %w", j.ID, err)
		}
	}
	e.Log.Info("job finished", append(e.logFields(ctx, j), "state", state, "step", step, "error", msg)...)
	return e.setJob(ctx, j, state, e.Clock.Now(), msg, jobOutcome(j, "system", step, outcome))
}

// finishAfterPanic parks a job whose handler panicked. The handler's own
// Finished may be what panicked, so it runs under its own recover: if it panics
// again the job is parked without it, and the process keeps running.
func (e *Engine) finishAfterPanic(ctx context.Context, h Handler, j Job, cause error) (err error) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		p := processwork.Recovered(r)
		e.Log.Error("the handler panicked again while finishing the job", "job", j.ID, "kind", j.Kind, "error", p.What, "stack", p.Stack)
		msg := fmt.Sprintf("%v; finishing it panicked too: %v", cause, p)
		err = e.setJob(ctx, j, JobNeedsAttention, e.Clock.Now(), msg, &audit.Event{Actor: "system", Action: "job." + JobNeedsAttention,
			ObjectType: "job", ObjectID: j.ID, Outcome: audit.OutcomeFailed, Detail: map[string]any{"kind": j.Kind, "step": "", "error": msg}})
	}()
	return e.finish(ctx, h, j, "", JobNeedsAttention, cause)
}

func (e *Engine) run(ctx context.Context, job Job) error {
	h, ok := e.handlers[job.Kind]
	if !ok {
		return e.finish(ctx, nil, job, "", JobFailed, fmt.Errorf("no handler for job kind %q", job.Kind))
	}
	lastCause := causes.Cause{Code: job.CauseCode, Evidence: job.CauseEvidence}
	job.CauseCode, job.CauseEvidence, job.Yielded = "", nil, false
	// due returns a snapshot. A schedule can be removed between selection
	// and dispatch, so claim the row only while it is still runnable.
	// Running rows may still be finishing a committed outcome. Preserve its
	// cause across repeated interruptions. A queued attempt starts fresh.
	res, err := e.DB.SQL().ExecContext(ctx, `UPDATE jobs SET state='running',yielded=0,updated_ms=?,
		cause_code=CASE WHEN state='running' THEN cause_code ELSE '' END,
		cause_evidence=CASE WHEN state='running' THEN cause_evidence ELSE '{}' END
		WHERE id=? AND state IN ('queued','running') AND next_run_ms<=?`, store.Ms(e.Clock.Now()), job.ID, store.Ms(e.Clock.Now()))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return err
	}
	if e.Permit != nil {
		// Without a record of who asked, Permit decides over an empty name.
		actor, err := store.JobRequester(ctx, e.DB.SQL(), job.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		ctx = context.WithValue(ctx, requesterKey{}, actor)
	}
	for seq, step := range h.Steps(job) {
		ctx := remote.TrackCredentials(ctx)
		rec, err := e.step(ctx, job, seq, step.Name)
		if err != nil {
			return err
		}
		switch rec.State {
		case StepDone:
			continue
		case StepRetry:
			// A crash can leave the last outcome committed but the job
			// still running. Finish parking it without another call.
			if rec.Attempts >= e.Policy.MaxAttempts && slowRecovery(h, job) {
				return e.finish(ctx, h, job, step.Name, JobNeedsAttention, retryCause(rec, lastCause))
			}
		case StepFailed:
			return e.finish(ctx, h, job, step.Name, JobFailed, retryCause(rec, lastCause))
		case StepWaiting:
			if rec.Outcome == OutcomeObserved {
				// Read-back ended the attempt before the job's final state was recorded.
				return e.finish(ctx, h, job, step.Name, JobNeedsAttention, retryCause(rec, lastCause))
			}
		}
		// Before anything else can fail: an open intent found here means the
		// process died between intent and outcome, so the effect may exist.
		if rec.State == StepIntended {
			// The process died between intent and outcome.
			rec.State, rec.Outcome = StepUnknown, OutcomeUnknown
			rec.Attempts++
			rec.Error = "interrupted between intent and outcome"
			if err := e.record(ctx, job, rec, "recovered", OutcomeUnknown, rec.Error); err != nil {
				return err
			}
		}
		if rec.NextRun.After(e.Clock.Now()) {
			return e.setJob(ctx, job, JobQueued, rec.NextRun, rec.Error, nil)
		}
		var gateErr error
		if e.Permit != nil {
			gateErr = e.permitted(ctx, job)
		}
		if gateErr == nil {
			gateErr = h.Gate(ctx, job, step.Name)
		}
		recovering := rec.State == StepUnknown && step.Reconcile != nil
		if gateErr != nil && (!recovering || !canReadAfterRefusal(gateErr)) {
			return e.gateFailed(ctx, h, job, rec, gateErr)
		}
		exhausted := rec.State == StepUnknown && rec.Attempts >= e.Policy.MaxAttempts
		if exhausted || (recovering && gateErr != nil) {
			allowed := !exhausted
			var err error
			if recovering && step.ReadBackAllowed != nil {
				allowed, err = step.ReadBackAllowed(ctx, job, exhausted)
			}
			if err != nil || !allowed {
				if gateErr != nil {
					return e.gateFailed(ctx, h, job, rec, gateErr)
				}
				return e.parkUnknown(ctx, h, job, rec, withReadBackEvidence(retryCause(rec, lastCause), err))
			}
		}
		if step.Hosts != nil {
			hosts, err := step.Hosts(ctx, job)
			if err != nil {
				if gateErr != nil {
					return e.gateFailed(ctx, h, job, rec, gateErr)
				}
				if exhausted {
					return e.parkUnknown(ctx, h, job, rec, withReadBackEvidence(retryCause(rec, lastCause), err))
				}
				return e.failed(ctx, h, job, rec, err, Step{})
			}
			for _, host := range hosts {
				until, err := e.PausedUntil(ctx, host)
				if err != nil {
					return err
				}
				if !until.IsZero() {
					if gateErr != nil {
						return e.gateFailed(ctx, h, job, rec, gateErr)
					}
					if exhausted {
						job.CauseCode, job.CauseEvidence = lastCause.Code, lastCause.Evidence
					}
					return e.setJob(ctx, job, JobQueued, until, "host "+remote.PausedName(host)+" is paused after a rate limit", nil)
				}
			}
		}
		if recovering {
			if err := e.record(ctx, job, rec, "reconcile", "", ""); err != nil {
				return err
			}
			done, readErr := step.Reconcile(externalStep(ctx, job, rec, true), job)
			if late := processwork.Overlong(ctx); late != nil {
				ctx := context.WithoutCancel(ctx)
				switch {
				case gateErr != nil:
					return e.parkUnknown(ctx, h, job, rec, gateErr)
				case done && readErr == nil:
					return e.succeeded(ctx, job, rec, "reconciled") // the next pass goes on
				case exhausted:
					return e.parkUnknown(ctx, h, job, rec, late)
				}
				return e.failed(ctx, h, job, rec, late, step)
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if done && readErr == nil {
				if err := e.succeeded(ctx, job, rec, "reconciled"); err != nil {
					return err
				}
				if gateErr != nil {
					return e.finish(ctx, h, job, step.Name, JobNeedsAttention, gateErr)
				}
				continue
			}
			incomplete := errors.Is(readErr, ErrReconciledIncomplete)
			if exhausted {
				if incomplete {
					failure := gateErr
					if failure == nil {
						why := causes.Cause{Code: causes.ChangeObservedIncomplete, Evidence: map[string]any{
							"attempts": rec.Attempts, "previousSelection": errors.Is(readErr, ErrPreviousSelection),
						}}
						failure = &Parked{Code: why.Code, Evidence: why.Evidence, Reason: causes.Sentence(why, false)}
					}
					return e.finishObserved(ctx, h, job, rec, failure)
				}
				failure := gateErr
				if failure == nil {
					failure = retryCause(rec, lastCause)
				}
				return e.finishReadFailure(ctx, h, job, rec, failure, readErr)
			}
			if gateErr != nil {
				if incomplete {
					// Observed selections can support compensation of a partial
					// write, even though a new attempt is refused.
					return e.finishObserved(ctx, h, job, rec, gateErr)
				}
				return e.finishReadFailure(ctx, h, job, rec, gateErr, readErr)
			}
			if readErr != nil && !incomplete {
				return e.failed(ctx, h, job, rec, readErr, step)
			}
		}
		wait, err := e.intend(ctx, h, &job, &rec)
		if err != nil {
			return err
		}
		if wait != nil {
			return e.gateFailed(ctx, h, job, rec, wait)
		}
		if e.Crash != nil && e.Crash(job.Kind, step.Name, AfterIntent) {
			return ErrCrashed
		}
		err = step.Do(externalStep(ctx, job, rec, false), job)
		if e.Crash != nil && e.Crash(job.Kind, step.Name, BeforeOutcome) {
			return ErrCrashed
		}
		if late := processwork.Overlong(ctx); late != nil {
			// Not the end of the service: this step alone hung. A success it
			// still reported counts, otherwise its outcome is unknown.
			ctx := context.WithoutCancel(ctx)
			if err == nil {
				return e.succeeded(ctx, job, rec, "outcome") // the next pass goes on
			}
			rec.State = StepPending
			return e.failed(ctx, h, job, rec, late, step)
		}
		if ctx.Err() != nil {
			// Shutting down: leave the intent open so it is reconciled later.
			return ctx.Err()
		}
		if err != nil {
			// The call was made and answered: the error says whether the
			// effect can exist, not the open intent.
			rec.State = StepPending
			return e.failed(ctx, h, job, rec, err, step)
		}
		if err := e.succeeded(ctx, job, rec, "outcome"); err != nil {
			return err
		}
	}
	return e.finish(ctx, h, job, "", JobSucceeded, nil)
}

func (e *Engine) succeeded(ctx context.Context, job Job, rec StepRecord, event string) error {
	rec.State, rec.Outcome, rec.Finished, rec.NextRun, rec.Error = StepDone, OutcomeSucceeded, e.Clock.Now(), time.Time{}, ""
	return e.record(ctx, job, rec, event, OutcomeSucceeded, "")
}

func gateStopsAttempt(err error) bool {
	var parked *Parked
	if errors.As(err, &parked) {
		return true
	}
	switch remote.KindOf(err) {
	case remote.Terminal, remote.Conflict, remote.Unauthorized:
		return true
	}
	return false
}

func canReadAfterRefusal(err error) bool {
	if !gateStopsAttempt(err) || remote.KindOf(err) == remote.Unauthorized {
		return false
	}
	switch causes.Of(err).Code {
	case causes.CredentialRejected, causes.CAEABRejected:
		return false
	}
	return true
}

func withReadBackEvidence(gate, readErr error) error {
	var wait *Wait
	if readErr == nil || errors.As(readErr, &wait) {
		return gate
	}
	main, observed := causes.Of(gate), causes.Of(readErr)
	evidence := maps.Clone(main.Evidence)
	if evidence == nil {
		evidence = map[string]any{}
	}
	evidence["readBackCode"], evidence["readBackEvidence"] = observed.Code, observed.Evidence
	return causes.With(gate, main.Code, evidence)
}

func (e *Engine) gateFailed(ctx context.Context, h Handler, job Job, rec StepRecord, err error) error {
	if rec.State == StepUnknown && gateStopsAttempt(err) {
		return e.parkUnknown(ctx, h, job, rec, err)
	}
	var parked *Parked
	if errors.As(err, &parked) {
		return e.finish(ctx, h, job, rec.Name, JobNeedsAttention, err)
	}
	return e.failed(ctx, h, job, rec, err, Step{})
}

func retryCause(rec StepRecord, previous causes.Cause) error {
	err := errors.New(rec.Error)
	if previous.Code != "" {
		return causes.With(err, previous.Code, previous.Evidence)
	}
	return err
}

func (e *Engine) finishObserved(ctx context.Context, h Handler, job Job, rec StepRecord, failure error) error {
	rec.State, rec.Outcome = StepWaiting, OutcomeObserved
	rec.Finished, rec.NextRun, rec.Error = e.Clock.Now(), time.Time{}, failure.Error()
	if err := e.record(ctx, job, rec, "reconciled", rec.Outcome, rec.Error); err != nil {
		return err
	}
	return e.finish(ctx, h, job, rec.Name, JobNeedsAttention, failure)
}

// DiagnosticLimit keeps the terminal outcome of a step when a subsequent
// read to explain that outcome hit a rate limit. Only the read sets a pause.
// It is for Do, not for Reconcile: an exhausted read-back does not look at it.
type DiagnosticLimit struct {
	Failure error
	Limit   *remote.Error
}

func (d *DiagnosticLimit) Error() string { return d.Failure.Error() }
func (d *DiagnosticLimit) Unwrap() error { return d.Failure }

func (e *Engine) pauseRead(ctx context.Context, rec StepRecord, limit *remote.Error, reason string) error {
	if limit.Host == "" {
		return nil
	}
	delay := max(e.Policy.Backoff(rec.Attempts+1, e.Random()), limit.RetryAfter)
	return e.PauseHost(ctx, limit.PauseKey(), e.Clock.Now().Add(delay), reason)
}

func (e *Engine) finishReadFailure(ctx context.Context, h Handler, job Job, rec StepRecord, refusal, readErr error) error {
	if refused, ok := remote.As(readErr); ok {
		switch refused.Kind {
		case remote.Unauthorized:
			if err := h.Rejected(ctx, job, rec.Name, refused); err != nil {
				return err
			}
		case remote.RateLimited:
			if err := e.pauseRead(ctx, rec, refused, readErr.Error()); err != nil {
				return err
			}
		}
	}
	return e.parkUnknown(ctx, h, job, rec, withReadBackEvidence(refusal, readErr))
}

func (e *Engine) parkUnknown(ctx context.Context, h Handler, job Job, rec StepRecord, err error) error {
	rec.State, rec.Outcome, rec.NextRun = StepUnknown, OutcomeUnknown, time.Time{}
	rec.Finished, rec.Error = e.Clock.Now(), err.Error()
	if err := e.record(ctx, job, rec, "outcome", rec.Outcome, rec.Error); err != nil {
		return err
	}
	return e.finish(ctx, h, job, rec.Name, JobNeedsAttention, err)
}

// failed records a non-successful outcome and decides what happens next.
func (e *Engine) failed(ctx context.Context, h Handler, job Job, rec StepRecord, cause error, step Step) error {
	now := e.Clock.Now()
	rec.Finished, rec.Error = now, cause.Error()
	// A step whose earlier outcome is unknown stays unknown until it has been
	// reconciled, whatever goes wrong in the meantime.
	wasUnknown := rec.State == StepUnknown || rec.State == StepIntended
	job.Yielded = Yields(cause)

	var wait *Wait
	if errors.As(cause, &wait) {
		if wait.Fresh {
			rec.Attempts++
		}
		if !wait.Free {
			rec.Polls++
		}
		after := wait.After
		if after <= 0 {
			after = e.Policy.PollInterval
		}
		rec.State, rec.Outcome, rec.NextRun = StepWaiting, OutcomeWaiting, now.Add(after)
		if wasUnknown {
			rec.State = StepUnknown
		}
		if err := e.record(ctx, job, rec, "outcome", OutcomeWaiting, wait.Reason); err != nil {
			return err
		}
		if rec.Polls > e.Policy.MaxPolls {
			return e.finish(ctx, h, job, rec.Name, JobNeedsAttention, fmt.Errorf("gave up waiting: %s", wait.Reason))
		}
		job.CauseCode, job.CauseEvidence = "", nil
		var coded causes.Causer
		if errors.As(cause, &coded) {
			why := coded.Cause()
			job.CauseCode, job.CauseEvidence = why.Code, why.Evidence
		}
		return e.setJob(ctx, job, JobQueued, rec.NextRun, rec.Error, nil)
	}

	var parked *Parked
	if errors.As(cause, &parked) {
		rec.State, rec.Outcome, rec.NextRun = StepWaiting, OutcomeWaiting, time.Time{}
		if wasUnknown {
			rec.State, rec.Outcome = StepUnknown, OutcomeUnknown
		}
		if err := e.record(ctx, job, rec, "outcome", rec.Outcome, rec.Error); err != nil {
			return err
		}
		return e.finish(ctx, h, job, rec.Name, JobNeedsAttention, cause)
	}

	re, classified := remote.As(cause)
	kind := remote.KindOf(cause)
	if !classified {
		re = &remote.Error{Kind: remote.Unknown, Msg: cause.Error()}
	}
	switch kind {
	case remote.Terminal, remote.Conflict, remote.Unauthorized:
		var diagnostic *DiagnosticLimit
		if errors.As(cause, &diagnostic) {
			if err := e.pauseRead(ctx, rec, diagnostic.Limit, diagnostic.Limit.Msg); err != nil {
				return err
			}
		}
		if wasUnknown {
			// A refused read-back gives no evidence about the earlier write.
			if kind == remote.Unauthorized {
				if err := h.Rejected(ctx, job, rec.Name, re); err != nil {
					return err
				}
			}
			return e.parkUnknown(ctx, h, job, rec, cause)
		}
		rec.State, rec.Outcome, rec.NextRun = StepFailed, OutcomeTerminal, time.Time{}
		if err := e.record(ctx, job, rec, "outcome", OutcomeTerminal, rec.Error); err != nil {
			return err
		}
		if kind == remote.Unauthorized {
			if err := h.Rejected(ctx, job, rec.Name, re); err != nil {
				return err
			}
			return e.finish(ctx, h, job, rec.Name, JobNeedsAttention, cause)
		}
		return e.finish(ctx, h, job, rec.Name, JobFailed, cause)
	}

	rec.Attempts++
	rec.State, rec.Outcome = StepUnknown, OutcomeUnknown
	if kind == remote.Retryable || kind == remote.RateLimited {
		rec.Outcome = OutcomeRetryable
		if !wasUnknown {
			rec.State = StepRetry
		}
	}
	// Only a known failure from Do with remote evidence qualifies. Local
	// errors, verification mismatches, gate failures and read-backs keep
	// their existing timing, even if a nested error is retryable.
	recovery := rec.State == StepRetry && step.Do != nil && slowRecovery(h, job) &&
		(kind == remote.RateLimited || re.Host != "" || re.RetryAfter > 0)
	var delay time.Duration
	if recovery {
		delay = e.Policy.recoveryDelay(rec.Attempts, e.Random())
	} else {
		delay = e.Policy.Backoff(rec.Attempts, e.Random())
	}
	rec.NextRun = now.Add(max(delay, re.RetryAfter))
	if kind == remote.RateLimited && re.Host != "" {
		if err := e.PauseHost(ctx, re.PauseKey(), rec.NextRun, rec.Error); err != nil {
			return err
		}
	}
	if recovery {
		return e.recordRecovery(ctx, h, job, rec, cause)
	}
	if err := e.record(ctx, job, rec, "outcome", rec.Outcome, rec.Error); err != nil {
		return err
	}
	if rec.Attempts >= e.Policy.MaxAttempts {
		if rec.State == StepUnknown && step.Reconcile != nil && step.ReadBackAllowed != nil {
			allowed, err := step.ReadBackAllowed(ctx, job, true)
			if err == nil && allowed {
				why := causes.Of(cause)
				job.CauseCode, job.CauseEvidence = why.Code, why.Evidence
				// The next pass may read back, but it may not make another write.
				return e.setJob(ctx, job, JobQueued, rec.NextRun, rec.Error, nil)
			}
		}
		return e.finish(ctx, h, job, rec.Name, JobNeedsAttention, cause)
	}
	why := causes.Of(cause)
	job.CauseCode, job.CauseEvidence = why.Code, why.Evidence
	e.Log.Warn("step will be retried", append(e.logFields(ctx, job), "step", rec.Name, "attempt", rec.Attempts, "outcome", rec.Outcome, "error", rec.Error)...)
	return e.setJob(ctx, job, JobQueued, rec.NextRun, rec.Error, nil)
}

// Retry puts a failed or parked job back in the queue. Steps that did not
// succeed are reconciled before they act again.
func (e *Engine) Retry(ctx context.Context, jobID, actor string) (Job, error) {
	return e.RetryWith(ctx, jobID, actor, nil)
}

// RetryWith is Retry with an admission step that runs in the same transaction
// as the retry itself. It returns the approval the job runs under from now on;
// empty keeps the one it has. An error refuses the retry.
func (e *Engine) RetryWith(ctx context.Context, jobID, actor string, admit func(ctx context.Context, tx *sql.Tx, j Job) (string, error)) (Job, error) {
	return e.RetryChecked(ctx, jobID, actor, nil, admit)
}

// RetryChecked is RetryWith with a check that sees the job and its subject as
// they stopped, in the same transaction and before anything is reset. A caller
// that chose the job earlier decides there again.
func (e *Engine) RetryChecked(ctx context.Context, jobID, actor string, check func(ctx context.Context, tx *sql.Tx, j Job) error,
	admit func(ctx context.Context, tx *sql.Tx, j Job) (string, error),
) (Job, error) {
	err := e.DB.Tx(ctx, func(tx *sql.Tx) error { return e.RetryIn(ctx, tx, jobID, actor, check, admit) })
	j, readErr := e.Job(ctx, jobID)
	if err == nil {
		err = readErr
	}
	return j, err
}

// RetryIn is RetryChecked inside a transaction of the caller, for one that
// starts several jobs with one decision.
func (e *Engine) RetryIn(ctx context.Context, tx *sql.Tx, jobID, actor string, check func(ctx context.Context, tx *sql.Tx, j Job) error,
	admit func(ctx context.Context, tx *sql.Tx, j Job) (string, error),
) error {
	current, err := JobIn(ctx, tx, jobID)
	if err != nil {
		return err
	}
	h, ok := e.handlers[current.Kind]
	if !ok || current.State != JobFailed && current.State != JobNeedsAttention {
		return ErrNotRetryable
	}
	if check != nil {
		if err := check(ctx, tx, current); err != nil {
			return err
		}
	}
	fresh, err := h.Retrying(ctx, tx, current)
	if err != nil {
		return err
	}
	if err := resetRetrySteps(ctx, tx, jobID, fresh); err != nil {
		return err
	}
	params, err := json.Marshal(current.Params)
	if err != nil {
		return err
	}
	if err := e.permit(ctx, tx, actor, current.SubjectID, string(params)); err != nil {
		return err
	}
	if admit != nil {
		approval, err := admit(ctx, tx, current)
		if err != nil {
			return err
		}
		if approval != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE jobs SET approval_id=? WHERE id=?`, approval, jobID); err != nil {
				return err
			}
		}
	}
	now := store.Ms(e.Clock.Now())
	if _, err := tx.ExecContext(ctx, `UPDATE jobs SET state='queued',attempt=attempt+1,next_run_ms=?,last_error='',updated_ms=? WHERE id=?`, now, now, jobID); err != nil {
		return err
	}
	return e.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "job.retried", ObjectType: "job", ObjectID: jobID,
		Detail: audit.MCPDetail(ctx, map[string]any{"kind": current.Kind})})
}

// resetRetrySteps computes the reset from the journal as it stood before Retry.
// Only an outstanding step that the handler leaves in place can protect an
// earlier success. A known terminal failure can still be reconciled on retry.
func resetRetrySteps(ctx context.Context, tx *sql.Tx, jobID string, fresh []string) error {
	wanted := make(map[string]bool, len(fresh))
	for _, name := range fresh {
		wanted[name] = true
	}
	rows, err := tx.QueryContext(ctx, `SELECT name,state FROM steps WHERE job_id=? ORDER BY seq DESC`, jobID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var reset []string
	outstanding := false
	for rows.Next() {
		var name, state string
		if err := rows.Scan(&name, &state); err != nil {
			return err
		}
		if wanted[name] {
			if state != StepDone || !outstanding {
				reset = append(reset, name)
			}
		} else if state == StepIntended || state == StepUnknown {
			outstanding = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE steps SET state=CASE WHEN state IN ('failed_terminal','unknown','intended') OR (state='waiting' AND outcome='observed') THEN 'unknown' ELSE 'pending' END,
		attempts=0,polls=0,next_run_ms=0,error='' WHERE job_id=? AND state<>'succeeded'`, jobID); err != nil {
		return err
	}
	for _, name := range reset {
		if _, err := tx.ExecContext(ctx, `UPDATE steps SET state='pending',attempts=0,polls=0,next_run_ms=0,error='',outcome=''
			WHERE job_id=? AND name=?`, jobID, name); err != nil {
			return err
		}
	}
	return nil
}

// Cancel stops a job that has not finished.
func (e *Engine) Cancel(ctx context.Context, jobID, actor, reason string) error {
	return e.DB.Tx(ctx, func(tx *sql.Tx) error {
		return e.CancelIn(ctx, tx, jobID, actor, reason)
	})
}

// CancelIn lets replacing work cancel its predecessor in the same transaction.
func (e *Engine) CancelIn(ctx context.Context, tx *sql.Tx, jobID, actor, reason string) error {
	return e.endIn(ctx, tx, jobID, actor, JobCancelled, reason, reason)
}

// CompleteIn ends a job that reached its result and stopped in a step after it.
func (e *Engine) CompleteIn(ctx context.Context, tx *sql.Tx, jobID, actor, reason string) error {
	return e.endIn(ctx, tx, jobID, actor, JobSucceeded, "", reason)
}

func (e *Engine) endIn(ctx context.Context, tx *sql.Tx, jobID, actor, state, lastError, reason string) error {
	if err := e.permit(ctx, tx, actor, jobID, ""); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE jobs SET state=?,last_error=?,updated_ms=? WHERE id=? AND state IN ('queued','needs_attention','failed')`,
		state, lastError, store.Ms(e.Clock.Now()), jobID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	return e.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "job." + state, ObjectType: "job", ObjectID: jobID,
		Detail: audit.MCPDetail(ctx, map[string]any{"reason": reason})})
}

// StartedSteps names the steps of a job, from position first on, that ever
// began to act: their Do or Reconcile was entered, so an intent, reconcile or
// recovery is in the journal, or their outcome is open. A step a gate refused
// before it acted is not one of them.
func StartedSteps(ctx context.Context, q store.Querier, jobID string, first int) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT s.name FROM steps s WHERE s.job_id=? AND s.seq>=?
		AND (s.state IN (?,?) OR s.intent_ms IS NOT NULL OR EXISTS (SELECT 1 FROM journal j
			WHERE j.job_id=s.job_id AND j.step=s.name AND j.event IN ('intent','reconcile','reconciled','recovered')))
		ORDER BY s.seq`, jobID, first, StepIntended, StepUnknown)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// FirstStep names the job's step at position 0, empty when none was recorded.
func FirstStep(ctx context.Context, q store.Querier, jobID string) (string, error) {
	var name string
	err := q.QueryRowContext(ctx, `SELECT COALESCE((SELECT name FROM steps WHERE job_id=? AND seq=0), '')`, jobID).Scan(&name)
	return name, err
}
