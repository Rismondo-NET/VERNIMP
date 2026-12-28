// Package agent manages an enrolled host's polling and lease lifecycle.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

const (
	requestBudget = 10 * time.Second
	claimInterval = 15 * time.Second
	authInterval  = 5 * time.Minute
	retryCeiling  = 290 * time.Second
	// shortRetries keeps the wait at 16 seconds, for what has a deadline and
	// for a server that cannot be reached. The console calls a host silent
	// after five minutes: 35 seconds since its last poll, an outage of four
	// minutes, a request that hangs for 10 seconds and this wait just fit.
	shortRetries  = 3
	longRetries   = 8 // the first at the ceiling
	renewBefore   = 20 * 24 * time.Hour
	maxLease      = 120
	maxAgentLease = 300
)

// Request and Reply are the control channel. The platform retains the TLS key,
// current lease, artifact, and pending report, and exposes only control data.
type Request struct {
	Action          string `json:"action"`
	Proposal        string `json:"proposal,omitempty"`
	RequestTags     string `json:"request_tags,omitempty"`
	Destination     string `json:"destination,omitempty"` // optional request_certificate hint only
	Version         string `json:"version,omitempty"`
	BudgetMS        int64  `json:"budget_ms,omitempty"`
	Mode            string `json:"mode,omitempty"`
	LegacyMode      string `json:"legacy_mode,omitempty"`
	AgentUpdates    bool   `json:"agent_updates,omitempty"`
	UpdateID        string `json:"update_id,omitempty"`
	RolledBack      bool   `json:"rolled_back,omitempty"`
	Committed       bool   `json:"committed,omitempty"`
	RollbackRefused bool   `json:"rollback_refused,omitempty"`
	// AgentRoot is what a poll says about the root of the host's tenant (ready,
	// or why the last change failed), and with "root" the root to change to.
	AgentRoot string `json:"agent_root,omitempty"`
}

type Reply struct {
	Status       int           `json:"status"`
	RetryAfter   int           `json:"retry_after"`
	LeaseSeconds int           `json:"lease_seconds"`
	Expiry       time.Time     `json:"expiry"`
	Hostname     string        `json:"hostname"`
	Server       string        `json:"server"`
	Mode         string        `json:"mode"`
	LegacyMode   string        `json:"legacy_mode"`
	ConsoleURL   string        `json:"console_url"`
	Held         bool          `json:"held"`
	Settle       bool          `json:"settle"` // an open service change waited for this mode and these roles
	HasReport    bool          `json:"has_report"`
	Failed       bool          `json:"failed"`
	Failure      string        `json:"failure"`
	UpdatePolicy string        `json:"update_policy"`
	UpdateAck    string        `json:"update_ack"`
	Update       *updateTarget `json:"update"`
	// LdapsInitialize is the phase of an unfinished first LDAPS setup the
	// Windows payload records on this host (intent, written or recovering),
	// "" when none is open. Local status only: the payload refuses to fetch an
	// agent while one is open, and the server does not offer one.
	LdapsInitialize string `json:"ldaps_initialize"`
	RequestScope    string `json:"request_scope,omitempty"`
	// Neither RequestDecisions nor RequestCode reaches Status or logs.
	RequestDecisions    string `json:"request_decisions,omitempty"`
	RequestCode         string `json:"request_code,omitempty"`
	RequestDestinations string `json:"request_destinations,omitempty"`
	RequestStatus       string `json:"request_status,omitempty"`
	// SuggestionsOff: the answer listed "auto" alone. The server adds the
	// certificate store whenever it lets this computer suggest a destination.
	SuggestionsOff bool `json:"-"`
	// AgentRoot of a poll is the root of the host's tenant, offered to an agent
	// that still uses the installation's. RootFailure says why "root" did not
	// reach the server over it: connection, certificate or clock.
	AgentRoot   string `json:"agent_root,omitempty"`
	RootFailure string `json:"root_failure,omitempty"`
	// ClockOffset is how many seconds this computer's clock is ahead of the
	// server's, negative when it is behind, and 0 while that does not matter.
	ClockOffset int64 `json:"clock_offset,omitempty"`
}

const (
	offerOff     = "off"     // VERNIMP takes no suggestions from this computer.
	offerAccount = "account" // Only a local Windows administrator can suggest.
)

// Exchange serially runs one command. Errors mean the local backend failed.
// HTTP and transient transport failures use Reply so the loop can retry them.
// "clock" is one of the latter: what the server sent is not valid at this
// computer's time and otherwise right.
type Exchange func(Request, time.Duration) (Reply, error)

type Status struct {
	Hostname     string    `json:"hostname"`
	Server       string    `json:"server"`
	Mode         string    `json:"mode"`
	UpdatePolicy string    `json:"update_policy"`
	ConsoleURL   string    `json:"console_url,omitempty"`
	Version      string    `json:"version"`
	LastContact  time.Time `json:"last_contact,omitzero"`
	Condition    string    `json:"condition"`
	// Local capability only. It says nothing about the server's request policy.
	DirectRequests  bool `json:"direct_requests,omitempty"`
	RequestTracking bool `json:"request_tracking,omitempty"`
	// Only the authorized interactive tray can read this sign-in's receipts.
	RequestHistory bool `json:"request_history,omitempty"`
	// Only the installed tray of a local administrator receives the list and scope.
	RequestScope        string `json:"request_scope,omitempty"`
	RequestDestinations string `json:"request_destinations,omitempty"`
	// Why the list is missing, where this service knows it: offerOff or
	// offerAccount. Display only. An older service leaves it out.
	RequestOffer string `json:"request_offer,omitempty"`
	// Latest device request for this host. Independent of a particular send.
	RequestStatus string `json:"request_status,omitempty"`
	// LdapsSetup: the phase of an unfinished first LDAPS setup on this host,
	// as the last reply of the Windows payload said; "" for none.
	LdapsSetup string `json:"ldaps_setup,omitempty"`
	// Local status pipe only. The Windows service observes the host's decision
	// on each read. A missing or unreadable decision has no default.
	ADCSConsent string `json:"adcs_consent,omitempty"`
	// ClockOffset as in Reply, from the last answer of the server.
	ClockOffset int64 `json:"clock_offset,omitempty"`
	// StopExit is the exit code of a stopped service. Only the tray sets it.
	StopExit uint32 `json:"-"`
}

// ClockOff is ClockOffset as a duration.
func (s Status) ClockOff() time.Duration { return time.Duration(s.ClockOffset) * time.Second }

func (s Status) JSON() []byte {
	raw, _ := json.Marshal(s)
	return raw
}

type Loop struct {
	clock         clock.Clock
	exchange      Exchange
	expiry        time.Time
	renewAt       time.Time
	failures      int
	auth          int
	recovering    bool // the server refused the identity: renew takes the place of poll
	refused       bool
	held          bool
	modeAnnounced bool
	legacyMode    string
	updater       agentUpdater
	updateLog     func(string)
	requests      requestCodes
	tracking      requestLookups
	// Optional Windows tray work runs on this goroutine only during the
	// idle wait after a successful poll with no lease or pending update.
	idle func(context.Context, time.Duration) (time.Duration, error)
	// soon is the pause that the server asked for after the last poll, in
	// nanoseconds, zero for the usual one. An agent of an AD CS CA for devices
	// waits at the server instead of here. The tray pipe reads it too.
	soon     atomic.Int64
	settleAt time.Time // in that rhythm, not before

	// The change to the root of the host's tenant: what the next poll says about
	// it, "" for a backend that cannot change, and when to try again.
	root         string
	rootFailures int
	rootAt       time.Time

	mu     sync.Mutex
	status Status
}

func NewLoop(c clock.Clock, exchange Exchange, version string, initial Reply) *Loop {
	return &Loop{
		clock: c, exchange: exchange, expiry: initial.Expiry, held: initial.Held, legacyMode: consoleMode(initial.LegacyMode),
		status: Status{
			Hostname: initial.Hostname, Server: initial.Server,
			Version: version, Condition: "connecting", LdapsSetup: ldapsSetupPhase(initial.LdapsInitialize),
		},
	}
}

func (l *Loop) Status() Status {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.status
	if s.Condition == "connected" && l.clock.Now().Sub(s.LastContact) > 15*time.Minute {
		s.Condition = "disconnected"
	}
	if s.RequestDestinations != "" || s.RequestOffer != "" {
		if code, _ := l.RequestCode(); code == "" {
			s.RequestDestinations = ""
			s.RequestOffer = ""
			s.RequestScope = ""
		}
	}
	return s
}

// RequestCode returns the request code of the latest successful poll until
// its local expiry. Only the dedicated local request channel serves it.
func (l *Loop) RequestCode() (string, time.Time) {
	return l.requests.current(l.clock.Now())
}

func (l *Loop) publish(update func(*Status)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	update(&l.status)
}

func (l *Loop) condition(condition string) {
	l.publish(func(s *Status) { s.Condition = condition })
}

func (l *Loop) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		delay, err := l.cycle(ctx)
		if err != nil {
			return err
		}
		if l.clock.Sleep(ctx, delay) != nil {
			break
		}
	}
	return nil
}

func idleDelay() time.Duration {
	return (30 + time.Duration(rand.IntN(6))) * time.Second
}

// waitsAtServer says that the server holds the polls of this agent.
func (l *Loop) waitsAtServer() bool { return l.soon.Load() > 0 }

// pause is the wait after a poll that brought no work. The server can only
// shorten it.
func (l *Loop) pause() time.Duration {
	if d := time.Duration(l.soon.Load()); d > 0 {
		return d
	}
	return idleDelay()
}

// retryDelay is the one wait after everything that is not an answer to work
// with, whether the server refused, was too busy or did not answer. It doubles
// up to just under five minutes: a refused host is back within five minutes, and
// 500 behind one address ask less often than the server allows that address.
func retryDelay(failures, retryAfter int) time.Duration {
	high := min(retryCeiling, 2*time.Second<<min(failures, longRetries))
	return max(high-rand.N(min(high/2, time.Minute)), time.Duration(min(retryAfter, 600))*time.Second)
}

func unauthorized(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

// refusal is the condition after a refused poll. While the clock of this host is
// behind, it does not notice that its identity has ended by the server's time.
func refusal(answer Reply, expiry, now time.Time) string {
	if answer.Status == http.StatusUnauthorized && answer.ClockOffset < 0 &&
		!now.Add(-time.Duration(answer.ClockOffset)*time.Second).Before(expiry) {
		return "clock_wrong"
	}
	return "authentication_refused"
}

func (l *Loop) call(action string, budget time.Duration) (Reply, error) {
	return l.command(Request{Action: action}, budget)
}

func (l *Loop) command(req Request, budget time.Duration) (Reply, error) {
	req.BudgetMS = budget.Milliseconds()
	answer, err := l.exchange(req, budget+5*time.Second)
	if err != nil {
		return Reply{}, err
	}
	switch answer.Failure {
	case "", "transport", "clock", "local_maintenance":
		switch req.Action {
		case "claim", "poll", "renew", "root":
			l.publish(func(s *Status) { s.ClockOffset = answer.ClockOffset })
		}
		return answer, nil
	default:
		return Reply{}, workerStop(answer.Failure)
	}
}

func (l *Loop) cycle(ctx context.Context) (time.Duration, error) {
	if l.expiry.IsZero() {
		return l.claim()
	}
	sent := l.clock.Now()
	if !sent.Before(l.expiry) {
		return l.recoverIdentity("identity_expired")
	}
	req := Request{Action: "poll", Version: l.status.Version, AgentRoot: l.root, RequestTags: l.tracking.query(sent)}
	var update updatePoll
	if l.updater != nil {
		var err error
		update, err = l.updater.poll()
		if err != nil {
			l.logUpdate("update_reconciliation_failed")
			return 0, err
		}
		if update.Paused {
			l.condition("updating_agent")
			return 2 * time.Second, nil
		}
		req.AgentUpdates, req.UpdateID, req.RolledBack, req.Committed = true, update.ID, update.RolledBack, update.Committed
		req.RollbackRefused = update.RollbackRefused
		if update.ID != "" { // a trial that reaches the server too late is undone
			l.failures = min(l.failures, shortRetries-1)
		}
	}
	if l.recovering {
		return l.recoverIdentity("authentication_refused")
	}
	if l.modeAnnounced {
		req.LegacyMode = l.legacyMode
	}
	answer, err := l.command(req, requestBudget)
	l.tracking.observe(req.RequestTags, answer, l.clock.Now())
	if err != nil {
		return 0, err
	}
	l.requests.observePoll(answer, l.clock.Now())
	l.soon.Store(0)
	if answer.Status == http.StatusNoContent && answer.RetryAfter > 0 {
		l.soon.Store(int64(time.Duration(min(answer.RetryAfter, 30)) * time.Second))
	}
	if answer.Status != http.StatusOK && answer.Status != http.StatusNoContent {
		l.publish(func(s *Status) {
			s.RequestDestinations, s.RequestOffer, s.RequestStatus, s.RequestScope = "", "", "", ""
		})
	}
	switch answer.Status {
	case http.StatusBadRequest:
		// A server rollback after capability discovery can reject the
		// optional field. Rediscover before sending it again.
		l.modeAnnounced = false
		return l.backoff(answer), nil
	case http.StatusUnauthorized:
		l.recovering = true // the next request asks for a new identity
		l.condition(refusal(answer, l.expiry, l.clock.Now()))
		return l.wait(answer), nil
	case http.StatusForbidden:
		l.condition("authentication_refused")
		return l.wait(answer), nil
	case http.StatusConflict:
		l.failures = 0
		l.condition("server_hold")
		return idleDelay(), nil
	case http.StatusTooManyRequests:
		return l.wait(answer), nil
	case http.StatusOK, http.StatusNoContent:
		l.failures = 0
		l.held = answer.Held
		mode := consoleMode(answer.Mode)
		l.modeAnnounced = mode != ""
		if l.modeAnnounced && req.LegacyMode != "" {
			l.legacyMode = ""
		}
		l.publish(func(s *Status) {
			s.Mode = mode
			s.UpdatePolicy = updatePolicy(answer.UpdatePolicy)
			s.ConsoleURL = consoleOrigin(answer.ConsoleURL)
			s.RequestDestinations = answer.RequestDestinations
			s.RequestOffer = ""
			if answer.SuggestionsOff {
				s.RequestOffer = offerOff
			}
			s.RequestScope = answer.RequestScope
			s.RequestStatus = answer.RequestStatus
			s.LastContact = l.clock.Now().UTC()
			s.Condition = l.connectedCondition()
			s.LdapsSetup = ldapsSetupPhase(answer.LdapsInitialize)
		})
	default:
		return l.backoff(answer), nil
	}
	if update.ID != "" {
		if answer.Status == http.StatusOK {
			// A trial or rollback reports only the running image. Discard
			// any offer if the server failed to synchronize with that plan.
			if _, err := l.call("finish", requestBudget); err != nil {
				l.logUpdate("update_lease_finish_failed")
				return 0, err
			}
		}
		if update.RollbackRefused && answer.UpdateAck != update.ID {
			// A server from before refusal reporting ignores the new header.
			// Let ordinary polls continue after a successful exchange.
			l.logUpdate("update_rollback_refusal_unconfirmed")
		}
		if answer.UpdateAck == update.ID || update.RollbackRefused {
			if err := l.updater.acknowledge(update); err != nil {
				l.logUpdate("update_acknowledgement_failed")
				return 0, err
			}
		}
		return 2 * time.Second, nil
	}
	if answer.Status == http.StatusOK {
		limit := maxLease
		if answer.Update != nil {
			limit = maxAgentLease
		}
		if answer.LeaseSeconds < 1 || answer.LeaseSeconds > limit {
			if answer.Update != nil {
				l.logUpdate("update_lease_duration_invalid")
			}
			return 0, errors.New("agent received invalid lease duration")
		}
		deadline := sent.Add(time.Duration(answer.LeaseSeconds-2) * time.Second)
		if answer.Update != nil {
			return l.softwareLease(ctx, deadline, answer)
		}
		return 0, l.lease(ctx, deadline, consoleMode(answer.Mode))
	}
	// Reading the unfinished changes back is work for the computer. It keeps its
	// interval when the polls come sooner.
	if answer.Settle && ctx.Err() == nil && !(l.waitsAtServer() && sent.Before(l.settleAt)) {
		l.settleAt = sent.Add(30 * time.Second)
		settled, err := l.call("settle", requestBudget)
		if err != nil {
			return 0, err
		}
		if settled.Failure == "" {
			l.held = settled.Held
			l.condition(l.connectedCondition())
		}
	}
	if l.expiry.Sub(sent) < renewBefore && !sent.Before(l.renewAt) && ctx.Err() == nil {
		return l.renew()
	}
	if answer.AgentRoot != "" && l.root != "" && update.ID == "" && !sent.Before(l.rootAt) && ctx.Err() == nil {
		return l.changeRoot(answer.AgentRoot)
	}
	if l.idle != nil {
		return l.idle(ctx, l.pause())
	}
	return l.pause(), nil
}

func (l *Loop) softwareLease(ctx context.Context, deadline time.Time, answer Reply) (time.Duration, error) {
	code := ""
	policy := updatePolicy(answer.UpdatePolicy)
	switch {
	case l.updater == nil:
		code = "update_updater_unavailable"
	case ctx.Err() != nil:
		code = "update_service_stopping"
	case !l.clock.Now().Before(deadline):
		code = "update_lease_expired"
	case policy != "manual" && policy != "automatic":
		code = "update_policy_refused"
	default:
		l.condition("updating_agent")
		if l.updater.stage(*answer.Update, deadline) != nil {
			code = "update_stage_refused"
		}
	}
	if code != "" {
		l.condition("update_failed")
		l.logUpdate(code)
	} else {
		l.logUpdate("update_watchdog_requested")
	}
	if _, err := l.call("finish", requestBudget); err != nil {
		l.logUpdate("update_lease_finish_failed")
		return 0, err
	}
	return 2 * time.Second, nil
}

func (l *Loop) logUpdate(code string) {
	if l.updateLog != nil {
		l.updateLog(code)
	}
}

// ldapsSetupPhase keeps only the phases the payload records.
func ldapsSetupPhase(phase string) string {
	switch phase {
	case "intent", "written", "recovering":
		return phase
	}
	return ""
}

func (l *Loop) connectedCondition() string {
	switch {
	case l.held:
		return "local_hold"
	case l.refused:
		return "operation_refused"
	case l.status.ClockOffset != 0:
		return "clock_wrong"
	case l.expiry.Sub(l.clock.Now()) < renewBefore:
		return "identity_expiring"
	default:
		return "connected"
	}
}

func (l *Loop) backoff(answer Reply) time.Duration {
	l.condition("disconnected")
	if answer.Failure == "clock" {
		l.condition("clock_wrong")
	}
	return l.wait(answer)
}

// wait counts until a poll succeeds. A refused host starts with the long waits:
// it needs a person or a new identity, and every refusal takes from what the
// server allows the healthy hosts behind the same address. Without an answer
// nothing is taken, so the waits stay short.
func (l *Loop) wait(answer Reply) time.Duration {
	l.failures++
	switch {
	case unauthorized(answer.Status) || answer.Status == http.StatusConflict:
		l.failures = max(l.failures, longRetries)
	case answer.Status == 0:
		l.failures = min(l.failures, shortRetries)
	}
	return retryDelay(l.failures, answer.RetryAfter)
}

func (l *Loop) claim() (time.Duration, error) {
	if l.auth >= 3 {
		return authInterval, nil
	}
	answer, err := l.call("claim", requestBudget)
	if err != nil {
		return 0, err
	}
	if unauthorized(answer.Status) {
		l.auth++
		l.condition("authentication_refused")
		return claimInterval, nil
	}
	l.auth = 0
	switch answer.Status {
	case http.StatusOK:
		if answer.Expiry.IsZero() {
			return 0, errors.New("agent claim has no certificate expiry")
		}
		l.expiry = answer.Expiry
		l.condition("connecting")
		return 0, nil
	case http.StatusAccepted:
		l.failures = 0
		l.condition("pending_enrolment")
		return claimInterval, nil
	case http.StatusTooManyRequests:
		l.condition("pending_enrolment")
		return max(claimInterval, l.wait(answer)), nil
	default:
		return l.backoff(answer), nil
	}
}

func (l *Loop) renew() (time.Duration, error) {
	l.renewAt = l.clock.Now().Add(time.Hour)
	answer, err := l.call("renew", requestBudget)
	if err != nil {
		return 0, err
	}
	switch {
	case unauthorized(answer.Status):
		l.condition("authentication_refused")
		return l.wait(answer), nil
	case answer.Status == http.StatusOK:
		if answer.Expiry.IsZero() {
			return 0, errors.New("agent renewal has no certificate expiry")
		}
		l.expiry = answer.Expiry
		l.condition(l.connectedCondition())
	case answer.Status == http.StatusTooManyRequests:
		retry := l.clock.Now().Add(time.Duration(answer.RetryAfter) * time.Second)
		if retry.After(l.renewAt) {
			l.renewAt = retry
		}
	case answer.Status >= 500, answer.Status == 0:
		return l.backoff(answer), nil
	}
	return l.pause(), nil
}

// recoverIdentity asks for a new identity with one that the server does not
// accept for work. The server decides what the host gets: a new identity, or
// nothing until an administrator has looked at it.
func (l *Loop) recoverIdentity(condition string) (time.Duration, error) {
	answer, err := l.call("renew", requestBudget)
	if err != nil {
		return 0, err
	}
	switch {
	case answer.Status == http.StatusOK && !answer.Expiry.IsZero():
		l.expiry, l.recovering = answer.Expiry, false
		l.condition("connecting")
		return 2 * time.Second, nil
	case answer.Status == http.StatusConflict:
		condition = "server_hold"
	case answer.Status == http.StatusTooManyRequests, answer.Status >= 500, answer.Status == 0:
		return l.backoff(answer), nil
	}
	l.condition(condition)
	return l.wait(answer), nil
}

// changeRoot moves the agent to the root of its host's tenant. Until the backend
// has a new identity from there and has stored both, everything stays as it was.
func (l *Loop) changeRoot(offer string) (time.Duration, error) {
	answer, err := l.command(Request{Action: "root", AgentRoot: offer}, requestBudget)
	if err != nil {
		return 0, err
	}
	if answer.Status == http.StatusOK && !answer.Expiry.IsZero() {
		l.expiry, l.root, l.rootFailures = answer.Expiry, "ready", 0
		return 2 * time.Second, nil
	}
	switch {
	case answer.Status != 0:
		l.root = "refused"
	case answer.RootFailure == "certificate", answer.RootFailure == "clock":
		l.root = answer.RootFailure
	default:
		l.root = "connection"
	}
	l.rootAt = l.clock.Now().Add(min(time.Minute<<min(l.rootFailures, 6), time.Hour))
	l.rootFailures++
	return l.pause(), nil
}

func (l *Loop) lease(ctx context.Context, deadline time.Time, mode string) (err error) {
	defer func() {
		_, finishErr := l.call("finish", requestBudget)
		err = errors.Join(err, finishErr)
	}()
	left := deadline.Sub(l.clock.Now())
	if ctx.Err() != nil || left < time.Millisecond {
		return nil
	}
	if mode == "" {
		mode = modeInspect
	}
	answer, err := l.command(Request{Action: "execute", Mode: mode}, left)
	if err != nil || !answer.HasReport {
		return err
	}
	l.refused, l.held = answer.Failed, answer.Held
	l.publish(func(s *Status) {
		s.Condition = l.connectedCondition()
		s.LdapsSetup = ldapsSetupPhase(answer.LdapsInitialize)
	})
	for failures := 1; ; failures++ {
		left = deadline.Sub(l.clock.Now())
		if left <= 100*time.Millisecond {
			return nil
		}
		answer, err = l.call("report", min(left, requestBudget))
		if err != nil || answer.Status == http.StatusNoContent {
			return err
		}
		if unauthorized(answer.Status) {
			l.condition("authentication_refused")
			return nil
		}
		if answer.Status > 0 && answer.Status != http.StatusTooManyRequests && answer.Status < 500 {
			return nil
		}
		delay := retryDelay(min(failures, shortRetries), answer.RetryAfter)
		if delay >= deadline.Sub(l.clock.Now()) || l.clock.Sleep(ctx, delay) != nil {
			return nil
		}
	}
}
