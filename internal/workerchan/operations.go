package workerchan

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/keyuse"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	passwordPurpose = "worker-pfx-password"
	SilentCondition = "host_silent"
	LeaseCondition  = "worker_lease_unknown"
	SilentAfter     = 5 * time.Minute
)

type record struct {
	id, host, job, delivery, state, raw, result, status, lease string
	expires, offered                                           int64
	artifact, password                                         sql.NullString
}

const opCols = `id,host_id,job_id,COALESCE(delivery_id,''),state,operation,result,reported_status,lease,expires_ms,artifact_digest,password_secret_id,offered_ms`

// An invalidated live lease may still be executing on the agent. Do not give
// it new work (even read-back) until the original deadline.
const openLease = `(state='leased' OR (state='unknown' AND lease<>'' AND expires_ms>?))`

func scanOp(row interface{ Scan(...any) error }) (record, error) {
	var r record
	err := row.Scan(&r.id, &r.host, &r.job, &r.delivery, &r.state, &r.raw, &r.result, &r.status, &r.lease, &r.expires, &r.artifact, &r.password, &r.offered)
	return r, err
}

func (r record) operation() (Operation, error) {
	var o Operation
	if json.Unmarshal([]byte(r.raw), &o) != nil || o.Validate() != nil {
		return o, ErrUnavailable
	}
	return o, nil
}

func (c *Channel) erase(ctx context.Context, tx *sql.Tx, r record) error {
	if _, err := tx.ExecContext(ctx, `UPDATE worker_operations SET artifact_digest=NULL,password_secret_id=NULL WHERE id=?`, r.id); err != nil {
		return err
	}
	if r.password.Valid {
		_, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE id=?`, r.password.String)
		return err
	}
	return nil
}

// invalidate is called only with fixed internal SQL predicates. Once a lease
// disappears its outcome is unknown and its credentials are destroyed.
func (c *Channel) invalidate(ctx context.Context, tx *sql.Tx, predicate string, args ...any) error {
	rows, err := tx.QueryContext(ctx, `SELECT `+opCols+` FROM worker_operations WHERE state IN ('offered','leased') AND (`+predicate+`)`, args...)
	if err != nil {
		return err
	}
	var expired []record
	for rows.Next() {
		r, err := scanOp(rows)
		if err != nil {
			rows.Close()
			return err
		}
		expired = append(expired, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, r := range expired {
		if err := c.erase(ctx, tx, r); err != nil {
			return err
		}
		if r.lease == "" {
			op, err := r.operation()
			if err == nil && op.Enrollment != nil {
				// No agent obtained this offer. Journal a local conclusion so
				// there is no unknown external effect to hold future updates.
				result, _ := json.Marshal(EnrollmentResult{State: "not_leased", RequestID: op.Enrollment.RequestID})
				if _, err := tx.ExecContext(ctx, `UPDATE worker_operations SET state='reported',result=?,reported_status='ok' WHERE id=?`, string(result), r.id); err != nil {
					return err
				}
				continue
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE worker_operations SET state='unknown' WHERE id=?`, r.id); err != nil {
			return err
		}
		if r.state == "leased" {
			if err := c.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "worker.lease_unknown", ObjectType: "worker_host", ObjectID: r.host,
				Detail: map[string]any{"operation": r.id, "job": r.job}}); err != nil {
				return err
			}
			if err := c.Audit.RaiseAlertWithEvidence(ctx, tx, "worker_host", r.host, LeaseCondition, "A worker lease ended without an accepted report; read back before repeating any change.", map[string]any{"operation": r.id, "job": r.job}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Channel) expire(ctx context.Context, tx *sql.Tx) error {
	return c.invalidate(ctx, tx, `(state='leased' AND expires_ms<=?) OR job_id IN (SELECT id FROM jobs WHERE state NOT IN ('queued','running'))`, store.Ms(c.Clock.Now()))
}

// silent reports whether a host has not polled for SilentAfter. The time
// before this server started does not count: no host could report then.
func (c *Channel) silent(h Host) bool {
	last := h.LastSeen
	if last.IsZero() {
		last = h.Created
	}
	if c.Started.After(last) {
		last = c.Started
	}
	return !c.Clock.Now().Before(last.Add(SilentAfter))
}

// Sweep opens one alert per silent host and destroys credentials when leases
// end, even when no worker or delivery is asking to use the channel.
func (c *Channel) Sweep(ctx context.Context) error {
	hosts, err := c.Hosts(ctx)
	if err != nil {
		return err
	}
	return c.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := c.expire(ctx, tx); err != nil {
			return err
		}
		if paused, err := backup.Quarantined(ctx, tx); err != nil || paused {
			return err
		}
		if err := c.expireAgentUpdates(ctx, tx); err != nil {
			return err
		}
		if err := c.identityAlerts(ctx, tx, hosts); err != nil {
			return err
		}
		for _, old := range hosts {
			if old.State != "active" || !c.silent(old) {
				continue
			}
			h, err := get(ctx, tx, old.ID)
			if err != nil {
				return err
			}
			if h.State != "active" || !c.silent(h.Host) {
				continue
			}
			last := "never"
			if !h.LastSeen.IsZero() {
				last = h.LastSeen.UTC().Format(time.RFC3339)
			}
			message := "The computer does not report; deliveries wait until its agent reports again. Last seen: " + last + "."
			evidence := map[string]any{"lastSeen": last}
			if !c.addressAllowed(h.Host) {
				message = "Requests of this computer are refused because its address " + h.Address + " is in no network that is allowed for its environment. Deliveries wait. Last seen: " + last + "."
				evidence["address"] = h.Address
			}
			if !c.Clock.Now().Before(h.NotAfter) {
				why := cause.Cause{Code: cause.HostIdentityExpired, Evidence: h.identityEvidence(c.Clock.Now())}
				if c.Trouble(h.Host) == "copied" {
					why = copiedCause(h.Host)
				}
				message = cause.Sentence(why, false) + " Last seen: " + last + "."
				maps.Copy(evidence, why.Evidence)
				evidence["cause"] = why.Code
			}
			if h.ClockOff != 0 {
				message += " " + h.ClockWords()
			}
			var unchanged bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type='worker_host' AND object_id=? AND condition=? AND state='open' AND message=?)`, h.ID, SilentCondition, message).Scan(&unchanged); err != nil {
				return err
			}
			if unchanged {
				continue
			}
			if err := c.Audit.RaiseAlertWithEvidence(ctx, tx, "worker_host", h.ID, SilentCondition, message, evidence); err != nil {
				return err
			}
			// What many silent computers have in common is read from their alerts.
			facts := map[string]any{}
			if address := evidence["address"]; address != nil {
				facts["address"] = address
			}
			if err := store.SetAlertEvidence(ctx, tx, "worker_host", h.ID, SilentCondition, facts); err != nil {
				return err
			}
		}
		return nil
	})
}

// identityAlerts reports an agent identity that was not renewed while it still
// works, and once more after it is lost. At most one of the two is open, and
// neither while something else comes first.
func (c *Channel) identityAlerts(ctx context.Context, tx *sql.Tx, hosts []Host) error {
	rows, err := tx.QueryContext(ctx, `SELECT object_id,condition,message FROM alerts WHERE object_type='worker_host' AND state='open' AND condition IN (?,?,?)`,
		cause.HostIdentityExpiring, cause.HostIdentityExpired, cause.HostIdentityCopied)
	if err != nil {
		return err
	}
	defer rows.Close()
	open := map[[2]string]string{}
	for rows.Next() {
		var key [2]string
		var message string
		if err := rows.Scan(&key[0], &key[1], &message); err != nil {
			return err
		}
		open[key] = message
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	due := func(h Host) string {
		switch c.Trouble(h) {
		case "copied", "restore": // their own alert says what to do first
			return ""
		case "setup", "reinstate", "returns":
			return cause.HostIdentityExpired
		}
		if h.State == "active" && h.NotAfter.Sub(c.Clock.Now()) < IdentityNotice {
			return cause.HostIdentityExpiring
		}
		return ""
	}
	says := func(h Host, code string) (string, map[string]any) {
		why := cause.Cause{Code: code, Evidence: h.identityEvidence(c.Clock.Now())}
		return cause.Sentence(why, false), why.Evidence
	}
	for _, old := range hosts {
		h, want := old, due(old)
		if message, _ := says(old, want); want != "" && open[[2]string{old.ID, want}] != message {
			current, err := get(ctx, tx, old.ID) // it may have renewed since the list was read
			if err != nil {
				return err
			}
			if h, want = current.Host, due(current.Host); want != "" {
				message, evidence := says(h, want)
				if err := c.Audit.RaiseAlertWithEvidence(ctx, tx, "worker_host", h.ID, want, message, evidence); err != nil {
					return err
				}
			}
		}
		for _, condition := range []string{cause.HostIdentityExpiring, cause.HostIdentityExpired, cause.HostIdentityCopied} {
			if condition == cause.HostIdentityCopied && h.copiedLately(c.Clock.Now()) {
				continue
			}
			if condition != want && open[[2]string{h.ID, condition}] != "" {
				if err := c.Audit.CloseAlert(ctx, tx, "worker_host", h.ID, condition); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Call returns a retained result or offers the next ordered call after the
// engine recorded intent. It does not wait on a goroutine or keep a key open.
func (c *Channel) Call(ctx context.Context, connectionID string, o Operation) (json.RawMessage, error) {
	// Removal remains disabled until a retention policy can prove that a
	// candidate is ours, unused, and not either protected fingerprint.
	if o.Kind == RemoveOld {
		return nil, remote.Errorf(remote.Terminal, "worker certificate removal is not enabled")
	}
	if o.Validate() != nil {
		return nil, remote.Errorf(remote.Terminal, "invalid typed operation")
	}
	call, ok := engine.NextExternalCall(ctx)
	if !ok {
		return nil, remote.Errorf(remote.Terminal, "live worker inventory requires a journaled delivery or host inspection")
	}
	return c.call(ctx, connectionID, o, call)
}

func (c *Channel) call(ctx context.Context, connectionID string, o Operation, call engine.ExternalCall) (json.RawMessage, error) {
	raw, _ := json.Marshal(o)
	prefix := fmt.Sprintf("%s/%d/%s/%d/%t/", call.JobID, call.JobAttempt, call.Step, call.Attempt, call.Reconciling)
	key := fmt.Sprintf("%s%d/%x", prefix, call.Index, sha256.Sum256(raw))
	var r record
	var h identity
	var ahead bool
	var later error
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		h, err = scanIdentity(tx.QueryRowContext(ctx, `SELECT `+hostCols+` FROM worker_hosts WHERE connection_id=?`, connectionID))
		if err != nil {
			return err
		}
		if err := h.deliveryStatus(c.Clock.Now()); err != nil {
			return err
		}
		if !h.acceptsBindings(o) {
			return remote.Errorf(remote.Terminal, "the host platform does not support this worker binding")
		}
		if err := h.checkKnownKinds(o); err != nil {
			return err
		}
		if initializationKind(o.Kind) && !h.Host.SupportsBindingInitialization() {
			return remote.Errorf(remote.Terminal, "%s", ErrInitializationUnsupported.Error())
		}
		if !readOnly(o.Kind) {
			if err := h.requireDelivery(); err != nil {
				return err
			}
		}
		if o.needsLocalKeys() && h.NoLocalKeys() != "" {
			later = h.localKeyWait()
			return nil
		}
		if err = c.expire(ctx, tx); err != nil {
			return err
		}
		r, err = scanOp(tx.QueryRowContext(ctx, `SELECT `+opCols+` FROM worker_operations WHERE call_key=? AND host_id=?`, key, h.ID))
		if r.lease == "" && (err == nil || errors.Is(err, sql.ErrNoRows)) {
			if o.Kind == Bind {
				if err := h.CheckBindingPayload(*o.Binding); err != nil {
					return err
				}
			}
			if r.state == "" || r.state == "offered" {
				var failed error
				if later, failed = c.agentWaits(ctx, tx, h.Host, r, call.JobID, o); failed != nil || later != nil {
					return failed
				}
			}
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if o.Kind == ImportPFX {
			// The same import leased in this step attempt at another position
			// is this call: its outcome stands and its key is not sent again.
			r, err = leasedImport(ctx, tx, h.ID, call.JobID, prefix, o.Fingerprint)
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			r = record{}
		}
		// Discard an unleased offer from an interrupted attempt. A leased
		// one may have changed the host; wait for it before reconciling.
		if err = c.invalidate(ctx, tx, `job_id=? AND state='offered' AND substr(call_key,1,?)<>?`, call.JobID, len(prefix), prefix); err != nil {
			return err
		}
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE host_id=? AND `+openLease+`)`, h.ID, store.Ms(c.Clock.Now())).Scan(&ahead); err != nil || ahead {
			return err
		}
		j, err := engine.JobIn(ctx, tx, call.JobID)
		if err != nil {
			return err
		}
		if j.State != engine.JobRunning {
			return ErrInvalid
		}
		var delivery any
		switch j.SubjectType {
		case dnsCertificateSubject, dnsCleanupSubject:
			if o.Kind == CreateRequest {
				if err := c.authorizeKey(ctx, tx, j, h, o); err != nil {
					return err
				}
				break
			}
			if o.Kind != DNSChallenge {
				return ErrInvalid
			}
			if err := c.authorizeDNS(ctx, tx, j, h, *o.DNS); err != nil {
				return err
			}
		case inspectionSubject:
			if o.Root != nil {
				if err := c.authorizeRoot(ctx, tx, j, h, o); err != nil {
					return err
				}
			} else if !inspectionOperation(j, h, o) && !preflightOperation(j, h, o) {
				return ErrInvalid
			}
		case "binding":
			if err := c.authorizePinCurrent(ctx, tx, j, h, o, key); err != nil {
				return err
			}
		case "deployment":
			// A preflight is its own explicit job, or the read that admits the
			// import of a first setup; initialize_binding belongs only to a job
			// admitted for exactly that first setup.
			if o.Kind == DNSChallenge || o.Kind == CreateRequest || (initializationKind(o.Kind) && j.Params["action"] != approval.ActionInitializeBinding) {
				return ErrInvalid
			}
			var id, ownConnection, mode string
			if err := tx.QueryRowContext(ctx, `SELECT d.id,c.connection_profile_id,d.mode FROM deployments d
				JOIN consumers c ON c.id=d.consumer_id WHERE d.id=?`, j.SubjectID).Scan(&id, &ownConnection, &mode); err != nil {
				return err
			}
			if ownConnection != connectionID || (mode != "deploy" && !readOnly(o.Kind)) {
				return ErrInvalid
			}
			delivery = id
			// Under the single-use approval of a first setup, what its reviewed
			// intent does not cover is refused before anything is journaled.
			// The lease (authorize) checks the same scope again.
			if j.Params["action"] == approval.ActionInitializeBinding {
				d, err := store.GetDeployment(ctx, tx, id)
				if err != nil {
					return err
				}
				bindings, err := store.ListBindings(ctx, tx, d.ConsumerID, d.CertificateID)
				if err != nil {
					return err
				}
				if _, err := initializationScope(j, h, o, d.CertificateID, d.VersionID, d.ConsumerID, bindings); err != nil {
					return ErrInvalid
				}
			}
			if o.Kind == ImportPFX {
				imp := pendingImport{host: h.ID, job: call.JobID, delivery: id, op: o, key: callKey{prefix: prefix, index: call.Index}, keyOK: true}
				if err := c.checkImport(ctx, tx, imp, c.Clock.Now()); err != nil {
					return err
				}
			}
		default:
			return ErrInvalid
		}
		id := store.NewID("wop")
		_, err = tx.ExecContext(ctx, `INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms)
			VALUES(?,?,?,?,?,'offered',?,?)`, id, key, h.ID, call.JobID, delivery, string(raw), store.Ms(c.Clock.Now()))
		return err
	})
	var parked *engine.Parked
	switch {
	case err == nil && later != nil:
		return nil, later
	case errors.As(err, &parked):
		return nil, parked
	case errors.Is(err, ErrAuth), errors.Is(err, store.ErrNotFound):
		return nil, remote.Errorf(remote.Terminal, "the enrolled host is unavailable")
	case errors.Is(err, errImportCheck):
		// Nothing was offered. A new step attempt reads first.
		return nil, remote.Errorf(remote.Retryable, "%s", errImportCheck.Error())
	case errors.Is(err, ErrInvalid) || errors.Is(err, ErrConflict):
		if o.Kind == DNSChallenge {
			return nil, remote.Errorf(remote.Terminal, "the Windows DNS worker or record does not match the authorized DNS profile")
		}
		if o.Root != nil {
			return nil, remote.Errorf(remote.Terminal, "the computer or its root no longer matches this job")
		}
		if o.Kind == CreateRequest {
			return nil, remote.Errorf(remote.Terminal, "the key of this certificate cannot be made on the computer now")
		}
		return nil, remote.Errorf(remote.Terminal, "worker delivery does not identify an approved binding")
	case err != nil:
		return nil, remote.Errorf(remote.Retryable, "the worker operation could not be journaled")
	}
	switch r.state {
	case "reported":
		if r.status == "ok" {
			return json.RawMessage(r.result), nil
		}
		if o.Kind == CreateRequest {
			return nil, keyRequestFailure(r.state, r.result, h.Host)
		}
		return nil, reportedOperationFailure(o.Kind, r.result)
	case "unknown":
		if o.Kind == CreateRequest {
			return nil, keyRequestFailure(r.state, "", h.Host)
		}
		if o.Kind == DNSChallenge {
			return nil, cause.With(remote.Errorf(remote.Unknown, "The Windows DNS lease ended without a confirmed result"), cause.DNSWriteUnknown, nil)
		}
		return nil, remote.Errorf(remote.Unknown, "the worker lease outcome is unknown; read back before repeating a change")
	}
	reason := "waiting for the worker operation report"
	if o.Kind == CreateRequest {
		reason = "Waiting for " + h.Label() + " to make the key."
	}
	if ahead {
		reason = "waiting for an earlier worker lease to end before read-back"
	}
	after := 2 * time.Second
	if c.silent(h.Host) {
		reason = "the host is not answering; waiting for it to poll"
		if o.Kind == CreateRequest {
			reason = "Waiting for " + h.Label() + " to make the key. Its agent does not answer."
		}
		after = 10 * time.Second
	}
	return nil, &engine.Wait{After: after, Reason: reason, Free: o.Kind != DNSChallenge}
}

// agentWaits asks whether an operation has to wait that no agent has taken. An
// offer r that has to is withdrawn, so the job asks again and gets the wait. It
// would also stand before the update that an agent needs first.
func (c *Channel) agentWaits(ctx context.Context, tx *sql.Tx, h Host, r record, jobID string, o Operation) (wait, err error) {
	if wait, err = h.importWaits(ctx, tx, jobID, o); err != nil || wait != nil {
		if err == nil && r.id != "" {
			err = c.withdraw(ctx, tx, r, o.Kind, "agent_version")
		}
		return wait, err
	}
	if c.AgentWindow == nil {
		return nil, nil
	}
	if wait, err = c.AgentWindow(ctx, tx, jobID, o); err != nil || wait == nil || r.id == "" {
		return wait, err
	}
	return wait, c.withdraw(ctx, tx, r, o.Kind, "maintenance_window")
}

type Lease struct {
	WindowsRoles          string
	Mode                  string
	AgentPolicy           string
	AgentAck              string
	AgentRollbackOverride string
	ID                    string
	Lease                 string
	Seconds               int
	Operation             Operation
	Password              vault.Secret
	ArtifactToken         vault.Secret
	BindingPasswords      map[string]vault.Secret
	LinuxRemovedReceipts  []string
	LinuxReceiptRetention bool
	// CertificateDetails: this lease is an inspection inventory, so the
	// response advertises CertificateDetailsFeature (see Lease.Features).
	CertificateDetails bool
	// LinuxServices is offered only to a Linux host, for the same inspection.
	LinuxServices bool
	// HeldBindings is offered with an inventory of bindings (see HeldBindingsFeature).
	HeldBindings bool
	// LegacyKey is offered only with an import (see LegacyKeyFeature).
	LegacyKey bool
	// Replaces is set only with an import for the mail services of Exchange. The
	// agent then keeps the certificate out of sight of the programs that search the
	// store, because Exchange uses one as soon as it sees it. And it imports nothing
	// if a connector could not change from this certificate to the new one.
	Replaces *string
	// LDAPSServedNames is offered only for a standalone preflight.
	LDAPSServedNames bool
	// BindingInitialization: this lease is a preflight_binding or an
	// initialize_binding, so the response advertises
	// BindingInitializationFeature (see Lease.Features).
	BindingInitialization bool
	// AgentRoot is the root of the host's tenant, for an agent that can change
	// to it.
	AgentRoot []byte
	// AskAgain is set only without an operation: the agent should poll again at
	// once instead of after its usual pause (see PollHeld).
	AskAgain bool
}

func ready(ctx context.Context, tx *sql.Tx) error {
	paused, err := backup.Quarantined(ctx, tx)
	if err != nil {
		return err
	}
	if paused {
		return ErrConflict
	}
	return nil
}

const activeJob = `EXISTS(SELECT 1 FROM jobs j WHERE j.id=worker_operations.job_id AND j.state IN ('queued','running'))
	AND (delivery_id IS NULL OR EXISTS(SELECT 1 FROM deployments d JOIN consumers c ON c.id=d.consumer_id
	WHERE d.id=worker_operations.delivery_id AND c.paused=0))`

// Authorize at lease and artifact time as well as on the scheduler pass: an
// administrator can pause a consumer or revoke approval while an offer waits.
func (c *Channel) authorize(ctx context.Context, tx *sql.Tx, r record, h identity, o Operation) error {
	if !readOnly(o.Kind) && h.Mode != ModeDeliver {
		return ErrConflict
	}
	if !h.acceptsBindings(o) {
		return ErrConflict
	}
	if !readOnly(o.Kind) && o.Binding != nil && !h.allowsWindowsBinding(o.Binding.Kind, o.Binding.Params) {
		return ErrConflict
	}
	if initializationKind(o.Kind) && !h.Host.SupportsBindingInitialization() {
		return ErrConflict
	}
	if err := authorizeFarm(ctx, tx, h.Host, o); err != nil {
		return err
	}
	j, err := engine.JobIn(ctx, tx, r.job)
	if err != nil {
		return err
	}
	if j.State != engine.JobQueued && j.State != engine.JobRunning {
		return ErrConflict
	}
	if o.Enrollment != nil {
		err := c.authorizeEnrollment(ctx, tx, j, h, o)
		var parked *engine.Parked
		if errors.As(err, &parked) {
			return ErrConflict
		}
		return err
	}
	if o.Kind == CreateRequest {
		if r.delivery != "" {
			return ErrConflict
		}
		return c.authorizeKey(ctx, tx, j, h, o)
	}
	if o.Kind == DNSChallenge {
		if r.delivery != "" {
			return ErrConflict
		}
		err := c.authorizeDNS(ctx, tx, j, h, *o.DNS)
		var parked *engine.Parked
		if errors.As(err, &parked) || errors.Is(err, ErrInvalid) || errors.Is(err, store.ErrNotFound) {
			return ErrConflict
		}
		return err
	}
	if o.Root != nil {
		if r.delivery != "" {
			return ErrConflict
		}
		err := c.authorizeRoot(ctx, tx, j, h, o)
		var parked *engine.Parked
		if errors.As(err, &parked) || errors.Is(err, ErrInvalid) {
			return ErrConflict
		}
		return err
	}
	if r.delivery == "" {
		if j.SubjectType == "binding" {
			var key string
			if err := tx.QueryRowContext(ctx, "SELECT call_key FROM worker_operations WHERE id=?", r.id).Scan(&key); err != nil {
				return err
			}
			return c.authorizePinCurrent(ctx, tx, j, h, o, key)
		}
		if !inspectionOperation(j, h, o) && !preflightOperation(j, h, o) {
			return ErrConflict
		}
		return nil
	}
	if o.Kind == PreflightBinding && j.Params["action"] != approval.ActionInitializeBinding {
		return ErrConflict
	}
	if c.Approvals == nil {
		return ErrUnavailable
	}
	d, err := store.GetDeployment(ctx, tx, r.delivery)
	if err != nil {
		return err
	}
	cn, err := store.GetConsumer(ctx, tx, d.ConsumerID)
	if err != nil {
		return err
	}
	crt, err := store.GetCertificate(ctx, tx, d.CertificateID)
	if err != nil {
		return err
	}
	if cn.ConnectionProfileID != h.ConnectionID || j.SubjectType != "deployment" || j.SubjectID != d.ID || cn.Paused {
		return ErrConflict
	}
	bindings, err := store.ListBindings(ctx, tx, cn.ID, crt.ID)
	if err != nil {
		return err
	}
	if o.Kind == ImportPFX {
		custody, err := store.CertificateKeyCustody(ctx, tx, crt.ID)
		if err != nil {
			return err
		}
		if o.LocalKey != (custody.ConnectionID != "") || o.LocalKey && custody.ConnectionID != h.ConnectionID {
			return ErrConflict
		}
	}
	sc := approval.Scope{Certificate: crt.ID, CAProfile: crt.CAProfileID, Consumer: cn.ID, Connection: h.ConnectionID, WorkerHost: h.ID}
	for _, b := range bindings {
		if o.Kind == ImportPFX && !h.allowsWindowsBinding(b.Kind, b.Params) {
			return ErrConflict
		}
		sc.Bindings = append(sc.Bindings, b.ID)
	}
	// The first setup of a binding is admitted by its own single-use approval
	// only, and initialize_binding by nothing else.
	if j.Params["action"] == approval.ActionInitializeBinding {
		if sc, err = initializationScope(j, h, o, crt.ID, d.VersionID, cn.ID, bindings); err != nil {
			return err
		}
	} else if o.Kind == InitializeBinding {
		return ErrConflict
	}
	if o.Kind == ImportPFX || o.Kind == Bind || o.Kind == InitializeBinding {
		// Revocation can commit between offer, lease and artifact fetch.
		// Putting the previous certificate back selects its fingerprint, not the
		// deployment's version. A leaked key does not stop that.
		if o.Fingerprint != "" {
			if blocked, err := store.FingerprintDeliveryBlocked(ctx, tx, o.Fingerprint); err != nil {
				return err
			} else if blocked {
				return ErrConflict
			}
		}
		if j.Params["action"] != approval.ActionRollback && j.Params["action"] != approval.ActionRollbackCompensating {
			v, err := store.GetVersion(ctx, tx, d.VersionID)
			if err != nil {
				return err
			}
			if !c.Clock.Now().Before(v.NotAfter) {
				return ErrConflict
			}
			if o.Fingerprint == "" || o.Fingerprint == v.Fingerprint {
				if blocked, err := store.VersionDeliveryBlocked(ctx, tx, v.ID); err != nil {
					return err
				} else if blocked {
					return ErrConflict
				}
			}
		}
		places, err := store.ListDeploymentBindings(ctx, tx, d.ID)
		if err != nil {
			return err
		}
		if len(places) == 0 || d.Mode != "deploy" {
			return ErrConflict
		}
		found := false
		for _, p := range places {
			// ImportPFX carries no selectors. A grant may have been withdrawn
			// after planning or even between leasing and the artifact request.
			planned := Binding{Kind: p.Kind, Params: p.Params}
			if o.Kind == ImportPFX && (!h.acceptsBinding(planned) || o.LocalKey && LocalKeyRefusal(p.Kind) != "") {
				return ErrConflict
			}
			current := false
			for _, b := range bindings {
				if p.BindingID == b.ID && bindingKey(planned) == bindingKey(Binding{Kind: b.Kind, Params: b.Params}) {
					current = true
					if o.Binding != nil && bindingKey(*o.Binding) == bindingKey(planned.AgentSelection()) {
						if !h.acceptsBinding(planned) {
							return ErrConflict
						}
						found = true
					}
					break
				}
			}
			if !current {
				return ErrConflict
			}
		}
		if (o.Kind == Bind || o.Kind == InitializeBinding) && !found {
			return ErrConflict
		}
	}
	if _, err := c.Approvals.Check(ctx, tx, j, sc); err != nil {
		var parked *engine.Parked
		if errors.As(err, &parked) {
			return ErrConflict
		}
		return err
	}
	return nil
}

func (c *Channel) Poll(ctx context.Context, p Peer, version string) (Lease, error) {
	return c.PollAgent(ctx, p, version, "")
}

// PollAgent returns the mode read in the same transaction that authorizes a
// lease, including an idle poll. A previous local setting is historical.
func (c *Channel) PollAgent(ctx context.Context, p Peer, version, legacyMode string) (Lease, error) {
	return c.PollBinary(ctx, p, version, legacyMode, AgentPoll{})
}

func (c *Channel) PollBinary(ctx context.Context, p Peer, version, legacyMode string, agentPoll AgentPoll) (Lease, error) {
	if !versionName.MatchString(version) || (legacyMode != "" && legacyMode != ModeInspect && legacyMode != ModeDeliver) {
		return Lease{}, ErrInvalid
	}
	if agentPoll.Linux != nil && (legacyMode != "" || !agentPoll.Linux.Valid()) {
		return Lease{}, ErrInvalid
	}
	if !validRoleReport(agentPoll) || !validADCSPermission(agentPoll.ADCSPermission) || !ValidAgentRoot(agentPoll.Root) || !validTrustRoots(agentPoll.TrustRoots, agentPoll.Linux != nil) || (agentPoll.ADCSPermission != "" && agentPoll.Linux != nil) {
		return Lease{}, ErrInvalid
	}
	if payload := agentPoll.WindowsPayloadVersion; payload != "" && (agentPoll.Linux != nil || !updates.ValidVersion(payload)) {
		return Lease{}, ErrInvalid
	}
	// Use this poll, including a downgrade between offer and lease. A binary
	// agent's own version says nothing about its embedded Windows payload.
	if agentPoll.Linux == nil && agentPoll.LocalKeys {
		polling := Host{AgentVersion: version, AgentUpdateSupported: agentPoll.Supported, WindowsPayloadVersion: agentPoll.WindowsPayloadVersion}
		agentPoll.LocalKeys = polling.payloadFrom(localKeysPayload)
	}
	if !validLinuxReceiptKeys(agentPoll.Linux, agentPoll.LinuxReceiptKeys) || agentPoll.Linux == nil && agentPoll.LinuxReceiptQuarantined {
		return Lease{}, ErrInvalid
	}
	if agentPoll.UpdateID != "" && (!agentPoll.Supported || !validID(agentPoll.UpdateID)) {
		return Lease{}, ErrInvalid
	}
	if ((agentPoll.RolledBack || agentPoll.Committed || agentPoll.RollbackRefused) && agentPoll.UpdateID == "") ||
		(agentPoll.RolledBack && agentPoll.Committed) || (agentPoll.RollbackRefused && (agentPoll.RolledBack || agentPoll.Committed)) {
		return Lease{}, ErrInvalid
	}
	if p.own {
		agentPoll.Root = AgentRootOwn
	}
	var out Lease
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, err := c.peer(ctx, tx, p)
		if err != nil {
			return err
		}
		if err := ready(ctx, tx); err != nil {
			return err
		}
		out.Mode = h.Mode
		out.AgentPolicy = h.AgentUpdatePolicy
		// A downgraded agent cannot confirm that a local veto was lifted.
		// Keep the last explicit veto until a capable agent reports again.
		if h.WindowsRoleReport == rolesBlocked && agentPoll.WindowsRoleReport == "" {
			agentPoll.WindowsRoleReport = rolesBlocked
		}
		if agentPoll.WindowsRoleReport == rolesBlocked {
			agentPoll.LocalKeys = false
		}
		now := c.Clock.Now()
		if _, err = tx.ExecContext(ctx, `UPDATE worker_hosts SET last_seen_ms=?,agent_version=?,receipt_digest=NULL,agent_update_supported=?,windows_payload_version=?,windows_role_report=?,adcs_permission=?,agent_root=?,clock_off_ms=?,trust_roots=?,local_keys=? WHERE id=?`,
			store.Ms(now), version, agentPoll.Supported, agentPoll.WindowsPayloadVersion, agentPoll.WindowsRoleReport, agentPoll.ADCSPermission, agentPoll.Root, clockOffMS(agentPoll.Time, now), agentPoll.TrustRoots, agentPoll.LocalKeys, h.ID); err != nil {
			return err
		}
		// From its first use the current identity is the only one.
		if p.serial == h.serial && (h.previousSerial != "" || !h.identityOpen.IsZero()) {
			if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET previous_serial='',identity_open_ms=0 WHERE id=?`, h.ID); err != nil {
				return err
			}
		}
		out.AgentRoot = c.offerRoot(p, agentPoll.Root)
		h.WindowsRoleReport, h.TrustRoots, h.LocalKeys = agentPoll.WindowsRoleReport, agentPoll.TrustRoots, agentPoll.LocalKeys
		if h.WindowsRoles != "" && h.roleCapable() {
			if !validWindowsRoles(h.WindowsRoles) {
				return ErrConflict
			}
			polling := h.Host
			polling.AgentVersion, polling.AgentUpdateSupported, polling.WindowsPayloadVersion = version, agentPoll.Supported, agentPoll.WindowsPayloadVersion
			out.WindowsRoles = polling.rolesForPayload()
		}
		if h.Linux != nil && (agentPoll.Linux == nil || h.Linux.Arch != agentPoll.Linux.Arch) {
			return ErrConflict
		}
		if agentPoll.Linux != nil {
			if h.Linux == nil && h.AgentVersion != "" {
				return ErrConflict
			}
			scope, err := json.Marshal(agentPoll.Linux)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET linux_scope=? WHERE id=?`, string(scope), h.ID); err != nil {
				return err
			}
			h.Linux = agentPoll.Linux
			out.LinuxReceiptRetention = true
			out.LinuxRemovedReceipts, err = c.linuxReceiptInstructions(ctx, tx, h, agentPoll)
			if err != nil {
				return err
			}
		}
		if legacyMode != "" && h.LegacyLocalMode == "" {
			if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET legacy_local_mode=? WHERE id=? AND legacy_local_mode=''`, legacyMode, h.ID); err != nil {
				return err
			}
			if legacyMode == ModeInspect && h.Mode == ModeDeliver {
				if err := c.narrowLegacyMode(ctx, tx, h); err != nil {
					return err
				}
				h.Mode, out.Mode = ModeInspect, ModeInspect
			}
		}
		if err = c.Audit.CloseAlert(ctx, tx, "worker_host", h.ID, SilentCondition); err != nil {
			return err
		}
		if err := c.Audit.CloseAlert(ctx, tx, "connection_profile", h.ConnectionID, backup.ConditionNotContacted); err != nil {
			return err
		}
		if err = c.expire(ctx, tx); err != nil {
			return err
		}
		if agentPoll.RollbackRefused {
			if c.routes != nil {
				var known bool
				if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_agent_updates WHERE host_id=? AND id=?)`, h.ID, agentPoll.UpdateID).Scan(&known); err != nil {
					return err
				}
				if !known {
					return ErrLease
				}
			}
			// Classify a refusal before expiring this poll's lease. An
			// expiry by an earlier sweep is corrected by the same report.
			if err := c.recordAgentRollbackRefusal(ctx, tx, h.ID, version, agentPoll.UpdateID); err != nil {
				return err
			}
			out.AgentAck = agentPoll.UpdateID
			return c.expireAgentUpdates(ctx, tx)
		}
		if err := c.expireAgentUpdates(ctx, tx); err != nil {
			return err
		}
		if busy, err := c.reconcileAgentUpdate(ctx, tx, h, version, agentPoll, &out); err != nil || busy {
			return err
		}
		r, err := scanOp(tx.QueryRowContext(ctx, `SELECT `+opCols+` FROM worker_operations WHERE host_id=? AND state='offered' AND `+activeJob+`
			AND (? OR json_extract(operation,'$.enrollment') IS NULL)
			AND (? OR json_extract(operation,'$.kind')<>'submit_csr' OR COALESCE(json_extract(operation,'$.enrollment.poll'),0)=0)
			AND (? OR json_extract(operation,'$.kind')<>?)
			AND (? OR json_extract(operation,'$.kind')<>?)
			AND (json_extract(operation,'$.root') IS NULL OR ? AND offered_ms>?)
			AND (? OR json_extract(operation,'$.kind')<>? AND json_extract(operation,'$.local_key') IS NULL)
			AND NOT EXISTS(SELECT 1 FROM worker_operations WHERE host_id=? AND `+openLease+`) ORDER BY offered_ms,id LIMIT 1`,
			h.ID, agentPoll.Enrollment, agentPoll.EnrollmentRecovery, agentPoll.DNSChallenge, DNSChallenge, agentPoll.ADCSPermission != "", ADCSDirectory, agentPoll.TrustRoots != "", store.Ms(now.Add(-trustRootWait)), agentPoll.LocalKeys, CreateRequest, h.ID, store.Ms(now)))
		if errors.Is(err, sql.ErrNoRows) {
			return c.offerAgentUpdate(ctx, tx, h, version, agentPoll, &out)
		}
		if err != nil {
			return err
		}
		o, err := r.operation()
		if err != nil {
			return err
		}
		if o.Kind == RemoveOld {
			return c.invalidate(ctx, tx, `id=?`, r.id)
		}
		if err := c.authorize(ctx, tx, r, h, o); err != nil {
			if errors.Is(err, ErrConflict) {
				return c.invalidate(ctx, tx, `id=?`, r.id)
			}
			return err
		}
		// Check the version on this poll in case the worker downgraded after the offer.
		currentHost := h.Host
		currentHost.AgentVersion = version
		currentHost.AgentUpdateSupported = agentPoll.Supported
		currentHost.WindowsPayloadVersion = agentPoll.WindowsPayloadVersion
		if currentHost.checkKnownKinds(o) != nil || (o.Kind == Bind && currentHost.CheckBindingPayload(*o.Binding) != nil) ||
			(o.Enrollment != nil && o.Enrollment.Device && (!currentHost.supportsDeviceRequest(o.Enrollment.CSR) || agentPoll.ADCSPermission == "")) {
			return c.invalidate(ctx, tx, `id=?`, r.id)
		}
		if initializationKind(o.Kind) && !currentHost.SupportsBindingInitialization() {
			return c.invalidate(ctx, tx, `id=?`, r.id)
		}
		if o.Kind == ImportPFX {
			// The read that admits the key must still be current now, whether
			// or not the engine has run since it was offered.
			imp, err := importAt(ctx, tx, r, o)
			if err != nil {
				return err
			}
			if err := c.checkImport(ctx, tx, imp, now); errors.Is(err, errImportCheck) {
				return c.withdraw(ctx, tx, r, o.Kind, "import_check")
			} else if err != nil {
				return err
			}
		}
		if wait, err := c.agentWaits(ctx, tx, currentHost, r, r.job, o); err != nil || wait != nil {
			return err
		}
		if readOnly(o.Kind) {
			o = currentHost.compatibleRead(o)
			if o.Validate() != nil {
				return ErrInvalid
			}
			// Validate the report against the selector actually sent to this worker.
			wire, _ := json.Marshal(o)
			r.raw = string(wire)
		}
		if o.Kind == SubmitCSR && agentPoll.ADCSPermission != "" {
			if o, err = c.addEnrollmentNames(ctx, tx, r.job, o); err != nil {
				return err
			}
		}
		lease := store.NewID("wls")
		out.ID, out.Lease, out.Seconds, out.Operation = r.id, lease, int(LeaseDuration/time.Second), o
		out.CertificateDetails = certificateDetails(r, o)
		out.LinuxServices = out.CertificateDetails && h.Linux != nil
		out.HeldBindings = heldBindings(h, o)
		out.LDAPSServedNames = ldapsServedNames(ctx, tx, r, o)
		out.BindingInitialization = initializationKind(o.Kind)
		out.BindingPasswords = c.linuxBindingPasswords(ctx, tx, h, o)
		var td, sid any
		if o.Kind == ImportPFX {
			out.ArtifactToken, err = secret()
			if err != nil {
				return err
			}
			td, _ = digest(out.ArtifactToken)
		}
		if o.Kind == ImportPFX && !o.LocalKey {
			if out.LegacyKey, err = needsLegacyKey(ctx, tx, r.delivery); err != nil {
				return err
			}
			if out.Replaces, err = importReplaces(ctx, tx, r.job); err != nil {
				return err
			}
			out.Password, err = secret()
			if err != nil {
				return err
			}
			sid, err = c.Keys.Put(ctx, tx, r.id, passwordPurpose, out.Password)
			if err != nil {
				return err
			}
		}
		if _, err = tx.ExecContext(ctx, `UPDATE worker_operations SET state='leased',lease=?,expires_ms=?,artifact_digest=?,password_secret_id=?,operation=? WHERE id=?`, lease, store.Ms(now.Add(LeaseDuration)), td, sid, r.raw, r.id); err != nil {
			return err
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: h.ID, Action: "worker.operation_leased", ObjectType: "worker_host", ObjectID: h.ID,
			Detail: map[string]any{"operation": r.id, "kind": o.Kind, "delivery": r.delivery, "job": r.job}})
	})
	if err != nil {
		out.Password.Zero()
		out.ArtifactToken.Zero()
		for _, v := range out.BindingPasswords {
			v.Zero()
		}
	}
	return out, err
}

func (c *Channel) Report(ctx context.Context, p Peer, report Report) (err error) {
	if !validID(report.ID) || !validID(report.Lease) {
		return ErrInvalid
	}
	return c.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, err := c.peer(ctx, tx, p)
		if err != nil {
			return err
		}
		if err := ready(ctx, tx); err != nil {
			return err
		}
		r, err := scanOp(tx.QueryRowContext(ctx, `SELECT `+opCols+` FROM worker_operations WHERE id=? AND host_id=? AND lease=?`, report.ID, h.ID, report.Lease))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrLease
		}
		if err != nil {
			return err
		}
		o, err := r.operation()
		if err != nil {
			return err
		}
		if o.Kind == RemoveOld || (!readOnly(o.Kind) && h.Mode != ModeDeliver) {
			return ErrLease
		}
		result, err := resultForLease(o, report, certificateDetails(r, o) || ldapsServedNames(ctx, tx, r, o))
		if err != nil {
			return err
		}
		if h.Linux == nil && reportsLinuxServices(o, result) || h.Linux != nil && rootUnproven(o, result) {
			return ErrInvalid
		}
		if r.state == "reported" && r.result == result && r.status == report.Status {
			return nil
		}
		if r.state != "leased" || r.expires <= store.Ms(c.Clock.Now()) {
			return ErrLease
		}
		// Record a write's outcome even if its approval changed after
		// lease. Only the lease may authorize a side effect.
		if r.delivery == "" && o.Kind != InitializeBinding && o.Kind != TrustRoot {
			if err := c.authorize(ctx, tx, r, h, o); err != nil {
				return err
			}
			// A preflight stays in the operation journal (ReadPreflight), and a
			// directory read as well (Directory); the
			// observation table holds inventories and binding reads only.
			if report.Status == "ok" && (o.Kind == Inventory || o.Kind == ReadBinding) {
				if err := c.recordObservation(ctx, tx, r, o, result); err != nil {
					return err
				}
			}
		}
		if err = c.erase(ctx, tx, r); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE worker_operations SET state='reported',result=?,reported_status=? WHERE id=?`, result, report.Status, r.id); err != nil {
			return err
		}
		if o.Root != nil {
			if err = c.recordRoot(ctx, tx, r, o, result); err != nil {
				return err
			}
		}
		if o.Enrollment != nil || o.Kind == CreateRequest {
			// The device or the order waits. Read the answer now and not at the next check.
			now := store.Ms(c.Clock.Now())
			for _, wake := range []string{
				`UPDATE steps SET next_run_ms=?1 WHERE job_id=?2 AND state='waiting' AND next_run_ms>?1`,
				`UPDATE jobs SET next_run_ms=?1 WHERE id=?2 AND state='queued' AND next_run_ms>?1`,
			} {
				if _, err = tx.ExecContext(ctx, wake, now, r.job); err != nil {
					return err
				}
			}
		}
		if readOnly(o.Kind) || o.Enrollment != nil || o.Kind == DNSChallenge || o.Kind == CreateRequest {
			if report.Status == "ok" {
				if err = c.Audit.CloseAlert(ctx, tx, "worker_host", h.ID, LeaseCondition); err != nil {
					return err
				}
			}
		}
		detail := map[string]any{"operation": r.id, "kind": o.Kind, "status": report.Status}
		if report.Status == "failed" {
			var why FailureReason
			if json.Unmarshal([]byte(result), &why) == nil && why.Reason != "" {
				detail["reason"] = why.Reason
				if why.Detail != "" {
					detail["detail"] = why.Detail
				}
				if len(why.Also) > 0 {
					detail["also"] = why.Also
				}
				if why.Held {
					detail["held"] = true
				}
			}
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: h.ID, Action: "worker.operation_reported", ObjectType: "worker_host", ObjectID: h.ID, Detail: detail})
	})
}

func validID(s string) bool {
	if len(s) == 0 || len(s) > 80 {
		return false
	}
	for _, b := range s {
		if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_') {
			return false
		}
	}
	return true
}

func (c *Channel) Artifact(ctx context.Context, p Peer, id, lease string, token vault.Secret) ([]byte, error) {
	if !validID(id) || !validID(lease) {
		return nil, ErrInvalid
	}
	d, valid := digest(token)
	var result []byte
	denied := false
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, err := c.peer(ctx, tx, p)
		if err != nil {
			return err
		}
		if err := ready(ctx, tx); err != nil {
			return err
		}
		if h.Mode != ModeDeliver {
			denied = true
			return nil
		}
		r, err := scanOp(tx.QueryRowContext(ctx, `SELECT `+opCols+` FROM worker_operations WHERE id=? AND host_id=? AND lease=? AND delivery_id IS NOT NULL AND `+activeJob, id, h.ID, lease))
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err != nil || !valid || !r.artifact.Valid || r.artifact.String != d || r.state != "leased" || r.expires <= store.Ms(c.Clock.Now()) {
			denied = true
			return nil
		}
		o, err := r.operation()
		if err != nil || o.Kind != ImportPFX || o.LocalKey == r.password.Valid {
			return ErrUnavailable
		}
		if err := c.authorize(ctx, tx, r, h, o); err != nil {
			return err
		}
		// The lease was admitted by a read that was current when it was
		// granted; nothing may have made it stale since.
		imp, err := importAt(ctx, tx, r, o)
		if err != nil {
			return err
		}
		if err := c.checkImport(ctx, tx, imp, store.T(r.expires).Add(-LeaseDuration)); errors.Is(err, errImportCheck) {
			return ErrConflict
		} else if err != nil {
			return err
		}
		dep, err := store.GetDeployment(ctx, tx, r.delivery)
		if err != nil {
			return err
		}
		v, err := store.GetVersion(ctx, tx, dep.VersionID)
		if err != nil {
			return err
		}
		if dep.Mode != "deploy" || v.Fingerprint != o.Fingerprint || !c.Clock.Now().Before(v.NotAfter) {
			return ErrConflict
		}
		bundle, err := pki.ParseBundle([]byte(v.LeafPEM + v.ChainPEM))
		if err != nil || pki.Fingerprint(bundle.Leaf) != o.Fingerprint {
			return ErrUnavailable
		}
		if h.Linux != nil {
			bundle.Chain, err = LinuxServiceChain(bundle.Leaf, bundle.Chain)
			if err != nil {
				return ErrUnavailable
			}
		}
		places, err := store.ListDeploymentBindings(ctx, tx, dep.ID)
		if err != nil {
			return err
		}
		fetched := func() error {
			if err := c.erase(ctx, tx, r); err != nil {
				return err
			}
			return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: h.ID, Action: "worker.artifact_fetched", ObjectType: "worker_host", ObjectID: h.ID,
				Detail: map[string]any{"operation": r.id, "delivery": r.delivery, "job": r.job}})
		}
		if o.LocalKey {
			// The key is there. What is sent is public.
			if result = bundle.PEM(); len(result) > MaxArtifact {
				return ErrUnavailable
			}
			return fetched()
		}
		var bindings []string
		for _, p := range places {
			bindings = append(bindings, p.BindingID)
		}
		keyPEM, err := c.Keys.Get(keyuse.To(ctx, bindings...), tx, v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
		if err != nil {
			return err
		}
		defer keyPEM.Zero()
		key, err := pki.ParsePKCS8(keyPEM)
		if err != nil {
			return err
		}
		if err = pki.KeyMatchesCertificate(key, bundle.Leaf); err != nil {
			return err
		}
		pw, err := c.Keys.Get(ctx, tx, r.password.String, r.id, passwordPurpose)
		if err != nil {
			return err
		}
		defer pw.Zero()
		result, err = pki.EncodePFX(key, bundle, pw)
		if err != nil || len(result) > MaxArtifact {
			return ErrUnavailable
		}
		return fetched()
	})
	if err != nil {
		clear(result)
		return nil, err
	}
	if denied {
		if err := c.Audit.Aggregate(ctx, audit.Event{Actor: p.id, Action: "worker.artifact_refused", ObjectType: "worker_host", ObjectID: p.id}); err != nil {
			return nil, err
		}
		return nil, ErrLease
	}
	return result, nil
}
