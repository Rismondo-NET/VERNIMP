package workerchan

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentproof"
	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const AgentUpdate = "agent_update"
const AgentUpdateLeaseDuration = 5 * time.Minute
const agentUpdateWindow = 10*time.Minute + AgentUpdateLeaseDuration

type AgentPoll struct {
	WindowsRoleReport       string
	Enrollment              bool
	EnrollmentRecovery      bool
	ADCSPermission          string
	DNSChallenge            bool
	WindowsPayloadVersion   string
	Supported               bool
	UpdateID                string
	RolledBack              bool
	Committed               bool
	RollbackRefused         bool
	Linux                   *linuxbinding.HostScope
	LinuxReceiptKeys        []string
	LinuxReceiptQuarantined bool
	Root                    string    // see ValidAgentRoot
	TrustRoots              string    // see validTrustRoots
	LocalKeys               bool      // see LocalKeysHeader
	Time                    time.Time // of the host's clock, zero from an older agent
}

type AgentUpdateTarget struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type AgentUpdateView struct {
	ID        string            `json:"id"`
	Version   string            `json:"version"`
	State     string            `json:"state"`
	Automatic bool              `json:"automatic"`
	Changed   time.Time         `json:"updated_at"`
	Cause     *AgentUpdateCause `json:"cause,omitempty"`
}

type AgentUpdateStatus struct {
	Available         string            `json:"available_version,omitempty"`
	AvailableSHA256   string            `json:"available_sha256,omitempty"`
	ProductionDefault string            `json:"production_default,omitempty"`
	Automatic         bool              `json:"automatic_updates"`
	Latest            *AgentUpdateView  `json:"latest,omitempty"`
	PolicyCause       *AgentUpdateCause `json:"policy_cause,omitempty"`
	WaitingForSlot    bool              `json:"waiting_for_slot"`
	UpdateAvailable   bool              `json:"update_available"`
}

type agentUpdateRecord struct {
	AgentUpdateView
	release, sha256, previous, approvalID, lease string
	deadline                                     int64
	slotReleased                                 bool
}

const agentUpdateCols = `id,version,state,updated_ms,release,sha256,previous_version,approval_id,lease,automatic,deadline_ms,cause_code,slot_released`
const activeAgentUpdate = `state IN ('queued','leased','downloaded')`

// Releases are the agents that this server ships. A catalog only reads.
func (c *Channel) Releases() agentrelease.Catalog { return c.AgentReleases }

func readAgentUpdate(row interface{ Scan(...any) error }) (agentUpdateRecord, error) {
	var r agentUpdateRecord
	var changed int64
	var code string
	err := row.Scan(&r.ID, &r.Version, &r.State, &changed, &r.release, &r.sha256, &r.previous, &r.approvalID, &r.lease, &r.Automatic, &r.deadline, &code, &r.slotReleased)
	if code == "" {
		switch r.State {
		case "rolled_back":
			code = updateRolledBack
		case "unknown":
			code = updateOutcomeUnknown
		}
	}
	r.Cause = updateCause(code)
	r.Changed = store.T(changed)
	return r, err
}

func (c *Channel) AgentUpdateStatus(ctx context.Context, id string) (AgentUpdateStatus, error) {
	q := c.DB.SQL()
	if id == "" {
		return c.agentUpdateStatus(ctx, q, nil)
	}
	h, err := get(ctx, q, id)
	if err != nil {
		return AgentUpdateStatus{}, err
	}
	out, err := c.agentUpdateStatus(ctx, q, &h)
	if err != nil {
		return out, err
	}
	return out, explainWaitingUpdate(ctx, q, h, &out)
}

func (c *Channel) agentUpdateStatus(ctx context.Context, q store.Querier, host *identity) (AgentUpdateStatus, error) {
	var out AgentUpdateStatus
	if err := q.QueryRowContext(ctx, `SELECT automatic FROM worker_agent_update_policy WHERE id=1`).Scan(&out.Automatic); err != nil {
		return out, err
	}
	if host == nil {
		if artifact, err := c.AgentReleases.Latest(); err == nil {
			out.Available, out.AvailableSHA256 = artifact.Version, artifact.SHA256
		}
		return out, nil
	}
	h, id := *host, host.ID
	if artifact, err := c.AgentReleases.LatestFor(h.AgentPlatform()); err == nil {
		out.Available, out.AvailableSHA256 = artifact.Version, artifact.SHA256
	}
	if h.Environment == store.EnvProduction {
		policy, err := readProductionAgentUpdatePolicy(ctx, q)
		if err != nil {
			return out, err
		}
		out.ProductionDefault = policy.Default
	}
	out.UpdateAvailable = newerAgentRelease(h, h.AgentVersion, out.Available)
	if h.Environment == store.EnvProduction && out.Available != "" && h.AgentUpdatePolicy != "off" {
		halted, err := c.releaseHalted(ctx, q, AgentUpdateTarget{Version: out.Available, SHA256: out.AvailableSHA256})
		if err != nil {
			return out, err
		}
		if halted {
			out.PolicyCause = updateCause(updateReleaseHalted)
		}
	}
	r, err := readAgentUpdate(q.QueryRowContext(ctx, `SELECT `+agentUpdateCols+` FROM worker_agent_updates WHERE host_id=? ORDER BY rowid DESC LIMIT 1`, id))
	if err == nil {
		out.Latest = &r.AgentUpdateView
	} else if !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	if out.PolicyCause != nil || h.State != "active" || h.AgentUpdatePolicy == "off" || !h.AgentUpdateSupported || r.State == "leased" || r.State == "downloaded" {
		return out, nil
	}
	if h.Environment == store.EnvProduction {
		unknown, err := productionHostHasUnknownTrial(ctx, q, id)
		if err != nil {
			return out, err
		}
		if unknown {
			out.PolicyCause = updateCause(updateOutcomeUnknown)
			return out, nil
		}
	}
	eligible := r.State == "queued"
	if !eligible && out.Available != "" {
		a := agentrelease.Artifact{Version: out.Available, SHA256: out.AvailableSHA256}
		eligible, out.PolicyCause, err = c.automaticAgentCandidate(ctx, q, h, h.AgentVersion, a)
		if err != nil {
			return out, err
		}
	}
	if eligible && h.Environment == store.EnvProduction {
		available, err := productionAgentSlotAvailable(ctx, q)
		if err != nil {
			return out, err
		}
		out.WaitingForSlot = !available
		if out.WaitingForSlot {
			out.PolicyCause = updateCause(updateSlotWaiting)
		}
	}
	return out, nil
}

func (c *Channel) SetAgentUpdatePolicy(ctx context.Context, actor, id, policy string) error {
	return c.DB.Tx(ctx, func(tx *sql.Tx) error {
		before, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		column, value := "agent_update_policy", policy
		if before.Environment == store.EnvProduction {
			column = "production_agent_update_override"
			switch policy {
			case "inherit":
				value = ""
			case "automatic", "manual", "off":
			default:
				return ErrInvalid
			}
		} else if policy != "off" && policy != "manual" && policy != "automatic" {
			return ErrInvalid
		}
		if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET `+column+`=? WHERE id=?`, value, id); err != nil {
			return err
		}
		after, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		if before.AgentUpdatePolicy == after.AgentUpdatePolicy && before.UpdatePolicySource == after.UpdatePolicySource {
			return nil
		}
		if err := c.cancelAgentUpdates(ctx, tx, actor, updatePolicyChanged, `host_id=? AND (?='off' OR (automatic=1 AND ?<>'automatic'))`,
			id, after.AgentUpdatePolicy, after.AgentUpdatePolicy); err != nil {
			return err
		}
		if before.AgentUpdatePolicy != after.AgentUpdatePolicy && after.AgentUpdatePolicy != "automatic" {
			if err := c.closeRetryAlertForPolicy(ctx, tx, id, after.AgentUpdatePolicy); err != nil {
				return err
			}
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.agent_update_policy_set", ObjectType: "worker_host", ObjectID: id,
			Detail: map[string]any{"policy": policy,
				"before": map[string]string{"effective": before.AgentUpdatePolicy, "source": before.UpdatePolicySource},
				"after":  map[string]string{"effective": after.AgentUpdatePolicy, "source": after.UpdatePolicySource}}})
	})
}

func (c *Channel) SetAutomaticAgentUpdates(ctx context.Context, actor string, enabled bool) error {
	return c.DB.Tx(ctx, func(tx *sql.Tx) error {
		var before bool
		if err := tx.QueryRowContext(ctx, `SELECT automatic FROM worker_agent_update_policy WHERE id=1`).Scan(&before); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE worker_agent_update_policy SET automatic=? WHERE id=1`, enabled); err != nil {
			return err
		}
		if !enabled {
			if err := c.cancelAgentUpdates(ctx, tx, actor, updateFleetDisabled, `automatic=1 AND host_id IN (SELECT id FROM worker_hosts WHERE environment<>'production')`); err != nil {
				return err
			}
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.agent_automatic_updates_set", ObjectType: "system", ObjectID: "settings",
			Detail: map[string]any{"enabled": enabled, "before": before, "after": enabled}})
	})
}

func (c *Channel) QueueAgentUpdate(ctx context.Context, actor, id string, target AgentUpdateTarget) (AgentUpdateView, error) {
	if !agentrelease.ValidVersion(target.Version) || (target.SHA256 != "" && !agentrelease.ValidSHA256(target.SHA256)) {
		return AgentUpdateView{}, ErrInvalid
	}
	var r agentUpdateRecord
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := ready(ctx, tx); err != nil {
			return err
		}
		h, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		if h.AgentUpdatePolicy == "off" {
			return ErrAgentUpdatesOff
		}
		if !h.active(c.Clock.Now()) || !h.AgentUpdateSupported {
			return ErrConflict
		}
		artifact, err := c.AgentReleases.LatestFor(h.AgentPlatform())
		if err != nil {
			return ErrConflict
		}
		sameRelease := target.Version == artifact.Version && (target.SHA256 == "" || target.SHA256 == artifact.SHA256)
		if h.Environment == store.EnvProduction {
			unknown, err := productionHostHasUnknownTrial(ctx, tx, id)
			if err != nil {
				return err
			}
			if unknown {
				return ErrConflict
			}
		}
		prior, err := readAgentUpdate(tx.QueryRowContext(ctx, `SELECT `+agentUpdateCols+` FROM worker_agent_updates WHERE host_id=? ORDER BY rowid DESC LIMIT 1`, id))
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		case prior.State == "queued" || prior.State == "leased" || prior.State == "downloaded":
			if !sameRelease || prior.Version != artifact.Version || prior.sha256 != artifact.SHA256 {
				return ErrConflict
			}
			r = prior
			return nil
		case prior.State == "unknown" && !prior.slotReleased && h.LastSeen.Before(prior.Changed):
			return ErrConflict // read back the running version before retry
		}
		if !sameRelease {
			r, err = c.refuseChangedAgentRelease(ctx, tx, h, actor, target, artifact)
			return err
		}
		if !canUpdate(h, h.AgentVersion, artifact.Version) {
			return ErrConflict
		}
		if h.Environment == store.EnvProduction {
			halted, err := c.releaseHalted(ctx, tx, AgentUpdateTarget{Version: artifact.Version, SHA256: artifact.SHA256})
			if err != nil {
				return err
			}
			if halted {
				return ErrAgentUpdateReleaseHalted
			}
		}
		r, err = c.queueAgentUpdate(ctx, tx, h, h.AgentVersion, artifact, actor, false)
		var required *approval.RequiredError
		if errors.As(err, &required) && required.Need.OtherAgentRelease.Version != "" {
			other := required.Need.OtherAgentRelease
			r, err = c.refuseChangedAgentRelease(ctx, tx, h, actor, AgentUpdateTarget{Version: other.Version, SHA256: other.SHA256}, artifact)
		}
		return err
	})
	// Commit the refusal and the audit record before returning a conflict.
	if err == nil && r.Cause != nil && r.Cause.Code == updateReleaseChanged {
		err = ErrAgentUpdateReleaseChanged
	}
	return r.AgentUpdateView, err
}

func canUpdate(h identity, previous, next string) bool {
	return h.AgentUpdatePolicy != "off" && newerAgentRelease(h, previous, next)
}

func newerAgentRelease(h identity, previous, next string) bool {
	if next == "" || previous == next || previous == "" {
		return false
	}
	if strings.Contains(next, "-dev.") {
		return h.Environment == store.EnvLab
	}
	parts := strings.Split(previous, ".")
	target := strings.Split(next, ".")
	if len(parts) != 3 || !agentrelease.ValidVersion(previous) {
		return true // version from before packaged binary updates
	}
	for i := range parts {
		old, _ := strconv.Atoi(parts[i])
		newVersion, _ := strconv.Atoi(target[i])
		if old != newVersion {
			return old < newVersion
		}
	}
	return false
}

func (c *Channel) queueAgentUpdate(ctx context.Context, tx *sql.Tx, h identity, previous string, a agentrelease.Artifact, actor string, automatic bool) (agentUpdateRecord, error) {
	now := c.Clock.Now()
	r := agentUpdateRecord{
		AgentUpdateView: AgentUpdateView{ID: store.NewID("wau"), State: "queued", Version: a.Version, Automatic: automatic, Changed: now},
		release:         a.Release, sha256: a.SHA256, previous: previous,
	}
	if !automatic {
		if c.Approvals == nil {
			return r, ErrUnavailable
		}
		sc := agentUpdateScope(h.ID, r)
		id, err := c.Approvals.Admit(ctx, tx, sc, actor, r.ID)
		if err != nil {
			return r, err
		}
		r.approvalID = id
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO worker_agent_updates
			(id,host_id,release,version,sha256,previous_version,automatic,approval_id,state,created_ms,updated_ms)
			VALUES (?,?,?,?,?,?,?,?,'queued',?,?)`, r.ID, h.ID, r.release, r.Version, r.sha256, r.previous, r.Automatic, r.approvalID, store.Ms(now), store.Ms(now)); err != nil {
		return r, err
	}
	return r, c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.agent_update_queued", ObjectType: "worker_host", ObjectID: h.ID,
		Detail: map[string]any{"update": r.ID, "version": r.Version, "sha256": r.sha256, "previous_version": r.previous, "automatic": automatic}})
}

func (c *Channel) authorizeAgentUpdate(ctx context.Context, tx *sql.Tx, h identity, r agentUpdateRecord) error {
	if !canUpdate(h, r.previous, r.Version) {
		return ErrLease
	}
	if r.Automatic && h.AgentUpdatePolicy != "automatic" {
		return ErrLease
	}
	if r.Automatic && h.Environment != store.EnvProduction {
		var enabled bool
		if err := tx.QueryRowContext(ctx, `SELECT automatic FROM worker_agent_update_policy WHERE id=1`).Scan(&enabled); err != nil {
			return err
		}
		if !enabled {
			return ErrLease
		}
	}
	if h.Environment == store.EnvProduction {
		halted, err := c.releaseHalted(ctx, tx, AgentUpdateTarget{Version: r.Version, SHA256: r.sha256})
		if err != nil {
			return err
		}
		if halted {
			return ErrAgentUpdateReleaseHalted
		}
	}
	if r.Automatic {
		return nil
	}
	if c.Approvals == nil {
		return ErrUnavailable
	}
	sc := agentUpdateScope(h.ID, r)
	j := engine.Job{ID: r.ID, ApprovalID: r.approvalID, Params: map[string]string{"action": AgentUpdate}}
	if _, err := c.Approvals.Check(ctx, tx, j, sc); err != nil {
		var park *engine.Parked
		if errors.As(err, &park) {
			return ErrLease
		}
		return err
	}
	return nil
}

func agentUpdateScope(host string, r agentUpdateRecord) approval.Scope {
	return approval.Scope{Action: AgentUpdate, WorkerHost: host, AgentRelease: approval.AgentRelease{Version: r.Version, SHA256: r.sha256}}
}

func (c *Channel) setAgentUpdateState(ctx context.Context, tx *sql.Tx, h, actor string, r agentUpdateRecord, state string, deadline int64) error {
	code := ""
	detail := map[string]any{"update": r.ID, "version": r.Version}
	if state == "rolled_back" {
		code = updateRolledBack
		detail["cause_code"], detail["cause"] = code, updateCauseSentences[code]
	}
	now := store.Ms(c.Clock.Now())
	if _, err := tx.ExecContext(ctx, `UPDATE worker_agent_updates SET state=?,updated_ms=?,deadline_ms=?,lease=?,cause_code=?,
		slot_acquired_ms=CASE WHEN ?='leased' THEN ? ELSE slot_acquired_ms END WHERE id=?`,
		state, now, deadline, r.lease, code, state, now, r.ID); err != nil {
		return err
	}
	return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.agent_update_" + state, ObjectType: "worker_host", ObjectID: h,
		Detail: detail})
}

func (c *Channel) expireAgentUpdates(ctx context.Context, tx *sql.Tx) error {
	now := store.Ms(c.Clock.Now())
	// A lease with no authorized download cannot have installed anything.
	// Once bytes were offered only the host can report the outcome.
	if err := c.cancelAgentUpdates(ctx, tx, "system", updateLeaseExpired, `state='leased' AND deadline_ms<=? AND download_requested=0`, now); err != nil {
		return err
	}
	if err := c.cancelAgentUpdates(ctx, tx, "system", updateDownloadRefused, `state='leased' AND deadline_ms<=? AND download_requested=1`, now); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `UPDATE worker_agent_updates SET state='unknown',updated_ms=?,cause_code=?
		WHERE state='downloaded' AND deadline_ms<=? RETURNING id,host_id,version,state`, now, updateOutcomeUnknown, now)
	if err != nil {
		return err
	}
	var events []audit.Event
	for rows.Next() {
		var id, host, version, state string
		if err := rows.Scan(&id, &host, &version, &state); err != nil {
			_ = rows.Close()
			return err
		}
		events = append(events, audit.Event{Actor: "system", Action: "worker.agent_update_" + state, ObjectType: "worker_host", ObjectID: host,
			Detail: map[string]any{"update": id, "version": version, "cause_code": updateOutcomeUnknown, "cause": updateCauseSentences[updateOutcomeUnknown]}})
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, event := range events {
		if err := c.Audit.AppendTx(ctx, tx, event); err != nil {
			return err
		}
	}
	return c.alertStalledProductionSlots(ctx, tx)
}

// Before ordinary work can be offered, finish reconciling the updater. A
// successful poll acknowledges the specific durable plan, including retries.
func (c *Channel) reconcileAgentUpdate(ctx context.Context, tx *sql.Tx, h identity, version string, p AgentPoll, out *Lease) (bool, error) {
	if p.UpdateID != "" {
		r, err := readAgentUpdate(tx.QueryRowContext(ctx, `SELECT `+agentUpdateCols+` FROM worker_agent_updates WHERE host_id=? AND id=?`, h.ID, p.UpdateID))
		if errors.Is(err, sql.ErrNoRows) {
			if c.routes != nil {
				return false, ErrLease
			}
			// A restore can predate the attempt. The original image can
			// resume work after reporting rollback, with no row to update.
			if p.RolledBack || p.Committed {
				out.AgentAck = p.UpdateID
			}
			return true, nil
		}
		if err != nil {
			return true, err
		}
		switch {
		case !p.RolledBack && (r.State == "downloaded" || (r.State == "unknown" && p.Committed)) && version == r.Version:
			if err := c.setAgentUpdateState(ctx, tx, h.ID, h.ID, r, "succeeded", 0); err != nil {
				return true, err
			}
		case p.RolledBack && (r.State == "downloaded" || r.State == "unknown" || r.State == "succeeded") && version == r.previous:
			if err := c.setAgentUpdateState(ctx, tx, h.ID, h.ID, r, "rolled_back", 0); err != nil {
				return true, err
			}
			if h.Environment == store.EnvProduction {
				if err := c.haltProductionAgentRelease(ctx, tx, h.ID, r); err != nil {
					return true, err
				}
			}
		case !p.RolledBack && r.State == "succeeded" && version == r.Version, p.RolledBack && r.State == "rolled_back" && version == r.previous:
		default:
			return true, nil
		}
		if r.State == "unknown" && !r.slotReleased {
			if err := c.closeProductionSlotAlert(ctx, tx, h.ID); err != nil {
				return true, err
			}
		}
		out.AgentAck = r.ID
		return true, nil
	}
	var busy bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_agent_updates WHERE host_id=? AND state IN ('leased','downloaded'))`, h.ID).Scan(&busy)
	return busy, err
}

// Offer an update only when an ordinary operation is neither offered nor live.
func (c *Channel) offerAgentUpdate(ctx context.Context, tx *sql.Tx, h identity, version string, p AgentPoll, out *Lease) error {
	if !p.Supported || h.AgentUpdatePolicy == "off" {
		return nil
	}
	var live bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE host_id=? AND `+openLease+`)`,
		h.ID, store.Ms(c.Clock.Now())).Scan(&live); err != nil || live {
		return err
	}
	// The update stays queued while the host's first LDAPS setup may be open
	// (binding_initialization.go, ldapsSetupMayBeOpen).
	if open, err := ldapsSetupMayBeOpen(ctx, tx, h.ID); err != nil || open {
		return err
	}
	r, err := readAgentUpdate(tx.QueryRowContext(ctx, `SELECT `+agentUpdateCols+` FROM worker_agent_updates WHERE host_id=? AND state='queued'`, h.ID))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if h.Environment == store.EnvProduction && (r.ID != "" || h.AgentUpdatePolicy == "automatic") {
		unknown, err := productionHostHasUnknownTrial(ctx, tx, h.ID)
		if err != nil || unknown {
			return err
		}
		available, err := productionAgentSlotAvailable(ctx, tx)
		if err != nil || !available {
			return err
		}
	}
	if r.ID == "" {
		if h.AgentUpdatePolicy != "automatic" {
			return nil
		}
		r, err = c.queueAutomaticAgentUpdate(ctx, tx, h, version)
		if err != nil || r.ID == "" {
			return err
		}
	}
	err = c.authorizeAgentUpdate(ctx, tx, h, r)
	if errors.Is(err, ErrAgentUpdateReleaseHalted) {
		return c.cancelAgentUpdates(ctx, tx, h.ID, updateReleaseHalted, `id=?`, r.ID)
	}
	if errors.Is(err, ErrLease) {
		return c.cancelAgentUpdates(ctx, tx, h.ID, updatePermissionChanged, `id=?`, r.ID)
	}
	if err != nil {
		return err
	}
	if version != r.previous {
		return c.cancelAgentUpdates(ctx, tx, h.ID, updateRunningVersionChanged, `id=?`, r.ID)
	}
	r.lease = store.NewID("wls")
	out.ID, out.Lease, out.Seconds = r.ID, r.lease, int(AgentUpdateLeaseDuration/time.Second)
	out.Operation = Operation{Kind: AgentUpdate, AgentUpdate: &AgentUpdateTarget{Version: r.Version, SHA256: r.sha256}}
	if !r.Automatic && r.approvalID != "" {
		out.AgentRollbackOverride = r.sha256
	}
	return c.setAgentUpdateState(ctx, tx, h.ID, h.ID, r, "leased", store.Ms(c.Clock.Now().Add(AgentUpdateLeaseDuration)))
}

func (c *Channel) queueAutomaticAgentUpdate(ctx context.Context, tx *sql.Tx, h identity, version string) (agentUpdateRecord, error) {
	artifact, err := c.AgentReleases.LatestFor(h.AgentPlatform())
	if err != nil {
		return agentUpdateRecord{}, nil
	}
	eligible, _, err := c.automaticAgentCandidate(ctx, tx, h, version, artifact)
	if err != nil || !eligible {
		return agentUpdateRecord{}, err
	}
	return c.queueAgentUpdate(ctx, tx, h, version, artifact, "system", true)
}

// AgentBinary opens the leased executable. The caller closes it.
func (c *Channel) AgentBinary(ctx context.Context, p Peer, version, lease string) (*agentrelease.File, string, error) {
	return c.agentBinary(ctx, p, version, lease, c.AgentReleases.Open)
}

// AgentDownloadCutOff ends an update whose file did not leave the server whole,
// so the agent cannot run it: it is offered again like any failed download. The
// update counts as downloaded from the first byte on, so that a server that
// stops in between leaves an unknown outcome. The same holds if the lease was
// used for a second download, which moved updated_ms: one may have arrived.
func (c *Channel) AgentDownloadCutOff(ctx context.Context, lease string) error {
	return c.DB.Tx(ctx, func(tx *sql.Tx) error {
		var id string
		err := tx.QueryRowContext(ctx, `UPDATE worker_agent_updates SET state='leased' WHERE lease=? AND state='downloaded'
			AND deadline_ms-updated_ms=? RETURNING id`, lease, agentUpdateWindow.Milliseconds()).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return c.cancelAgentUpdates(ctx, tx, "system", updateDownloadRefused, `id=?`, id)
	})
}

// AgentProof relays the installed release's manifest and the detached
// publisher signature root recorded for it, under the same host, lease and
// policy checks as the download. It does not start the download. An agent asks
// only when its own pins require a signature, so a release installed without
// one cancels the leased update with a cause the console shows. The server
// authenticates nothing here: the agent verifies with its own pins.
func (c *Channel) AgentProof(ctx context.Context, p Peer, version, lease string) (agentproof.Proof, error) {
	if !agentrelease.ValidVersion(version) || !validID(lease) {
		return agentproof.Proof{}, ErrInvalid
	}
	var before agentUpdateRecord
	var platform string
	if err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, r, err := c.authorizedAgentDownload(ctx, tx, p, version, lease)
		before, platform = r, h.AgentPlatform()
		return err
	}); err != nil {
		return agentproof.Proof{}, err
	}
	artifact := agentrelease.Artifact{Release: before.release, Version: before.Version, SHA256: before.sha256, Platform: platform}
	manifest, signature, err := c.AgentReleases.Proof(artifact)
	if err == nil {
		proof, bundleErr := agentproof.Bundle(artifact.Release, manifest, signature)
		if bundleErr == nil {
			return proof, nil
		}
		err = bundleErr
	}
	if !errors.Is(err, agentrelease.ErrNoSignature) {
		// A changed or unreadable record is an operator problem on the server,
		// not a missing signature. Let the lease run out without a new cause.
		return agentproof.Proof{}, ErrUnavailable
	}
	if err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		_, r, err := c.authorizedAgentDownload(ctx, tx, p, version, lease)
		if err != nil {
			return err
		}
		if r.ID != before.ID || r.release != before.release {
			return ErrUnavailable
		}
		return c.cancelAgentUpdates(ctx, tx, "system", updatePublisherProofMissing, `id=? AND state='leased'`, r.ID)
	}); err != nil {
		return agentproof.Proof{}, err
	}
	return agentproof.Proof{}, ErrAgentProofMissing
}

func (c *Channel) authorizedAgentDownload(ctx context.Context, tx *sql.Tx, p Peer, version, lease string) (identity, agentUpdateRecord, error) {
	h, err := c.peer(ctx, tx, p)
	if err != nil {
		return h, agentUpdateRecord{}, err
	}
	if err := ready(ctx, tx); err != nil {
		return h, agentUpdateRecord{}, err
	}
	r, err := readAgentUpdate(tx.QueryRowContext(ctx, `SELECT `+agentUpdateCols+` FROM worker_agent_updates
		WHERE host_id=? AND lease=? AND version=? AND state IN ('leased','downloaded') AND deadline_ms>?`,
		h.ID, lease, version, store.Ms(c.Clock.Now())))
	if errors.Is(err, sql.ErrNoRows) {
		return h, r, ErrLease
	}
	if err != nil {
		return h, r, err
	}
	err = c.authorizeAgentUpdate(ctx, tx, h, r)
	if errors.Is(err, ErrAgentUpdateReleaseHalted) {
		err = ErrLease
	}
	return h, r, err
}

func (c *Channel) agentBinary(ctx context.Context, p Peer, version, lease string, open func(agentrelease.Artifact) (*agentrelease.File, error)) (*agentrelease.File, string, error) {
	if !agentrelease.ValidVersion(version) || !validID(lease) {
		return nil, "", ErrInvalid
	}
	var before agentUpdateRecord
	var platform string
	if err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, r, err := c.authorizedAgentDownload(ctx, tx, p, version, lease)
		before, platform = r, h.AgentPlatform()
		if err != nil || before.State != "leased" {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE worker_agent_updates SET download_requested=1 WHERE id=?`, before.ID)
		return err
	}); err != nil {
		return nil, "", err
	}
	file, openErr := open(agentrelease.Artifact{Release: before.release, Version: before.Version, SHA256: before.sha256, Platform: platform})
	var refused bool
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, r, err := c.authorizedAgentDownload(ctx, tx, p, version, lease)
		if err != nil {
			return err
		}
		if r.ID != before.ID || r.release != before.release || h.AgentPlatform() != platform {
			return ErrUnavailable
		}
		if openErr != nil || r.sha256 != before.sha256 {
			refused = true
			return c.cancelAgentUpdates(ctx, tx, "system", updateDownloadRefused, `id=? AND state='leased'`, r.ID)
		}
		if r.State == "downloaded" { // a second download: see AgentDownloadCutOff
			_, err := tx.ExecContext(ctx, `UPDATE worker_agent_updates SET updated_ms=MAX(updated_ms+1,?) WHERE id=?`, store.Ms(c.Clock.Now()), r.ID)
			return err
		}
		if err := c.Audit.CloseAlert(ctx, tx, "worker_host", h.ID, cause.AgentUpdateRetriesExhausted); err != nil {
			return err
		}
		return c.setAgentUpdateState(ctx, tx, h.ID, h.ID, r, "downloaded", store.Ms(c.Clock.Now().Add(agentUpdateWindow)))
	})
	if err == nil && refused {
		err = ErrUnavailable
	}
	if err != nil {
		if file != nil {
			_ = file.Close()
		}
		return nil, "", err
	}
	return file, before.sha256, nil
}
