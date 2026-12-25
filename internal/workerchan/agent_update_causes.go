package workerchan

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type AgentUpdateCause struct {
	Code     string `json:"code"`
	Sentence string `json:"sentence"`
}

const (
	updateLeaseExpired          = "agent_update_lease_expired"
	updateDownloadRefused       = "agent_update_download_refused"
	updateRetryWaiting          = "agent_update_retry_waiting"
	updateSlotWaiting           = "agent_update_slot_waiting"
	updateSlotReleased          = "agent_update_slot_released"
	updatePolicyChanged         = "agent_update_policy_changed"
	updateFleetDisabled         = "agent_update_fleet_disabled"
	updatePermissionChanged     = "agent_update_permission_changed"
	updateRunningVersionChanged = "agent_update_running_version_changed"
	updateProductionAutomatic   = "agent_update_production_automatic"
	updateReleaseChanged        = "agent_update_release_changed"
	updateReleaseHalted         = cause.AgentUpdateReleaseHalted
	updateRolledBack            = "agent_update_rolled_back"
	updateOutcomeUnknown        = "agent_update_outcome_unknown"
	updatePublisherProofMissing = "agent_update_publisher_proof_missing"
)

var updateCauseSentences = map[string]string{
	updateLeaseExpired:                "The agent did not fetch the update in time. On Windows an unfinished certificate import or service change can hold it back. An unfinished service change is shown by this command, run there as administrator: " + cause.HostScript("Status-Worker"),
	updateDownloadRefused:             "The server refused the download, could not provide the expected executable before the lease ended, or the connection ended before the whole file was sent.",
	updateRetryWaiting:                "The server is waiting before retrying the software update.",
	updateSlotWaiting:                 "Waiting for a production update slot.",
	updateSlotReleased:                "An administrator released the production slot. The trial outcome remains unresolved.",
	cause.AgentUpdateRetriesExhausted: "The server stopped offering this release after the initial offer and three retries ended before download.",
	cause.AgentUpdateRollbackRefused:  "This version was rolled back on this computer earlier. To retry it, approve a manual single-use update.",
	updatePolicyChanged:               "The software update policy of this computer stopped this update before download.",
	updateFleetDisabled:               "The server's automatic update policy stopped this update before download.",
	updatePermissionChanged:           "The computer or its approval no longer allows this update.",
	updateRunningVersionChanged:       "The computer reported a different running version before download.",
	updateProductionAutomatic:         "The production update policy in effect at the time refused this automatic update.",
	updateReleaseHalted:               "A production computer rolled back this agent release. An administrator can clear the halt under Settings, Agent updates, after reviewing the rollback.",
	updateRolledBack:                  "The agent reported restoring its previous executable after the trial.",
	updateOutcomeUnknown:              "The server has not received a trial outcome from the agent. Check the computer before requesting another update.",
	updateWaiting:                     "The agent gets this update when it next asks for work and nothing else comes first.",
	updateNoSupport:                   "This agent has not reported that it can be updated from the console, so the update waits. Run the current setup on the computer first.",
	updateSetupOpen:                   "The first LDAPS setup on this computer may be unfinished, and the agent fetches no update until it is over. Finish it with its job under Jobs. If that job can no longer run, an administrator of the computer closes the record there, and then you check the LDAPS setup again. The command for an elevated console there: " + cause.HostScript("Clear-WorkerHold", "-LdapsSetup"),
	updateReleaseChanged:              "The server's installed agent release has a different version or SHA-256 from the one reviewed for this update. Reload the page of the computer and give a new approval for the installed release.",
	updatePublisherProofMissing:       "The agent requires a publisher signature, but the server's installed release has none. Install a signed release on the server, then request the update again.",
	"agent_update_cancelled_legacy":   "The update was cancelled before this server recorded cancellation reasons.",
	"agent_update_cancelled_restore":  "Restoring the server ended this queued update.",
}

var ErrAgentUpdatesOff = errors.New("updates are off on this computer")
var ErrAgentUpdateReleaseChanged = errors.New(updateCauseSentences[updateReleaseChanged])
var ErrAgentUpdateReleaseHalted = errors.New(updateCauseSentences[updateReleaseHalted])

// ErrAgentProofMissing answers an agent that requires a publisher signature
// when the installed release has none. The update is already cancelled.
var ErrAgentProofMissing = errors.New(updateCauseSentences[updatePublisherProofMissing])

func (c *Channel) refuseChangedAgentRelease(ctx context.Context, tx *sql.Tx, h identity, actor string, target AgentUpdateTarget, current agentrelease.Artifact) (agentUpdateRecord, error) {
	now := c.Clock.Now()
	r := agentUpdateRecord{AgentUpdateView: AgentUpdateView{ID: store.NewID("wau"), Version: target.Version,
		State: "cancelled", Changed: now, Cause: updateCause(updateReleaseChanged)}}
	if _, err := tx.ExecContext(ctx, `INSERT INTO worker_agent_updates
		(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms,cause_code)
		VALUES (?,?,'',?,?,?,0,'cancelled',?,?,?)`, r.ID, h.ID, target.Version, target.SHA256, h.AgentVersion,
		store.Ms(now), store.Ms(now), r.Cause.Code); err != nil {
		return r, err
	}
	return r, c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.agent_update_cancelled", ObjectType: "worker_host", ObjectID: h.ID,
		Detail: map[string]any{"update": r.ID, "version": target.Version, "sha256": target.SHA256, "current_version": current.Version,
			"current_sha256": current.SHA256, "cause_code": r.Cause.Code, "cause": r.Cause.Sentence}})
}

func updateCause(code string) *AgentUpdateCause {
	if code == "" {
		return nil
	}
	return &AgentUpdateCause{Code: code, Sentence: updateCauseSentences[code]}
}

// Each cancellation persists the same cause that goes into the audit chain.
func (c *Channel) cancelAgentUpdates(ctx context.Context, tx *sql.Tx, actor, code, where string, args ...any) error {
	vals := append([]any{store.Ms(c.Clock.Now()), code}, args...)
	rows, err := tx.QueryContext(ctx, `UPDATE worker_agent_updates SET state='cancelled',updated_ms=?,cause_code=?
		WHERE state IN ('queued','leased') AND (`+where+`) RETURNING id,host_id,version`, vals...)
	if err != nil {
		return err
	}
	type cancellation struct{ id, host, version string }
	var cancelled []cancellation
	for rows.Next() {
		var r cancellation
		if err := rows.Scan(&r.id, &r.host, &r.version); err != nil {
			_ = rows.Close()
			return err
		}
		cancelled = append(cancelled, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, r := range cancelled {
		if err := c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.agent_update_cancelled", ObjectType: "worker_host", ObjectID: r.host,
			Detail: map[string]any{"update": r.id, "version": r.version, "cause_code": code, "cause": updateCauseSentences[code]}}); err != nil {
			return err
		}
		if code == updateLeaseExpired || code == updateDownloadRefused {
			if err := c.alertExhaustedAgentOffers(ctx, tx, r.host, r.id, code); err != nil {
				return err
			}
		}
	}
	return nil
}
