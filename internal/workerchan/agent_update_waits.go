package workerchan

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	updateWaiting    = "agent_update_waiting"
	updateSetupOpen  = "agent_update_setup_open"
	updateChangeHeld = "agent_update_change_held"
	updateNoSupport  = "agent_update_not_supported"
)

// explainWaitingUpdate says why the last update did not begin yet, or why the
// agent let it pass, if a policy does not say so already. The reason is not
// stored: it is over as soon as the agent reports something else.
func explainWaitingUpdate(ctx context.Context, q store.Querier, h identity, out *AgentUpdateStatus) error {
	r := out.Latest
	if r == nil || h.State != "active" {
		return nil
	}
	queued := r.State == "queued"
	if !queued && r.State != "leased" && (r.State != "cancelled" || r.Cause == nil || r.Cause.Code != updateLeaseExpired) {
		return nil
	}
	if queued && !h.AgentUpdateSupported {
		// No poll of this agent gets the update, whatever else is open.
		r.Cause = updateCause(updateNoSupport)
		return nil
	}
	if queued && out.PolicyCause == nil {
		r.Cause = updateCause(updateWaiting)
		if open, err := ldapsSetupMayBeOpen(ctx, q, h.ID); err != nil {
			return err
		} else if open {
			r.Cause = updateCause(updateSetupOpen)
			return nil
		}
	}
	var inspection string
	err := q.QueryRowContext(ctx, `SELECT job_id FROM worker_observations WHERE host_id=? AND kind=? AND binding='' ORDER BY rowid DESC LIMIT 1`,
		h.ID, Inventory).Scan(&inspection)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	held, err := heldReads(ctx, q, h.ID, inspection)
	if err != nil || len(held) == 0 {
		return err
	}
	if r.State == "cancelled" {
		// This offer is over. What was read since then is no reason for its end.
		r.Cause.Sentence += " Before another offer, also check what the last inspection could not read: " + heldNames(held) + "."
		return nil
	}
	r.Cause = heldUpdateCause(held)
	return nil
}

func heldNames(held []Selection) string {
	names := make([]string, len(held))
	for i, s := range held {
		names[i] = ServiceName(s.Binding.Kind, s.Binding.Params)
	}
	return strings.Join(names, ", ")
}

// heldUpdateCause names the services that the last inspection could not read. An
// unfinished change is one reason for that, and the agent fetches no update
// until it is over (Test-WorkerAgentUpdateBlocked). The answer does not say
// which reason it is, so neither does the sentence. What the agent said about a
// service is left out if it said something else about another one.
func heldUpdateCause(held []Selection) *AgentUpdateCause {
	var why string
	for i, s := range held {
		said := " " + cause.Sentence(cause.Cause{Code: s.Held.Reason, Evidence: map[string]any{"hostReason": s.Held.Reason, "hostDetail": s.Held.Detail}}, false)
		if i > 0 && said != why {
			why = ""
			break
		}
		why = said
	}
	return &AgentUpdateCause{Code: updateChangeHeld, Sentence: "The last inspection could not read " + heldNames(held) + "." + why +
		" If a certificate change there is unfinished, it holds this update back. This command shows it and how to release it, run on the computer as administrator: " +
		cause.HostScript("Status-Worker")}
}

// ServiceName is how a sentence names a Windows service with a selection of its
// own. It is empty for every other place.
func ServiceName(kind string, params map[string]string) string {
	switch kind {
	case SQLServerBinding:
		return "SQL Server instance " + params["instance"]
	case ReportingServicesBinding:
		return "Report server " + params["instance"]
	case FederationBinding:
		return "The AD FS farm"
	case FederationProxyBinding:
		return "Web Application Proxy"
	case ManagementServiceBinding:
		return "The IIS Management Service"
	case NPSBinding:
		return "Network policy " + params[NPSPolicyParam]
	case ExchangeBinding:
		return "Mail services of Exchange"
	}
	return ""
}
