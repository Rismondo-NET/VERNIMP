package httpapi

import (
	"net/http"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const workerAgentPath = "agent/"

// workerAgentProofPath relays the publisher proof an agent verifies with its
// own pins before it downloads the executable. Agents without pins never ask.
const workerAgentProofPath = "agent-proof/"

func (s *Server) workerAgentUpdatePolicy(c *call) (int, any, error) {
	var in struct {
		Policy string `json:"policy"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).SetWorkerAgentUpdatePolicy(c.r.Context(), c.id(), in.Policy); err != nil {
		return workerAdminStatus(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) workerAutomaticAgentUpdates(c *call) (int, any, error) {
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decode(c, &in); err != nil || in.Enabled == nil {
		return failed(errBadRequest)
	}
	if err := s.as(c).SetAutomaticAgentUpdates(c.r.Context(), *in.Enabled); err != nil {
		return workerAdminStatus(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) workerAgentUpdate(c *call) (int, any, error) {
	var in workerchan.AgentUpdateTarget
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	update, err := s.as(c).QueueWorkerAgentUpdate(c.r.Context(), c.id(), in)
	if err != nil {
		return workerAdminStatus(err)
	}
	return http.StatusAccepted, update, nil
}

// agentTime is what the clock of the host says. Nothing but a notice depends on
// it, so one that cannot be read refuses no agent.
func agentTime(r *http.Request) time.Time {
	at, err := time.Parse(time.RFC3339, r.Header.Get("Vernimp-Agent-Time"))
	if err != nil {
		return time.Time{}
	}
	return at
}

func workerAgentPoll(r *http.Request, linux bool) (workerchan.AgentPoll, error) {
	p := workerchan.AgentPoll{Enrollment: r.Header.Get("Vernimp-Agent-Enrollment") == "1", Supported: r.Header.Get("Vernimp-Agent-Update") == "1"}
	p.EnrollmentRecovery = p.Enrollment && r.Header.Get("Vernimp-Agent-Enrollment-Recovery") == "1"
	if v := r.Header.Values(workerchan.ADCSPermissionHeader); len(v) != 0 {
		if len(v) != 1 || v[0] == "" {
			return p, workerchan.ErrInvalid
		}
		p.ADCSPermission = v[0]
	}
	if v := append(r.Header.Values(workerchan.TrustRootsHeader), r.Header.Values(workerchan.LinuxTrustRootsHeader)...); len(v) != 0 {
		if len(v) != 1 || v[0] == "" {
			return p, workerchan.ErrInvalid
		}
		p.TrustRoots = v[0]
	}
	if values := r.Header.Values(workerchan.LocalKeysHeader); len(values) == 1 {
		p.LocalKeys = linux && values[0] == "1" || !linux && values[0] == workerchan.WindowsLocalKeys
	}
	payload := r.Header.Values("Vernimp-Worker-Payload")
	if len(payload) == 1 && payload[0] != "" {
		p.WindowsPayloadVersion = payload[0]
	} else if len(payload) != 0 {
		return p, workerchan.ErrInvalid
	}
	if v := r.Header.Values("Vernimp-Windows-Roles"); len(v) != 0 {
		if len(v) != 1 || v[0] == "" {
			return p, workerchan.ErrInvalid
		}
		p.WindowsRoleReport = v[0]
	}
	if v := r.Header.Values(workerchan.ExtraWindowsRolesHeader); len(v) != 0 {
		if len(v) != 1 {
			return p, workerchan.ErrInvalid
		}
		report, err := workerchan.AddExtraWindowsRoles(p.WindowsRoleReport, v[0])
		if err != nil {
			return p, err
		}
		p.WindowsRoleReport = report
	}
	if v := r.Header.Values(workerchan.ServiceWindowsRolesHeader); len(v) != 0 {
		if len(v) != 1 {
			return p, workerchan.ErrInvalid
		}
		report, err := workerchan.AddServiceWindowsRoles(p.WindowsRoleReport, v[0])
		if err != nil {
			return p, err
		}
		p.WindowsRoleReport = report
	}
	if v := r.Header.Values(agentRootHeader); len(v) != 0 {
		if len(v) != 1 || v[0] == "" {
			return p, workerchan.ErrInvalid
		}
		p.Root = v[0]
	}
	p.Time = agentTime(r)
	dns := r.Header.Values("Vernimp-Worker-DNS")
	if len(dns) != 0 {
		if len(dns) != 1 || dns[0] != "1" {
			return p, workerchan.ErrInvalid
		}
		p.DNSChallenge = true
	}
	ids := r.Header.Values("Vernimp-Agent-Update-ID")
	if len(ids) == 1 && p.Supported && ids[0] != "" {
		p.UpdateID = ids[0]
	} else if len(ids) != 0 {
		return p, workerchan.ErrInvalid
	}
	results := r.Header.Values("Vernimp-Agent-Update-Result")
	if len(results) == 1 && p.UpdateID != "" && results[0] == "rolled_back" {
		p.RolledBack = true
	} else if len(results) != 0 {
		return p, workerchan.ErrInvalid
	}
	commits := r.Header.Values("Vernimp-Agent-Update-Committed")
	if len(commits) == 1 && p.UpdateID != "" && !p.RolledBack && commits[0] == "1" {
		p.Committed = true
	} else if len(commits) != 0 {
		return p, workerchan.ErrInvalid
	}
	refusals := r.Header.Values("Vernimp-Agent-Rollback-Refused")
	if len(refusals) == 1 && p.Supported && p.UpdateID == "" && refusals[0] != "" {
		p.UpdateID, p.RollbackRefused = refusals[0], true
	} else if len(refusals) != 0 {
		return p, workerchan.ErrInvalid
	}
	return p, nil
}
