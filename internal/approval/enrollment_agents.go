package approval

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// An AD CS CA has one agent that was chosen together with it. An approval that
// names no agent covers this one alone, which is what every approval given
// before a CA could have several agents means. Once the CA uses other agents,
// an approval names all of them, and it never covers an agent added later.

const workerHostType = "worker_host"

// enrollmentAgents returns the agent chosen with the CA, and the agents an
// approval has to name. The list is empty when the chosen agent is the only one.
func enrollmentAgents(ctx context.Context, q store.Querier, caProfileID string) (chosen string, named []string, err error) {
	all, err := enrollments(ctx, q, []string{caProfileID})
	return all[caProfileID].chosen, all[caProfileID].named, err
}

// enrollment is the answer of enrollmentAgents.
type enrollment struct {
	chosen string
	named  []string
}

// enrollments is enrollmentAgents for several CAs. One without agents has no
// entry.
func enrollments(ctx context.Context, q store.Querier, caProfileIDs []string) (map[string]enrollment, error) {
	rows, err := q.QueryContext(ctx, `SELECT p.ca_profile_id,p.host_id,a.host_id FROM adcs_profiles p LEFT JOIN adcs_profile_agents a ON a.ca_profile_id=p.ca_profile_id
		WHERE p.ca_profile_id IN (SELECT value FROM json_each(?)) ORDER BY a.host_id`, store.JSONString(caProfileIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]enrollment{}
	for rows.Next() {
		var ca, chosen string
		var agent sql.NullString
		if err := rows.Scan(&ca, &chosen, &agent); err != nil {
			return nil, err
		}
		e, known := out[ca]
		if !known {
			e = enrollment{chosen, []string{}}
		}
		if agent.Valid {
			e.named = append(e.named, agent.String)
		}
		out[ca] = e
	}
	for ca, e := range out {
		if slices.Equal(e.named, []string{e.chosen}) {
			out[ca] = enrollment{chosen: e.chosen}
		}
	}
	return out, rows.Err()
}

// WithEnrollmentAgents adds the agents that may still receive the request of
// this action. A request that an agent already has stays there, so it adds none.
// One that every agent refused was never sent, and a retry offers it again.
func (s Scope) WithEnrollmentAgents(ctx context.Context, q store.Querier, jobID string) (Scope, error) {
	s.chosenAgent, s.agents = "", nil
	action := s.Action
	if action == ActionRetry {
		action, jobID = s.JobAction, s.Job
	}
	if !templateBoundAction(action) || s.CAProfile == "" {
		return s, nil
	}
	if jobID != "" {
		var bound bool
		err := q.QueryRowContext(ctx, `SELECT state NOT IN ('submitting','refused') OR resubmit_approval_id<>'' FROM adcs_requests WHERE job_id=?`, jobID).Scan(&bound)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return s, err
		}
		if bound {
			return s, nil
		}
	}
	var err error
	s.chosenAgent, s.agents, err = enrollmentAgents(ctx, q, s.CAProfile)
	return s, err
}

// namedAgents returns the enrollment agents the approval names, or nil.
func (a Approval) namedAgents() []string {
	if a.renewalStanding() {
		return a.standing.Agents
	}
	var out []string
	for _, ref := range a.Objects {
		if ref.Type == workerHostType {
			out = append(out, ref.ID)
		}
	}
	return out
}

// EnrollmentAgents lists the agents a standing approval names. It is empty for
// one that covers only the agent chosen with the CA.
func (a Approval) EnrollmentAgents() []string { return slices.Clone(a.standing.Agents) }

func (a Approval) coversAgent(chosen, host string) bool {
	if named := a.namedAgents(); len(named) > 0 {
		return slices.Contains(named, host)
	}
	return host == chosen
}

// coversAgents says whether at least one agent of the scope may be used.
func (a Approval) coversAgents(sc Scope) bool {
	return len(sc.agents) == 0 || slices.ContainsFunc(sc.agents, func(host string) bool { return a.coversAgent(sc.chosenAgent, host) })
}

// NameAgents records the present agents of the CA in a standing approval.
func (a *Approval) NameAgents(ctx context.Context, q store.Querier, caProfileID string) error {
	_, agents, err := enrollmentAgents(ctx, q, caProfileID)
	a.standing.Agents = agents
	return err
}

// ApprovedAgents filters the agents of a CA to those the approval of a job
// covers, in the order given. A job that needs no approval may use all of them.
func (s *Service) ApprovedAgents(ctx context.Context, q store.Querier, approvalID, caProfileID string, agents []string) ([]string, error) {
	if approvalID == "" {
		return agents, nil
	}
	a, err := s.Get(ctx, q, approvalID)
	if err != nil {
		return nil, err
	}
	chosen, _, err := enrollmentAgents(ctx, q, caProfileID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, host := range agents {
		if a.coversAgent(chosen, host) {
			out = append(out, host)
		}
	}
	return out, nil
}
