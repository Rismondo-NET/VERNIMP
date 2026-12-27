package adcs

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// A request belongs to one agent from the moment it is offered. It moves to
// another one only on proof that the CA never received it: the offer was never
// leased, or the agent reported that it did not submit. Everything else,
// silence after a lease included, stays with the agent until the outcome is
// known, because only this agent has the receipt.

// passed is an agent that did not submit the request, and why.
type passed struct {
	Code string `json:"code"`
	// Refused agents are not asked again for this request. The others are,
	// once every agent had its turn.
	Refused bool `json:"refused,omitempty"`
}

// takeOffer is how long an agent that answers may leave a request before
// another one gets it, for example during a long delivery.
const takeOffer = 5 * time.Minute

func (r request) refused(host string) bool { return r.passed[host].Refused }

// approvedAgents lists the agents that may receive the request, in order.
func (s *Issuer) approvedAgents(ctx context.Context, q store.Querier, job engine.Job, sub subject, host string) ([]string, error) {
	grant, err := s.Approvals.Check(ctx, q, job, approval.Scope{Certificate: sub.certificate.ID, CAProfile: sub.ca.ID, WorkerHost: host})
	if err != nil {
		return nil, err
	}
	return s.Approvals.ApprovedAgents(ctx, q, grant, sub.ca.ID, sub.profile.HostIDs)
}

// blocked says why an agent cannot take the request now.
func (s *Issuer) blocked(ctx context.Context, q store.Querier, sub subject, host string) (string, error) {
	code, err := s.Transport.EnrollmentBlock(ctx, q, host, sub.ca.Environment)
	if err == nil && code == "" && sub.device {
		code, err = s.Transport.DeviceEnrollmentBlock(ctx, q, host, sub.csr)
	}
	return code, err
}

// usable returns the first agent of the list that can take the request now.
func (s *Issuer) usable(ctx context.Context, q store.Querier, sub subject, agents []string, skip func(string) bool) (string, error) {
	for _, host := range agents {
		if skip(host) {
			continue
		}
		code, err := s.blocked(ctx, q, sub, host)
		if err != nil {
			return "", err
		}
		if code == "" {
			return host, nil
		}
	}
	return "", nil
}

// route stores the agent for the next offer of an unsent request, before
// anything is offered. A second offer for the same poll is impossible, so a
// restart at any point continues with the stored agent. If every agent that could
// still answer refused, the request ends with that refusal.
func (s *Issuer) route(ctx context.Context, job engine.Job, sub subject, r request) (request, error) {
	var ended error
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		offer, err := s.Transport.EnrollmentOffer(ctx, tx, job.ID, r.poll)
		if err != nil || (offer.Exists && !offer.Open) {
			return err
		}
		agents, err := s.approvedAgents(ctx, tx, job, sub, r.host)
		if err != nil {
			return err
		}
		if offer.Exists {
			return s.withdraw(ctx, tx, job, sub, &r, agents, offer)
		}
		// The other agents can be removed after one refused.
		for _, host := range agents {
			if !r.refused(host) {
				continue
			}
			all, rest, err := s.refusedByAll(ctx, tx, sub, r, agents)
			if err != nil {
				return err
			}
			if all {
				code := r.passed[host].Code
				ended = refusedAgent(code, unapproved(rest))
				return s.updateRequest(ctx, tx, job.ID, r, "refused", code)
			}
			break
		}
		next, err := s.nextAgent(ctx, tx, sub, r, agents)
		if err != nil || next == "" {
			return err
		}
		if _, again := r.passed[next]; again {
			for host, p := range r.passed {
				if !p.Refused {
					delete(r.passed, host)
				}
			}
		}
		if r.host != "" && r.host != next {
			if err := s.auditMove(ctx, tx, job, r.host, next, r.passed[r.host].Code); err != nil {
				return err
			}
		}
		r.host = next
		return s.saveAgent(ctx, tx, job.ID, r)
	})
	if err == nil {
		err = ended
	}
	return r, err
}

func (s *Issuer) auditMove(ctx context.Context, tx *sql.Tx, job engine.Job, from, to, code string) error {
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "adcs.request_moved", ObjectType: "job", ObjectID: job.ID,
		Detail: map[string]any{"certificate": job.SubjectID, "from": from, "to": to, "cause": code}})
}

// revoked reports whether the agent can never answer again. That does not depend
// on the environment of the CA.
func (s *Issuer) revoked(ctx context.Context, q store.Querier, host string) (bool, error) {
	code, err := s.Transport.EnrollmentBlock(ctx, q, host, "")
	return code == cause.HostRevoked, err
}

// successor returns an agent for a request whose own agent was revoked and can
// never answer again, or that agent if it may still come back.
func (s *Issuer) successor(ctx context.Context, q store.Querier, sub subject, host string) (string, error) {
	code, err := s.Transport.EnrollmentBlock(ctx, q, host, sub.ca.Environment)
	if err != nil || code != cause.HostRevoked {
		return host, err
	}
	sub.device = false // reading back asks nothing new of an agent
	next, err := s.usable(ctx, q, sub, sub.profile.HostIDs, func(string) bool { return false })
	if next == "" {
		next = host
	}
	return next, err
}

// readElsewhere lets another agent read back a request with a known ID once its
// own agent was revoked. The ID replaces the receipt, and a read-back never
// creates a request.
func (s *Issuer) readElsewhere(ctx context.Context, job engine.Job, sub subject, r request) (request, error) {
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if offer, err := s.Transport.EnrollmentOffer(ctx, tx, job.ID, r.poll); err != nil || offer.Exists {
			return err
		}
		next, err := s.successor(ctx, tx, sub, r.host)
		if err != nil || next == r.host {
			return err
		}
		if err := s.auditMove(ctx, tx, job, r.host, next, cause.HostRevoked); err != nil {
			return err
		}
		r.host = next
		return s.saveAgent(ctx, tx, job.ID, r)
	})
	return r, err
}

// nextAgent prefers an agent that can take the request now and did not have it
// yet. Without one it returns an agent to wait for, or one whose state says
// what a person has to change.
func (s *Issuer) nextAgent(ctx context.Context, q store.Querier, sub subject, r request, agents []string) (string, error) {
	next, err := s.usable(ctx, q, sub, agents, func(host string) bool { _, had := r.passed[host]; return had })
	if err != nil || next != "" {
		return next, err
	}
	if next, err = s.usable(ctx, q, sub, agents, r.refused); err != nil || next != "" {
		return next, err
	}
	for _, host := range agents {
		if r.refused(host) {
			continue
		}
		code, err := s.blocked(ctx, q, sub, host)
		if err != nil || code == cause.ADCSAgentOffline {
			return host, err
		}
		if next == "" {
			next = host
		}
	}
	return next, nil
}

// withdraw takes back an offer that nobody leased if its agent cannot take it
// and another one can. The offer then ends as not leased.
func (s *Issuer) withdraw(ctx context.Context, tx *sql.Tx, job engine.Job, sub subject, r *request, agents []string, offer workerchan.EnrollmentOffer) error {
	code, err := s.blocked(ctx, tx, sub, r.host)
	if err != nil {
		return err
	}
	if code == "" {
		if s.Clock.Now().Before(offer.Offered.Add(takeOffer)) {
			return nil
		}
		code = cause.ADCSAgent
	}
	next, err := s.usable(ctx, tx, sub, agents, func(host string) bool { _, had := r.passed[host]; return had || host == r.host })
	if err != nil || next == "" {
		return err
	}
	r.passed[r.host] = passed{Code: code}
	if err := s.saveAgent(ctx, tx, job.ID, *r); err != nil {
		return err
	}
	return s.Transport.WithdrawEnrollment(ctx, tx, job.ID, r.poll)
}

func (s *Issuer) saveAgent(ctx context.Context, q store.Querier, jobID string, r request) error {
	raw, err := json.Marshal(r.passed)
	if err != nil {
		return err
	}
	_, err = q.ExecContext(ctx, `UPDATE adcs_requests SET host_id=NULLIF(?,''),passed_agents=? WHERE job_id=?`, r.host, string(raw), jobID)
	return err
}

// notSubmitted records why the agent did not submit, and says whether another
// agent can take the request at once.
func (s *Issuer) notSubmitted(ctx context.Context, job engine.Job, sub subject, r request, why passed) (moves bool, err error) {
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if why.Code == cause.ADCSAgent {
			// The offer ended without a lease. Say what kept the agent from it.
			code, err := s.blocked(ctx, tx, sub, r.host)
			if err != nil {
				return err
			}
			if code != "" {
				why.Code = code
			}
		}
		r.passed[r.host] = why
		if err := s.saveAgent(ctx, tx, job.ID, r); err != nil {
			return err
		}
		if err := s.updateRequest(ctx, tx, job.ID, r, r.state, r.disposition); err != nil {
			return err
		}
		agents, err := s.approvedAgents(ctx, tx, job, sub, r.host)
		if err != nil {
			return err
		}
		next, err := s.usable(ctx, tx, sub, agents, func(host string) bool { _, had := r.passed[host]; return had })
		moves = next != ""
		return err
	})
	return moves, err
}

// refusedByAll reports whether every approved agent refused the request or was
// removed. A removed agent can never answer, so it is not waited for. It also
// names the agents that the approval does not cover.
func (s *Issuer) refusedByAll(ctx context.Context, q store.Querier, sub subject, r request, agents []string) (bool, []string, error) {
	for _, host := range agents {
		if r.refused(host) {
			continue
		}
		if gone, err := s.revoked(ctx, q, host); err != nil || !gone {
			return false, nil, err
		}
	}
	var rest []string
	for _, host := range sub.profile.HostIDs {
		if !slices.Contains(agents, host) {
			rest = append(rest, host)
		}
	}
	return true, rest, nil
}

func unapproved(hosts []string) string {
	if len(hosts) == 0 {
		return ""
	}
	return ". The approval does not name these agents of the CA: " + strings.Join(hosts, ", ") + ". A new approval names them"
}
