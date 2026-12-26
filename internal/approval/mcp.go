package approval

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type mcpRequestKey struct{}

type mcpRequest struct {
	tokenID, role string
	tool, needs   string
	approval      Approval
}

// WithMCPToken marks an internal request already authenticated by the MCP
// transport. Admission checks current credentials and policy in its transaction.
func WithMCPToken(ctx context.Context, tokenID, role string) context.Context {
	return context.WithValue(audit.WithMCPToken(ctx, tokenID), mcpRequestKey{}, &mcpRequest{tokenID: tokenID, role: role})
}

// WithMCPTool names the tool that runs and the permission the server requires
// for it. Admission refuses a request without them.
func WithMCPTool(ctx context.Context, tool, needs string) context.Context {
	req := requestMCP(ctx)
	if req == nil {
		return ctx
	}
	return context.WithValue(ctx, mcpRequestKey{}, &mcpRequest{tokenID: req.tokenID, role: req.role, tool: tool, needs: needs})
}

func requestMCP(ctx context.Context) *mcpRequest {
	req, _ := ctx.Value(mcpRequestKey{}).(*mcpRequest)
	return req
}

func IsMCP(ctx context.Context) bool { return requestMCP(ctx) != nil }

// MCPApproval reports the approval of a successful admission. The HTTP
// handler only uses it after the action has returned success.
func MCPApproval(ctx context.Context) Approval {
	if req := requestMCP(ctx); req != nil {
		return req.approval
	}
	return Approval{}
}

// CheckMCPAdmission rechecks the credential and sign-in policy in the
// transaction that records the requested work. Console callers pass through.
func CheckMCPAdmission(ctx context.Context, tx *sql.Tx, actor string, now time.Time) (store.MCPSettings, error) {
	req := requestMCP(ctx)
	if req == nil {
		return store.MCPSettings{}, nil
	}
	policy, identity, err := store.MCPAdmissionPolicy(ctx, tx, req.tokenID, actor, now)
	if errors.Is(err, store.ErrNotFound) || (err == nil && identity.User.Role != req.role) {
		return policy, fmt.Errorf("%w: the MCP token, role or endpoint changed during the request", ErrUnavailable)
	}
	if err != nil {
		return policy, err
	}
	if !identity.MayUse(req.tool, req.needs) {
		return policy, fmt.Errorf("%w: the permissions of the MCP token changed during the request", ErrUnavailable)
	}
	if err := authn.CheckMCPAccount(ctx, tx, identity, policy.DirectoryVerificationDays, now); err != nil {
		return policy, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return policy, nil
}

func (s *Service) mcpCovering(ctx context.Context, tx *sql.Tx, req *mcpRequest, actor string, n Need, sc Scope) (*Approval, error) {
	policy, err := CheckMCPAdmission(ctx, tx, actor, s.Clock.Now())
	if err != nil {
		return nil, err
	}
	required := policy.LabApprovalRequired
	if n.Production {
		required = policy.ProductionApprovalRequired
	}
	if n.Covering != nil || required || !authz.Allow(authz.Role(req.role), authz.Manage) {
		return n.Covering, nil
	}
	if automatic, err := mcpAutomatic(ctx, tx, sc); err != nil || !automatic {
		return nil, err
	}
	a, err := s.draft(ctx, tx, actor, CreateInput{Kind: SingleUse, Action: sc.Action, Objects: n.Named})
	if err != nil {
		return nil, err
	}
	a.Auto, a.Via = true, "mcp"
	reviewed, known, err := lastReviewed(ctx, tx, a, n.Production)
	if err != nil || !known {
		return nil, err
	}
	if err := s.insert(ctx, tx, a, asGiven(reviewed)); err != nil {
		return nil, err
	}
	return &a, nil
}

// mcpAutomatic is the closed list of what the approval settings may let an
// administrator's token do without a person, in the lab as in production. A new
// action, a new kind of job and a new action of a retried job need a person.
func mcpAutomatic(ctx context.Context, tx *sql.Tx, sc Scope) (bool, error) {
	switch sc.Action {
	case ActionForceRenew, ActionRenew, ActionDeliver, ActionRetireImport:
		return true, nil
	case ActionRetry:
	default:
		return false, nil
	}
	var kind string
	if err := tx.QueryRowContext(ctx, `SELECT kind FROM jobs WHERE id=?`, sc.Job).Scan(&kind); err != nil {
		return false, err
	}
	switch kind {
	case "issue":
		return slices.Contains([]string{ActionIssue, ActionForceRenew, ActionRenew}, sc.JobAction), nil
	case "deploy":
		return sc.JobAction == ActionDeliver || sc.JobAction == ActionImportOnly, nil
	case "rollback":
		return sc.JobAction == ActionRollback || sc.JobAction == ActionRollbackCompensating, nil
	case "inspect_host", "preflight_binding", "windows_dns_cleanup", "monitor_probe", "discovery_scan", "discovery_ct_poll":
		return sc.JobAction == "", nil
	}
	return false, nil
}
