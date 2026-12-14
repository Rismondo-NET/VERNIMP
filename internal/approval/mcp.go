package approval

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type mcpRequestKey struct{}

type mcpRequest struct {
	tokenID, role string
	approval      Approval
}

// WithMCPToken marks an internal request already authenticated by the MCP
// transport. Admission checks current credentials and policy in its transaction.
func WithMCPToken(ctx context.Context, tokenID, role string) context.Context {
	return context.WithValue(audit.WithMCPToken(ctx, tokenID), mcpRequestKey{}, &mcpRequest{tokenID: tokenID, role: role})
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
	// A first setup is never approved automatically (Need refuses it over MCP
	// before this point; this keeps it so if that changes).
	if n.Covering != nil || required || !authz.Allow(authz.Role(req.role), authz.Manage) || sc.Action == ActionInitializeBinding {
		return n.Covering, nil
	}
	a, err := s.draft(ctx, tx, actor, CreateInput{Kind: SingleUse, Action: sc.Action, Objects: n.Named})
	if err != nil {
		return nil, err
	}
	a.Auto, a.Via = true, "mcp"
	if err := s.insert(ctx, tx, a); err != nil {
		return nil, err
	}
	return &a, nil
}
