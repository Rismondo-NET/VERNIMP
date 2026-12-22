package mcp

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var ErrInvalidCredential = errors.New("invalid MCP token request")

// Credentials owns MCP credential and setting changes, including their audit.
// The console is responsible for person confirmation of changes to the setting.
type Credentials struct {
	DB    *store.DB
	Audit *audit.Writer
	Clock clock.Clock
	// Addresses is nil in a combined installation.
	Addresses *store.TenantAddresses
}

func (s Credentials) ChangeSettings(ctx context.Context, actor store.User, change store.MCPSettingsChange) (store.MCPSettings, error) {
	var updated store.MCPSettings
	if !authz.Allow(authz.Role(actor.Role), authz.Manage) {
		return updated, authz.ErrRole
	}
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := approval.CheckConfirmation(ctx, tx); err != nil {
			return err
		}
		current, err := store.GetUser(ctx, tx, actor.ID)
		if err != nil {
			return err
		}
		if current.Disabled || !authz.Allow(authz.Role(current.Role), authz.Manage) {
			return authz.ErrRole
		}
		old, err := store.GetMCPSettings(ctx, tx)
		if err != nil {
			return err
		}
		updated = change.Apply(old)
		if err := store.PutMCPSettings(ctx, tx, updated); err != nil {
			return err
		}
		detail := map[string]any{"old": old, "new": updated}
		approval.ConfirmationDetail(ctx, detail)
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor.ID, Action: "mcp.settings_changed",
			ObjectType: "mcp_settings", Outcome: audit.OutcomeOK, Detail: detail})
	})
	return updated, err
}

func tokenOwner(actor store.User) string {
	if authz.Allow(authz.Role(actor.Role), authz.Manage) {
		return ""
	}
	return actor.ID
}

func (s Credentials) List(ctx context.Context, actor store.User) ([]store.MCPToken, error) {
	return store.ListMCPTokens(ctx, s.DB.SQL(), tokenOwner(actor), s.Clock.Now())
}

func (s Credentials) RecordUse(ctx context.Context, id string, at time.Time) error {
	return store.TouchMCPToken(ctx, s.DB.SQL(), id, at)
}

type TokenRequest struct {
	Name      string     `json:"name"`
	UserID    string     `json:"userId"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

func (in TokenRequest) ForUser(userID string) TokenRequest {
	in.Name = strings.TrimSpace(in.Name)
	if in.UserID == "" {
		in.UserID = userID
	}
	if in.ExpiresAt != nil {
		expires := in.ExpiresAt.UTC().Truncate(time.Millisecond)
		in.ExpiresAt = &expires
	}
	return in
}

func (s Credentials) prepare(ctx context.Context, q store.Querier, actor store.User, in TokenRequest) (store.MCPToken, error) {
	var token store.MCPToken
	in = in.ForUser(actor.ID)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > 100 {
		return token, fmt.Errorf("%w: the token name must be 1 to 100 characters", ErrInvalidCredential)
	}
	current, err := store.GetUser(ctx, q, actor.ID)
	if err != nil {
		return token, err
	}
	if current.Disabled || (tokenOwner(current) != "" && current.ID != in.UserID) {
		return token, authz.ErrRole
	}
	grants, err := store.TeamGrants(ctx, q, current)
	if err != nil {
		return token, err
	}
	scope := authz.Scope{Global: authz.Role(current.Role), Teams: grants}
	if !authz.Allow(scope.Global, authz.Read) && !scope.MayUseTeamAction(authz.Read) {
		return token, authz.ErrRole
	}
	now := s.Clock.Now()
	token = store.MCPToken{Name: in.Name, UserID: in.UserID, CreatedBy: current.ID, CreatedByName: current.Name(), Created: now}
	if in.ExpiresAt != nil {
		token.Expires = *in.ExpiresAt
		if !token.Expires.After(now) {
			return token, fmt.Errorf("%w: expiry must be in the future", ErrInvalidCredential)
		}
	}
	user, err := store.GetUser(ctx, q, in.UserID)
	if err != nil {
		return token, err
	}
	if user.Disabled || user.Role == string(authz.Requester) {
		return token, fmt.Errorf("%w: the token owner is disabled", ErrInvalidCredential)
	}
	token.UserName, token.Role, token.Directory = user.Name(), user.Role, user.External()
	if token.UserID == current.ID {
		token.TeamGrants = grants
		return token, nil
	}
	token.TeamGrants, err = store.TeamGrants(ctx, q, user)
	return token, err
}

func (s Credentials) CheckCreate(ctx context.Context, actor store.User, in TokenRequest) error {
	_, err := s.prepare(ctx, s.DB.SQL(), actor, in)
	return err
}

func (s Credentials) Create(ctx context.Context, actor store.User, in TokenRequest) (store.MCPToken, string, error) {
	var token store.MCPToken
	// Read before the token exists: a change of the account meanwhile counts as
	// later and ends the token. See store.AccountChanged.
	since, err := s.Addresses.PlatformSeq(ctx)
	if err != nil {
		return token, "", err
	}
	secret, digest := newToken()
	write := func(tx *sql.Tx) error {
		err := approval.CheckConfirmation(ctx, tx)
		if err != nil {
			return err
		}
		token, err = s.prepare(ctx, tx, actor, in)
		if err != nil {
			return err
		}
		token.ID = store.NewID("mcpt")
		if err := store.CreateMCPToken(ctx, tx, token, digest); err != nil {
			return err
		}
		detail := map[string]any{"user_id": token.UserID}
		if since > 0 {
			detail["platformSeq"] = since
		}
		approval.ConfirmationDetail(ctx, detail)
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor.ID, Action: "mcp.token_created", ObjectType: "mcp_token",
			ObjectID: token.ID, Outcome: audit.OutcomeOK, Detail: detail})
	}
	if err := s.Addresses.Create(ctx, store.RouteMCPToken, digest, func() error { return s.DB.Tx(ctx, write) }); err != nil {
		return token, "", err
	}
	return token, secret, nil
}

func (s Credentials) Revoke(ctx context.Context, actor store.User, id string) error {
	var digest [32]byte
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		changed, err := store.RevokeMCPToken(ctx, tx, id, tokenOwner(actor), s.Clock.Now())
		if err != nil {
			return err
		}
		if digest, err = store.MCPTokenDigest(ctx, tx, id); err != nil || !changed {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor.ID, Action: "mcp.token_revoked", ObjectType: "mcp_token",
			ObjectID: id, Outcome: audit.OutcomeOK})
	})
	if err == nil {
		s.Addresses.Withdraw(ctx, store.RouteMCPToken, digest)
	}
	return err
}

// Delete removes a revoked or expired token from the list for good. An expired
// token can still have its public address.
func (s Credentials) Delete(ctx context.Context, actor store.User, id string) error {
	var digest [32]byte
	err := s.DB.Tx(ctx, func(tx *sql.Tx) (err error) {
		// Unknown and foreign tokens get the same answer from DeleteMCPToken.
		if digest, err = store.MCPTokenDigest(ctx, tx, id); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		user, name, err := store.DeleteMCPToken(ctx, tx, id, tokenOwner(actor), s.Clock.Now())
		if err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor.ID, Action: "mcp.token_deleted", ObjectType: "mcp_token",
			ObjectID: id, Outcome: audit.OutcomeOK, Detail: map[string]any{"user_id": user, "name": name}})
	})
	if err == nil {
		s.Addresses.Withdraw(ctx, store.RouteMCPToken, digest)
	}
	return err
}
