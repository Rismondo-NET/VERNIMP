package approval

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type confirmationKey struct{}

type ConfirmationRule struct {
	TypedName bool `json:"typedName"`
	// Fresh always asks the person again. Otherwise their sign-in or their last
	// confirmation counts for as long as the setting says.
	Fresh bool `json:"fresh"`
	// Why says why Fresh is worth the interruption.
	Why string `json:"-"`
}

const (
	lastingAccess = "lets somebody in for longer than this session"
	goneForGood   = "nothing brings it back"
)

// confirmationRules is the only place that says what always asks again. An
// action is here because it gives lasting access or destroys keys, a
// certificate or a tenant for good. The sign-in covers everything else, the
// approval for unattended renewal included.
//
// Revoking an MCP or metrics token needs no typed name. Those credentials can
// be replaced by creating a new token.
var confirmationRules = map[string]ConfirmationRule{
	"revoke":         {TypedName: true},
	ActionCARevoke:   {TypedName: true},
	ActionACMERevoke: {TypedName: true},

	ActionExportKey:         {TypedName: true, Fresh: true, Why: "a copy of a private key works anywhere and cannot be called back"},
	ActionCertificateDelete: {TypedName: true, Fresh: true, Why: goneForGood},
	ActionExpiredKeyErase:   {Fresh: true, Why: goneForGood},
	RetentionChange:         {Fresh: true, Why: "VERNIMP then deletes keys by itself, and " + goneForGood},
	"tenant.delete":         {Fresh: true, Why: goneForGood},

	"user.retire": {Fresh: true, Why: goneForGood},
	"user.delete": {Fresh: true, Why: goneForGood},

	"sign_in.configure":  {Fresh: true, Why: lastingAccess},
	"sign_in.prepare":    {Fresh: true, Why: lastingAccess},
	"sign_in.activate":   {Fresh: true, Why: lastingAccess},
	"sign_in.deactivate": {Fresh: true, Why: "locks out everybody who signs in with the directory"},
	"ldap.configure":     {Fresh: true, Why: lastingAccess},
	"ldap.activate":      {Fresh: true, Why: lastingAccess},
	"ldap.deactivate":    {Fresh: true, Why: "locks out everybody who signs in with the directory"},
	"ldap.remove":        {Fresh: true, Why: "locks out everybody who signs in with the directory"},
	"sign_out_others":    {Fresh: true, Why: "everybody who is signed in loses unsaved work"},

	"user.create":         {Fresh: true, Why: lastingAccess},
	"user.enable":         {Fresh: true, Why: lastingAccess},
	authn.ChangeRole:      {Fresh: true, Why: lastingAccess},
	authn.ResetPassword:   {Fresh: true, Why: lastingAccess},
	authn.ChangePassword:  {Fresh: true, Why: "whoever finds an open session could keep the account"},
	"access.configure":    {Fresh: true, Why: lastingAccess},
	"mcp.token_create":    {Fresh: true, Why: lastingAccess},
	"mcp.token_scopes":    {Fresh: true, Why: lastingAccess},
	"mcp.change_settings": {Fresh: true, Why: "it can let every token act without a person who approves"},
	ConfirmAgainExtend:    {Fresh: true, Why: "it decides how often VERNIMP asks"},

	ActionACMEActivate:    {Fresh: true, Why: lastingAccess},
	ActionACMEEAB:         {Fresh: true, Why: lastingAccess},
	ActionACMERenewGrant:  {Fresh: true, Why: lastingAccess},
	ActionSCEPGrant:       {Fresh: true, Why: lastingAccess},
	ActionCATemplateLogon: {Fresh: true, Why: "whoever gets such a certificate can sign in to Windows with it"},
	ActionTrustRoot:       {Fresh: true, Why: "a computer that trusts a root accepts every certificate of its CA"},
	ServerSettingsAccess:  {Fresh: true, Why: "serversettings.Definitions says it for each setting"},
}

const (
	RetentionChange = "retention.change"
	// A change of the setting itself, and one that makes VERNIMP ask less often.
	ConfirmAgainChange = "confirm_again.change"
	ConfirmAgainExtend = "confirm_again.extend"
	// A change of the server settings, and one that allows more of a setting
	// that always asks.
	ServerSettingsChange = "server_settings.change"
	ServerSettingsAccess = "server_settings.access"
)

func RuleFor(action string) ConfirmationRule { return confirmationRules[action] }

func ConfirmationRules() map[string]ConfirmationRule { return confirmationRules }

type confirmation struct {
	proof authn.Confirmation
	check func(context.Context, store.Querier) error
}

func WithConfirmation(ctx context.Context, proof authn.Confirmation, check func(context.Context, store.Querier) error) context.Context {
	return context.WithValue(ctx, confirmationKey{}, confirmation{proof, check})
}

func CheckConfirmation(ctx context.Context, q store.Querier) error {
	if value, ok := ctx.Value(confirmationKey{}).(confirmation); ok {
		return value.check(ctx, q)
	}
	return nil
}

// RequireConfirmation is for the transaction of a change that a person has to
// confirm: it applies the rule of the action and checks the proof once more.
func RequireConfirmation(ctx context.Context, q store.Querier, now time.Time, action string) error {
	value, ok := ctx.Value(confirmationKey{}).(confirmation)
	if !ok || !value.proof.Reused || RuleFor(action).Fresh {
		return CheckFreshConfirmation(ctx, q, now)
	}
	if value.check == nil || value.proof.At.IsZero() || value.proof.At.After(now) || IsMCP(ctx) {
		return invalid("confirm this change first")
	}
	return value.check(ctx, q)
}

// CheckFreshConfirmation requires a new interactive proof and rechecks the
// session inside the transaction that uses it. No session-only shortcut.
func CheckFreshConfirmation(ctx context.Context, q store.Querier, now time.Time) error {
	value, ok := ctx.Value(confirmationKey{}).(confirmation)
	if !ok || value.check == nil || value.proof.Reused || value.proof.At.IsZero() ||
		value.proof.At.After(now) || now.Sub(value.proof.At) > InitializeConfirmationMaxAge || IsMCP(ctx) {
		return invalid("confirm this change with a fresh sign-in")
	}
	return value.check(ctx, q)
}

// confirmationOf is what the audit log says about how an approval was
// confirmed, for one that follows from it.
func confirmationOf(ctx context.Context, q store.Querier, from Approval) (map[string]any, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT detail FROM audit_log WHERE ts_ms>=? AND action='approval.created' AND object_type='approval' AND object_id=? ORDER BY ts_ms LIMIT 1`,
		store.Ms(from.Created), from.ID).Scan(&raw)
	how := map[string]any{"from_approval": from.ID}
	if errors.Is(err, sql.ErrNoRows) {
		return how, nil
	}
	if err != nil {
		return nil, err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &all); err != nil {
		return nil, err
	}
	for _, key := range []string{"authentication", "authenticated_ms", "authentication_reused", "authenticated_at_sign_in", "confirmationId"} {
		if v, ok := all[key]; ok {
			how[key] = v
		}
	}
	return how, nil
}

func ConfirmationDetail(ctx context.Context, detail map[string]any) {
	if value, ok := ctx.Value(confirmationKey{}).(confirmation); ok {
		detail["authentication"] = value.proof.Method
		detail["authenticated_ms"] = store.Ms(value.proof.At)
		detail["authentication_reused"] = value.proof.Reused
		if value.proof.SignIn {
			detail["authenticated_at_sign_in"] = true
		}
		if value.proof.ID != "" {
			detail["confirmationId"] = value.proof.ID
		}
	} else if IsMCP(ctx) {
		detail["authentication"] = "mcp_token"
	}
}
