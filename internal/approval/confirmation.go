package approval

import (
	"context"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type confirmationKey struct{}

type ConfirmationRule struct {
	TypedName bool `json:"typedName"`
	Fresh     bool `json:"fresh"`
}

// Revoking an MCP or metrics token needs no typed name. Those credentials can
// be replaced by creating a new token.
var confirmationRules = map[string]ConfirmationRule{
	Standing:             {Fresh: true},
	"revoke":             {TypedName: true},
	ActionCARevoke:       {TypedName: true},
	ActionACMERevoke:     {TypedName: true},
	ActionExportKey:      {TypedName: true, Fresh: true},
	"remove_end_date":    {Fresh: true},
	"reconfirm_standing": {Fresh: true},

	// CreateInitializeBinding also refuses a reused confirmation itself.
	ActionInitializeBinding: {Fresh: true},

	// Destroys every private key of the certificate. Nothing brings them back.
	ActionCertificateDelete: {TypedName: true, Fresh: true},
	// Erased keys cannot be brought back. The approval is the confirmation.
	ActionExpiredKeyErase: {Fresh: true},
}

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

func ConfirmationDetail(ctx context.Context, detail map[string]any) {
	if value, ok := ctx.Value(confirmationKey{}).(confirmation); ok {
		detail["authentication"] = value.proof.Method
		detail["authenticated_ms"] = store.Ms(value.proof.At)
		detail["authentication_reused"] = value.proof.Reused
		if value.proof.ID != "" {
			detail["confirmationId"] = value.proof.ID
		}
	} else if IsMCP(ctx) {
		detail["authentication"] = "mcp_token"
	}
}
