package approval

import (
	"context"
	"database/sql"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// PurposeSplitConfirmation is separate from the reusable approval window.
const PurposeSplitConfirmation = splitrecovery.PlanAction

type splitConfirmationKey struct{}

type splitConfirmation struct {
	actor, purpose, digest string
	proof                  authn.Confirmation
	session                func(context.Context, store.Querier) (string, error)
	checked                atomic.Bool
}

// WithSplitConfirmation is for the server immediately after verifying the
// local password or Microsoft confirmation for this preview. Bind the authenticated actor, actual purpose
// and server-computed plan digest, never fields supplied by a client. session
// must revalidate that same session using only the supplied transaction and
// return its authenticated user ID. Do not retain a password or persist ctx.
func WithSplitConfirmation(ctx context.Context, proof authn.Confirmation, actor, purpose, digest string,
	session func(context.Context, store.Querier) (string, error)) context.Context {
	// Do not stack confirmations or expose this one to generic approval paths.
	var bound *splitConfirmation
	if ctx.Value(splitConfirmationKey{}) == nil && ctx.Value(confirmationKey{}) == nil {
		bound = &splitConfirmation{actor: actor, purpose: purpose, digest: digest, proof: proof, session: session}
	}
	return context.WithValue(ctx, splitConfirmationKey{}, bound)
}

// CheckSplitConfirmation checks one request in the future issuer's combined
// transaction. Reconstruct the reviewed plan independently and supply the
// current actor and injected time. Even a failed check exhausts the bound
// request context. This does not grant or spend an approval.
func CheckSplitConfirmation(ctx context.Context, tx *sql.Tx, actor string, plan splitrecovery.Plan, now time.Time) error {
	bound, _ := ctx.Value(splitConfirmationKey{}).(*splitConfirmation)
	if bound == nil || !bound.checked.CompareAndSwap(false, true) {
		return ErrInvalid
	}
	if tx == nil || ctx.Err() != nil || bound.session == nil ||
		ctx.Value(confirmationKey{}) != nil || ctx.Value(portalGrantKey{}) != nil ||
		bound.proof.Method == "" || bound.proof.Method != splitConfirmationMethod(ctx, tx, actor) || bound.purpose != PurposeSplitConfirmation ||
		actor != bound.actor || actor != plan.AdminID || plan.CheckWindow(now) != nil ||
		bound.proof.At.Before(time.UnixMilli(plan.PreviewMS)) {
		return ErrInvalid
	}
	digest, err := plan.Digest()
	if err != nil || digest != bound.digest {
		return ErrInvalid
	}

	// Keep proof and callback inseparable. Only this call gets a generic
	// confirmation; an overlaid WithConfirmation cannot replace the callback.
	fresh := WithConfirmation(ctx, bound.proof, func(_ context.Context, q store.Querier) error {
		id, err := bound.session(ctx, q)
		if err != nil || id != actor {
			return ErrInvalid
		}
		return nil
	})
	if CheckFreshConfirmation(fresh, tx, now) != nil || ctx.Err() != nil ||
		store.CheckSplitAdministrator(ctx, tx, plan.InstallationID, actor) != nil {
		return ErrInvalid
	}
	return nil
}

func splitConfirmationMethod(ctx context.Context, tx *sql.Tx, actor string) string {
	var method string
	if tx.QueryRowContext(ctx, "SELECT CASE WHEN idp_subject='' THEN 'password' ELSE 'directory' END FROM main.users WHERE id=?", actor).Scan(&method) != nil {
		return ""
	}
	return method
}
