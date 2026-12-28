// Package serverstop tells a request that waits on purpose that it has to end,
// because its server stops or its tenant closes. Both wait for such a request
// and do not cancel it.
package serverstop

import "context"

type key struct{}

// With adds a reason to end to those that ctx already has.
func With(ctx context.Context, stopping func() bool) context.Context {
	before := ctx
	return context.WithValue(ctx, key{}, func() bool { return stopping() || Stopping(before) })
}

// Stopping says whether the request has to end. It is false for a context that
// nobody gave a reason.
func Stopping(ctx context.Context) bool {
	stopping, ok := ctx.Value(key{}).(func() bool)
	return ok && stopping()
}
