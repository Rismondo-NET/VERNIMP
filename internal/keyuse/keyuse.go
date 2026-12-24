// Package keyuse says for whom the key of a certificate is opened. A key that
// serves the console of every tenant opens only for a use that is allowed
// (keystore.Keystore.Hold); a use that says nothing is refused, so that a new
// way to hand out keys cannot forget the question.
package keyuse

import "context"

type key struct{}

// Use is what the caller said. The zero value is a use that said nothing.
type Use struct {
	// Person is the account whose request opens the key. Token means that the
	// request came with a token instead of a session.
	Person string
	Token  bool
	// Bindings are the places the key is delivered to.
	Bindings []string
	// Here means that the key does not leave the process.
	Here bool
}

// Of returns what the caller of ctx said.
func Of(ctx context.Context) Use {
	u, _ := ctx.Value(key{}).(Use)
	return u
}

// ByPerson marks the request of a person.
func ByPerson(ctx context.Context, id string, token bool) context.Context {
	u := Of(ctx)
	u.Person, u.Token = id, token
	return context.WithValue(ctx, key{}, u)
}

// To marks a delivery through bindings.
func To(ctx context.Context, bindings ...string) context.Context {
	u := Of(ctx)
	u.Bindings = bindings
	return context.WithValue(ctx, key{}, u)
}

// Here marks a use inside the process: serving, comparing or signing with the
// key. The caller must not store, return or send it.
func Here(ctx context.Context) context.Context {
	u := Of(ctx)
	u.Here = true
	return context.WithValue(ctx, key{}, u)
}
