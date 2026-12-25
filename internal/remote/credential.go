package remote

import (
	"context"
	"errors"
	"sync"
)

// ErrUntracked is a mistake in this program: a refusal outside TrackCredentials.
var ErrUntracked = errors.New("remote: the use of credentials is not tracked here")

type usedCredentials struct{}

// TrackCredentials starts one unit of work, for example one step of a job. It
// remembers which version of a credential was sent, so that a refusal is
// recorded for that version and not for one that somebody read later.
func TrackCredentials(ctx context.Context) context.Context {
	return context.WithValue(ctx, usedCredentials{}, &sync.Map{})
}

// UseCredential notes that this unit of work got a version of the credential. The
// first one stays: a refusal recorded for too old a version costs one more
// attempt, one recorded for too new a version would block a good credential.
func UseCredential(ctx context.Context, id, version string) {
	if used, ok := ctx.Value(usedCredentials{}).(*sync.Map); ok {
		used.LoadOrStore(id, version)
	}
}

// UsedCredential is the version this unit of work got, empty if it did not get
// the credential at all.
func UsedCredential(ctx context.Context, id string) (string, error) {
	used, ok := ctx.Value(usedCredentials{}).(*sync.Map)
	if !ok {
		return "", ErrUntracked
	}
	version, _ := used.Load(id)
	s, _ := version.(string)
	return s, nil
}
