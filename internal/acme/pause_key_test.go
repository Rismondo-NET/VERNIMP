package acme

import (
	"errors"
	"slices"
	"testing"

	legoacme "github.com/go-acme/lego/v4/acme"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func TestDirectoryPauseKey(t *testing.T) {
	t.Parallel()
	const one = "https://acme.example.test/acme/a/directory"
	for _, same := range []string{one, "HTTPS://ACME.Example.Test/acme/a/directory", "https://acme.example.test.:443/acme/a/directory/", "https://acme.example.test//acme/a/./directory"} {
		if got := DirectoryPauseKey(same); got != one {
			t.Errorf("%s: %s", same, got)
		}
	}
	for _, other := range []string{"https://acme.example.test/acme/b/directory", "https://acme.example.test:8443/acme/a/directory", "https://acme.example.test/ACME/a/directory"} {
		if DirectoryPauseKey(other) == one {
			t.Errorf("%s shares the pause of %s", other, one)
		}
	}
	if got := DirectoryPauseKey("https://[2001:db8::1]:443/dir"); got != "https://[2001:db8::1]/dir" {
		t.Errorf("address: %s", got)
	}
	// Never without a key, so a pause is always asked for.
	for _, odd := range []string{"https://acme.example.test/%zz", "acme.example.test", "https://"} {
		if DirectoryPauseKey(odd) == "" {
			t.Errorf("%q has no key", odd)
		}
	}
	// Pauses stored before were keyed by the host as written.
	if got := DirectoryPauseKeys("https://ACME.example.test:443/a"); !slices.Equal(got, []string{"https://acme.example.test/a", "ACME.example.test:443"}) {
		t.Errorf("keys %v", got)
	}
}

// A rate limit stores its pause under the key that the orders and the
// replacement read; other answers keep naming the host.
func TestRateLimitIsKeyedByTheDirectory(t *testing.T) {
	t.Parallel()
	const dir = "https://ACME.example.test:443/acme/a/directory/"
	c := &client{host: "ACME.example.test:443", pause: DirectoryPauseKey(dir), now: clock.Real().Now}
	for name, err := range map[string]error{
		"lego":         &legoacme.RateLimitedError{ProblemDetails: &legoacme.ProblemDetails{Type: errNS + "rateLimited", HTTPStatus: 429}},
		"problem":      &legoacme.ProblemDetails{Type: errNS + "rateLimited", HTTPStatus: 403},
		"status alone": &legoacme.ProblemDetails{Type: errNS + "serverInternal", HTTPStatus: 429},
	} {
		e, ok := remote.As(c.classify("new order", err, true))
		if !ok || e.Kind != remote.RateLimited || !slices.Contains(DirectoryPauseKeys(dir), e.Host) || e.Host != "https://acme.example.test/acme/a/directory" {
			t.Errorf("%s: %+v", name, e)
		}
	}
	if e, _ := remote.As(c.classify("new order", errors.New("reset"), true)); e.Host != c.host {
		t.Errorf("another failure: %+v", e)
	}
}
