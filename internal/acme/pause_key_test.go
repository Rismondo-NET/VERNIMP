package acme

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	legoacme "github.com/go-acme/lego/v4/acme"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func TestDirectoryPauseKey(t *testing.T) {
	t.Parallel()
	const one = "https://acme.example.test/acme/a/directory"
	key := DirectoryPauseKey(one)
	for _, same := range []string{"HTTPS://ACME.Example.Test/acme/a/directory", "https://acme.example.test.:443/acme/a/directory/", "https://acme.example.test//acme/a/./directory"} {
		if got := DirectoryPauseKey(same); got != key {
			t.Errorf("%s: %s, want %s", same, got, key)
		}
	}
	for _, other := range []string{"https://acme.example.test/acme/b/directory", "https://acme.example.test:8443/acme/a/directory", "https://acme.example.test/ACME/a/directory", one + "?token=other"} {
		if DirectoryPauseKey(other) == key {
			t.Errorf("%s shares the pause of %s", other, one)
		}
	}
	// L1: the key holds the host and a digest, never the path or a token in it.
	secret := "https://acme.example.test/acct/s3cret-token/directory?key=hidden"
	for _, dir := range []string{secret, "https://acme.example.test/%zz/s3cret-token", "s3cret-token"} {
		got := DirectoryPauseKey(dir)
		if got == "" || strings.Contains(got, "s3cret") || strings.Contains(got, "hidden") || strings.Contains(got, "/") {
			t.Errorf("%q: key %q", dir, got)
		}
	}
	if got := remote.PausedName(DirectoryPauseKey(secret)); got != "acme.example.test" {
		t.Errorf("shown %q", got)
	}
	// Pauses stored before were keyed by the host as written.
	if got := DirectoryPauseKeys("https://ACME.example.test:443/a"); len(got) != 2 || got[1] != "ACME.example.test:443" {
		t.Errorf("keys %v", got)
	}
}

// A rate limit is paused under the key of its directory. The error names only
// the host, as before: the guidance compares it with the host of the CA (M1).
func TestRateLimitIsKeyedByTheDirectory(t *testing.T) {
	t.Parallel()
	const dir = "https://ACME.example.test:443/acme/a/directory/?token=s3cret"
	c := &client{host: "ACME.example.test:443", pause: DirectoryPauseKey(dir), now: clock.Real().Now}
	for name, err := range map[string]error{
		"lego":         &legoacme.RateLimitedError{ProblemDetails: &legoacme.ProblemDetails{Type: errNS + "rateLimited", HTTPStatus: 429}},
		"problem":      &legoacme.ProblemDetails{Type: errNS + "rateLimited", HTTPStatus: 403},
		"status alone": &legoacme.ProblemDetails{Type: errNS + "serverInternal", HTTPStatus: 429},
	} {
		classified := c.classify("new order", err, true)
		e, ok := remote.As(classified)
		if !ok || e.Kind != remote.RateLimited || e.Host != c.host || e.PauseKey() != DirectoryPauseKey(dir) {
			t.Errorf("%s: %+v", name, e)
		}
		if got := cause.Of(classified).Evidence["endpoint"]; got != c.host {
			t.Errorf("%s: endpoint %v", name, got)
		}
		if strings.Contains(classified.Error(), "s3cret") {
			t.Errorf("%s: %v", name, classified)
		}
	}
	if e, _ := remote.As(c.classify("new order", errors.New("reset"), true)); e.Host != c.host || e.PauseKey() != c.host {
		t.Errorf("another failure: %+v", e)
	}
}

type limited struct{}

func (limited) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 429, Header: http.Header{"Content-Type": {"application/problem+json"}, "Retry-After": {"60"}},
		Body:    io.NopCloser(strings.NewReader(`{"type":"urn:ietf:params:acme:error:rateLimited","detail":"slow down","status":429}`)),
		Request: r}, nil
}

// L4: the client that dial builds pauses its directory, not its host.
func TestDialKeysTheRateLimitOfItsDirectory(t *testing.T) {
	t.Parallel()
	const dir = "https://acme.example.test/acme/a/directory"
	_, err := dial(t.Context(), &http.Client{Transport: limited{}}, "ca", dir, "", nil, clock.Real().Now, nil)
	e, ok := remote.As(err)
	if !ok || e.Kind != remote.RateLimited || e.Host != "acme.example.test" || e.PauseKey() != DirectoryPauseKey(dir) || slices.Contains(DirectoryPauseKeys(dir)[1:], e.PauseKey()) {
		t.Fatalf("%+v (%v)", e, err)
	}
}
