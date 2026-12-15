package acme

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	legoacme "github.com/go-acme/lego/v4/acme"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Which refusals of a registration are about the EAB credential, and that the
// text the CA sends back cannot carry the key into logs.
func TestRefusedRegistrationIsClassified(t *testing.T) {
	t.Parallel()
	// A fixed, test-only value: it only has to be long and recognisable.
	secret := base64.RawURLEncoding.EncodeToString([]byte("test-only-hmac-key-0123456789abc"))
	c := &client{host: "ca.example.test", now: clock.Real().Now}
	with := &externalAccount{kid: "kid-1", secretID: "sec_1", key: vault.SecretString(secret)}
	for _, tc := range []struct {
		name    string
		eab     *externalAccount
		problem string
		status  int
		kind    remote.Kind
		code    string
	}{
		{"wrong key", with, "unauthorized", 403, remote.Unauthorized, cause.CAEABRejected},
		{"malformed binding", with, "malformed", 400, remote.Unauthorized, cause.CAEABRejected},
		{"required and not accepted", with, "externalAccountRequired", 403, remote.Unauthorized, cause.CAEABRejected},
		{"unauthorized as 401", with, "unauthorized", 401, remote.Unauthorized, cause.CAEABRejected},
		// Refusals that say nothing about the credential.
		{"a type of the CA's own", with, "somethingElse", 400, remote.Terminal, ""},
		{"a gateway's own 403", with, "", 403, remote.Terminal, ""},
		{"not found", with, "", 404, remote.Terminal, ""},
		{"method not allowed", with, "", 405, remote.Terminal, ""},
		{"too large", with, "", 413, remote.Terminal, ""},
		{"a limit as 403", with, "rateLimited", 403, remote.RateLimited, ""},
		{"a limit as 400", with, "rateLimited", 400, remote.RateLimited, ""},
		{"a server fault as 400", with, "serverInternal", 400, remote.Terminal, ""},
		{"unauthorized at another status", with, "unauthorized", 404, remote.Unauthorized, ""},
		{"malformed at another status", with, "malformed", 413, remote.Terminal, ""},
		// As before EAB: a 401 is a rejected credential, but not the EAB one.
		{"a gateway's own 401", with, "", 401, remote.Unauthorized, ""},
		{"bad contact", with, "invalidContact", 400, remote.Terminal, ""},
		{"terms to agree", with, "userActionRequired", 403, remote.Terminal, ""},
		{"server error", with, "serverInternal", 500, remote.Retryable, ""},
		{"too many requests", with, "serverInternal", 429, remote.RateLimited, ""},
		{"required and none given", nil, "externalAccountRequired", 403, remote.Unauthorized, cause.CAEABRequired},
		{"malformed without EAB", nil, "malformed", 400, remote.Terminal, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A CA that quotes what it was sent, as one does that is given the key as
			// the key ID.
			problem := ""
			if tc.problem != "" {
				problem = errNS + tc.problem
			}
			err := c.refusedRegistration(&legoacme.ProblemDetails{Type: problem, HTTPStatus: tc.status,
				Detail: "no such key " + secret, Instance: "https://ca.example.test/" + secret,
				SubProblems: []legoacme.SubProblem{{Detail: secret}}}, tc.eab)
			if got := remote.KindOf(err); got != tc.kind {
				t.Errorf("kind %v, want %v (%v)", got, tc.kind, err)
			}
			var causer cause.Causer
			code := ""
			if errors.As(err, &causer) {
				code = causer.Cause().Code
			}
			if code != tc.code {
				t.Errorf("cause %q, want %q (%v)", code, tc.code, err)
			}
			if tc.eab != nil && strings.Contains(err.Error(), secret) {
				t.Errorf("the key is in the error: %v", err)
			}
			// Only a refused EAB credential is named, which is what marks it as one.
			want := ""
			if tc.code == cause.CAEABRejected {
				want = "sec_1"
			}
			if e, _ := remote.As(err); e.Subject != want {
				t.Errorf("subject %q, want %q", e.Subject, want)
			}
		})
	}
}

func TestValidEABKey(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]bool{"AAECAwQ": true, "AAECAwQ=": true, "ab-_12": true, "": false, "ab+/12": false, "not a key": false} {
		if got := ValidEABKey(vault.SecretString(text)); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}
