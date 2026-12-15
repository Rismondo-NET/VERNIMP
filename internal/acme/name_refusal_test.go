package acme

import (
	"testing"

	legoacme "github.com/go-acme/lego/v4/acme"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func TestACMEIssuanceProblemClassification(t *testing.T) {
	t.Parallel()
	c := &client{host: "issuer.example.test", caProfileID: "ca-test", now: clock.Real().Now}
	for _, tc := range []struct {
		problem string
		status  int
		kind    remote.Kind
		code    string
	}{
		{errNS + "rejectedIdentifier", 400, remote.Terminal, cause.CANameRefused},
		{errNS + "unsupportedIdentifier", 403, remote.Terminal, cause.CANameRefused},
		{errNS + "badCSR", 400, remote.Terminal, cause.CACSRRefused},
		{errNS + "unauthorized", 403, remote.Unauthorized, cause.CredentialRejected},
		{errNS + "rejectedIdentifier", 401, remote.Unauthorized, cause.CredentialRejected},
		{errNS + "rejectedIdentifier", 429, remote.RateLimited, ""},
		{errNS + "badCSR", 503, remote.Unknown, ""},
		{errNS + "rejectedIdentifier", 503, remote.Unknown, ""},
		{"other:rejectedIdentifier", 400, remote.Terminal, ""},
		{"other:badCSR", 400, remote.Terminal, ""},
	} {
		err := c.classify("create order", &legoacme.ProblemDetails{
			Type: tc.problem, HTTPStatus: tc.status, Detail: "rejectedIdentifier",
		}, true)
		got := cause.Of(err)
		typed := got.Code == cause.CANameRefused || got.Code == cause.CACSRRefused
		if remote.KindOf(err) != tc.kind || (tc.code != "" && got.Code != tc.code) || (tc.code == "" && typed) {
			t.Errorf("%d %s: kind %s, cause %s", tc.status, tc.problem, remote.KindOf(err), got.Code)
		}
		if typed && (got.Evidence["caProfileId"] != c.caProfileID || got.Evidence["endpoint"] != c.host ||
			got.Evidence["problem"] != tc.problem || len(got.Evidence) != 3) {
			t.Errorf("unexpected refusal evidence: %v", got.Evidence)
		}
	}
}
