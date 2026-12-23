package recordapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// Webhook hands the TXT record to an HTTPS endpoint the operator writes, for a
// DNS service VERNIMP does not know. It runs nothing locally. The contract is
// in docs/DNS-WEBHOOK.md. Requests are signed in the same way as notification
// webhooks.
func Webhook() dnsprovider.Definition { return webhook().definition() }

const webhookVersion = 1

func webhook() service {
	fields := serverFields("https://dns-hook.example.net/vernimp")
	fields[0].Description = "Webhook URL"
	return service{
		id: "dns-webhook", name: "HTTPS webhook (your own endpoint)",
		fields: append(fields, dnsprovider.Field{Name: "signing_secret", Description: "Signing secret", Secret: true, Required: true,
			Hint: "At least 32 characters. VERNIMP signs every request with it, and the endpoint has to check the signature. The request and answer formats are described in docs/DNS-WEBHOOK.md."}),
		help: "VERNIMP asks your HTTPS endpoint to list, add and remove single TXT values. The endpoint changes the DNS service.",
		connect: func(s *session) (zoneAPI, error) {
			secret := []byte(s.cred["signing_secret"])
			if len(secret) < 32 {
				return nil, errors.New("Enter a signing secret of at least 32 characters")
			}
			c := s.own("")
			c.authorize = func(_ context.Context, req *http.Request, body []byte) error {
				stamp := strconv.FormatInt(c.now().Unix(), 10)
				h := hmac.New(sha256.New, secret)
				h.Write([]byte(stamp + "."))
				h.Write(body)
				req.Header.Set("X-Vernimp-Timestamp", stamp)
				req.Header.Set("X-Vernimp-Signature", "sha256="+hex.EncodeToString(h.Sum(nil)))
				return nil
			}
			return &webhookAPI{c, s.env.Zones}, nil
		},
	}
}

type webhookAPI struct {
	*conn
	zones []string
}

type webhookRequest struct {
	Version int    `json:"version"`
	Action  string `json:"action"`
	Zone    string `json:"zone"` // of the DNS profile
	Name    string `json:"name"` // full name without a final dot
	Type    string `json:"type"`
	Value   string `json:"value,omitempty"`
	TTL     int    `json:"ttl,omitempty"`
}

// find names the zone of the profile. The endpoint knows its own zones.
func (a *webhookAPI) find(_ context.Context, candidates []string) (hosted, bool, error) {
	var zones []hosted
	for _, name := range a.zones {
		zones = append(zones, hosted{name: name, id: name})
	}
	z, ok := closest(candidates, zones)
	return z, ok, nil
}

func (a *webhookAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out struct{ Values *[]string }
	if _, err := a.do(ctx, call{method: http.MethodPost, reads: true, body: webhookRequest{webhookVersion, "list", o.zone.name, o.fqdn, "TXT", "", 0}, out: &out}); err != nil {
		return nil, err
	}
	if out.Values == nil {
		return nil, a.invalid()
	}
	var entries []entry
	for _, v := range *out.Values {
		entries = append(entries, entry{value: v, raw: v})
	}
	return entries, nil
}

func (a *webhookAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.do(ctx, call{method: http.MethodPost, body: webhookRequest{webhookVersion, "add", o.zone.name, o.fqdn, "TXT", value, 60}})
	return err
}

func (a *webhookAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.do(ctx, call{method: http.MethodPost, body: webhookRequest{webhookVersion, "remove", o.zone.name, o.fqdn, "TXT", e.raw, 0}}))
}
