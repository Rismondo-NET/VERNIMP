package recordapi

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// GoogleCloud changes the TXT set in one transaction. Cloud DNS applies it only
// if the set to replace is still exactly the one that was read.
//
// https://cloud.google.com/dns/docs/reference/rest/v1/changes/create
// https://developers.google.com/identity/protocols/oauth2/service-account#httprest
func GoogleCloud() dnsprovider.Definition { return googleCloud().definition() }

const googleScope = "https://www.googleapis.com/auth/ndev.clouddns.readwrite"

var googleProject = regexp.MustCompile(`^[a-z][a-z0-9.:-]{4,62}$`)

func googleCloud() service {
	return service{
		id: "google-cloud-dns", name: "Google Cloud DNS", hosts: []string{"dns.googleapis.com", "oauth2.googleapis.com"}, rank: 40,
		fields: []dnsprovider.Field{
			{Name: "project_id", Description: "Project ID", Hint: "The project that holds the public zones. Leave blank to use the project of the service account."},
			{Name: "service_account_key", Description: "Service account key (JSON)", Secret: true, Required: true, Multiline: true,
				Hint: "Create a service account for VERNIMP only. Grant it a custom role with dns.managedZones.list, dns.resourceRecordSets.list, dns.resourceRecordSets.create, dns.resourceRecordSets.update, dns.resourceRecordSets.delete and dns.changes.create. Paste the whole JSON key file."},
		},
		help: "VERNIMP replaces the TXT record set of the challenge name in one transaction and keeps the other values in it.",
		connect: func(s *session) (zoneAPI, error) {
			var key struct {
				Type    string `json:"type"`
				Project string `json:"project_id"`
				KeyID   string `json:"private_key_id"`
				Key     string `json:"private_key"`
				Email   string `json:"client_email"`
			}
			invalid := errors.New("Paste the JSON key of a Google Cloud service account")
			if json.Unmarshal([]byte(s.cred["service_account_key"]), &key) != nil || key.Type != "service_account" ||
				strings.Count(key.Email, "@") != 1 || key.KeyID == "" {
				return nil, invalid
			}
			private, err := pki.ParsePKCS8(vault.SecretString(key.Key))
			signer, ok := private.(*rsa.PrivateKey)
			if err != nil || !ok {
				return nil, invalid
			}
			project := s.cred["project_id"]
			if project == "" {
				project = key.Project
			}
			if !googleProject.MatchString(project) {
				return nil, errors.New("Enter a valid Google Cloud project ID")
			}
			a := &googleAPI{conn: s.open(s.service.hosts[0], "/dns/v1/projects/"+project),
				tokens: s.open(s.service.hosts[1], "/token"), email: key.Email, keyID: key.KeyID, key: signer}
			a.authorize = a.authenticate
			return a, nil
		},
	}
}

type googleAPI struct {
	*conn
	tokens       *conn
	email, keyID string
	key          *rsa.PrivateKey
	bearer       string
	expires      time.Time
}

type googleSet struct {
	Name    string          `json:"name"`
	Type    string          `json:"type"`
	TTL     int             `json:"ttl"`
	Data    []string        `json:"rrdatas"`
	Routing json.RawMessage `json:"routingPolicy,omitempty"`
}

// authenticate exchanges a signed assertion for an access token. The audience
// is a constant and does not come from the key file.
func (a *googleAPI) authenticate(ctx context.Context, req *http.Request, _ []byte) error {
	now := a.now()
	if a.bearer == "" || !now.Before(a.expires) {
		unusable := a.fail(remote.Terminal, cause.DNSProviderAuth, "the service account key cannot sign a token request")
		sign, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: a.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", a.keyID))
		if err != nil {
			return unusable
		}
		assertion, err := jwt.Signed(sign).Claims(map[string]any{"iss": a.email, "scope": googleScope,
			"aud": "https://oauth2.googleapis.com/token", "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix()}).Serialize()
		if err != nil {
			return unusable
		}
		var out struct {
			Token   string `json:"access_token"`
			Type    string `json:"token_type"`
			Expires int64  `json:"expires_in"`
		}
		status, err := a.tokens.do(ctx, call{method: http.MethodPost, reads: true, out: &out,
			form: values("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion", assertion)})
		if status == http.StatusBadRequest {
			// invalid_grant: the key was deleted or the account disabled.
			return a.tokens.rejected()
		}
		if err != nil {
			return err
		}
		if !strings.EqualFold(out.Type, "Bearer") || !printable(out.Token) || out.Expires < 1 {
			return a.tokens.invalid()
		}
		a.bearer, a.expires = out.Token, now.Add(time.Duration(min(out.Expires, 3600))*time.Second*4/5)
	}
	req.Header.Set("Authorization", "Bearer "+a.bearer)
	return nil
}

func (a *googleAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		var out struct {
			Zones []struct{ Name, DNSName, Visibility string } `json:"managedZones"`
			Next  string                                       `json:"nextPageToken"`
		}
		status, err := a.do(ctx, call{path: []string{"managedZones"}, query: values("dnsName", name+"."), out: &out})
		if err != nil {
			return hosted{}, status, err
		}
		var found []hosted
		for _, z := range out.Zones {
			if dnsprovider.EqualDNSName(z.DNSName, name+".") && z.Visibility == "public" && recordID.MatchString(z.Name) {
				found = append(found, hosted{name: z.DNSName, id: z.Name})
			}
		}
		switch {
		case len(found) == 1 && out.Next == "":
			return found[0], status, nil
		case len(found) == 0 && out.Next == "":
			return hosted{}, status, nil
		}
		return hosted{}, status, a.refused("the project has more than one public zone with this name")
	})
}

func (a *googleAPI) read(ctx context.Context, o owner) (*googleSet, error) {
	var out struct {
		Sets []googleSet `json:"rrsets"`
		Next string      `json:"nextPageToken"`
	}
	if _, err := a.do(ctx, call{path: []string{"managedZones", o.zone.id, "rrsets"}, query: values("name", o.fqdn+".", "type", "TXT"), out: &out}); err != nil {
		return nil, err
	}
	for _, set := range out.Sets {
		if set.Type == "TXT" && o.full(set.Name) {
			if len(set.Routing) != 0 {
				return nil, a.refused("the TXT record set of the challenge name has a routing policy")
			}
			return &set, nil
		}
	}
	if out.Next != "" {
		// One name and type fit on one page. More pages mean that the set may
		// still come, so it must not pass for missing.
		return nil, a.invalid()
	}
	return nil, nil
}

func (a *googleAPI) list(ctx context.Context, o owner) ([]entry, error) {
	set, err := a.read(ctx, o)
	if err != nil || set == nil {
		return nil, err
	}
	var entries []entry
	for _, v := range set.Data {
		entries = append(entries, entry{value: unquote(v), raw: v})
	}
	return entries, nil
}

// replace reads the set again, so that the deletion names its current TTL and
// values. Cloud DNS refuses the change if they are outdated by then.
func (a *googleAPI) replace(ctx context.Context, o owner, edit func([]string) []string) error {
	old, err := a.read(ctx, o)
	if err != nil {
		return err
	}
	next := googleSet{Name: o.fqdn + ".", Type: "TXT", TTL: 60}
	change := map[string][]googleSet{}
	if old != nil {
		change["deletions"] = []googleSet{*old}
		next.TTL, next.Data = old.TTL, append(next.Data, old.Data...)
	}
	if next.Data = edit(next.Data); old != nil && slices.Equal(next.Data, old.Data) {
		return errGone
	}
	if len(next.Data) != 0 {
		change["additions"] = []googleSet{next}
	}
	if len(change) == 0 {
		return errGone
	}
	status, err := a.do(ctx, call{method: http.MethodPost, path: []string{"managedZones", o.zone.id, "changes"}, body: change})
	return a.conflict(status, err, http.StatusNotFound, http.StatusConflict, http.StatusPreconditionFailed)
}

func (a *googleAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	return a.replace(ctx, o, func(data []string) []string { return append(data, quote(value)) })
}

func (a *googleAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return a.replace(ctx, o, func(data []string) []string { return without(data, e.raw) })
}
