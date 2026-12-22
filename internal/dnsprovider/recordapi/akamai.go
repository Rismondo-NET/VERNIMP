package recordapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// Akamai signs requests with EdgeGrid. A record set is only ever replaced as a
// whole. The API mentions If-Match, but not which header form it expects.
//
// https://techdocs.akamai.com/edge-dns/reference/put-zones-zone-names-name-types-type
// https://techdocs.akamai.com/developer/docs/edgegrid
func Akamai() dnsprovider.Definition { return akamai().definition() }

var akamaiClient = regexp.MustCompile(`^akab-[a-z0-9-]{1,58}$`)

func akamai() service {
	const domain = ".luna.akamaiapis.net"
	return service{
		id: "akamai-edge-dns", name: "Akamai Edge DNS", hosts: []string{"*" + domain},
		fields: []dnsprovider.Field{
			{Name: "host", Description: "API host", Required: true, Hint: "The host entry of the credentials file. It ends with " + domain + "."},
			{Name: "client_token", Description: "Client token", Required: true},
			{Name: "access_token", Description: "Access token", Secret: true, Required: true},
			{Name: "client_secret", Description: "Client secret", Secret: true, Required: true,
				Hint: "Create an API client with read and write access to the DNS zone record management API only, limited to the group of the validation zone."},
		},
		help: "VERNIMP replaces the TXT record set of the challenge name and keeps the other values. Akamai can lose a value that another tool writes in the same moment.",
		connect: func(s *session) (zoneAPI, error) {
			client, ok := strings.CutSuffix(strings.ToLower(s.cred["host"]), domain)
			if !ok || !akamaiClient.MatchString(client) {
				return nil, errors.New("Enter the API host from the Akamai credentials file, without https://")
			}
			c := s.open(strings.Replace(s.service.hosts[0], "*", client, 1), "/config-dns/v2")
			start := "EG1-HMAC-SHA256 client_token=" + s.cred["client_token"] + ";access_token=" + s.cred["access_token"] + ";"
			secret := s.cred["client_secret"]
			c.authorize = func(_ context.Context, req *http.Request, body []byte) error {
				nonce := make([]byte, 16)
				if _, err := rand.Read(nonce); err != nil {
					return c.fail(remote.Retryable, cause.DNSProviderAuth, "no random data for the request signature")
				}
				mac := func(key, data string) string {
					h := hmac.New(sha256.New, []byte(key))
					h.Write([]byte(data))
					return base64.StdEncoding.EncodeToString(h.Sum(nil))
				}
				stamp := c.now().UTC().Format("20060102T15:04:05-0700")
				auth := start + "timestamp=" + stamp + ";nonce=" + hex.EncodeToString(nonce) + ";"
				// Only the body of a POST is part of the signature.
				hash := ""
				if req.Method == http.MethodPost && len(body) != 0 {
					sum := sha256.Sum256(body)
					hash = base64.StdEncoding.EncodeToString(sum[:])
				}
				data := strings.Join([]string{req.Method, "https", req.URL.Host, req.URL.RequestURI(), "", hash, auth}, "\t")
				req.Header.Set("Authorization", auth+"signature="+mac(mac(secret, stamp), data))
				return nil
			}
			return &akamaiAPI{c}, nil
		},
	}
}

type akamaiAPI struct{ *conn }

type akamaiSet struct {
	Name string   `json:"name"`
	Type string   `json:"type"`
	TTL  int      `json:"ttl"`
	Data []string `json:"rdata"`
}

func (a *akamaiAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		var out struct{ Zone string }
		status, err := a.do(ctx, call{path: []string{"zones", name}, out: &out})
		return hosted{name: out.Zone, id: out.Zone}, status, err
	})
}

func (a *akamaiAPI) set(o owner) []string {
	return []string{"zones", o.zone.id, "names", o.fqdn, "types", "TXT"}
}

func (a *akamaiAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out akamaiSet
	status, err := a.do(ctx, call{path: a.set(o), out: &out})
	if status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if out.Type != "TXT" || !o.full(out.Name) {
		return nil, a.invalid()
	}
	var entries []entry
	for _, v := range out.Data {
		entries = append(entries, entry{value: unquote(v), raw: v, ttl: out.TTL})
	}
	return entries, nil
}

func (a *akamaiAPI) write(ctx context.Context, method string, o owner, ttl int, data []string) error {
	status, err := a.do(ctx, call{method: method, path: a.set(o), body: akamaiSet{o.fqdn, "TXT", ttl, data}})
	return a.conflict(status, err, http.StatusNotFound, http.StatusConflict, http.StatusPreconditionFailed)
}

func (a *akamaiAPI) add(ctx context.Context, o owner, value string, current []entry) error {
	if len(current) == 0 {
		return a.write(ctx, http.MethodPost, o, 300, []string{quote(value)})
	}
	return a.write(ctx, http.MethodPut, o, current[0].ttl, append(raws(current), quote(value)))
}

func (a *akamaiAPI) remove(ctx context.Context, o owner, e entry, current []entry) error {
	if left := without(raws(current), e.raw); len(left) != 0 {
		return a.write(ctx, http.MethodPut, o, e.ttl, left)
	}
	return gone(a.do(ctx, call{method: http.MethodDelete, path: a.set(o)}))
}
