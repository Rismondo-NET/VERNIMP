package recordapi

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// Infoblox uses the web API (WAPI) of NIOS. Every appliance serves the manual
// for its own version under /wapidoc.
//
// https://docs.infoblox.com/space/niosrestapi
func Infoblox() dnsprovider.Definition { return infoblox().definition() }

func infoblox() service {
	return service{
		id: "infoblox", name: "Infoblox NIOS",
		fields: append(serverFields("https://grid.example.net/wapi/v2.12, including the WAPI version"),
			dnsprovider.Field{Name: "view", Description: "DNS view", Default: "default", Hint: "The view that answers public queries."},
			dnsprovider.Field{Name: "username", Description: "User name", Required: true},
			dnsprovider.Field{Name: "password", Description: "Password", Secret: true, Required: true,
				Hint: "Use a separate administrator whose role allows API access, reading the validation zones and writing TXT records in them, and nothing else."}),
		help: "VERNIMP creates one TXT record per challenge and deletes only that record.",
		connect: func(s *session) (zoneAPI, error) {
			c := s.own("")
			c.authorize = func(_ context.Context, req *http.Request, _ []byte) error {
				req.SetBasicAuth(s.cred["username"], s.cred["password"])
				return nil
			}
			return &infobloxAPI{c, s.cred["view"]}, nil
		},
	}
}

type infobloxAPI struct {
	*conn
	view string
}

// A reference is "record:txt/DATA:name/view". The name part is optional on
// input and left out, because only DATA identifies the record. DATA is base64
// and can contain a slash, which stays a path separator as in the vendor's own
// Go and Python clients.
var infobloxRef = regexp.MustCompile(`^record:txt/([A-Za-z0-9+=_-]+(?:/[A-Za-z0-9+=_-]+)*)(:|$)`)

func (a *infobloxAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		var out []struct{ FQDN string }
		status, err := a.do(ctx, call{path: []string{"zone_auth"}, query: values("fqdn", name, "view", a.view, "_return_fields", "fqdn"), out: &out})
		if err != nil || len(out) == 0 {
			return hosted{}, status, err
		}
		if len(out) != 1 {
			return hosted{}, status, a.invalid()
		}
		return hosted{name: out[0].FQDN, id: name}, status, nil
	})
}

func (a *infobloxAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out []struct {
		Ref        string `json:"_ref"`
		Name, Text string
	}
	// A negative limit makes the server refuse a longer result instead of cutting it.
	if _, err := a.do(ctx, call{path: []string{"record:txt"}, query: values("name", o.fqdn, "view", a.view, "_return_fields", "name,text", "_max_results", "-500"), out: &out}); err != nil {
		return nil, err
	}
	var entries []entry
	for _, r := range out {
		if !o.full(r.Name) {
			continue
		}
		ref := infobloxRef.FindStringSubmatch(r.Ref)
		if ref == nil {
			return nil, a.invalid()
		}
		entries = append(entries, entry{id: ref[1], value: unquote(r.Text), raw: r.Text})
	}
	return entries, nil
}

func (a *infobloxAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	var ref string
	_, err := a.do(ctx, call{method: http.MethodPost, path: []string{"record:txt"}, out: &ref,
		body: map[string]any{"name": o.fqdn, "text": value, "view": a.view, "ttl": 60, "use_ttl": true}})
	if err == nil && !strings.HasPrefix(ref, "record:txt/") {
		return a.unconfirmed()
	}
	return err
}

func (a *infobloxAPI) remove(ctx context.Context, _ owner, e entry, _ []entry) error {
	return gone(a.do(ctx, call{method: http.MethodDelete, path: append([]string{"record:txt"}, strings.Split(e.id, "/")...)}))
}
