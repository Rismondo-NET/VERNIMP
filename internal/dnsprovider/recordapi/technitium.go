package recordapi

import (
	"context"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// Technitium answers every request with 200 and states the result in the body.
//
// https://github.com/TechnitiumSoftware/DnsServer/blob/master/APIDOCS.md
func Technitium() dnsprovider.Definition { return technitium().definition() }

func technitium() service {
	return service{
		id: "technitium", name: "Technitium DNS Server",
		fields: append(serverFields("https://dns.example.net:53443"),
			dnsprovider.Field{Name: "api_token", Description: "Technitium API token", Secret: true, Required: true,
				Hint: "Create the token for a separate user that has View, Modify and Delete permission on the validation zones only. Technitium 15 or later is required."}),
		help: "VERNIMP adds and removes single TXT records at the challenge name.",
		connect: func(s *session) (zoneAPI, error) {
			c := s.own("/api/zones/records")
			c.headers.Set("Authorization", "Bearer "+s.cred["api_token"])
			return &technitiumAPI{c}, nil
		},
	}
}

type technitiumAPI struct{ *conn }

type technitiumZone struct {
	Name, Type string
	Disabled   bool
}

type technitiumRecord struct {
	Name, Type string
	Disabled   bool
	Data       struct{ Text string } `json:"rData"`
}

// ask returns ok=false for a request that the server refused.
func (a *technitiumAPI) ask(ctx context.Context, r call) (zone technitiumZone, records []technitiumRecord, ok bool, err error) {
	var out struct {
		Status   string
		Response struct {
			Zone    technitiumZone
			Records []technitiumRecord
		}
	}
	r.out = &out
	if _, err := a.do(ctx, r); err != nil {
		return zone, nil, false, err
	}
	switch out.Status {
	case "ok":
		return out.Response.Zone, out.Response.Records, true, nil
	case "error":
		return zone, nil, false, nil
	case "invalid-token", "2fa-required":
		return zone, nil, false, a.rejected()
	}
	return zone, nil, false, a.invalid()
}

func (a *technitiumAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	// Without a zone parameter the server names the closest zone it has.
	zone, _, ok, err := a.ask(ctx, call{path: []string{"get"}, query: values("domain", candidates[0])})
	if err != nil || !ok {
		return hosted{}, false, err
	}
	if zone.Type != "Primary" || zone.Disabled {
		return hosted{}, false, a.refused("the zone is not an enabled primary zone")
	}
	return hosted{name: zone.Name, id: zone.Name}, true, nil
}

func (a *technitiumAPI) list(ctx context.Context, o owner) ([]entry, error) {
	_, records, ok, err := a.ask(ctx, call{path: []string{"get"}, query: values("domain", o.fqdn, "zone", o.zone.id)})
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, a.refused("the server refused to list the records")
	}
	var entries []entry
	for _, r := range records {
		if r.Type == "TXT" && o.full(r.Name) && !r.Disabled {
			entries = append(entries, entry{value: r.Data.Text, raw: r.Data.Text})
		}
	}
	return entries, nil
}

func (a *technitiumAPI) change(ctx context.Context, o owner, action string, more ...string) error {
	form := values(append([]string{"domain", o.fqdn, "zone", o.zone.id, "type", "TXT"}, more...)...)
	_, _, ok, err := a.ask(ctx, call{method: http.MethodPost, path: []string{action}, form: form})
	if err == nil && !ok {
		err = a.refused("the server refused the change")
	}
	return err
}

func (a *technitiumAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	return a.change(ctx, o, "add", "ttl", "60", "overwrite", "false", "text", value)
}

func (a *technitiumAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return a.change(ctx, o, "delete", "text", e.raw)
}
