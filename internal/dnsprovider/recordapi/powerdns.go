package recordapi

import (
	"context"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// PowerDNS adds and removes single records with the change types EXTEND and
// PRUNE. Servers before 4.9.12 and 5.0.2 refuse them. For those, the RFC 2136
// provider works without the web API.
//
// https://doc.powerdns.com/authoritative/http-api/zone.html
func PowerDNS() dnsprovider.Definition { return powerdns().definition() }

func powerdns() service {
	return service{
		id: "powerdns", name: "PowerDNS Authoritative Server",
		fields: append(serverFields("https://pdns.example.net"),
			dnsprovider.Field{Name: "server_id", Description: "Server ID", Default: "localhost", Hint: "The API calls the local server localhost."},
			dnsprovider.Field{Name: "api_key", Description: "PowerDNS API key", Secret: true, Required: true,
				Hint: "The key grants full control of the server. Put a reverse proxy in front that allows GET and PATCH on the validation zones only and answers 404 for every other zone. PowerDNS 4.9.12, 5.0.2 or later is required."}),
		help: "VERNIMP adds and removes single TXT records at the challenge name.",
		connect: func(s *session) (zoneAPI, error) {
			c := s.own("/api/v1/servers/" + s.cred["server_id"] + "/zones")
			c.headers.Set("X-API-Key", s.cred["api_key"])
			if !recordID.MatchString(s.cred["server_id"]) {
				return nil, c.refused("the server ID is not valid")
			}
			return &powerdnsAPI{c}, nil
		},
	}
}

type powerdnsAPI struct{ *conn }

func (a *powerdnsAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		var out struct{ Name, Kind string }
		status, err := a.do(ctx, call{path: []string{name + "."}, query: values("rrsets", "false"), out: &out})
		if err == nil && (out.Kind == "Slave" || out.Kind == "Secondary" || out.Kind == "Consumer") {
			err = a.refused("the zone is a secondary zone and cannot be changed")
		}
		return hosted{name: out.Name, id: name + "."}, status, err
	})
}

func (a *powerdnsAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out struct {
		Name   string
		RRSets *[]struct {
			Name, Type string
			TTL        int
			Records    []struct {
				Content  string
				Disabled bool
			}
		}
	}
	if _, err := a.do(ctx, call{path: []string{o.zone.id}, query: values("rrset_name", o.fqdn+".", "rrset_type", "TXT"), out: &out}); err != nil {
		return nil, err
	}
	if out.RRSets == nil {
		return nil, a.invalid()
	}
	var entries []entry
	for _, set := range *out.RRSets {
		if set.Type != "TXT" || !o.full(set.Name) {
			continue
		}
		for _, r := range set.Records {
			if !r.Disabled {
				entries = append(entries, entry{value: unquote(r.Content), raw: r.Content, ttl: set.TTL})
			}
		}
	}
	return entries, nil
}

func (a *powerdnsAPI) change(ctx context.Context, o owner, kind, content string, ttl int) error {
	_, err := a.do(ctx, call{method: http.MethodPatch, path: []string{o.zone.id}, body: map[string]any{"rrsets": []any{map[string]any{
		"name": o.fqdn + ".", "type": "TXT", "ttl": ttl, "changetype": kind,
		"records": []any{map[string]any{"content": content, "disabled": false}}}}}})
	return err
}

func (a *powerdnsAPI) add(ctx context.Context, o owner, value string, current []entry) error {
	ttl := 60
	if len(current) != 0 {
		ttl = current[0].ttl // all records of a set share one TTL
	}
	return a.change(ctx, o, "EXTEND", quote(value), ttl)
}

func (a *powerdnsAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return a.change(ctx, o, "PRUNE", e.raw, e.ttl)
}
