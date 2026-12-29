package recordapi

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// EasyDNS lists raw records. Parsed records can share a deletion ID.
// https://docs.sandbox.rest.easydns.net:3001/swagger3.yaml
// https://github.com/easydns/lexicon/tree/master/tests/fixtures/cassettes/easydns
func EasyDNS() dnsprovider.Definition { return easyDNS().definition() }

func easyDNS() service {
	return service{
		id: "easydns", name: "easyDNS", hosts: []string{"rest.easydns.net"},
		fields: []dnsprovider.Field{
			{Name: "user", Description: "easyDNS user name", Required: true},
			{Name: "api_token", Description: "easyDNS user token", Secret: true, Required: true},
			{Name: "api_key", Description: "easyDNS API key", Secret: true, Required: true, Hint: "Request live API access for a user with only the validation domains."},
		},
		help: "During cleanup, VERNIMP deletes every TXT record with exactly the challenge name and value.",
		connect: func(s *session) (zoneAPI, error) {
			c := s.open(s.service.hosts[0], "/")
			if strings.Contains(s.cred["api_token"], ":") || strings.ContainsAny(s.cred["user"], "/\\") {
				return nil, c.refused("invalid easyDNS user name or token")
			}
			c.authorize = func(_ context.Context, r *http.Request, _ []byte) error {
				r.SetBasicAuth(s.cred["api_token"], s.cred["api_key"])
				return nil
			}
			return &easyAPI{c, s.cred["user"]}, nil
		},
	}
}

type easyAPI struct {
	*conn
	user string
}

func (a *easyAPI) request(ctx context.Context, r call) (int, error) {
	r.query = values("format", "json")
	status, err := a.do(ctx, r)
	if status == 420 {
		return status, a.fail(remote.RateLimited, cause.DNSProviderThrottled, "the API request limit was reached")
	}
	return status, err
}

func (a *easyAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	var out struct {
		Status int
		Data   struct {
			User  string
			Index []struct{ Name string }
		}
	}
	if _, err := a.request(ctx, call{path: []string{"domains", "list", a.user}, out: &out}); err != nil {
		return hosted{}, false, err
	}
	if out.Status != 200 || out.Data.User != a.user || out.Data.Index == nil {
		return hosted{}, false, a.invalid()
	}
	var zones []hosted
	names := zoneNames{}
	for _, d := range out.Data.Index {
		if !names.accept(d.Name) {
			return hosted{}, false, a.invalid()
		}
		zones = append(zones, hosted{name: d.Name})
	}
	z, ok := closest(candidates, zones)
	return z, ok, nil
}

func (a *easyAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out struct {
		Status              int
		Count, Total, Start *int
		Data                []struct {
			ID                 identifier
			Host, Domain, Type string
			Rdata              *string
		}
	}
	if _, err := a.request(ctx, call{path: []string{"zones", "records", "all", o.zone.name}, out: &out}); err != nil {
		return nil, err
	}
	// The all endpoint documents no continuation argument. Never infer absence
	// from a partial response, even when the wanted value is on the first page.
	if out.Status != 200 || out.Data == nil || out.Start == nil || *out.Start != 0 ||
		out.Total == nil || *out.Total != len(out.Data) || out.Count == nil || *out.Count != len(out.Data) {
		return nil, a.invalid()
	}
	ids := recordIDs{}
	l := listing{conn: a.conn}
	for _, r := range out.Data {
		if !dnsprovider.EqualDNSName(r.Domain, o.zone.name) || r.Type == "" {
			return nil, a.invalid()
		}
		target := r.Type == "TXT" && o.relative(r.Host)
		id, err := strconv.ParseUint(string(r.ID), 10, 64)
		if err != nil || !ids.accept(id, target, r.Rdata) {
			return nil, a.invalid()
		}
		if target {
			l.add(r.ID, *r.Rdata)
		}
	}
	return l.result(nil)
}

func (a *easyAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	status, err := a.request(ctx, call{method: http.MethodPut, path: []string{"zones", "records", "add", o.zone.name, "TXT"},
		body: map[string]any{"domain": o.zone.name, "host": o.name, "type": "TXT", "rdata": value, "ttl": 300}})
	// A conflicting record might be our earlier write. Let Present wait
	// for the exact value to appear before deciding.
	if status == http.StatusConflict {
		return a.unconfirmed()
	}
	return err
}

func (a *easyAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.request(ctx, call{method: http.MethodDelete, path: []string{"zones", "records", o.zone.name, e.id}}))
}
