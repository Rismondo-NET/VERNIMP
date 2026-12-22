package recordapi

import (
	"context"
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// Porkbun allows API access for each domain separately.
//
// https://porkbun.com/api/json/v3/documentation
func Porkbun() dnsprovider.Definition { return porkbun().definition() }

func porkbun() service {
	return service{
		id: "porkbun", name: "Porkbun", hosts: []string{"api.porkbun.com"},
		fields: []dnsprovider.Field{
			{Name: "api_key", Description: "Porkbun API key", Secret: true, Required: true},
			{Name: "secret_api_key", Description: "Porkbun secret API key", Secret: true, Required: true,
				Hint: "Give the key the permissions read and dns only, and limit it to the validation domains. Turn on API access for each of these domains."},
		},
		help:  "VERNIMP creates one TXT record per challenge and deletes only that record.",
		reset: quotaReset{header: "X-RateLimit-Reset"},
		connect: func(s *session) (zoneAPI, error) {
			c := s.open(s.service.hosts[0], "/api/json/v3")
			c.headers.Set("X-API-Key", s.cred["api_key"])
			c.headers.Set("X-Secret-API-Key", s.cred["secret_api_key"])
			c.codes = func(code string) int {
				switch code {
				case "INVALID_API_KEYS_001",
					"INVALID_API_KEYS_002",
					"API_KEY_REQUIRED",
					"MISSING_SECRETAPIKEY",
					"INVALID_TOKEN",
					"INVALID_USER":
					return http.StatusUnauthorized
				}
				return 0
			}
			return &porkbunAPI{c}, nil
		},
	}
}

type porkbunAPI struct{ *conn }

type porkbunAnswer struct {
	Status  string
	Records *[]struct {
		ID                  identifier
		Name, Type, Content string
	}
}

// porkbunPage is the number of domains in one answer of domain/listAll.
const porkbunPage = 1000

// find reads the list of domains, which has no filter for one name and ends
// with an empty page. The record calls answer 403 for a domain outside the
// allowlist of the key, whether it exists or not.
func (a *porkbunAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	var zones []hosted
	closed := map[string]bool{}
	err := a.pages(func(page int) (bool, error) {
		var out struct {
			Status  string
			Domains *[]struct {
				Domain    string
				APIAccess *identifier // 1 or 0
			}
		}
		if _, err := a.do(ctx, call{path: []string{"domain", "listAll"}, query: values("start", strconv.Itoa((page-1)*porkbunPage)), out: &out}); err != nil {
			return false, err
		}
		if out.Status != "SUCCESS" || out.Domains == nil {
			return false, a.invalid()
		}
		for _, d := range *out.Domains {
			zones = append(zones, hosted{name: d.Domain, id: d.Domain})
			closed[d.Domain] = d.APIAccess != nil && *d.APIAccess == ""
		}
		return len(*out.Domains) == 0, nil
	})
	if err != nil {
		return hosted{}, false, err
	}
	z, ok := closest(candidates, zones)
	if ok && closed[z.name] {
		return hosted{}, false, a.refused("API access is turned off for " + z.name + ". Turn it on in the settings of the domain at Porkbun")
	}
	return z, ok, nil
}

func (a *porkbunAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out porkbunAnswer
	if _, err := a.do(ctx, call{path: []string{"dns", "retrieveByNameType", o.zone.id, "TXT", o.name}, out: &out}); err != nil {
		return nil, err
	}
	if out.Status != "SUCCESS" || out.Records == nil {
		return nil, a.invalid()
	}
	l := listing{conn: a.conn}
	for _, r := range *out.Records {
		if r.Type == "TXT" && o.full(r.Name) {
			l.add(r.ID, r.Content)
		}
	}
	return l.result(nil)
}

func (a *porkbunAPI) change(ctx context.Context, path []string, body any) (int, error) {
	var out porkbunAnswer
	status, err := a.do(ctx, call{method: http.MethodPost, path: path, body: body, out: &out})
	if err == nil && out.Status != "SUCCESS" {
		if out.Status == "ERROR" {
			return status, a.refused("the service refused the change")
		}
		return status, a.unconfirmed()
	}
	return status, err
}

func (a *porkbunAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.change(ctx, []string{"dns", "create", o.zone.id}, map[string]any{"name": o.name, "type": "TXT", "content": value, "ttl": 600})
	return err
}

func (a *porkbunAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.change(ctx, []string{"dns", "delete", o.zone.id, e.id}, map[string]any{}))
}
