package recordapi

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/net/idna"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// INWX uses JSON-RPC with a session cookie. Result codes follow EPP.
//
// https://www.inwx.com/en/help/apidoc
// https://github.com/inwx/python-client
func INWX() dnsprovider.Definition { return inwx().definition() }

func inwx() service {
	return service{
		id: "inwx", name: "INWX", hosts: []string{"api.domrobot.com"},
		fields: []dnsprovider.Field{
			{Name: "username", Description: "User name", Required: true},
			{Name: "password", Description: "Password", Secret: true, Required: true,
				Hint: "Create a separate user with the fewest roles that can manage nameserver records. Accounts with two-factor sign-in do not work here."},
		},
		help: "VERNIMP creates one TXT record per challenge and deletes only that record.",
		connect: func(s *session) (zoneAPI, error) {
			return &inwxAPI{conn: s.open(s.service.hosts[0], "/jsonrpc/"), cred: s.cred}, nil
		},
	}
}

type inwxAPI struct {
	*conn
	cred   map[string]string
	cookie string
}

const (
	inwxOK      = 1000
	inwxPending = 1001
	inwxMissing = 2303
)

// ask returns the result code. The codes for a rejected sign-in, a full quota
// of sessions and a failure at the service are an error.
func (a *inwxAPI) ask(ctx context.Context, method string, params map[string]any, write bool, out any) (int, error) {
	r := call{method: http.MethodPost, reads: !write, header: http.Header{}, headers: new(http.Header)}
	if method != "account.login" {
		if a.cookie == "" {
			if err := a.signIn(ctx); err != nil {
				return 0, err
			}
		}
		r.header.Set("Cookie", a.cookie)
	}
	answer := struct {
		Code int
		Data any `json:"resData"`
	}{Data: out}
	r.body, r.out = map[string]any{"method": method, "params": params}, &answer
	if _, err := a.do(ctx, r); err != nil {
		return 0, err
	}
	switch answer.Code {
	case 0:
		if write {
			return 0, a.unconfirmed()
		}
		return 0, a.invalid()
	case 2200, 2201, 2202, 2501:
		return answer.Code, a.rejected()
	case 2502:
		return answer.Code, a.fail(remote.RateLimited, cause.DNSProviderThrottled, "too many sessions are open for the account")
	case 2400, 2500:
		if write {
			return answer.Code, a.unconfirmed()
		}
		return answer.Code, a.fail(remote.Retryable, cause.DNSProviderUnavailable, "the service failed to answer the request")
	}
	if method == "account.login" {
		var pairs []string
		for _, c := range (&http.Response{Header: *r.headers}).Cookies() {
			pairs = append(pairs, (&http.Cookie{Name: c.Name, Value: c.Value}).String())
		}
		a.cookie = strings.Join(pairs, "; ")
	}
	return answer.Code, nil
}

func (a *inwxAPI) signIn(ctx context.Context) error {
	var out struct {
		TFA any `json:"tfa"`
	}
	code, err := a.ask(ctx, "account.login", map[string]any{"user": a.cred["username"], "pass": a.cred["password"], "lang": "en"}, false, &out)
	if err != nil {
		return err
	}
	if code != inwxOK || a.cookie == "" {
		return a.invalid()
	}
	if out.TFA != nil && out.TFA != "0" && out.TFA != 0.0 && out.TFA != "" && out.TFA != false {
		return a.refused("the account requires two-factor sign-in, which VERNIMP cannot answer")
	}
	return nil
}

// inwxASCII returns the ASCII form of a listed name. INWX lists
// internationalised names in Unicode and accepts both forms in requests.
func inwxASCII(name string) string {
	if ascii, err := idna.ToASCII(name); err == nil {
		return ascii
	}
	return name
}

func (a *inwxAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	var zones []hosted
	secondary := map[string]bool{}
	t := tally{conn: a.conn}
	err := a.pages(func(page int) (bool, error) {
		var out struct {
			Count   *int
			Domains []struct{ Domain, Type string }
		}
		code, err := a.ask(ctx, "nameserver.list", map[string]any{"page": page, "pagelimit": 100}, false, &out)
		if err != nil {
			return false, err
		}
		if code != inwxOK {
			return false, a.refused("the service refused to list the zones")
		}
		if out.Count == nil {
			return false, a.invalid()
		}
		for _, d := range out.Domains {
			name := inwxASCII(d.Domain)
			zones = append(zones, hosted{name: name, id: name})
			secondary[name] = !strings.EqualFold(d.Type, "MASTER")
		}
		return t.last(page, len(out.Domains), *out.Count)
	})
	if err != nil {
		return hosted{}, false, err
	}
	z, ok := closest(candidates, zones)
	if secondary[z.name] {
		return hosted{}, false, a.refused("the zone is a secondary zone and cannot be changed")
	}
	return z, ok, nil
}

func (a *inwxAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out struct {
		Count   *int
		Records []struct {
			ID                  identifier
			Name, Type, Content string
		} `json:"record"`
	}
	// Without a filter the count covers exactly the records in the answer.
	code, err := a.ask(ctx, "nameserver.info", map[string]any{"domain": o.zone.id}, false, &out)
	if err != nil {
		return nil, err
	}
	if code != inwxOK {
		return nil, a.refused("the service refused to list the records")
	}
	if out.Count == nil || len(out.Records) < *out.Count {
		return nil, a.invalid()
	}
	l := listing{conn: a.conn}
	for _, r := range out.Records {
		if r.Type == "TXT" && o.full(inwxASCII(r.Name)) {
			l.add(r.ID, r.Content)
		}
	}
	return l.result(nil)
}

func (a *inwxAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	code, err := a.ask(ctx, "nameserver.createRecord", map[string]any{"domain": o.zone.id, "name": o.fqdn, "type": "TXT", "content": value, "ttl": 300}, true, nil)
	if err == nil && code != inwxOK && code != inwxPending {
		err = a.refused("the service refused the change")
	}
	return err
}

func (a *inwxAPI) remove(ctx context.Context, _ owner, e entry, _ []entry) error {
	id, err := strconv.ParseInt(e.id, 10, 64)
	if err != nil {
		return a.invalid()
	}
	code, err := a.ask(ctx, "nameserver.deleteRecord", map[string]any{"id": id}, true, nil)
	switch {
	case err != nil:
		return err
	case code == inwxMissing:
		return errGone
	case code != inwxOK && code != inwxPending:
		return a.refused("the service refused the change")
	}
	return nil
}

func (a *inwxAPI) signOut(ctx context.Context) {
	if a.cookie != "" {
		_, _ = a.ask(ctx, "account.logout", map[string]any{}, false, nil)
		a.cookie = ""
	}
}
