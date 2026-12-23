package recordapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// ClouDNS answers every request with 200 and states a failure in the body. The
// requests are documented. The shape of a listing is not: an object of records
// by ID, or an empty array, is what open-source clients of the API read.
//
// https://www.cloudns.net/wiki/article/57/ (list), /58/ (add), /134/ (zone)
func ClouDNS() dnsprovider.Definition { return cloudns().definition() }

func cloudns() service {
	return service{
		id: "cloudns", name: "ClouDNS", hosts: []string{"api.cloudns.net"},
		fields: []dnsprovider.Field{
			{Name: "user_type", Description: "API user type", Required: true, Default: "sub-auth-id",
				Choices: dnsprovider.FixedChoices(dnsprovider.Choice{Value: "sub-auth-id", Label: "API sub-user, limited to delegated zones"}, dnsprovider.Choice{Value: "auth-id", Label: "API user, whole account"})},
			{Name: "user_id", Description: "API user ID", Required: true},
			{Name: "api_password", Description: "API password", Secret: true, Required: true,
				Hint: "Create an API sub-user, delegate only the validation zone to it and allow the public address of VERNIMP."},
		},
		help: "VERNIMP creates one TXT record per challenge and deletes only that record.",
		connect: func(s *session) (zoneAPI, error) {
			return &cloudnsAPI{s.open(s.service.hosts[0], "/dns"), url.Values{s.cred["user_type"]: {s.cred["user_id"]}, "auth-password": {s.cred["api_password"]}}}, nil
		},
	}
}

type cloudnsAPI struct {
	*conn
	auth url.Values
}

// ask returns ok=false for a request the service refused.
func (a *cloudnsAPI) ask(ctx context.Context, action string, write bool, param url.Values) (json.RawMessage, bool, error) {
	for name, v := range a.auth {
		param[name] = v
	}
	var out json.RawMessage
	if _, err := a.do(ctx, call{method: http.MethodPost, path: []string{action + ".json"}, reads: !write, form: param, out: &out}); err != nil {
		return nil, false, err
	}
	var state struct{ Status, StatusDescription any }
	if bytes.HasPrefix(out, []byte("{")) && json.Unmarshal(out, &state) != nil {
		return nil, false, a.invalid()
	}
	text, _ := state.StatusDescription.(string)
	switch {
	case state.Status == "Failed" && strings.HasPrefix(text, "Invalid authentication"):
		return nil, false, a.rejected()
	case state.Status == "Failed":
		return nil, false, nil
	case write && state.Status != "Success":
		return nil, false, a.unconfirmed()
	}
	return out, true, nil
}

func (a *cloudnsAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		data, ok, err := a.ask(ctx, "get-zone-info", false, values("domain-name", name))
		if !ok {
			return hosted{}, 0, err
		}
		var out struct{ Name string }
		if json.Unmarshal(data, &out) != nil || out.Name == "" {
			return hosted{}, 0, a.invalid()
		}
		return hosted{name: out.Name, id: out.Name}, 0, nil
	})
}

func (a *cloudnsAPI) list(ctx context.Context, o owner) ([]entry, error) {
	const size = 100
	l := listing{conn: a.conn}
	err := a.pages(func(page int) (bool, error) {
		data, ok, err := a.ask(ctx, "records", false, values("domain-name", o.zone.id, "host", o.name, "type", "TXT", "rows-per-page", strconv.Itoa(size), "page", strconv.Itoa(page)))
		if err != nil {
			return false, err
		}
		if !ok {
			return false, a.refused("the service refused to list the records")
		}
		if string(bytes.TrimSpace(data)) == "[]" {
			return true, nil
		}
		var rows map[string]struct {
			ID                 identifier
			Type, Host, Record string
		}
		if json.Unmarshal(data, &rows) != nil {
			return false, a.invalid()
		}
		for _, r := range rows {
			if r.Type == "TXT" && o.relative(r.Host) {
				l.add(r.ID, r.Record)
			}
		}
		return len(rows) < size, nil
	})
	return l.result(err)
}

func (a *cloudnsAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, ok, err := a.ask(ctx, "add-record", true, values("domain-name", o.zone.id, "record-type", "TXT", "host", o.name, "record", value, "ttl", "60"))
	if err == nil && !ok {
		err = a.refused("the service refused the change")
	}
	return err
}

func (a *cloudnsAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	_, ok, err := a.ask(ctx, "delete-record", true, values("domain-name", o.zone.id, "record-id", e.id))
	if err == nil && !ok {
		err = a.refused("the service refused the change")
	}
	return err
}
