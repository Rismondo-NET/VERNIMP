package recordapi

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// Netcup answers every request with 200 and states the result in the body. The
// TTL belongs to the zone there and stays as it is.
//
// updateDnsRecords takes single records: "Update DNS records of a zone. Deletion
// of other records is optional." A record without an ID is new, and
// deleterecord removes one. Records that are not in the request stay. Three
// established clients rely on that and send only the changed record: acme.sh
// (dnsapi/dns_netcup.sh), nc_dnsapi behind certbot-dns-netcup (add_dns_record)
// and libdns/netcup. The zone name is the member "name" of infoDnsZone, in the
// documentation and in nc_dnsapi.
//
// https://ccp.netcup.net/run/webservice/servers/endpoint.php
func Netcup() dnsprovider.Definition { return netcup().definition() }

func netcup() service {
	return service{
		id: "netcup", name: "netcup", hosts: []string{"ccp.netcup.net"},
		fields: []dnsprovider.Field{
			{Name: "customer_number", Description: "Customer number", Required: true},
			{Name: "api_key", Description: "API key", Secret: true, Required: true},
			{Name: "api_password", Description: "API password", Secret: true, Required: true,
				Hint: "Create the key and the password in the customer control panel (CCP) under Master data > API. They can change every domain of the account. A key for the newer REST API does not work here."},
		},
		help: "VERNIMP sends only the one TXT record to add or delete. With DNSSEC, netcup publishes a change after a few minutes.",
		connect: func(s *session) (zoneAPI, error) {
			c := s.open(s.service.hosts[0], "/run/webservice/servers/endpoint.php")
			c.base.RawQuery = "JSON"
			return &netcupAPI{conn: c, cred: s.cred}, nil
		},
	}
}

type netcupAPI struct {
	*conn
	cred    map[string]string
	session string
}

type netcupRecord struct {
	ID          identifier `json:"id"`
	Host        string     `json:"hostname"`
	Type        string     `json:"type"`
	Priority    string     `json:"priority"`
	Destination string     `json:"destination"`
	Delete      bool       `json:"deleterecord"`
}

// Status codes of refusals. The documentation does not list them. These come
// from three public clients: lego, the libdns module and the dnsapi module.
const (
	netcupOK       = 0    // not a code of the service: no refusal
	netcupOther    = -1   // a refusal without a code
	netcupNotValid = 4013 // a wrong credential at sign-in, otherwise a name that cannot be a zone
	netcupNoZone   = 5028
	netcupNoRecord = 5029
)

// ask returns the status code of a refusal, or netcupOK.
func (a *netcupAPI) ask(ctx context.Context, action string, param map[string]any, write bool, out any) (int, error) {
	if a.session == "" && action != "login" {
		var login struct {
			Session string `json:"apisessionid"`
		}
		code, err := a.ask(ctx, "login", map[string]any{"apipassword": a.cred["api_password"]}, false, &login)
		switch {
		case err != nil:
			return 0, err
		case code == netcupNotValid:
			return 0, a.rejected()
		case code != netcupOK:
			return 0, a.fail(remote.Retryable, cause.DNSProviderUnavailable, "the API refused to sign in for another reason than the credential")
		case !printable(login.Session):
			return 0, a.invalid()
		}
		a.session = login.Session
	}
	param["customernumber"], param["apikey"] = a.cred["customer_number"], a.cred["api_key"]
	if a.session != "" {
		param["apisessionid"] = a.session
	}
	var answer struct {
		Status string          `json:"status"`
		Code   int             `json:"statuscode"`
		Data   json.RawMessage `json:"responsedata"`
	}
	if _, err := a.do(ctx, call{method: http.MethodPost, reads: !write, body: map[string]any{"action": action, "param": param}, out: &answer}); err != nil {
		return 0, err
	}
	switch answer.Status {
	case "success":
	case "error":
		if answer.Code < 1 {
			return netcupOther, nil
		}
		return answer.Code, nil
	default:
		if write {
			return 0, a.unconfirmed()
		}
		return 0, a.invalid()
	}
	if out != nil && json.Unmarshal(answer.Data, out) != nil {
		return 0, a.invalid()
	}
	return netcupOK, nil
}

func (a *netcupAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		var out struct {
			Name string `json:"name"`
		}
		code, err := a.ask(ctx, "infoDnsZone", map[string]any{"domainname": name}, false, &out)
		switch {
		case err != nil:
			return hosted{}, 0, err
		case code == netcupNoZone || code == netcupNotValid:
			return hosted{}, 0, nil
		case code != netcupOK:
			// Not an answer to whether the zone exists. The zone above it may be
			// the wrong one.
			return hosted{}, 0, a.fail(remote.Retryable, cause.DNSProviderUnavailable, "the API refused to look up the zone")
		case out.Name == "":
			return hosted{}, 0, a.invalid()
		}
		return hosted{name: out.Name, id: out.Name}, 0, nil
	})
}

func (a *netcupAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out struct {
		Records *[]netcupRecord `json:"dnsrecords"`
	}
	code, err := a.ask(ctx, "infoDnsRecords", map[string]any{"domainname": o.zone.id}, false, &out)
	if err != nil {
		return nil, err
	}
	if code == netcupNoRecord {
		return nil, nil
	}
	if code != netcupOK {
		return nil, a.refused("the service refused to list the records")
	}
	if out.Records == nil {
		return nil, a.invalid()
	}
	l := listing{conn: a.conn}
	for _, r := range *out.Records {
		if r.Type == "TXT" && o.relative(r.Host) {
			l.add(r.ID, r.Destination)
		}
	}
	return l.result(nil)
}

func (a *netcupAPI) change(ctx context.Context, o owner, r netcupRecord) error {
	r.Host, r.Type, r.Priority = o.name, "TXT", "0"
	code, err := a.ask(ctx, "updateDnsRecords", map[string]any{"domainname": o.zone.id, "dnsrecordset": map[string]any{"dnsrecords": []netcupRecord{r}}}, true, nil)
	if err == nil && code != netcupOK {
		err = a.refused("the service refused the change")
	}
	return err
}

func (a *netcupAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	return a.change(ctx, o, netcupRecord{Destination: value})
}

func (a *netcupAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return a.change(ctx, o, netcupRecord{ID: identifier(e.id), Destination: e.raw, Delete: true})
}

func (a *netcupAPI) signOut(ctx context.Context) {
	if a.session != "" {
		_, _ = a.ask(ctx, "logout", map[string]any{}, false, nil)
		a.session = ""
	}
}
