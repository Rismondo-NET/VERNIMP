package recordapi

import (
	"context"
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// Bunny is the DNS service of bunny.net.
//
// https://docs.bunny.net/reference/dnszonepublic_index
func Bunny() dnsprovider.Definition { return bunny().definition() }

func bunny() service {
	return service{
		id: "bunny", name: "bunny.net DNS", hosts: []string{"api.bunny.net"},
		fields: []dnsprovider.Field{{Name: "api_key", Description: "bunny.net API key", Secret: true, Required: true,
			Hint: "Create a scoped key with the permission DnsZone.Update only. The account key also works but can change everything."}},
		help: "VERNIMP creates one TXT record per challenge and deletes only that record.",
		connect: func(s *session) (zoneAPI, error) {
			c := s.open(s.service.hosts[0], "/dnszone")
			c.headers.Set("AccessKey", s.cred["api_key"])
			return &bunnyAPI{c}, nil
		},
	}
}

type bunnyAPI struct{ *conn }

const bunnyTXT = 3

// bunnyPage says whether more pages follow. A page may hold less than was asked
// for, but an empty one before the last contradicts itself.
type bunnyPage struct {
	HasMoreItems *bool
	TotalItems   *int
}

func (a *bunnyAPI) last(p bunnyPage, got int, seen *int) (bool, error) {
	*seen += got
	if p.HasMoreItems == nil || *p.HasMoreItems && got == 0 || !*p.HasMoreItems && p.TotalItems != nil && *seen < *p.TotalItems {
		return false, a.invalid()
	}
	return !*p.HasMoreItems, nil
}

func (a *bunnyAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	var zones []hosted
	seen := 0
	err := a.pages(func(page int) (bool, error) {
		var out struct {
			Items *[]struct {
				ID     identifier `json:"Id"`
				Domain string
			}
			bunnyPage
		}
		if _, err := a.do(ctx, call{query: values("page", strconv.Itoa(page), "perPage", "100", "view", "1"), out: &out}); err != nil {
			return false, err
		}
		if out.Items == nil {
			return false, a.invalid()
		}
		for _, z := range *out.Items {
			if z.ID != "" {
				zones = append(zones, hosted{name: z.Domain, id: string(z.ID)})
			}
		}
		return a.last(out.bunnyPage, len(*out.Items), &seen)
	})
	z, ok := closest(candidates, zones)
	return z, ok && err == nil, err
}

func (a *bunnyAPI) list(ctx context.Context, o owner) ([]entry, error) {
	l, seen := listing{conn: a.conn}, 0
	return l.result(a.pages(func(page int) (bool, error) {
		var out struct {
			Items *[]struct {
				ID          identifier `json:"Id"`
				Type        int
				Name, Value string
			}
			bunnyPage
		}
		if _, err := a.do(ctx, call{path: []string{o.zone.id, "records"}, query: values("page", strconv.Itoa(page), "perPage", "1000", "type", strconv.Itoa(bunnyTXT)), out: &out}); err != nil {
			return false, err
		}
		if out.Items == nil {
			return false, a.invalid()
		}
		for _, r := range *out.Items {
			if r.Type == bunnyTXT && o.relative(r.Name) {
				l.add(r.ID, r.Value)
			}
		}
		return a.last(out.bunnyPage, len(*out.Items), &seen)
	}))
}

func (a *bunnyAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.do(ctx, call{method: http.MethodPut, path: []string{o.zone.id, "records"},
		body: map[string]any{"Type": bunnyTXT, "Name": o.name, "Value": value, "Ttl": 60}})
	return err
}

func (a *bunnyAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.do(ctx, call{method: http.MethodDelete, path: []string{o.zone.id, "records", e.id}}))
}
