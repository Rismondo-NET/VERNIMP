package recordapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// Alibaba reports throttling with a 400 and the code Throttling.
//
// https://www.alibabacloud.com/help/en/dns/api-alidns-2015-01-09-adddomainrecord
// https://www.alibabacloud.com/help/en/sdk/product-overview/v3-request-structure-and-signature
func Alibaba() dnsprovider.Definition { return alibaba().definition() }

func alibaba() service {
	return service{
		id: "alibaba-cloud-dns", name: "Alibaba Cloud DNS", hosts: []string{"alidns.aliyuncs.com"},
		fields: []dnsprovider.Field{
			{Name: "access_key_id", Description: "AccessKey ID", Required: true},
			{Name: "access_key_secret", Description: "AccessKey secret", Secret: true, Required: true,
				Hint: "Create a RAM user for VERNIMP only. Allow alidns:DescribeDomains on all domains, and alidns:DescribeSubDomainRecords, alidns:AddDomainRecord and alidns:DeleteDomainRecord on the validation domain."},
		},
		help: "VERNIMP creates one TXT record per challenge and deletes only that record.",
		connect: func(s *session) (zoneAPI, error) {
			c := s.open(s.service.hosts[0], "/")
			c.codes = func(code string) int {
				if strings.HasPrefix(code, "Throttling") {
					return http.StatusTooManyRequests
				}
				return 0
			}
			c.authorize = func(_ context.Context, req *http.Request, body []byte) error {
				nonce := make([]byte, 16)
				if _, err := rand.Read(nonce); err != nil {
					return c.fail(remote.Retryable, cause.DNSProviderAuth, "no random data for the request signature")
				}
				hash := func(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
				req.Header.Set("X-Acs-Version", "2015-01-09")
				req.Header.Set("X-Acs-Date", c.now().UTC().Format("2006-01-02T15:04:05Z"))
				req.Header.Set("X-Acs-Signature-Nonce", hex.EncodeToString(nonce))
				req.Header.Set("X-Acs-Content-Sha256", hash(body))
				names := []string{"host"}
				text := map[string]string{"host": req.URL.Host}
				for name := range req.Header {
					if lower := strings.ToLower(name); strings.HasPrefix(lower, "x-acs-") {
						names = append(names, lower)
						text[lower] = req.Header.Get(name)
					}
				}
				slices.Sort(names)
				var headers strings.Builder
				for _, name := range names {
					headers.WriteString(name + ":" + text[name] + "\n")
				}
				// Encode sorts by name but writes a space as a plus sign.
				req.URL.RawQuery = strings.ReplaceAll(req.URL.RawQuery, "+", "%20")
				signed := strings.Join(names, ";")
				canonical := strings.Join([]string{req.Method, "/", req.URL.RawQuery, headers.String(), signed, hash(body)}, "\n")
				mac := hmac.New(sha256.New, []byte(s.cred["access_key_secret"]))
				mac.Write([]byte("ACS3-HMAC-SHA256\n" + hash([]byte(canonical))))
				req.Header.Set("Authorization", "ACS3-HMAC-SHA256 Credential="+s.cred["access_key_id"]+",SignedHeaders="+signed+",Signature="+hex.EncodeToString(mac.Sum(nil)))
				return nil
			}
			return &alibabaAPI{c}, nil
		},
	}
}

type alibabaAPI struct{ *conn }

func (a *alibabaAPI) ask(ctx context.Context, method, action string, out any, pairs ...string) (int, error) {
	return a.do(ctx, call{method: method, header: http.Header{"X-Acs-Action": {action}}, query: values(pairs...), out: out})
}

func (a *alibabaAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	const size = 100
	var zones []hosted
	t := tally{conn: a.conn}
	err := a.pages(func(page int) (bool, error) {
		var out struct {
			TotalCount int
			Domains    *struct{ Domain []struct{ DomainName string } }
		}
		if _, err := a.ask(ctx, http.MethodGet, "DescribeDomains", &out, "PageNumber", strconv.Itoa(page), "PageSize", strconv.Itoa(size)); err != nil {
			return false, err
		}
		if out.Domains == nil {
			return false, a.invalid()
		}
		for _, d := range out.Domains.Domain {
			zones = append(zones, hosted{name: d.DomainName, id: d.DomainName})
		}
		return t.last(page, len(out.Domains.Domain), out.TotalCount)
	})
	if err != nil {
		return hosted{}, false, err
	}
	z, ok := closest(candidates, zones)
	return z, ok, nil
}

func (a *alibabaAPI) list(ctx context.Context, o owner) ([]entry, error) {
	const size = 100
	l, t := listing{conn: a.conn}, tally{conn: a.conn}
	err := a.pages(func(page int) (bool, error) {
		var out struct {
			TotalCount    int
			DomainRecords *struct {
				Record []struct {
					RecordID        identifier `json:"RecordId"`
					RR, Type, Value string
				}
			}
		}
		if _, err := a.ask(ctx, http.MethodGet, "DescribeSubDomainRecords", &out, "DomainName", o.zone.id, "SubDomain", o.fqdn, "Type", "TXT",
			"PageNumber", strconv.Itoa(page), "PageSize", strconv.Itoa(size)); err != nil {
			return false, err
		}
		if out.DomainRecords == nil {
			return false, a.invalid()
		}
		for _, r := range out.DomainRecords.Record {
			if r.Type == "TXT" && o.relative(r.RR) {
				l.add(r.RecordID, r.Value)
			}
		}
		return t.last(page, len(out.DomainRecords.Record), out.TotalCount)
	})
	return l.result(err)
}

func (a *alibabaAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.ask(ctx, http.MethodPost, "AddDomainRecord", nil, "DomainName", o.zone.id, "RR", o.name, "Type", "TXT", "Value", value, "TTL", "600")
	return err
}

func (a *alibabaAPI) remove(ctx context.Context, _ owner, e entry, _ []entry) error {
	_, err := a.ask(ctx, http.MethodPost, "DeleteDomainRecord", nil, "RecordId", e.id)
	return err
}
