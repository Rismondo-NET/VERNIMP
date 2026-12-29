package recordapi

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- DNS Made Easy wire format
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// Published CVM example, including the escaped JSON bytes. The ID is replaced:
// it is not part of the signature, and scanners take the published one for a secret.
// https://www-sg.tencentcloud.com/document/product/267/37447
func TestTC3PublishedSignature(t *testing.T) {
	body := []byte(`{"Limit": 1, "Filters": [{"Values": ["\u672a\u547d\u540d"], "Name": "instance-name"}]}`)
	got := tc3("cvm", "cvm.tencentcloudapi.com", "sample-id", "Gu5t9xGARNpq86cd98joQYCN3EXAMPLE", time.Unix(1551113065, 0), body)
	const want = "TC3-HMAC-SHA256 Credential=sample-id/2019-02-25/cvm/tc3_request, SignedHeaders=content-type;host, Signature=72e494ea809ad7a8c8f7a4507b9bddcbaa8e581f516e8da2f66e2c5a96525168"
	if got != want {
		t.Errorf("signature differs from the published example: %s", got)
	}
}

func simDNSPod() simulation {
	cred := map[string]string{"secret_id": "AKIDsample", "secret_key": simToken}
	return simulation{service: dnsPod(), credential: cred, api: func(w *world) http.Handler {
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			reply := func(data map[string]any) {
				data["RequestId"] = "sample"
				answer(out, 200, map[string]any{"Response": data})
			}
			payload := body(r)
			date, stamp := w.now().UTC().Format(time.DateOnly), strconv.FormatInt(w.now().Unix(), 10)
			ctype := r.Header.Get("Content-Type")
			request := strings.Join([]string{r.Method, r.URL.Path, r.URL.RawQuery, "content-type:" + ctype, "host:" + r.Host, "", "content-type;host", fmt.Sprintf("%x", sha256.Sum256(payload))}, "\n")
			scope := date + "/dnspod/tc3_request"
			key := "TC3" + simToken
			for _, part := range strings.Split(scope, "/") {
				key = string(hmac256(key, part))
			}
			sig := hmac256(key, fmt.Sprintf("TC3-HMAC-SHA256\n%s\n%s\n%x", stamp, scope, sha256.Sum256([]byte(request))))
			want := fmt.Sprintf("TC3-HMAC-SHA256 Credential=AKIDsample/%s, SignedHeaders=content-type;host, Signature=%x", scope, sig)
			if r.Method != "POST" || r.URL.RequestURI() != "/" || r.Header.Get("Authorization") != want || ctype != "application/json; charset=utf-8" || r.Header.Get("X-TC-Version") != "2021-03-23" || r.Header.Get("X-TC-Timestamp") != stamp {
				reply(map[string]any{"Error": map[string]string{"Code": "AuthFailure.SignatureFailure"}})
				return
			}
			var in struct {
				Domain, SubDomain, RecordType, RecordLine, RecordLineID, Value string
				Offset, Limit, RecordID                                        int
			}
			if json.Unmarshal(payload, &in) != nil || in.Offset < 0 || in.Limit < 0 || in.Limit > 100 {
				invalidBody(out)
				return
			}
			z := w.zone(in.Domain)
			rows := []map[string]any{}
			switch action := r.Header.Get("X-TC-Action"); {
			case action == "DescribeDomainList" && in.Limit > 0:
				for _, zone := range w.zones[min(in.Offset, len(w.zones)):min(in.Offset+in.Limit, len(w.zones))] {
					rows = append(rows, map[string]any{"Name": zone.name, "Punycode": zone.name})
				}
				reply(map[string]any{"DomainCountInfo": map[string]int{"AllTotal": len(w.zones)}, "DomainList": rows})
			case action == "DescribeRecordList" && z != nil && in.Limit > 0:
				for _, v := range z.records[min(in.Offset, len(z.records)):min(in.Offset+in.Limit, len(z.records))] {
					rows = append(rows, map[string]any{"RecordId": v.id, "Name": v.name, "Value": v.value, "Type": v.typ, "LineId": "0"})
				}
				reply(map[string]any{"RecordCountInfo": map[string]int{"TotalCount": len(z.records), "ListCount": len(rows)}, "RecordList": rows})
			case action == "CreateRecord" && z != nil && in.RecordType == "TXT" && in.RecordLine == "Default" && in.RecordLineID == "0":
				id := w.insert(z, simRecord{name: in.SubDomain, typ: "TXT", value: in.Value})
				z.stale = false
				reply(map[string]any{"RecordId": id})
			case action == "DeleteRecord" && z != nil && w.deleteID(z, strconv.Itoa(in.RecordID)):
				z.stale = false
				reply(map[string]any{})
			default:
				invalidBody(out)
			}
		})
	}}
}

func simMadeEasy() simulation {
	cred := map[string]string{"api_key": "sample-api-key", "secret_key": simToken}
	return simulation{service: dnsMadeEasy(), credential: cred, api: func(w *world) http.Handler {
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			date := w.now().UTC().Format(http.TimeFormat)
			mac := hmac.New(sha1.New, []byte(simToken))
			mac.Write([]byte(date))
			if r.Header.Get("X-Dnsme-ApiKey") != cred["api_key"] || r.Header.Get("X-Dnsme-RequestDate") != date || r.Header.Get("X-Dnsme-Hmac") != fmt.Sprintf("%x", mac.Sum(nil)) {
				answer(out, 403, nil)
				return
			}
			const root = "/V2.0/dns/managed/"
			path := strings.Split(strings.TrimPrefix(r.URL.Path, root), "/")
			rows := []map[string]any{}
			if r.URL.Path == root && r.Method == "GET" {
				for _, z := range w.zones {
					rows = append(rows, map[string]any{"name": z.name, "id": w.number(z)})
				}
				answer(out, 200, map[string]any{"page": 0, "totalPages": 1, "totalRecords": len(rows), "data": rows})
				return
			}
			z := w.zoneByID(path[0])
			if z == nil || len(path) < 2 || path[1] != "records" {
				missing(out)
				return
			}
			switch {
			case r.Method == "GET" && len(path) == 2 && r.URL.Query().Get("type") == "TXT":
				q := r.URL.Query()
				size, page := atoi(q.Get("rows"), 0), atoi(q.Get("page"), -1)
				if size <= 0 || page < 0 {
					invalidBody(out)
					return
				}
				for _, v := range z.records {
					if v.typ == "TXT" {
						rows = append(rows, map[string]any{"id": v.id, "name": v.name, "type": "TXT", "value": strconv.Quote(v.value), "source": 1, "sourceId": w.number(z), "gtdLocation": "DEFAULT"})
					}
				}
				answer(out, 200, map[string]any{"totalRecords": len(rows), "page": page, "totalPages": (len(rows) + size - 1) / size, "data": section(rows, page+1, size)})
			case r.Method == "POST" && len(path) == 3 && path[2] == "":
				var in struct {
					Name, Type, Value, GTDLocation string
					TTL                            int
				}
				if !read(r, &in) || in.Type != "TXT" || in.GTDLocation != "DEFAULT" || in.TTL <= 0 {
					invalidBody(out)
					return
				}
				value, ok := quoted(in.Value)
				if !ok {
					invalidBody(out)
					return
				}
				id := w.insert(z, simRecord{name: in.Name, typ: "TXT", value: value, ttl: in.TTL})
				z.stale = false
				answer(out, 201, map[string]int{"id": id})
			case r.Method == "DELETE" && len(path) == 3 && w.deleteID(z, path[2]):
				z.stale = false
				answer(out, 200, nil)
			default:
				missing(out)
			}
		})
	}}
}

func simEasyDNS() simulation {
	cred := map[string]string{"user": "validation", "api_token": "sample-token", "api_key": simToken}
	return simulation{service: easyDNS(), credential: cred, api: func(w *world) http.Handler {
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			if user, key, ok := r.BasicAuth(); !ok || user != cred["api_token"] || key != simToken || r.URL.RawQuery != "format=json" {
				answer(out, 403, nil)
				return
			}
			rows := []map[string]any{}
			if r.URL.Path == "/domains/list/validation" && r.Method == "GET" {
				for _, z := range w.zones {
					rows = append(rows, map[string]any{"name": z.name})
				}
				answer(out, 200, map[string]any{"status": 200, "data": map[string]any{"user": "validation", "index": rows}})
				return
			}
			path := strings.Split(strings.TrimPrefix(r.URL.Path, "/zones/records/"), "/")
			if len(path) < 2 {
				missing(out)
				return
			}
			z := w.zone(path[1])
			switch {
			case r.Method == "GET" && len(path) == 2 && path[0] == "all" && z != nil:
				for _, v := range z.records {
					rows = append(rows, map[string]any{"id": strconv.Itoa(v.id), "type": v.typ, "domain": z.name, "host": v.name, "rdata": v.value})
				}
				answer(out, 200, map[string]any{"status": 200, "count": len(rows), "total": len(rows), "start": 0, "max": 1000, "data": rows})
			case r.Method == "PUT" && len(path) == 3 && path[0] == "add" && path[2] == "TXT" && z != nil:
				var in struct {
					Domain, Host, Type, Rdata string
					TTL                       int
				}
				if !read(r, &in) || in.Domain != z.name || in.Type != "TXT" || in.TTL < 300 {
					invalidBody(out)
					return
				}
				w.insert(z, simRecord{name: in.Host, typ: "TXT", value: in.Rdata, ttl: in.TTL})
				z.stale = false
				answer(out, 201, nil)
			case r.Method == "DELETE" && len(path) == 2 && w.zone(path[0]) != nil && w.deleteID(w.zone(path[0]), path[1]):
				w.zone(path[0]).stale = false
				answer(out, 200, nil)
			default:
				missing(out)
			}
		})
	}}
}

func TestServiceRefusals(t *testing.T) {
	for _, tc := range []struct {
		s      simulation
		status int
		body   string
		kind   remote.Kind
		code   string
	}{
		{simEasyDNS(), 420, `{"error":{"code":420,"message":"upstream-detail"}}`, remote.RateLimited, cause.DNSProviderThrottled},
		{simMadeEasy(), 403, "upstream-detail", remote.Unauthorized, cause.DNSProviderAuth},
		{simDNSPod(), 200, `{"Response":{"Error":{"Code":"AuthFailure.SignatureFailure","Message":"upstream-detail"}}}`, remote.Unauthorized, cause.DNSProviderAuth},
		{simDNSPod(), 200, `{"Response":{"Error":{"Code":"RequestLimitExceeded.RequestLimitExceeded","Message":"upstream-detail"}}}`, remote.RateLimited, cause.DNSProviderThrottled},
	} {
		t.Run(tc.s.service.id, func(t *testing.T) {
			w := newWorld(t)
			p := tc.s.start(t, w, simEnv("example.test"))
			w.trouble = func(e *exchange) {
				if e.write {
					e.undo()
					e.reply(tc.status, tc.body, nil)
				}
			}
			err := p().Present(t.Context(), simFQDN, first)
			tc.s.leaks(t, err)
			checkError(t, err, tc.kind, tc.code)
		})
	}
}

func TestIncompleteProviderPages(t *testing.T) {
	for _, tc := range []struct {
		name  string
		s     simulation
		at    int
		reply string
	}{
		{"easyDNS truncated", simEasyDNS(), 2, `{"status":200,"data":[],"count":0,"total":1,"start":0}`},
		{"easyDNS shifted", simEasyDNS(), 2, `{"status":200,"data":[],"count":0,"total":0,"start":1}`},
		{"easyDNS foreign zone", simEasyDNS(), 2, `{"status":200,"data":[{"host":"_acme-challenge.shop","domain":"other.test","type":"TXT","id":9}],"count":1,"total":1,"start":0}`},
		{"easyDNS nonnumeric ID", simEasyDNS(), 2, `{"status":200,"data":[{"host":"_acme-challenge.shop","domain":"example.test","type":"TXT","id":"all"}],"count":1,"total":1,"start":0}`},
		{"easyDNS missing ID", simEasyDNS(), 2, `{"status":200,"data":[{"host":"_acme-challenge.shop","domain":"example.test","type":"TXT"}],"count":1,"total":1,"start":0}`},
		{"DNS Made Easy partial domains", simMadeEasy(), 1, `{"totalRecords":2,"data":[{"id":4712,"name":"example.test"}]}`},
		{"DNS Made Easy wrong page", simMadeEasy(), 2, `{"page":1,"totalRecords":0,"data":[]}`},
		{"DNS Made Easy missing ID", simMadeEasy(), 2, `{"page":0,"totalRecords":1,"data":[{"name":"_acme-challenge.shop","type":"TXT","source":1,"sourceId":4712,"gtdLocation":"DEFAULT"}]}`},
		{"DNSPod missing count", simDNSPod(), 2, `{"Response":{"RequestId":"sample","RecordList":[]}}`},
		{"DNSPod empty page", simDNSPod(), 2, `{"Response":{"RequestId":"sample","RecordCountInfo":{"TotalCount":1},"RecordList":[]}}`},
		{"DNSPod missing ID", simDNSPod(), 2, `{"Response":{"RequestId":"sample","RecordCountInfo":{"TotalCount":1},"RecordList":[{"Name":"_acme-challenge.shop","Type":"TXT","LineId":"0"}]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			p := tc.s.start(t, w, simEnv("example.test"))
			w.trouble = func(e *exchange) {
				if e.number == tc.at {
					e.reply(200, tc.reply, nil)
				}
			}
			checkError(t, p().Present(t.Context(), simFQDN, first), remote.Retryable, cause.DNSResponseInvalid)
			if n, _ := w.count(); n != 0 {
				t.Fatal("wrote after an incomplete listing")
			}
		})
	}
}

func TestMadeEasyRollingLimit(t *testing.T) {
	w := newWorld(t)
	p := simMadeEasy().start(t, w, simEnv("example.test"))
	w.trouble = func(e *exchange) {
		if e.number == 2 {
			e.answer.Header().Set("x-dnsme-requestsRemaining", "0")
		}
	}
	err := checkError(t, p().Present(t.Context(), simFQDN, first), remote.RateLimited, cause.DNSProviderThrottled)
	if n, requests := w.count(); n != 0 || requests != 2 || err.RetryAfter != 5*time.Minute {
		t.Fatal("did not pause at the end of the quota")
	}
}

func TestMadeEasyPublishedHMAC(t *testing.T) {
	s := simMadeEasy()
	s.credential["secret_key"] = "c9b5625f-9834-4ff8-baba-4ed5f32cae55"
	env := simEnv("example.test")
	env.Now = func() time.Time { return time.Date(2011, 2, 12, 20, 59, 4, 0, time.UTC) }
	p, err := s.service.build(s.sealed(), env, nil)
	must(t, err)
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.dnsmadeeasy.com/V2.0/dns/managed/", nil)
	must(t, err)
	must(t, p.conns[0].authorize(t.Context(), r, nil))
	if r.Header.Get("X-Dnsme-Hmac") != "b3502e6116a324f3cf4a8ed693d78bcee8d8fe3c" {
		t.Fatal("HMAC differs from the published example")
	}
}

func TestDNSPodEmptyRecords(t *testing.T) {
	w := newWorld(t)
	w.zone("example.test").records = nil
	p := simDNSPod().start(t, w, simEnv("example.test"))
	w.trouble = func(e *exchange) {
		if e.number == 2 {
			e.reply(200, `{"Response":{"RequestId":"sample","Error":{"Code":"ResourceNotFound.NoDataOfRecord"}}}`, nil)
		}
	}
	must(t, p().Present(t.Context(), simFQDN, first))
	if changes, _ := w.count(); changes != 1 {
		t.Fatal("expected one new TXT record")
	}
}

func TestProviderCredentialsStayOutOfURLsAndErrors(t *testing.T) {
	for _, s := range []simulation{simMadeEasy(), simDNSPod(), simEasyDNS()} {
		t.Run(s.service.id, func(t *testing.T) {
			w := newWorld(t)
			p := s.start(t, w, simEnv("example.test"))
			w.trouble = func(e *exchange) {
				for _, field := range s.service.fields {
					if field.Secret && strings.Contains(e.text, s.credential[field.Name]) {
						t.Error("secret in request URL or body")
					}
				}
				if e.write {
					e.undo()
					echoed, _ := json.Marshal(s.credential)
					e.reply(403, string(echoed), nil)
				}
			}
			err := p().Present(t.Context(), simFQDN, first)
			checkError(t, err, remote.Unauthorized, cause.DNSProviderAuth)
			s.leaks(t, err)
		})
	}
}
