package recordapi

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/idna"
)

func basicOnly(user, password string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != user || p != password {
			answer(out, 401, map[string]string{"message": "unauthorized"})
			return
		}
		next.ServeHTTP(out, r)
	})
}

func simNetcup() simulation {
	cred := map[string]string{"customer_number": "12345", "api_key": "key-" + simToken, "api_password": "pw ü " + simToken}
	return simulation{service: netcup(), credential: cred, api: func(w *world) http.Handler {
		sessions := map[string]bool{}
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			var in struct {
				Action string `json:"action"`
				Param  struct {
					Customer string `json:"customernumber"`
					Key      string `json:"apikey"`
					Password string `json:"apipassword"`
					Session  string `json:"apisessionid"`
					Domain   string `json:"domainname"`
					Set      struct {
						Records []struct {
							ID          string `json:"id"`
							Host        string `json:"hostname"`
							Type        string `json:"type"`
							Priority    string `json:"priority"`
							Destination string `json:"destination"`
							Delete      bool   `json:"deleterecord"`
						} `json:"dnsrecords"`
					} `json:"dnsrecordset"`
				} `json:"param"`
			}
			say := func(status string, code int, data any) {
				answer(out, 200, map[string]any{"action": in.Action, "status": status, "statuscode": code, "shortmessage": "upstream-detail", "responsedata": data})
			}
			reply := func(data any) { say("success", 2000, data) }
			refuse := func(code int) { say("error", code, "") }
			if r.Method != http.MethodPost || r.URL.String() != "/run/webservice/servers/endpoint.php?JSON" || !read(r, &in) ||
				in.Param.Customer != cred["customer_number"] || in.Param.Key != cred["api_key"] {
				refuse(4013)
				return
			}
			p := in.Param
			if in.Action == "login" {
				if p.Password != cred["api_password"] {
					refuse(4013)
					return
				}
				id := "session" + strconv.Itoa(len(sessions))
				sessions[id] = true
				reply(map[string]string{"apisessionid": id})
				return
			}
			if !sessions[p.Session] {
				refuse(4001)
				return
			}
			z := w.zone(p.Domain)
			if in.Action == "logout" {
				sessions[p.Session] = false
				reply("")
				return
			}
			if z == nil {
				refuse(5028)
				return
			}
			if in.Action == "infoDnsRecords" && len(z.records) == 0 {
				refuse(5029)
				return
			}
			switch in.Action {
			case "infoDnsZone":
				reply(map[string]any{"name": z.name, "ttl": "86400"})
				return
			case "updateDnsRecords":
				for _, c := range p.Set.Records {
					switch s, known := z.record(c.ID); {
					case c.ID == "" && !c.Delete && c.Type == "TXT":
						w.insert(z, simRecord{name: c.Host, typ: "TXT", value: c.Destination})
					case known && c.Delete && s.name == c.Host && s.typ == c.Type && s.value == c.Destination:
						w.deleteID(z, c.ID)
					default:
						refuse(4013)
						return
					}
				}
				z.stale = false
			}
			rows := []map[string]any{}
			for _, s := range z.records {
				rows = append(rows, map[string]any{"id": strconv.Itoa(s.id), "hostname": s.name, "type": s.typ, "priority": "0", "destination": s.value, "deleterecord": false, "state": "yes"})
			}
			reply(map[string]any{"dnsrecords": rows})
		})
	}}
}

func simINWX() simulation {
	cred := map[string]string{"username": "svc-vernimp", "password": "pw ü " + simToken}
	return simulation{service: inwx(), credential: cred, api: func(w *world) http.Handler {
		sessions := map[string]bool{}
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			var in struct {
				Method string         `json:"method"`
				Params map[string]any `json:"params"`
			}
			reply := func(code int, data any) {
				answer(out, 200, map[string]any{"code": code, "msg": "upstream-detail", "resData": data})
			}
			if r.Method != http.MethodPost || r.URL.Path != "/jsonrpc/" || !read(r, &in) {
				reply(2002, nil)
				return
			}
			text := func(name string) string { s, _ := in.Params[name].(string); return s }
			number := func(name string, fallback int) int {
				if n, ok := in.Params[name].(float64); ok {
					return int(n)
				}
				return fallback
			}
			// Names appear in Unicode in every answer.
			shown := func(name string) string { u, _ := idna.ToUnicode(name); return u }
			if in.Method == "account.login" {
				if text("user") != cred["username"] || text("pass") != cred["password"] {
					reply(2200, nil)
					return
				}
				id := "s" + strconv.Itoa(len(sessions))
				sessions[id] = true
				http.SetCookie(out, &http.Cookie{Name: "domrobot", Value: id, Path: "/", HttpOnly: true})
				reply(1000, map[string]any{"customerId": 1, "tfa": "0"})
				return
			}
			if c, err := r.Cookie("domrobot"); err != nil || !sessions[c.Value] {
				reply(2200, nil)
				return
			}
			switch in.Method {
			case "account.logout":
				c, _ := r.Cookie("domrobot")
				sessions[c.Value] = false
				reply(1500, nil)
			case "nameserver.list":
				rows := []map[string]any{}
				for _, z := range section(w.zones, number("page", 1), number("pagelimit", 20)) {
					rows = append(rows, map[string]any{"roId": w.number(z), "domain": shown(z.name), "type": "MASTER"})
				}
				reply(1000, map[string]any{"count": len(w.zones), "domains": rows})
			case "nameserver.info":
				z := w.zone(text("domain"))
				if z == nil {
					reply(2303, nil)
					return
				}
				rows := []map[string]any{}
				for _, s := range z.records {
					if typ := text("type"); typ == "" || s.typ == typ {
						rows = append(rows, map[string]any{"id": s.id, "name": shown(strings.TrimPrefix(s.name+"."+z.name, "@.")), "type": s.typ, "content": s.value, "ttl": s.ttl, "prio": 0})
					}
				}
				// The count is the number of all records, whatever the filter.
				reply(1000, map[string]any{"count": len(z.records), "domain": shown(z.name), "record": rows})
			case "nameserver.createRecord":
				z := w.zone(text("domain"))
				name, ok := strings.CutSuffix(text("name"), "."+text("domain"))
				if z == nil || !ok || text("type") != "TXT" {
					reply(2005, nil)
					return
				}
				id := w.insert(z, simRecord{name: name, typ: "TXT", value: text("content")})
				z.stale = false
				reply(1000, map[string]any{"id": id})
			case "nameserver.deleteRecord":
				id, _ := in.Params["id"].(float64)
				for _, z := range w.zones {
					if w.deleteID(z, strconv.Itoa(int(id))) {
						z.stale = false
						reply(1000, nil)
						return
					}
				}
				reply(2303, nil)
			default:
				reply(2000, nil)
			}
		})
	}}
}

func simPorkbun() simulation {
	cred := map[string]string{"api_key": "pk1_" + simToken, "secret_api_key": "sk1_" + simToken}
	return simulation{service: porkbun(), credential: cred, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		fail := func(out http.ResponseWriter, code string) {
			answer(out, 400, map[string]string{"status": "ERROR", "code": code, "message": "upstream-detail"})
		}
		zone := func(next func(http.ResponseWriter, *http.Request, *simZone)) http.HandlerFunc {
			return func(out http.ResponseWriter, r *http.Request) {
				z := w.zone(r.PathValue("zone"))
				if z == nil {
					// The key is limited to some domains. The answer is the same for
					// a domain of the account and for a name that is none.
					answer(out, 403, map[string]string{"status": "ERROR", "code": "DOMAIN_NOT_ALLOWED", "message": "upstream-detail"})
					return
				}
				next(out, r, z)
				z.stale = false
			}
		}
		mux.HandleFunc("GET /api/json/v3/domain/listAll", func(out http.ResponseWriter, r *http.Request) {
			// Pages of 1000 domains. Other query parameters are not documented.
			start, err := strconv.Atoi(r.URL.Query().Get("start"))
			if err != nil || len(r.URL.Query()) != 1 {
				fail(out, "INVALID_PARAMETER")
				return
			}
			rows := []map[string]any{}
			for i, z := range w.zones {
				if i >= start && i < start+1000 {
					rows = append(rows, map[string]any{"domain": z.name, "status": "ACTIVE", "apiAccess": 1, "notLocal": 0})
				}
			}
			answer(out, 200, map[string]any{"status": "SUCCESS", "count": len(rows), "domains": rows})
		})
		const base = "/api/json/v3/dns"
		mux.HandleFunc("GET "+base+"/retrieveByNameType/{zone}/TXT/{name}", zone(func(out http.ResponseWriter, r *http.Request, z *simZone) {
			rows := []map[string]any{}
			for _, s := range z.txt(r.PathValue("name")) {
				rows = append(rows, map[string]any{"id": strconv.Itoa(s.id), "name": s.name + "." + z.name, "type": "TXT", "content": s.value, "ttl": strconv.Itoa(s.ttl)})
			}
			answer(out, 200, map[string]any{"status": "SUCCESS", "cloudflare": "disabled", "records": rows})
		}))
		mux.HandleFunc("POST "+base+"/create/{zone}", zone(func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Name    string `json:"name"`
				Type    string `json:"type"`
				Content string `json:"content"`
				TTL     int    `json:"ttl"`
			}
			if !read(r, &in) || in.Type != "TXT" || in.TTL < 600 {
				fail(out, "INVALID_RECORD")
				return
			}
			id := w.insert(z, simRecord{name: in.Name, typ: "TXT", value: in.Content, ttl: in.TTL})
			answer(out, 200, map[string]any{"status": "SUCCESS", "id": id})
		}))
		mux.HandleFunc("POST "+base+"/delete/{zone}/{id}", zone(func(out http.ResponseWriter, r *http.Request, z *simZone) {
			if !w.deleteID(z, r.PathValue("id")) {
				fail(out, "INVALID_RECORD_ID")
				return
			}
			answer(out, 200, map[string]any{"status": "SUCCESS"})
		}))
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			switch {
			case r.Header.Get("X-Api-Key") != cred["api_key"]:
				fail(out, "INVALID_API_KEYS_001")
			case r.Header.Get("X-Secret-Api-Key") != cred["secret_api_key"]:
				fail(out, "INVALID_API_KEYS_002")
			default:
				mux.ServeHTTP(out, r)
			}
		})
	}}
}

func simNameCom() simulation {
	cred := map[string]string{"username": "svc-vernimp", "api_token": simToken}
	return simulation{service: nameCom(), credential: cred, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		const path = "/core/v1/domains/{zone}/records"
		row := func(z *simZone, s simRecord) map[string]any {
			return map[string]any{"id": s.id, "domainName": z.name, "host": apex(s.name, ""), "fqdn": s.name + "." + z.name + ".", "type": s.typ, "answer": s.value, "ttl": s.ttl}
		}
		mux.HandleFunc("GET "+path, w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			// The service may return less than a full page.
			size, page := min(atoi(r.URL.Query().Get("perPage"), 500), 100), atoi(r.URL.Query().Get("page"), 1)
			rows := []map[string]any{}
			for _, s := range section(z.records, page, size) {
				rows = append(rows, row(z, s))
			}
			body := map[string]any{"records": rows, "totalCount": len(z.records)}
			if last := pageCount(len(z.records), size); page < last {
				body["nextPage"], body["lastPage"] = page+1, last
			}
			answer(out, 200, body)
		}))
		mux.HandleFunc("POST "+path, w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Host   string `json:"host"`
				Type   string `json:"type"`
				Answer string `json:"answer"`
				TTL    int    `json:"ttl"`
			}
			if !read(r, &in) || in.Type != "TXT" || in.TTL < 300 {
				answer(out, 400, nil)
				return
			}
			s, _ := z.record(strconv.Itoa(w.insert(z, simRecord{name: in.Host, typ: "TXT", value: in.Answer, ttl: in.TTL})))
			answer(out, 200, row(z, s))
		}))
		mux.HandleFunc("DELETE "+path+"/{id}", w.withZone(w.zone, w.deleteByID(200, map[string]any{})))
		return basicOnly(cred["username"], cred["api_token"], mux)
	}}
}

func simTransIP(t *testing.T) simulation {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	cred := map[string]string{"login": "sample-account", "addresses": "allowed", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}
	type dnsEntry struct {
		Name    string `json:"name"`
		Expire  int    `json:"expire"`
		Type    string `json:"type"`
		Content string `json:"content"`
	}
	return simulation{service: transip(), credential: cred, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		const path = "/v6/domains/{zone}/dns"
		mux.HandleFunc("GET "+path, w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			rows := []dnsEntry{}
			for _, s := range z.records {
				rows = append(rows, dnsEntry{s.name, s.ttl, s.typ, s.value})
			}
			answer(out, 200, map[string]any{"dnsEntries": rows})
		}))
		change := func(apply func(z *simZone, e dnsEntry) int) http.HandlerFunc {
			return w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
				var in struct {
					Entry dnsEntry `json:"dnsEntry"`
				}
				if !read(r, &in) || in.Entry.Type != "TXT" || in.Entry.Expire < 60 {
					answer(out, 406, nil)
					return
				}
				answer(out, apply(z, in.Entry), nil)
			})
		}
		mux.HandleFunc("POST "+path, change(func(z *simZone, e dnsEntry) int {
			w.insert(z, simRecord{name: e.Name, typ: "TXT", value: e.Content, ttl: e.Expire})
			return 201
		}))
		mux.HandleFunc("DELETE "+path, change(func(z *simZone, e dnsEntry) int {
			if w.delete(z, func(s simRecord) bool {
				return dnsEntry{s.name, s.ttl, s.typ, s.value} != e
			}) == 0 {
				return 406 // "Could not find match for DNS entry"
			}
			return 204
		}))
		root := http.NewServeMux()
		root.Handle("/v6/domains/", w.requireIssued(mux))
		root.HandleFunc("POST /v6/auth", func(out http.ResponseWriter, r *http.Request) {
			data := body(r)
			sum := sha512.Sum512(data)
			signature, _ := base64.StdEncoding.DecodeString(r.Header.Get("Signature"))
			var in struct {
				Login, Nonce string
				Life         string `json:"expiration_time"`
				Global       *bool  `json:"global_key"`
			}
			if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA512, sum[:], signature) != nil || json.Unmarshal(data, &in) != nil ||
				in.Login != cred["login"] || len(in.Nonce) < 6 || len(in.Nonce) > 32 || in.Global == nil || *in.Global || in.Life != "30 minutes" {
				answer(out, 401, nil)
				return
			}
			answer(out, 201, map[string]string{"token": w.issue(30 * time.Minute)})
		})
		return root
	}}
}

func simDomeneshop() simulation {
	cred := map[string]string{"api_token": "token", "api_secret": simToken}
	return simulation{service: domeneshop(), credential: cred, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /v0/domains", func(out http.ResponseWriter, r *http.Request) {
			rows := []map[string]any{}
			for _, z := range w.zones {
				rows = append(rows, map[string]any{"id": w.number(z), "domain": z.name, "services": map[string]any{"dns": true, "registrar": true}})
			}
			answer(out, 200, rows)
		})
		const path = "/v0/domains/{zone}/dns"
		mux.HandleFunc("GET "+path, w.withZone(w.zoneByID, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			rows := []map[string]any{}
			for _, s := range z.records {
				if s.typ == r.URL.Query().Get("type") && s.name == r.URL.Query().Get("host") {
					rows = append(rows, map[string]any{"id": s.id, "host": s.name, "type": s.typ, "data": s.value, "ttl": s.ttl})
				}
			}
			answer(out, 200, rows)
		}))
		mux.HandleFunc("POST "+path, w.withZone(w.zoneByID, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Host string `json:"host"`
				Type string `json:"type"`
				Data string `json:"data"`
				TTL  int    `json:"ttl"`
			}
			if !read(r, &in) || in.Type != "TXT" || in.TTL < 60 || in.TTL%60 != 0 {
				answer(out, 400, nil)
				return
			}
			answer(out, 201, map[string]int{"id": w.insert(z, simRecord{name: in.Host, typ: "TXT", value: in.Data, ttl: in.TTL})})
		}))
		mux.HandleFunc("DELETE "+path+"/{id}", w.withZone(w.zoneByID, w.deleteByID(204, nil)))
		return basicOnly(cred["api_token"], cred["api_secret"], mux)
	}}
}

func simHostinger() simulation {
	return simulation{service: hostinger(), credential: map[string]string{"api_token": simToken}, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		type value struct {
			Content  string `json:"content"`
			Disabled bool   `json:"is_disabled"`
		}
		mux.HandleFunc("GET /api/dns/v1/zones/{zone}", func(out http.ResponseWriter, r *http.Request) {
			sets := []map[string]any{}
			if z := w.zone(r.PathValue("zone")); z != nil {
				values := map[string][]value{}
				for _, s := range z.records {
					key := s.typ + " " + s.name
					values[key] = append(values[key], value{Content: `"` + s.value + `"`})
				}
				for key, v := range values {
					typ, name, _ := strings.Cut(key, " ")
					sets = append(sets, map[string]any{"name": name, "type": typ, "ttl": 14400, "records": v})
				}
			}
			answer(out, 200, sets)
		})
		mux.HandleFunc("POST /api/dns/v1/zones/{zone}/records", w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Name    string `json:"name"`
				Type    string `json:"type"`
				Content string `json:"content"`
			}
			if !read(r, &in) || in.Type != "TXT" {
				invalidBody(out)
				return
			}
			w.insert(z, simRecord{name: in.Name, typ: "TXT", value: in.Content})
			answer(out, 200, map[string]string{"message": "Request accepted"})
		}))
		mux.HandleFunc("DELETE /api/dns/v1/zones/{zone}", w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Filters []struct {
					Name    string `json:"name"`
					Type    string `json:"type"`
					Content string `json:"content"`
				} `json:"filters"`
			}
			if !read(r, &in) || len(in.Filters) != 1 {
				invalidBody(out)
				return
			}
			f := in.Filters[0]
			v, _ := quoted(f.Content)
			if w.delete(z, func(s simRecord) bool { return s.name != f.Name || s.typ != f.Type || f.Content != "" && s.value != v }) == 0 {
				missing(out)
				return
			}
			answer(out, 200, map[string]string{"message": "Request accepted"})
		}))
		return requireHeader("Authorization", "Bearer "+simToken, mux)
	}}
}

func simSimply() simulation {
	return simulation{service: simply(), credential: map[string]string{"api_key": simToken}, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /3/products/{$}", func(out http.ResponseWriter, r *http.Request) {
			rows := []map[string]any{}
			for _, z := range w.zones {
				rows = append(rows, map[string]any{"handle": z.id(), "cancelled": false, "domain": map[string]any{"name": z.name, "name_idn": z.name, "managed": true}})
			}
			answer(out, 200, map[string]any{"products": rows})
		})
		const path = "/3/products/{zone}/dns/records/"
		mux.HandleFunc("GET "+path+"{$}", w.withZone(w.zoneByID, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			rows := []map[string]any{}
			for _, s := range z.records {
				rows = append(rows, map[string]any{"record_id": s.id, "name": s.name, "type": s.typ, "data": s.value, "ttl": s.ttl})
			}
			answer(out, 200, map[string]any{"records": rows})
		}))
		mux.HandleFunc("POST "+path+"{$}", w.withZone(w.zoneByID, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Name string `json:"name"`
				Type string `json:"type"`
				Data string `json:"data"`
			}
			if !read(r, &in) || in.Type != "TXT" {
				answer(out, 400, nil)
				return
			}
			answer(out, 200, map[string]any{"record": map[string]int{"id": w.insert(z, simRecord{name: in.Name, typ: "TXT", value: in.Data})}})
		}))
		mux.HandleFunc("DELETE "+path+"{id}/{$}", w.withZone(w.zoneByID, w.deleteByID(204, nil)))
		return requireHeader("Authorization", "Bearer "+simToken, mux)
	}}
}

func simBunny() simulation {
	return simulation{service: bunny(), credential: map[string]string{"api_key": simToken}, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		types := []string{"A", "AAAA", "CNAME", "TXT"}
		mux.HandleFunc("GET /dnszone", func(out http.ResponseWriter, r *http.Request) {
			size, page := atoi(r.URL.Query().Get("perPage"), 1000), atoi(r.URL.Query().Get("page"), 1)
			rows := []map[string]any{}
			for _, z := range section(w.zones, page, size) {
				rows = append(rows, map[string]any{"Id": w.number(z), "Domain": z.name})
			}
			answer(out, 200, map[string]any{"Items": rows, "CurrentPage": page, "TotalItems": len(w.zones), "HasMoreItems": page*size < len(w.zones)})
		})
		mux.HandleFunc("GET /dnszone/{zone}/records", w.withZone(w.zoneByID, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			// Smaller pages than asked for, which the flag has to make up for.
			size, page := 50, atoi(r.URL.Query().Get("page"), 1)
			all := slices.DeleteFunc(slices.Clone(z.records), func(s simRecord) bool { return strconv.Itoa(slices.Index(types, s.typ)) != r.URL.Query().Get("type") })
			rows := []map[string]any{}
			for _, s := range section(all, page, size) {
				rows = append(rows, map[string]any{"Id": s.id, "Type": slices.Index(types, s.typ), "Name": apex(s.name, ""), "Value": s.value, "Ttl": s.ttl})
			}
			answer(out, 200, map[string]any{"Items": rows, "CurrentPage": page, "TotalItems": len(all), "HasMoreItems": page*size < len(all)})
		}))
		mux.HandleFunc("PUT /dnszone/{zone}/records", w.withZone(w.zoneByID, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Type        int
				Name, Value string
				TTL         int `json:"Ttl"`
			}
			if !read(r, &in) || in.Type != 3 {
				answer(out, 400, nil)
				return
			}
			answer(out, 201, map[string]any{"Id": w.insert(z, simRecord{name: in.Name, typ: "TXT", value: in.Value, ttl: in.TTL})})
		}))
		mux.HandleFunc("DELETE /dnszone/{zone}/records/{id}", w.withZone(w.zoneByID, w.deleteByID(204, nil)))
		return requireHeader("Accesskey", simToken, mux)
	}}
}
