package recordapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

func simPowerDNS() simulation {
	cred := map[string]string{"server": "https://pdns.example.test", "roots_pem": "", "server_id": "localhost", "api_key": simToken}
	type rec struct {
		Content  string `json:"content"`
		Disabled bool   `json:"disabled"`
	}
	return simulation{service: powerdns(), credential: cred, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		const path = "/api/v1/servers/localhost/zones/{zone}"
		mux.HandleFunc("GET "+path, w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			body := map[string]any{"id": z.name + ".", "name": z.name + ".", "kind": "Native"}
			if q := r.URL.Query(); q.Get("rrsets") != "false" {
				sets := []any{}
				name, _ := strings.CutSuffix(q.Get("rrset_name"), "."+z.name+".")
				if set := z.txt(name); len(set) != 0 && q.Get("rrset_type") == "TXT" {
					records := []rec{{Content: `"disabled value"`, Disabled: true}}
					for _, s := range set {
						records = append(records, rec{Content: `"` + s.value + `"`})
					}
					sets = append(sets, map[string]any{"name": q.Get("rrset_name"), "type": "TXT", "ttl": set[0].ttl, "records": records})
				}
				body["rrsets"] = sets
			}
			answer(out, 200, body)
		}))
		mux.HandleFunc("PATCH "+path, w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Sets []struct {
					Name    string `json:"name"`
					Type    string `json:"type"`
					TTL     *int   `json:"ttl"`
					Change  string `json:"changetype"`
					Records []rec  `json:"records"`
				} `json:"rrsets"`
			}
			if !read(r, &in) || len(in.Sets) != 1 || len(in.Sets[0].Records) != 1 || in.Sets[0].TTL == nil || in.Sets[0].Type != "TXT" {
				invalidBody(out)
				return
			}
			s := in.Sets[0]
			name, _ := strings.CutSuffix(s.Name, "."+z.name+".")
			v, ok := quoted(s.Records[0].Content)
			set := z.txt(name)
			if !ok || len(set) != 0 && *s.TTL != set[0].ttl {
				invalidBody(out)
				return
			}
			switch has := slices.ContainsFunc(set, func(r simRecord) bool { return r.value == v }); {
			case s.Change == "EXTEND" && !has:
				w.insert(z, simRecord{name: name, typ: "TXT", value: v, ttl: *s.TTL})
			case s.Change == "PRUNE":
				w.delete(z, func(r simRecord) bool { return r.typ != "TXT" || r.name != name || r.value != v })
			}
			out.WriteHeader(204)
		}))
		return requireHeader("X-Api-Key", simToken, mux)
	}}
}

func simTechnitium() simulation {
	cred := map[string]string{"server": "https://dns.example.test:53443", "roots_pem": "", "api_token": simToken}
	return simulation{service: technitium(), credential: cred, api: func(w *world) http.Handler {
		fault := func(out http.ResponseWriter) {
			answer(out, 200, map[string]string{"status": "error", "errorMessage": "upstream-detail"})
		}
		zone := func(r *http.Request) (*simZone, string) {
			domain := r.FormValue("domain")
			for name := domain; name != ""; {
				if z := w.zone(name); z != nil && (r.FormValue("zone") == "" || r.FormValue("zone") == name) {
					return z, strings.TrimSuffix(strings.TrimSuffix(domain, z.name), ".")
				}
				_, name, _ = strings.Cut(name, ".")
			}
			return nil, ""
		}
		mux := http.NewServeMux()
		mux.HandleFunc("GET /api/zones/records/get", func(out http.ResponseWriter, r *http.Request) {
			z, name := zone(r)
			if z == nil {
				fault(out)
				return
			}
			rows := []map[string]any{}
			for _, s := range z.txt(name) {
				rows = append(rows, map[string]any{"disabled": false, "name": s.name + "." + z.name, "type": "TXT", "ttl": s.ttl, "rData": map[string]any{"text": s.value, "splitText": false}})
			}
			answer(out, 200, map[string]any{"status": "ok", "response": map[string]any{"zone": map[string]any{"name": z.name, "type": "Primary", "disabled": false}, "records": rows}})
		})
		mux.HandleFunc("POST /api/zones/records/{action}", func(out http.ResponseWriter, r *http.Request) {
			z, name := zone(r)
			if z == nil || r.URL.RawQuery != "" || r.PostFormValue("type") != "TXT" {
				fault(out)
				return
			}
			v := r.PostFormValue("text")
			has := slices.ContainsFunc(z.txt(name), func(s simRecord) bool { return s.value == v })
			switch add := r.PathValue("action") == "add"; {
			case add == has || add && r.PostFormValue("overwrite") != "false":
				fault(out)
				return
			case add:
				w.insert(z, simRecord{name: name, typ: "TXT", value: v, ttl: atoi(r.PostFormValue("ttl"), 3600)})
			default:
				w.delete(z, func(s simRecord) bool { return s.typ != "TXT" || s.name != name || s.value != v })
			}
			z.stale = false
			answer(out, 200, map[string]any{"status": "ok", "response": map[string]any{}})
		})
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+simToken {
				answer(out, 200, map[string]string{"status": "invalid-token"})
				return
			}
			mux.ServeHTTP(out, r)
		})
	}}
}

// simRef writes record IDs as references with every special character of
// base64, as NIOS may return them.
func simRef(id int) string { return "ZG5z/LmJp+" + strconv.Itoa(id) + "==" }

func simInfoblox() simulation {
	cred := map[string]string{"server": "https://grid.example.test/wapi/v2.12", "roots_pem": "", "view": "external view", "username": "svc-vernimp", "password": "pass phrase ü " + simToken}
	return simulation{service: infoblox(), credential: cred, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /wapi/v2.12/zone_auth", func(out http.ResponseWriter, r *http.Request) {
			rows := []map[string]string{}
			if z := w.zone(r.URL.Query().Get("fqdn")); z != nil && r.URL.Query().Get("view") == cred["view"] {
				rows = append(rows, map[string]string{"_ref": "zone_auth/ZG5z:" + z.name + "/external", "fqdn": z.name})
			}
			answer(out, 200, rows)
		})
		owner := func(fqdn string) (*simZone, string) {
			for _, name := range []string{"validation.example.test", "example.test"} {
				if rest, ok := strings.CutSuffix(fqdn, "."+name); ok && w.zone(name) != nil {
					return w.zone(name), rest
				}
			}
			return nil, ""
		}
		mux.HandleFunc("GET /wapi/v2.12/record:txt", func(out http.ResponseWriter, r *http.Request) {
			rows := []map[string]string{}
			if z, name := owner(r.URL.Query().Get("name")); z != nil && r.URL.Query().Get("view") == cred["view"] {
				for _, s := range z.txt(name) {
					text := s.value
					if strings.Contains(text, " ") {
						text = `"` + text + `"`
					}
					rows = append(rows, map[string]string{"_ref": "record:txt/" + simRef(s.id) + ":" + s.name + "/external", "name": s.name + "." + z.name, "text": text})
				}
			}
			answer(out, 200, rows)
		})
		mux.HandleFunc("POST /wapi/v2.12/record:txt", func(out http.ResponseWriter, r *http.Request) {
			var in struct {
				Name string `json:"name"`
				Text string `json:"text"`
				View string `json:"view"`
				TTL  int    `json:"ttl"`
				Use  bool   `json:"use_ttl"`
			}
			ok := read(r, &in)
			z, name := owner(in.Name)
			if !ok || z == nil || in.View != cred["view"] || !in.Use {
				answer(out, 400, nil)
				return
			}
			id := w.insert(z, simRecord{name: name, typ: "TXT", value: in.Text, ttl: in.TTL})
			z.stale = false
			answer(out, 201, "record:txt/"+simRef(id)+":"+name+"/external")
		})
		mux.HandleFunc("DELETE /wapi/v2.12/record:txt/{ref...}", func(out http.ResponseWriter, r *http.Request) {
			for _, z := range w.zones {
				for _, s := range z.records {
					if simRef(s.id) == r.PathValue("ref") && w.deleteID(z, strconv.Itoa(s.id)) {
						z.stale = false
						answer(out, 200, "record:txt/"+r.PathValue("ref"))
						return
					}
				}
			}
			missing(out)
		})
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			if user, password, _ := r.BasicAuth(); user != cred["username"] || password != cred["password"] {
				answer(out, 401, nil)
				return
			}
			mux.ServeHTTP(out, r)
		})
	}}
}

// simWebhook is an endpoint written from docs/DNS-WEBHOOK.md.
func simWebhook() simulation {
	secret := simToken + "-long-enough"
	cred := map[string]string{"server": "https://hook.example.test/vernimp", "roots_pem": "", "signing_secret": secret}
	return simulation{service: webhook(), credential: cred, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("POST /vernimp", func(out http.ResponseWriter, r *http.Request) {
			data := body(r)
			h := hmac.New(sha256.New, []byte(secret))
			h.Write([]byte(r.Header.Get("X-Vernimp-Timestamp") + "." + string(data)))
			if !hmac.Equal([]byte(r.Header.Get("X-Vernimp-Signature")), []byte("sha256="+hex.EncodeToString(h.Sum(nil)))) {
				answer(out, 401, nil)
				return
			}
			var in webhookRequest
			r.Body = readCloser(data)
			if !read(r, &in) || in.Version != 1 || in.Type != "TXT" || !strings.HasSuffix(in.Name, "."+in.Zone) {
				answer(out, 400, nil)
				return
			}
			// The endpoint picks the zone of its DNS service by itself.
			var z *simZone
			for _, name := range []string{"validation.example.test", "example.test"} {
				if z == nil && strings.HasSuffix(in.Name, "."+name) {
					z = w.zone(name)
				}
			}
			if z == nil {
				answer(out, 422, nil)
				return
			}
			name := strings.TrimSuffix(in.Name, "."+z.name)
			set := z.txt(name)
			has := slices.ContainsFunc(set, func(s simRecord) bool { return s.value == in.Value })
			switch in.Action {
			case "list":
				values := []string{}
				for _, s := range set {
					values = append(values, s.value)
				}
				answer(out, 200, map[string]any{"values": values})
				return
			case "add":
				if !has {
					w.insert(z, simRecord{name: name, typ: "TXT", value: in.Value, ttl: in.TTL})
				}
			case "remove":
				w.delete(z, func(s simRecord) bool { return s.typ != "TXT" || s.name != name || s.value != in.Value })
			}
			z.stale = false
			out.WriteHeader(204)
		})
		return mux
	}}
}
