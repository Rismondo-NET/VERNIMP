package recordapi

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- the signature under test
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const simToken = "synthetic" + "-Secret_0123456789"

func simulations(t *testing.T) []simulation {
	return []simulation{
		simHetzner(), simGandi(), simIONOS(), simOVH(), simGoogle(t),
		simGoDaddy(), simDeSEC(), simInfomaniak(), simLinode(), simScaleway(),
		simPowerDNS(), simTechnitium(), simInfoblox(), simWebhook(),
		simNetcup(), simINWX(), simPorkbun(), simNameCom(), simTransIP(t), simDomeneshop(), simHostinger(), simSimply(), simBunny(),
		simAkamai(), simNS1(), simOracle(t), simClouDNS(), simAlibaba(),
		simDNSPod(), simMadeEasy(), simEasyDNS(),
	}
}

func missing(w http.ResponseWriter) {
	answer(w, http.StatusNotFound, map[string]string{"error": "not found"})
}

func invalidBody(w http.ResponseWriter) {
	answer(w, http.StatusUnprocessableEntity, map[string]string{"error": "invalid"})
}

func simHetzner() simulation {
	type rec struct {
		Value   string `json:"value"`
		Comment string `json:"comment,omitempty"`
	}
	return simulation{service: hetzner(), credential: map[string]string{"api_token": simToken}, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /v1/zones/{zone}", func(out http.ResponseWriter, r *http.Request) {
			z := w.zone(r.PathValue("zone"))
			if z == nil {
				missing(out)
				return
			}
			answer(out, 200, map[string]any{"zone": map[string]any{"id": w.number(z), "name": z.name, "mode": "primary", "status": "ok"}})
		})
		mux.HandleFunc("GET /v1/zones/{zone}/rrsets/{name}/{type}", func(out http.ResponseWriter, r *http.Request) {
			set := w.zone(r.PathValue("zone")).txt(r.PathValue("name"))
			if len(set) == 0 || r.PathValue("type") != "TXT" {
				missing(out)
				return
			}
			var records []rec
			for _, s := range set {
				records = append(records, rec{Value: `"` + s.value + `"`})
			}
			answer(out, 200, map[string]any{"rrset": map[string]any{"name": set[0].name, "type": "TXT", "ttl": set[0].ttl, "records": records}})
		})
		mux.HandleFunc("POST /v1/zones/{zone}/rrsets/{name}/TXT/actions/{action}", func(out http.ResponseWriter, r *http.Request) {
			var in struct {
				TTL     *int  `json:"ttl"`
				Records []rec `json:"records"`
			}
			z, name := w.zone(r.PathValue("zone")), r.PathValue("name")
			set := z.txt(name)
			if !read(r, &in) || len(in.Records) != 1 {
				invalidBody(out)
				return
			}
			v, ok := quoted(in.Records[0].Value)
			if !ok {
				invalidBody(out)
				return
			}
			has := slices.ContainsFunc(set, func(s simRecord) bool { return s.value == v })
			switch r.PathValue("action") {
			case "add_records":
				ttl := 3600
				if len(set) != 0 {
					ttl = set[0].ttl
				}
				if in.TTL != nil && (*in.TTL < 60 || len(set) != 0 && *in.TTL != ttl) || has {
					invalidBody(out)
					return
				}
				if in.TTL != nil {
					ttl = *in.TTL
				}
				w.insert(z, simRecord{name: name, typ: "TXT", value: v, ttl: ttl})
			case "remove_records":
				if len(set) == 0 {
					missing(out)
					return
				}
				w.delete(z, func(s simRecord) bool { return s.name != name || s.typ != "TXT" || s.value != v })
			}
			z.stale = false
			answer(out, 201, map[string]any{"action": map[string]any{"id": 1, "status": "running", "error": nil}})
		})
		return requireHeader("Authorization", "Bearer "+simToken, mux)
	}}
}

func simGandi() simulation {
	return simulation{service: gandi(), credential: map[string]string{"api_token": simToken}, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		// The call for a single domain is not here on purpose: it answers 403 for
		// any domain that the token does not cover.
		mux.HandleFunc("GET /v5/livedns/domains", func(out http.ResponseWriter, r *http.Request) {
			rows := []map[string]string{}
			for _, z := range section(w.zones, atoi(r.URL.Query().Get("page"), 1), atoi(r.URL.Query().Get("per_page"), 100)) {
				rows = append(rows, map[string]string{"fqdn": z.name})
			}
			out.Header().Set("Total-Count", strconv.Itoa(len(w.zones)))
			answer(out, 200, rows)
		})
		values := func(set []simRecord) (out []string) {
			for _, s := range set {
				out = append(out, `"`+s.value+`"`)
			}
			return out
		}
		plain := func(in []string) (out []string, ok bool) {
			for _, v := range in {
				p, ok := quoted(v)
				if !ok {
					return nil, false
				}
				out = append(out, p)
			}
			return out, true
		}
		const path = "/v5/livedns/domains/{zone}/records/{name}/TXT"
		mux.HandleFunc("GET "+path, func(out http.ResponseWriter, r *http.Request) {
			set := w.zone(r.PathValue("zone")).txt(r.PathValue("name"))
			if len(set) == 0 {
				missing(out)
				return
			}
			answer(out, 200, map[string]any{"rrset_name": set[0].name, "rrset_type": "TXT", "rrset_ttl": set[0].ttl, "rrset_values": values(set)})
		})
		mux.HandleFunc("POST "+path, func(out http.ResponseWriter, r *http.Request) {
			var in struct {
				Values []string `json:"rrset_values"`
				TTL    int      `json:"rrset_ttl"`
			}
			z, name := w.zone(r.PathValue("zone")), r.PathValue("name")
			ok := read(r, &in)
			add, clean := plain(in.Values)
			switch {
			case !ok || !clean || in.TTL < 300:
				answer(out, 400, nil)
			case len(z.txt(name)) != 0:
				answer(out, 409, map[string]string{"cause": "Conflict"})
			default:
				w.replace(z, name, add, in.TTL)
				z.stale = false
				answer(out, 201, map[string]string{"message": "DNS Record Created"})
			}
		})
		mux.HandleFunc("PATCH "+path, func(out http.ResponseWriter, r *http.Request) {
			var in struct {
				Add    []string `json:"add_rrset_values"`
				Remove []string `json:"remove_rrset_values"`
			}
			z, name := w.zone(r.PathValue("zone")), r.PathValue("name")
			ok := read(r, &in)
			add, okAdd := plain(in.Add)
			remove, okRemove := plain(in.Remove)
			set := z.txt(name)
			switch {
			case !ok || !okAdd || !okRemove:
				answer(out, 400, nil)
				return
			case len(set) == 0:
				missing(out)
				return
			case len(add) == 0 && !slices.ContainsFunc(set, func(s simRecord) bool { return !slices.Contains(remove, s.value) }):
				// The documentation does not promise that this deletes the set.
				answer(out, 400, map[string]string{"message": "upstream-detail"})
				return
			}
			w.delete(z, func(s simRecord) bool { return s.name != name || s.typ != "TXT" || !slices.Contains(remove, s.value) })
			for _, v := range add {
				w.insert(z, simRecord{name: name, typ: "TXT", value: v, ttl: set[0].ttl})
			}
			z.stale = false
			answer(out, 200, map[string]any{"rrset_name": name, "rrset_type": "TXT", "rrset_values": values(z.txt(name))})
		})
		mux.HandleFunc("DELETE "+path, func(out http.ResponseWriter, r *http.Request) {
			z, name := w.zone(r.PathValue("zone")), r.PathValue("name")
			if w.delete(z, func(s simRecord) bool { return s.name != name || s.typ != "TXT" }) == 0 {
				missing(out)
				return
			}
			z.stale = false
			out.WriteHeader(204)
		})
		return requireHeader("Authorization", "Bearer "+simToken, mux)
	}}
}

func simIONOS() simulation {
	type rec struct {
		ID       string `json:"id,omitempty"`
		Name     string `json:"name"`
		Type     string `json:"type"`
		Content  string `json:"content"`
		TTL      int    `json:"ttl"`
		Disabled bool   `json:"disabled"`
	}
	full := func(z *simZone, name string) string {
		if name == "@" {
			return z.name
		}
		return name + "." + z.name
	}
	return simulation{service: ionos(), credential: map[string]string{"api_key": "prefix." + simToken}, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /dns/v1/zones", func(out http.ResponseWriter, r *http.Request) {
			var zones []map[string]string
			for _, z := range w.zones {
				zones = append(zones, map[string]string{"id": z.id(), "name": z.name, "type": "NATIVE"})
			}
			answer(out, 200, zones)
		})
		mux.HandleFunc("GET /dns/v1/zones/{zone}", func(out http.ResponseWriter, r *http.Request) {
			z := w.zoneByID(r.PathValue("zone"))
			var records []rec
			for _, s := range z.records {
				if s.typ == r.URL.Query().Get("recordType") && full(z, s.name) == r.URL.Query().Get("recordName") {
					records = append(records, rec{ID: strconv.Itoa(s.id), Name: full(z, s.name), Type: s.typ, Content: `"` + s.value + `"`, TTL: s.ttl})
				}
			}
			answer(out, 200, map[string]any{"id": z.id(), "name": z.name, "type": "NATIVE", "records": records})
		})
		mux.HandleFunc("POST /dns/v1/zones/{zone}/records", func(out http.ResponseWriter, r *http.Request) {
			var in []rec
			z := w.zoneByID(r.PathValue("zone"))
			if !read(r, &in) || len(in) != 1 || in[0].Type != "TXT" || in[0].TTL < 60 {
				answer(out, 400, nil)
				return
			}
			name, ok := strings.CutSuffix(in[0].Name, "."+z.name)
			if !ok {
				answer(out, 400, nil)
				return
			}
			in[0].ID = strconv.Itoa(w.insert(z, simRecord{name: name, typ: "TXT", value: in[0].Content, ttl: in[0].TTL}))
			z.stale = false
			answer(out, 201, in)
		})
		mux.HandleFunc("DELETE /dns/v1/zones/{zone}/records/{id}", func(out http.ResponseWriter, r *http.Request) {
			z := w.zoneByID(r.PathValue("zone"))
			if !w.deleteID(z, r.PathValue("id")) {
				missing(out)
				return
			}
			z.stale = false
			out.WriteHeader(200)
		})
		return requireHeader("X-Api-Key", "prefix."+simToken, mux)
	}}
}

func simOVH() simulation {
	cred := map[string]string{"region": "eu", "application_key": "app-key", "application_secret": simToken, "consumer_key": "consumer-" + simToken}
	return simulation{service: ovh(), bounded: true, credential: cred, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /1.0/domain/zone", func(out http.ResponseWriter, r *http.Request) {
			var names []string
			for _, z := range w.zones {
				names = append(names, z.name)
			}
			answer(out, 200, names)
		})
		mux.HandleFunc("GET /1.0/domain/zone/{zone}/record", func(out http.ResponseWriter, r *http.Request) {
			ids := []int{}
			if r.URL.Query().Get("fieldType") == "TXT" {
				for _, s := range w.zone(r.PathValue("zone")).txt(r.URL.Query().Get("subDomain")) {
					ids = append(ids, s.id)
				}
			}
			answer(out, 200, ids)
		})
		mux.HandleFunc("GET /1.0/domain/zone/{zone}/record/{id}", func(out http.ResponseWriter, r *http.Request) {
			s, ok := w.zone(r.PathValue("zone")).record(r.PathValue("id"))
			if !ok {
				missing(out)
				return
			}
			answer(out, 200, map[string]any{"id": s.id, "zone": r.PathValue("zone"), "fieldType": s.typ, "subDomain": s.name, "target": `"` + s.value + `"`, "ttl": s.ttl})
		})
		mux.HandleFunc("POST /1.0/domain/zone/{zone}/record", func(out http.ResponseWriter, r *http.Request) {
			var in struct {
				Type   string `json:"fieldType"`
				Name   string `json:"subDomain"`
				Target string `json:"target"`
				TTL    int    `json:"ttl"`
			}
			if !read(r, &in) || in.Type != "TXT" || in.TTL < 60 {
				answer(out, 400, nil)
				return
			}
			v, _ := quoted(in.Target)
			id := w.insert(w.zone(r.PathValue("zone")), simRecord{name: in.Name, typ: "TXT", value: v, ttl: in.TTL})
			answer(out, 200, map[string]any{"id": id})
		})
		mux.HandleFunc("DELETE /1.0/domain/zone/{zone}/record/{id}", func(out http.ResponseWriter, r *http.Request) {
			if !w.deleteID(w.zone(r.PathValue("zone")), r.PathValue("id")) {
				missing(out)
				return
			}
			answer(out, 200, nil)
		})
		mux.HandleFunc("POST /1.0/domain/zone/{zone}/refresh", func(out http.ResponseWriter, r *http.Request) {
			w.zone(r.PathValue("zone")).stale = false
			answer(out, 200, nil)
		})
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			data := body(r)
			r.Body = http.NoBody
			if len(data) != 0 {
				r.Body = readCloser(data)
			}
			stamp := r.Header.Get("X-Ovh-Timestamp")
			// #nosec G401 -- the signature under test
			sum := sha1.Sum([]byte(cred["application_secret"] + "+" + cred["consumer_key"] + "+" + r.Method + "+http://" + r.Host + r.URL.String() + "+" + string(data) + "+" + stamp))
			if r.Header.Get("X-Ovh-Signature") != "$1$"+hex.EncodeToString(sum[:]) || r.Header.Get("X-Ovh-Application") != "app-key" ||
				r.Header.Get("X-Ovh-Consumer") != cred["consumer_key"] || stamp != "1767225600" {
				answer(out, 401, nil)
				return
			}
			mux.ServeHTTP(out, r)
		})
	}}
}

func simGoogle(t *testing.T) simulation {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	account, err := json.Marshal(map[string]string{"type": "service_account", "project_id": "sample-project", "private_key_id": "key-1",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": "vernimp@sample-project.iam.gserviceaccount.test", "token_uri": "https://attacker.example/token"})
	must(t, err)
	type set struct {
		Name string   `json:"name"`
		Type string   `json:"type"`
		TTL  int      `json:"ttl"`
		Data []string `json:"rrdatas"`
	}
	return simulation{service: googleCloud(), credential: map[string]string{"project_id": "", "service_account_key": string(account)}, api: func(w *world) http.Handler {
		current := func(z *simZone, fqdn string) (set, bool) {
			out := set{Name: fqdn, Type: "TXT"}
			name, _ := strings.CutSuffix(fqdn, "."+z.name+".")
			for _, s := range z.txt(name) {
				out.TTL = s.ttl
				out.Data = append(out.Data, `"`+s.value+`"`)
			}
			return out, len(out.Data) != 0
		}
		dns := http.NewServeMux()
		const project = "/dns/v1/projects/sample-project"
		dns.HandleFunc("GET "+project+"/managedZones", func(out http.ResponseWriter, r *http.Request) {
			zones := []map[string]string{}
			if z := w.zone(r.URL.Query().Get("dnsName")); z != nil {
				zones = append(zones, map[string]string{"name": "private-" + z.id(), "dnsName": z.name + ".", "visibility": "private"},
					map[string]string{"name": z.id(), "dnsName": z.name + ".", "visibility": "public"})
			}
			answer(out, 200, map[string]any{"managedZones": zones})
		})
		dns.HandleFunc("GET "+project+"/managedZones/{zone}/rrsets", func(out http.ResponseWriter, r *http.Request) {
			sets := []set{}
			if s, ok := current(w.zoneByID(r.PathValue("zone")), r.URL.Query().Get("name")); ok && r.URL.Query().Get("type") == "TXT" {
				sets = append(sets, s)
			}
			answer(out, 200, map[string]any{"rrsets": sets})
		})
		dns.HandleFunc("POST "+project+"/managedZones/{zone}/changes", func(out http.ResponseWriter, r *http.Request) {
			var in struct{ Additions, Deletions []set }
			if !read(r, &in) || len(in.Additions) > 1 || len(in.Deletions) > 1 || len(in.Additions)+len(in.Deletions) == 0 {
				answer(out, 400, nil)
				return
			}
			z := w.zoneByID(r.PathValue("zone"))
			fqdn := append(slices.Clone(in.Additions), in.Deletions...)[0].Name
			now, exists := current(z, fqdn)
			if len(in.Deletions) == 0 && exists {
				answer(out, 409, nil)
				return
			}
			if len(in.Deletions) == 1 && (in.Deletions[0].TTL != now.TTL || !slices.Equal(in.Deletions[0].Data, now.Data)) {
				answer(out, 412, nil)
				return
			}
			next := set{}
			if len(in.Additions) == 1 {
				next = in.Additions[0]
			}
			var values []string
			for _, d := range next.Data {
				v, ok := quoted(d)
				if !ok || slices.Contains(values, v) {
					answer(out, 400, nil)
					return
				}
				values = append(values, v)
			}
			w.replace(z, strings.TrimSuffix(fqdn, "."+z.name+"."), values, next.TTL)
			z.stale = false
			answer(out, 200, map[string]any{"id": "1", "status": "pending"})
		})
		mux := http.NewServeMux()
		mux.Handle("/dns/", w.requireIssued(dns))
		mux.HandleFunc("POST /token", func(out http.ResponseWriter, r *http.Request) {
			tok, err := jwt.ParseSigned(r.FormValue("assertion"), []jose.SignatureAlgorithm{jose.RS256})
			var claims struct {
				Iss   string `json:"iss"`
				Scope string `json:"scope"`
				Aud   string `json:"aud"`
				Iat   int64  `json:"iat"`
				Exp   int64  `json:"exp"`
			}
			if err != nil || tok.Claims(&key.PublicKey, &claims) != nil || claims.Scope != googleScope || claims.Aud != "https://oauth2.googleapis.com/token" ||
				claims.Iss != "vernimp@sample-project.iam.gserviceaccount.test" || claims.Exp-claims.Iat > int64(time.Hour/time.Second) ||
				claims.Iat > w.now().Unix() || claims.Exp <= w.now().Unix() ||
				r.FormValue("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
				answer(out, 400, map[string]string{"error": "invalid_grant"})
				return
			}
			answer(out, 200, map[string]any{"access_token": w.issue(3599 * time.Second), "token_type": "Bearer", "expires_in": 3599})
		})
		return mux
	}}
}
