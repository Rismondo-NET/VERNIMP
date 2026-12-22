package recordapi

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func hmac256(key, data string) []byte {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(data))
	return h.Sum(nil)
}

func simAkamai() simulation {
	cred := map[string]string{"host": "akab-sample-client.luna.akamaiapis.net", "client_token": "akab-client", "access_token": "akab-access-" + simToken, "client_secret": "secret=" + simToken}
	signed := regexp.MustCompile(`^(EG1-HMAC-SHA256 client_token=([^;]+);access_token=([^;]+);timestamp=(\d{8}T\d\d:\d\d:\d\d\+0000);nonce=[^;]{8,};)signature=(.+)$`)
	type set struct {
		Name string   `json:"name"`
		Type string   `json:"type"`
		TTL  int      `json:"ttl"`
		Data []string `json:"rdata"`
	}
	return simulation{service: akamai(), credential: cred, blind: true, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /config-dns/v2/zones/{zone}", w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			answer(out, 200, map[string]any{"zone": z.name, "type": "PRIMARY", "activationState": "ACTIVE", "versionId": "sample"})
		}))
		const path = "/config-dns/v2/zones/{zone}/names/{name}/types/TXT"
		one := func(next func(out http.ResponseWriter, r *http.Request, z *simZone, name string, current []simRecord)) http.HandlerFunc {
			return w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
				name, ok := strings.CutSuffix(r.PathValue("name"), "."+z.name)
				current := z.txt(name)
				if !ok || (len(current) == 0) != (r.Method == http.MethodPost) {
					status := 404
					if r.Method == http.MethodPost {
						status = 409
					}
					answer(out, status, map[string]string{"detail": "upstream-detail"})
					return
				}
				next(out, r, z, name, current)
			})
		}
		mux.HandleFunc("GET "+path, one(func(out http.ResponseWriter, r *http.Request, z *simZone, _ string, current []simRecord) {
			s := set{Name: r.PathValue("name"), Type: "TXT", TTL: current[0].ttl}
			for _, c := range current {
				s.Data = append(s.Data, `"`+c.value+`"`)
			}
			answer(out, 200, s)
		}))
		write := one(func(out http.ResponseWriter, r *http.Request, z *simZone, name string, _ []simRecord) {
			var in set
			ok := read(r, &in) && in.Type == "TXT" && in.Name == r.PathValue("name") && len(in.Data) != 0
			var plain []string
			for _, v := range in.Data {
				p, is := quoted(v)
				ok, plain = ok && is, append(plain, p)
			}
			if !ok {
				answer(out, 400, nil)
				return
			}
			w.replace(z, name, plain, in.TTL)
			answer(out, map[string]int{"POST": 201, "PUT": 200}[r.Method], in)
		})
		mux.HandleFunc("POST "+path, write)
		mux.HandleFunc("PUT "+path, write)
		mux.HandleFunc("DELETE "+path, one(func(out http.ResponseWriter, r *http.Request, z *simZone, name string, _ []simRecord) {
			w.replace(z, name, nil, 0)
			out.WriteHeader(204)
		}))
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			data := body(r)
			r.Body = readCloser(data)
			m := signed.FindStringSubmatch(r.Header.Get("Authorization"))
			hash := ""
			if r.Method == http.MethodPost {
				sum := sha256.Sum256(data)
				hash = base64.StdEncoding.EncodeToString(sum[:])
			}
			ok := m != nil && m[2] == cred["client_token"] && m[3] == cred["access_token"]
			if ok {
				key := base64.StdEncoding.EncodeToString(hmac256(cred["client_secret"], m[4]))
				// The client signs https. The test transport is plain.
				message := r.Method + "\thttps\t" + r.Host + "\t" + r.RequestURI + "\t\t" + hash + "\t" + m[1]
				ok = m[5] == base64.StdEncoding.EncodeToString(hmac256(key, message))
			}
			if !ok {
				answer(out, 401, map[string]string{"detail": "upstream-detail"})
				return
			}
			mux.ServeHTTP(out, r)
		})
	}}
}

// simNS1 gives every answer an ID and metadata, which an update has to keep.
func simNS1() simulation {
	type reply struct {
		ID   string         `json:"id,omitempty"`
		Text []string       `json:"answer"`
		Meta map[string]any `json:"meta,omitempty"`
	}
	return simulation{service: ns1(), credential: map[string]string{"api_key": simToken}, blind: true, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /v1/zones/{zone}", w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			answer(out, 200, map[string]any{"zone": z.name, "ttl": 3600, "records": []any{}})
		}))
		const path = "/v1/zones/{zone}/{name}/TXT"
		full := func(z *simZone, fqdn string, current []simRecord) map[string]any {
			answers := []reply{}
			for _, c := range current {
				answers = append(answers, reply{"id-" + strconv.Itoa(c.id), []string{c.value}, map[string]any{"note": "of " + c.value}})
			}
			return map[string]any{"zone": z.name, "domain": fqdn, "type": "TXT", "ttl": 3600, "answers": answers, "filters": []any{}}
		}
		one := func(next func(out http.ResponseWriter, r *http.Request, z *simZone, name string, current []simRecord)) http.HandlerFunc {
			return w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
				name, ok := strings.CutSuffix(r.PathValue("name"), "."+z.name)
				current := z.txt(name)
				switch {
				case ok && len(current) != 0 && r.Method == http.MethodPut:
					answer(out, 400, map[string]string{"message": "record already exists"})
				case !ok || len(current) == 0 && r.Method != http.MethodPut:
					answer(out, 404, map[string]string{"message": "record not found"})
				default:
					next(out, r, z, name, current)
				}
			})
		}
		write := one(func(out http.ResponseWriter, r *http.Request, z *simZone, name string, current []simRecord) {
			var in struct {
				Zone    string  `json:"zone"`
				Domain  string  `json:"domain"`
				Type    string  `json:"type"`
				TTL     int     `json:"ttl"`
				Answers []reply `json:"answers"`
			}
			ok := read(r, &in) && len(in.Answers) != 0
			if r.Method == http.MethodPut {
				ok = ok && in.Zone == z.name && in.Domain == r.PathValue("name") && in.Type == "TXT"
			}
			var texts []string
			for _, a := range in.Answers {
				ok = ok && len(a.Text) == 1
				if a.ID != "" {
					ok = ok && a.Meta["note"] == "of "+a.Text[0]
				} else {
					ok = ok && !slices.ContainsFunc(current, func(s simRecord) bool { return s.value == a.Text[0] })
				}
				texts = append(texts, a.Text...)
			}
			if !ok {
				answer(out, 400, map[string]string{"message": "upstream-detail"})
				return
			}
			w.replace(z, name, texts, 3600)
			answer(out, 200, full(z, r.PathValue("name"), z.txt(name)))
		})
		mux.HandleFunc("GET "+path, one(func(out http.ResponseWriter, r *http.Request, z *simZone, _ string, current []simRecord) {
			answer(out, 200, full(z, r.PathValue("name"), current))
		}))
		mux.HandleFunc("PUT "+path, write)
		mux.HandleFunc("POST "+path, write)
		mux.HandleFunc("DELETE "+path, one(func(out http.ResponseWriter, r *http.Request, z *simZone, name string, _ []simRecord) {
			w.replace(z, name, nil, 0)
			answer(out, 200, map[string]any{})
		}))
		return requireHeader("X-Nsone-Key", simToken, mux)
	}}
}

func simOracle(t *testing.T) simulation {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	cred := map[string]string{"region": "eu-frankfurt-1", "tenancy": "ocid1.tenancy.oc1..sample", "user": "ocid1.user.oc1..sample", "fingerprint": "00:11:22",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})) + "OCI_API_KEY\n"}
	signed := regexp.MustCompile(`^Signature version="1",keyId="([^"]+)",algorithm="rsa-sha256",headers="([^"]+)",signature="([^"]+)"$`)
	return simulation{service: oracle(), bounded: true, credential: cred, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /20180115/zones/{zone}", w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			answer(out, 200, map[string]any{"name": z.name, "zoneType": "PRIMARY", "scope": "GLOBAL"})
		}))
		const path = "/20180115/zones/{zone}/records/{name}/TXT"
		items := func(z *simZone, fqdn string) map[string]any {
			rows := []map[string]any{}
			for _, s := range z.txt(strings.TrimSuffix(fqdn, "."+z.name)) {
				rows = append(rows, map[string]any{"domain": fqdn, "rtype": "TXT", "rdata": `"` + s.value + `"`, "ttl": s.ttl, "isProtected": false})
			}
			return map[string]any{"items": rows}
		}
		mux.HandleFunc("GET "+path, w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			answer(out, 200, items(z, r.PathValue("name")))
		}))
		mux.HandleFunc("PATCH "+path, w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Items []struct {
					Domain    string `json:"domain"`
					Type      string `json:"rtype"`
					Data      string `json:"rdata"`
					TTL       *int   `json:"ttl"`
					Operation string `json:"operation"`
				} `json:"items"`
			}
			ok := read(r, &in) && len(in.Items) == 1 && in.Items[0].Domain == r.PathValue("name") && in.Items[0].Type == "TXT"
			if !ok {
				answer(out, 400, nil)
				return
			}
			item := in.Items[0]
			name := strings.TrimSuffix(item.Domain, "."+z.name)
			value, plain := quoted(item.Data)
			switch {
			case plain && item.Operation == "ADD" && item.TTL != nil && *item.TTL >= 30:
				if !slices.ContainsFunc(z.txt(name), func(s simRecord) bool { return s.value == value }) {
					w.insert(z, simRecord{name: name, typ: "TXT", value: value, ttl: *item.TTL})
				}
			case plain && item.Operation == "REMOVE":
				w.delete(z, func(s simRecord) bool { return s.typ != "TXT" || s.name != name || s.value != value })
			default:
				answer(out, 400, nil)
				return
			}
			answer(out, 200, items(z, item.Domain))
		}))
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			data := body(r)
			r.Body = readCloser(data)
			m := signed.FindStringSubmatch(r.Header.Get("Authorization"))
			ok := m != nil && m[1] == cred["tenancy"]+"/"+cred["user"]+"/"+cred["fingerprint"]
			if ok {
				var lines []string
				names := strings.Fields(m[2])
				for _, need := range []string{"date", "(request-target)", "host"} {
					ok = ok && slices.Contains(names, need)
				}
				sum := sha256.Sum256(data)
				if len(data) != 0 {
					for _, need := range []string{"content-length", "content-type", "x-content-sha256"} {
						ok = ok && slices.Contains(names, need)
					}
					ok = ok && r.Header.Get("X-Content-Sha256") == base64.StdEncoding.EncodeToString(sum[:])
				}
				for _, name := range names {
					v := r.Header.Get(name)
					switch name {
					case "(request-target)":
						v = strings.ToLower(r.Method) + " " + r.RequestURI
					case "host":
						v = r.Host
					}
					lines = append(lines, name+": "+v)
				}
				sum = sha256.Sum256([]byte(strings.Join(lines, "\n")))
				signature, _ := base64.StdEncoding.DecodeString(m[3])
				ok = ok && rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], signature) == nil
			}
			if !ok {
				answer(out, 401, map[string]string{"code": "NotAuthenticated", "message": "upstream-detail"})
				return
			}
			mux.ServeHTTP(out, r)
		})
	}}
}

func simClouDNS() simulation {
	cred := map[string]string{"user_type": "sub-auth-id", "user_id": "4711", "api_password": "pw ü " + simToken}
	return simulation{service: cloudns(), credential: cred, api: func(w *world) http.Handler {
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			failed := func(text string) {
				answer(out, 200, map[string]string{"status": "Failed", "statusDescription": text})
			}
			if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.PostFormValue("sub-auth-id") != cred["user_id"] || r.PostFormValue("auth-password") != cred["api_password"] {
				failed("Invalid authentication, incorrect sub-auth-id, sub-auth-user or auth-password.")
				return
			}
			z := w.zone(r.PostFormValue("domain-name"))
			if z == nil {
				failed("Missing domain-name")
				return
			}
			switch r.URL.Path {
			case "/dns/get-zone-info.json":
				answer(out, 200, map[string]string{"name": z.name, "type": "master", "zone": "domain", "status": "1"})
			case "/dns/records.json":
				// The documentation does not say how exact the host filter is, so
				// this one also lets names through that contain the host.
				all := slices.DeleteFunc(slices.Clone(z.records), func(s simRecord) bool {
					return s.typ != r.PostFormValue("type") || !strings.Contains(s.name, r.PostFormValue("host"))
				})
				rows := map[string]any{}
				for _, s := range section(all, atoi(r.PostFormValue("page"), 1), atoi(r.PostFormValue("rows-per-page"), 20)) {
					id := strconv.Itoa(s.id)
					rows[id] = map[string]any{"id": id, "type": s.typ, "host": s.name, "record": s.value, "ttl": strconv.Itoa(s.ttl), "status": 1}
				}
				if len(rows) == 0 {
					answer(out, 200, []any{})
					return
				}
				answer(out, 200, rows)
			case "/dns/add-record.json":
				if r.PostFormValue("record-type") != "TXT" || r.PostFormValue("ttl") != "60" {
					failed("Invalid TTL.")
					return
				}
				id := w.insert(z, simRecord{name: r.PostFormValue("host"), typ: "TXT", value: r.PostFormValue("record"), ttl: 60})
				z.stale = false
				answer(out, 200, map[string]any{"status": "Success", "statusDescription": "The record was added successfully.", "data": map[string]int{"id": id}})
			case "/dns/delete-record.json":
				if !w.deleteID(z, r.PostFormValue("record-id")) {
					failed("Invalid record-id param.")
					return
				}
				z.stale = false
				answer(out, 200, map[string]string{"status": "Success", "statusDescription": "The record was deleted successfully."})
			default:
				answer(out, 404, nil)
			}
		})
	}}
}

func simAlibaba() simulation {
	cred := map[string]string{"access_key_id": "LTAIsample", "access_key_secret": simToken}
	return simulation{service: alibaba(), credential: cred, api: func(w *world) http.Handler {
		return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			refuse := func(status int, code string) {
				answer(out, status, map[string]string{"Code": code, "Message": "upstream-detail", "RequestId": "sample"})
			}
			sum := sha256.Sum256(body(r))
			payload := hex.EncodeToString(sum[:])
			names, canonical := []string{"host"}, "host:"+r.Host+"\n"
			for _, name := range []string{"x-acs-action", "x-acs-content-sha256", "x-acs-date", "x-acs-signature-nonce", "x-acs-version"} {
				names = append(names, name)
				canonical += name + ":" + r.Header.Get(name) + "\n"
			}
			q := r.URL.Query()
			request := strings.Join([]string{r.Method, "/", strings.ReplaceAll(q.Encode(), "+", "%20"), canonical, strings.Join(names, ";"), payload}, "\n")
			sum = sha256.Sum256([]byte(request))
			want := fmt.Sprintf("ACS3-HMAC-SHA256 Credential=%s,SignedHeaders=%s,Signature=%x", cred["access_key_id"], strings.Join(names, ";"),
				hmac256(cred["access_key_secret"], "ACS3-HMAC-SHA256\n"+hex.EncodeToString(sum[:])))
			if r.URL.Path != "/" || r.Header.Get("X-Acs-Version") != "2015-01-09" || r.Header.Get("X-Acs-Content-Sha256") != payload || r.Header.Get("Authorization") != want {
				refuse(403, "SignatureDoesNotMatch")
				return
			}
			size, page := atoi(q.Get("PageSize"), 20), atoi(q.Get("PageNumber"), 1)
			z := w.zone(q.Get("DomainName"))
			switch action := r.Header.Get("X-Acs-Action"); {
			case size > 100:
				refuse(400, "InvalidParameter")
			case action == "DescribeDomains":
				rows := []map[string]any{}
				for _, z := range section(w.zones, page, size) {
					rows = append(rows, map[string]any{"DomainName": z.name})
				}
				answer(out, 200, map[string]any{"TotalCount": len(w.zones), "Domains": map[string]any{"Domain": rows}})
			case action == "DescribeSubDomainRecords" && z != nil:
				all := slices.DeleteFunc(slices.Clone(z.records), func(s simRecord) bool { return s.typ != q.Get("Type") || s.name+"."+z.name != q.Get("SubDomain") })
				rows := []map[string]any{}
				for _, s := range section(all, page, size) {
					rows = append(rows, map[string]any{"RecordId": strconv.Itoa(s.id), "RR": s.name, "Type": s.typ, "Value": s.value, "TTL": s.ttl})
				}
				answer(out, 200, map[string]any{"TotalCount": len(all), "DomainRecords": map[string]any{"Record": rows}})
			case action == "AddDomainRecord" && z != nil && r.Method == http.MethodPost && q.Get("Type") == "TXT" && q.Get("TTL") == "600":
				id := w.insert(z, simRecord{name: q.Get("RR"), typ: "TXT", value: q.Get("Value"), ttl: 600})
				z.stale = false
				answer(out, 200, map[string]string{"RecordId": strconv.Itoa(id)})
			case action == "DeleteDomainRecord" && r.Method == http.MethodPost:
				for _, z := range w.zones {
					if w.deleteID(z, q.Get("RecordId")) {
						z.stale = false
						answer(out, 200, map[string]string{"RecordId": q.Get("RecordId")})
						return
					}
				}
				refuse(400, "DomainRecordNotBelongToUser")
			default:
				refuse(400, "InvalidDomainName.NoExist")
			}
		})
	}}
}

// The quota of Alibaba arrives as a 400. It has to pause the work, not end it.
func TestThrottlingIn400(t *testing.T) {
	w := newWorld(t)
	p := simAlibaba().start(t, w, simEnv("example.test"))
	for code, want := range map[string]remote.Kind{"Throttling.User": remote.RateLimited, "InvalidParameter": remote.Terminal} {
		w.trouble = func(e *exchange) {
			data, _ := json.Marshal(map[string]string{"Code": code, "Message": "upstream-detail"})
			e.undo()
			e.reply(400, string(data), nil)
		}
		cause := map[remote.Kind]string{remote.RateLimited: cause.DNSProviderThrottled, remote.Terminal: cause.DNSUpdateRefused}[want]
		checkError(t, p().Present(t.Context(), simFQDN, first), want, cause)
	}
}

// An address that leads anywhere but to the service must not get a credential.
func TestServiceHostsAreFixed(t *testing.T) {
	for s, hosts := range map[*simulation][]string{
		new(simAkamai()):  {"evil.example.test", "luna.akamaiapis.net", ".luna.akamaiapis.net", "akab-x.example.test/.luna.akamaiapis.net", "akab-a.b.luna.akamaiapis.net", "https://akab-x.luna.akamaiapis.net"},
		new(simOracle(t)): {"eu-frankfurt-1.example.test#", "x", "EU-FRANKFURT-1", "eu-frankfurt-1/", "eu.frankfurt.1"},
	} {
		field := s.service.fields[0].Name
		for _, host := range hosts {
			s.credential[field] = host
			if _, err := s.service.definition().New(s.sealed(), simEnv("example.test")); err == nil {
				t.Errorf("%s accepted %s", s.service.id, host)
			}
		}
	}
}
