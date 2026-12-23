package recordapi

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// withZone answers 404 for a zone the account does not have.
func (w *world) withZone(find func(string) *simZone, next func(http.ResponseWriter, *http.Request, *simZone)) http.HandlerFunc {
	return func(out http.ResponseWriter, r *http.Request) {
		z := find(r.PathValue("zone"))
		if z == nil {
			missing(out)
			return
		}
		next(out, r, z)
		z.stale = false // these services publish every change by themselves
	}
}

// deleteByID handles the deletion of one record by its ID.
func (w *world) deleteByID(status int, body any) func(http.ResponseWriter, *http.Request, *simZone) {
	return func(out http.ResponseWriter, r *http.Request, z *simZone) {
		if !w.deleteID(z, r.PathValue("id")) {
			missing(out)
			return
		}
		answer(out, status, body)
	}
}

func pageCount(total, size int) int { return max(1, (total+size-1)/size) }

func apex(name, as string) string {
	if name == "@" {
		return as
	}
	return name
}

func simGoDaddy() simulation {
	return simulation{service: godaddy(), credential: map[string]string{"api_token": simToken}, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		const path = "/v3/domains/zones/{zone}/dns-records"
		mux.HandleFunc("GET "+path, w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			q := r.URL.Query()
			size, page := atoi(q.Get("pageSize"), 25), atoi(q.Get("page"), 1)
			if size < 1 || size > 100 {
				answer(out, 400, nil)
				return
			}
			var all []map[string]any
			for _, s := range z.records {
				if (q.Get("type") == "" || q.Get("type") == s.typ) && (q.Get("name") == "" || q.Get("name") == s.name) {
					all = append(all, map[string]any{"recordId": "rec_" + strconv.Itoa(s.id), "name": s.name, "type": s.typ, "data": s.value, "ttl": s.ttl})
				}
			}
			body := map[string]any{"items": section(append([]map[string]any{}, all...), page, size), "links": []any{}}
			if q.Get("totalRequired") == "true" && len(all) != 0 {
				body["totalItems"], body["totalPages"] = len(all), pageCount(len(all), size)
			}
			answer(out, 200, body)
		}))
		mux.HandleFunc("POST "+path, w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Name string `json:"name"`
				Type string `json:"type"`
				Data string `json:"data"`
				TTL  int    `json:"ttl"`
			}
			if !read(r, &in) || in.Type != "TXT" || in.TTL < 600 || in.TTL > 86400 {
				invalidBody(out)
				return
			}
			id := w.insert(z, simRecord{name: in.Name, typ: "TXT", value: in.Data, ttl: in.TTL})
			answer(out, 201, map[string]any{"recordId": "rec_" + strconv.Itoa(id), "name": in.Name, "type": "TXT", "data": in.Data, "ttl": in.TTL})
		}))
		mux.HandleFunc("DELETE "+path+"/{id}", w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			if !w.deleteID(z, strings.TrimPrefix(r.PathValue("id"), "rec_")) {
				missing(out)
				return
			}
			out.WriteHeader(204)
		}))
		return requireHeader("Authorization", "Bearer "+simToken, mux)
	}}
}

func simDeSEC() simulation {
	type set struct {
		Name    string   `json:"subname"`
		Type    string   `json:"type"`
		TTL     int      `json:"ttl"`
		Records []string `json:"records"`
	}
	return simulation{service: desec(), credential: map[string]string{"api_token": simToken}, blind: true, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		plain := func(in []string) (out []string, ok bool) {
			for _, v := range in {
				p, ok := quoted(v)
				if !ok || slices.Contains(out, p) {
					return nil, false
				}
				out = append(out, p)
			}
			return out, true
		}
		current := func(z *simZone, name string) (set, bool) {
			out := set{Name: name, Type: "TXT"}
			for _, s := range z.txt(name) {
				out.TTL = s.ttl
				out.Records = append(out.Records, `"`+s.value+`"`)
			}
			return out, len(out.Records) != 0
		}
		mux.HandleFunc("GET /api/v1/domains/{zone}/{$}", w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			answer(out, 200, map[string]any{"name": z.name, "minimum_ttl": 3600})
		}))
		mux.HandleFunc("POST /api/v1/domains/{zone}/rrsets/{$}", w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in set
			ok := read(r, &in)
			values, clean := plain(in.Records)
			if _, exists := current(z, in.Name); !ok || !clean || exists || in.Type != "TXT" || in.TTL < 3600 || len(values) == 0 {
				answer(out, 400, map[string]any{"non_field_errors": []string{"Another RRset with the same subdomain and type exists for this domain."}})
				return
			}
			w.replace(z, in.Name, values, in.TTL)
			answer(out, 201, in)
		}))
		const one = "/api/v1/domains/{zone}/rrsets/{name}/TXT/{$}"
		mux.HandleFunc("GET "+one, w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			s, ok := current(z, r.PathValue("name"))
			if !ok {
				missing(out)
				return
			}
			answer(out, 200, s)
		}))
		mux.HandleFunc("PATCH "+one, w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Records []string `json:"records"`
			}
			s, exists := current(z, r.PathValue("name"))
			if !exists {
				missing(out)
				return
			}
			ok := read(r, &in)
			values, clean := plain(in.Records)
			if !ok || !clean || in.Records == nil {
				answer(out, 400, nil)
				return
			}
			w.replace(z, s.Name, values, s.TTL)
			if len(values) == 0 {
				out.WriteHeader(204)
				return
			}
			answer(out, 200, s)
		}))
		return requireHeader("Authorization", "Token "+simToken, mux)
	}}
}

func simInfomaniak() simulation {
	return simulation{service: infomaniak(), credential: map[string]string{"api_token": simToken}, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		row := func(s simRecord) map[string]any {
			return map[string]any{"id": s.id, "source": apex(s.name, "."), "type": s.typ, "ttl": s.ttl, "target": `"` + s.value + `"`}
		}
		mux.HandleFunc("GET /2/zones/{zone}", w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			answer(out, 200, map[string]any{"result": "success", "data": map[string]any{"id": w.number(z), "fqdn": z.name}})
		}))
		mux.HandleFunc("GET /2/zones/{zone}/records", w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			size, page := atoi(r.URL.Query().Get("per_page"), 15), atoi(r.URL.Query().Get("page"), 1)
			rows := []map[string]any{}
			for _, s := range section(z.records, page, size) {
				rows = append(rows, row(s))
			}
			answer(out, 200, map[string]any{"result": "success", "data": rows, "total": len(z.records), "page": page,
				"pages": pageCount(len(z.records), size), "items_per_page": size})
		}))
		mux.HandleFunc("POST /2/zones/{zone}/records", w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Source string `json:"source"`
				Type   string `json:"type"`
				Target string `json:"target"`
				TTL    int    `json:"ttl"`
			}
			if !read(r, &in) || in.Type != "TXT" || in.TTL < 60 || in.TTL > 86400 {
				invalidBody(out)
				return
			}
			id := w.insert(z, simRecord{name: in.Source, typ: "TXT", value: in.Target, ttl: in.TTL})
			s, _ := z.record(strconv.Itoa(id))
			answer(out, 201, map[string]any{"result": "success", "data": row(s)})
		}))
		mux.HandleFunc("DELETE /2/zones/{zone}/records/{id}", w.withZone(w.zone, w.deleteByID(200, map[string]any{"result": "success", "data": true})))
		return requireHeader("Authorization", "Bearer "+simToken, mux)
	}}
}

func simLinode() simulation {
	return simulation{service: linode(), credential: map[string]string{"api_token": simToken}, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		paged := func(out http.ResponseWriter, r *http.Request, total int, rows func(page, size int) []map[string]any) {
			size, page := atoi(r.URL.Query().Get("page_size"), 100), atoi(r.URL.Query().Get("page"), 1)
			if size < 25 || size > 500 || page > pageCount(total, size) {
				answer(out, 400, nil)
				return
			}
			answer(out, 200, map[string]any{"data": rows(page, size), "page": page, "pages": pageCount(total, size), "results": total})
		}
		mux.HandleFunc("GET /v4/domains", func(out http.ResponseWriter, r *http.Request) {
			paged(out, r, len(w.zones), func(page, size int) (rows []map[string]any) {
				for _, z := range section(w.zones, page, size) {
					rows = append(rows, map[string]any{"id": w.number(z), "domain": z.name, "type": "master", "status": "active"})
				}
				return rows
			})
		})
		mux.HandleFunc("GET /v4/domains/{zone}/records", w.withZone(w.zoneByID, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			paged(out, r, len(z.records), func(page, size int) (rows []map[string]any) {
				for _, s := range section(z.records, page, size) {
					rows = append(rows, map[string]any{"id": s.id, "type": s.typ, "name": apex(s.name, ""), "target": s.value, "ttl_sec": s.ttl})
				}
				return rows
			})
		}))
		mux.HandleFunc("POST /v4/domains/{zone}/records", w.withZone(w.zoneByID, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Type   string `json:"type"`
				Name   string `json:"name"`
				Target string `json:"target"`
				TTL    int    `json:"ttl_sec"`
			}
			if !read(r, &in) || in.Type != "TXT" {
				answer(out, 400, nil)
				return
			}
			id := w.insert(z, simRecord{name: in.Name, typ: "TXT", value: in.Target, ttl: in.TTL})
			answer(out, 200, map[string]any{"id": id, "type": "TXT", "name": in.Name, "target": in.Target, "ttl_sec": in.TTL})
		}))
		mux.HandleFunc("DELETE /v4/domains/{zone}/records/{id}", w.withZone(w.zoneByID, w.deleteByID(200, map[string]any{})))
		return requireHeader("Authorization", "Bearer "+simToken, mux)
	}}
}

func simScaleway() simulation {
	return simulation{service: scaleway(), credential: map[string]string{"secret_key": simToken}, api: func(w *world) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /domain/v2beta1/dns-zones", func(out http.ResponseWriter, r *http.Request) {
			rows := []map[string]any{}
			for _, z := range section(w.zones, atoi(r.URL.Query().Get("page"), 1), min(atoi(r.URL.Query().Get("page_size"), 20), 100)) {
				labels := strings.Split(z.name, ".")
				cut := len(labels) - 2
				rows = append(rows, map[string]any{"domain": strings.Join(labels[cut:], "."), "subdomain": strings.Join(labels[:cut], "."), "status": "active"})
			}
			answer(out, 200, map[string]any{"dns_zones": rows, "total_count": len(w.zones)})
		})
		const path = "/domain/v2beta1/dns-zones/{zone}/records"
		mux.HandleFunc("GET "+path, w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			all := slices.DeleteFunc(slices.Clone(z.records), func(s simRecord) bool { return s.typ != r.URL.Query().Get("type") })
			rows := []map[string]any{}
			for _, s := range section(all, atoi(r.URL.Query().Get("page"), 1), min(atoi(r.URL.Query().Get("page_size"), 20), 100)) {
				rows = append(rows, map[string]any{"id": strconv.Itoa(s.id), "name": apex(s.name, ""), "type": s.typ, "data": `"` + s.value + `"`, "ttl": s.ttl})
			}
			answer(out, 200, map[string]any{"records": rows, "total_count": len(all)})
		}))
		mux.HandleFunc("PATCH "+path, w.withZone(w.zone, func(out http.ResponseWriter, r *http.Request, z *simZone) {
			var in struct {
				Changes []struct {
					Add *struct {
						Records []struct {
							Name string `json:"name"`
							Type string `json:"type"`
							Data string `json:"data"`
							TTL  int    `json:"ttl"`
						} `json:"records"`
					} `json:"add"`
					Delete *struct {
						ID string `json:"id"`
					} `json:"delete"`
				} `json:"changes"`
				All  bool `json:"return_all_records"`
				Keep bool `json:"disallow_new_zone_creation"`
			}
			if !read(r, &in) || len(in.Changes) != 1 || !in.Keep {
				answer(out, 400, nil)
				return
			}
			if add := in.Changes[0].Add; add != nil {
				v, ok := quoted(add.Records[0].Data)
				if !ok || add.Records[0].Type != "TXT" || add.Records[0].TTL < 60 {
					answer(out, 400, nil)
					return
				}
				w.insert(z, simRecord{name: add.Records[0].Name, typ: "TXT", value: v, ttl: add.Records[0].TTL})
			}
			if del := in.Changes[0].Delete; del != nil && !w.deleteID(z, del.ID) {
				missing(out)
				return
			}
			answer(out, 200, map[string]any{"records": []any{}})
		}))
		return requireHeader("X-Auth-Token", simToken, mux)
	}}
}
