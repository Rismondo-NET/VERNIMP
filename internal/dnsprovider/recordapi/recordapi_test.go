package recordapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	zone  = "validation.example.test"
	name  = "_acme-challenge.shop"
	fqdn  = name + "." + zone
	path  = "/v2/domains/" + zone + "/records"
	token = "synthetic-bearer"
	value = "Exact_Challenge-Value"
)

type fixture struct {
	api                                     api
	id, host, field, filter, single, plural string
	recordID, data                          string // JSON as expected on the wire
}

var fixtures = []fixture{
	{digitalOcean, "digitalocean", "api.digitalocean.com", "api_token", fqdn, "domain_record", "domain_records", "9007199254740993", strconv.Quote(value)},
	{vultr, "vultr", "api.vultr.com", "api_key", name, "record", "records", `"aaaabbbb-cccc-dddd-eeee-ffffffffffff"`, strconv.Quote(strconv.Quote(value))},
	{dnsimple, "dnsimple", "api.dnsimple.com", "api_token", name, "data", "data", "9007199254740993", strconv.Quote(value)},
}

func (f fixture) credential() vault.Secret {
	if f.id == "dnsimple" {
		return vault.SecretString(`{"account_id":"1010","api_token":"` + token + `"}`)
	}
	return vault.SecretString(fmt.Sprintf(`{"%s":"%s"}`, f.field, token))
}

func testEnv() dnsprovider.Env {
	return dnsprovider.Env{Guard: &netguard.Guard{}, Policy: netguard.Policy{AllowLoopback: true},
		Zones: []string{"example.test", "Validation.Example.Test."}, Now: clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)).Now}
}

func TestDefinitionsAndScope(t *testing.T) {
	reg := dnsprovider.NewRegistry(DigitalOcean(), Vultr(), DNSimple())
	for _, f := range fixtures {
		t.Run(f.id, func(t *testing.T) {
			def, err := reg.Lookup(f.id)
			count := 1
			if f.id == "dnsimple" {
				count = 2
				if len(def.Fields) != count || def.Fields[0].Name != "account_id" || !def.Fields[0].Required || def.Fields[0].Secret {
					t.Fatal("expected a required account ID before the secret")
				}
			}
			if err != nil || def.LabOnly || def.JournaledOnly || len(def.Fields) != count ||
				def.Fields[count-1].Name != f.field || !def.Fields[count-1].Required || !def.Fields[count-1].Secret {
				t.Fatal("wrong catalogue entry")
			}
			env := testEnv()
			if err := def.CheckFields(f.credential()); err != nil {
				t.Fatal(err)
			}
			p, err := def.New(f.credential(), env)
			if err != nil || !slices.Equal(p.Hosts(), []string{f.host}) || p.(*provider).base.Scheme != "https" {
				t.Fatal("expected fixed HTTPS endpoint")
			}
			for _, bad := range []string{`null`, `{}`, `{"bad":"` + token + `"}`, `{"%s":123}`, `{"%s":""}`, `{"%s":"` + token + `\r\nX: x"}`,
				`{"%s":"` + token + `","base":"https://other.invalid"}`} {
				if f.id == "dnsimple" && strings.HasPrefix(bad, `{"`) {
					bad = `{"account_id":"1010",` + bad[1:]
				}
				_, err := def.New(vault.SecretString(strings.ReplaceAll(bad, "%s", f.field)), env)
				if err == nil || strings.Contains(err.Error(), token) {
					t.Error("unsafe credential validation")
				}
			}
			for _, zones := range [][]string{nil, {""}, {"*.example.test"}, {"example.test/../foo"}, {zone, "bad zone"}, {"\u212A.example.test"}} {
				env.Zones = zones
				if _, err := def.New(f.credential(), env); err == nil {
					t.Error("accepted invalid zones")
				}
			}
			local := f.server(t)()
			for _, owner := range []string{"example.test", "shop.example.test", "_acme-challenge.evil-example.test", "_acme-challenge..example.test",
				"_acme-challenge.a/../b.example.test", "_acme-challenge-other.example.test", "shop." + fqdn, "_acme-challenge.\u212A.example.test"} {
				for _, call := range []func() error{
					func() error { return local.Present(t.Context(), owner, value) },
					func() error { return local.CleanUp(t.Context(), owner, value) },
				} {
					checkError(t, call(), remote.Terminal, cause.DNSUpdateRefused)
				}
			}
			for _, data := range []string{"", strings.Repeat("x", 256), "a\nb", `"value"`} {
				checkError(t, local.Present(t.Context(), fqdn, data), remote.Terminal, cause.DNSUpdateRefused)
			}
		})
	}
}

type step struct {
	method, suffix string
	query          url.Values
	status         int
	body           string
	headers        map[string]string
	data           string // expected POST value JSON when not f.data
}

// server enforces the sequence and exact destination of every call. Rebuilding
// the provider between calls models a process restart with only the journal.
func (f fixture) server(t *testing.T, steps ...step) func() *provider {
	t.Helper()
	expectedPath, field := path, "data"
	if f.id == "dnsimple" {
		expectedPath, field = "/v2/1010/zones/"+zone+"/records", "content"
	}
	var index atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(index.Add(1)) - 1
		if i >= len(steps) {
			t.Errorf("unexpected request %d (%s)", i, r.Method)
			w.WriteHeader(500)
			return
		}
		want := steps[i]
		if r.Method != want.method || r.URL.Path != expectedPath+want.suffix || r.URL.RawQuery != want.query.Encode() ||
			r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Accept") != "application/json" {
			t.Errorf("incorrect request %d, expected %s and exact path, filters and bearer", i, want.method)
		}
		if f.id == "dnsimple" && r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("DNSimple %s requires a JSON content type", r.Method)
		}
		if r.Method == http.MethodPost {
			var got, expected map[string]any
			data := f.data
			if want.data != "" {
				data = want.data
			}
			body := `{"name":"` + name + `","type":"TXT","` + field + `":` + data + `,"ttl":300}`
			if f.id == "dnsimple" {
				body = strings.TrimSuffix(body, "}") + `,"integrated_zones":["dnsimple"]}`
			}
			if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&got) != nil ||
				json.Unmarshal([]byte(body), &expected) != nil || !reflect.DeepEqual(got, expected) {
				t.Error("incorrect TXT creation payload")
			}
		}
		if want.status == 0 {
			panic(http.ErrAbortHandler) // lose the response after applying the operation
		}
		if want.status == 307 {
			w.Header().Set("Location", "/elsewhere")
		}
		if want.headers == nil {
			w.Header().Set("Retry-After", "Thu, 01 Jan 2026 00:01:00 GMT")
		}
		for key, val := range want.headers {
			w.Header().Set(key, val)
		}
		w.WriteHeader(want.status)
		if want.body != "" {
			_, _ = w.Write([]byte(want.body))
		}
	}))
	t.Cleanup(func() {
		s.Close()
		if int(index.Load()) != len(steps) {
			t.Errorf("made %d requests, expected %d", index.Load(), len(steps))
		}
	})
	local := f.api
	local.host = s.Listener.Addr().String()
	return func() *provider {
		p, err := local.definition().New(f.credential(), testEnv())
		if err != nil {
			t.Fatal(err)
		}
		out := p.(*provider)
		out.base.Scheme = "http" // loopback double only
		return out
	}
}

func (f fixture) row() string {
	if f.id == "dnsimple" {
		return fmt.Sprintf(`{"id":%s,"name":"%s","type":"TXT","content":%s,"zone_id":"%s","regions":["global"],"system_record":false,"parent_id":null}`, f.recordID, name, f.data, zone)
	}
	return fmt.Sprintf(`{"id":%s,"name":"%s","type":"TXT","data":%s}`, f.recordID, name, f.data)
}

func (f fixture) one(row string) string { return `{"` + f.single + `":` + row + `}` }
func (f fixture) suffix() string        { return "/" + strings.Trim(f.recordID, `"`) }
func (f fixture) get() step {
	return step{method: "GET", suffix: f.suffix(), status: 200, body: f.one(f.row())}
}
func (f fixture) delete() step {
	return step{method: "DELETE", suffix: f.suffix(), status: 204}
}
func (f fixture) create() step {
	return step{method: "POST", status: 201, body: f.one(f.row())}
}

func (f fixture) page(n, total int, cursor, next string, rows ...string) step {
	q := url.Values{"name": {f.filter}, "type": {"TXT"}, "per_page": {"100"}}
	var meta string
	switch f.id {
	case "digitalocean":
		q.Set("page", strconv.Itoa(n))
		meta = fmt.Sprintf(`"meta":{"total":%d},"links":{"pages":{"next":%q}}`, total, next)
	case "dnsimple":
		q.Set("page", strconv.Itoa(n))
		size, pages := 100, 1
		if next != "" || n > 1 {
			// A smaller page size lets these cases exercise multiple pages.
			size, pages = 1, total
			if cursor == next {
				n-- // the server repeated the previous page
			}
			if total == 0 {
				pages = 2 // empty result reporting a further page
			}
		}
		meta = fmt.Sprintf(`"pagination":{"current_page":%d,"per_page":%d,"total_entries":%d,"total_pages":%d}`, n, size, total, pages)
	default:
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		meta = fmt.Sprintf(`"meta":{"total":%d,"links":{"next":%q}}`, total, next)
	}
	return step{method: "GET", query: q, status: 200, body: fmt.Sprintf(`{"%s":[%s],%s}`, f.plural, strings.Join(rows, ","), meta)}
}

func (f fixture) list(rows ...string) step {
	return f.page(1, len(rows), "", "", rows...)
}

func (f fixture) other(id int) string {
	key := strconv.Itoa(id)
	if f.id == "vultr" {
		key = strconv.Quote("record-" + key)
	}
	return strings.Replace(f.row(), f.recordID, key, 1)
}

func TestPresentAndCleanUp(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.id, func(t *testing.T) {
			// Different value, case, owner, type and extra quotes must survive
			// even if the API ignores the filters.
			others := []string{
				strings.Replace(f.other(1), value, "second-authorization", 1),
				strings.Replace(f.other(2), value, strings.ToLower(value), 1),
				strings.Replace(f.other(3), name, name+".other", 1),
				strings.Replace(f.other(4), "TXT", "CNAME", 1),
				strings.Replace(f.other(5), f.data, strconv.Quote(`""`+value+`""`), 1),
				strings.Replace(f.other(6), "shop", "\u017fhop", 1),
			}
			before := f.list(others...)
			after := f.list(append(others, strings.Replace(f.row(), name, strings.ToUpper(name), 1))...)
			open := f.server(t, before, f.create(), after, after, f.get(), f.delete(), before, before)
			for _, method := range []string{"create", "create", "remove", "remove"} {
				p := open()
				call := p.Present
				if method == "remove" {
					call = p.CleanUp
				}
				if err := call(t.Context(), strings.ToUpper(fqdn)+".", value); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestLaterPageAndLostWriteResponses(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.id, func(t *testing.T) {
			cursor := "https://other.invalid/next?x=1&name=ignored+%2F"
			other := strings.Replace(f.other(1), value, "other", 1)
			first, second := f.page(1, 2, "", cursor, other), f.page(2, 2, cursor, "", f.row())
			create, del := f.create(), f.delete()
			create.status, del.status = 0, 0
			open := f.server(t, f.list(other), create, first, second, first, second, f.get(), del, f.list(other))
			checkError(t, open().Present(t.Context(), fqdn, value), remote.Unknown, cause.DNSWriteUnknown)
			if err := open().Present(t.Context(), fqdn, value); err != nil {
				t.Fatal(err)
			}
			checkError(t, open().CleanUp(t.Context(), fqdn, value), remote.Unknown, cause.DNSWriteUnknown)
			if err := open().CleanUp(t.Context(), fqdn, value); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestVultrQualifiedListingRequiresRelativeConfirmation(t *testing.T) {
	f := fixtures[1]
	full := strings.Replace(f.row(), name, fqdn, 1)
	full = strings.Replace(full, f.data, strconv.Quote(value), 1)
	list := f.list(full)
	ambiguous := f.get()
	ambiguous.body = f.one(full)
	conflict := f.create()
	conflict.status, conflict.body = http.StatusConflict, ""
	open := f.server(t, list, ambiguous, f.list(), conflict, list, ambiguous, list, f.get(),
		list, ambiguous, list, f.get(), f.delete(), f.list())
	checkError(t, open().Present(t.Context(), fqdn, value), remote.Retryable, cause.DNSResponseInvalid)
	checkError(t, open().Present(t.Context(), fqdn, value), remote.Retryable, cause.DNSResponseInvalid)
	if err := open().Present(t.Context(), fqdn, value); err != nil {
		t.Fatal(err)
	}
	checkError(t, open().CleanUp(t.Context(), fqdn, value), remote.Retryable, cause.DNSResponseInvalid)
	if err := open().CleanUp(t.Context(), fqdn, value); err != nil {
		t.Fatal(err)
	}
}

func TestDuplicateCleanupBoundedAcrossAttempts(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.id, func(t *testing.T) {
			rows := []string{f.row()}
			for i := 1; i <= maxDeletes; i++ {
				rows = append(rows, f.other(i))
			}
			steps := []step{f.list(rows...)}
			for _, row := range rows[:maxDeletes] {
				var r struct{ ID json.RawMessage }
				if err := json.Unmarshal([]byte(row), &r); err != nil {
					t.Fatal(err)
				}
				suffix := "/" + strings.Trim(string(r.ID), `"`)
				steps = append(steps, step{method: "GET", suffix: suffix, status: 200, body: f.one(row)},
					step{method: "DELETE", suffix: suffix, status: 204})
			}
			steps = append(steps, f.list(rows[maxDeletes:]...))
			p := f.server(t, steps...)()
			checkError(t, p.CleanUp(t.Context(), fqdn, value), remote.Retryable, cause.DNSProviderUnavailable)
		})
	}
}

func checkError(t *testing.T, err error, kind remote.Kind, code string) *remote.Error {
	t.Helper()
	e, ok := remote.As(err)
	if !ok || e.Kind != kind || cause.Of(err).Code != code || e.Host == "" {
		t.Fatalf("expected %v (%s), got classification %v (%s)", kind, code, remote.KindOf(err), cause.Of(err).Code)
	}
	if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), value) {
		t.Fatal("credential or record data in error")
	}
	return e
}
