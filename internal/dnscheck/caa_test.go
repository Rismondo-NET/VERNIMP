package dnscheck

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestCAATreeAndAliases(t *testing.T) {
	addr := serve(t, func(m *dns.Msg, q dns.Question) {
		if q.Qtype != dns.TypeCAA {
			return
		}
		rr := map[string][]string{
			"alias.example.test.":    {"alias.example.test. 1 IN CNAME end.other.test."},
			"end.other.test.":        {"end.other.test. 1 IN CAA 0 issue \"another.test\""},
			"empty.example.test.":    {"empty.example.test. 1 IN CNAME empty.other.test."},
			"other.test.":            {"other.test. 1 IN CAA 0 issue \"another.test\""},
			"example.test.":          {"example.test. 1 IN CAA 0 issue \"issuer.test\"", "example.test. 1 IN CAA 0 issuewild \";\""},
			"critical.example.test.": {"critical.example.test. 1 IN CAA 128 unknown \"opaque data\""},
			"loop.example.test.":     {"loop.example.test. 1 IN CNAME loop.example.test."},
			"scoped.example.test.":   {"scoped.example.test. 1 IN CAA 0 issue \"issuer.test; accounturi=opaque-value\""},
		}
		if q.Name == "fail.example.test." {
			m.Rcode = dns.RcodeServerFailure
		}
		for _, line := range rr[q.Name] {
			entry, err := dns.NewRR(line)
			if err != nil {
				panic(err)
			}
			m.Answer = append(m.Answer, entry)
		}
	})
	for _, tt := range []struct{ name, status, record string }{
		{"child.example.test", CAAAllowed, ""},
		{"alias.example.test", CAAForbidden, "end.other.test CAA 0 issue another.test"},
		{"empty.example.test", CAAAllowed, ""},
		{"*.example.test", CAAForbidden, "example.test CAA 0 issuewild"},
		{"critical.example.test", CAAForbidden, "critical.example.test CAA 128 unknown"},
		{"fail.example.test", CAAUnchecked, ""},
		{"loop.example.test", CAAUnchecked, ""},
		{"scoped.example.test", CAAUnchecked, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := resolver(addr).CheckCAA(t.Context(), []string{tt.name}, []string{"issuer.test"}, false)[0]
			if got.Status != tt.status || !strings.Contains(got.Record, tt.record) {
				t.Fatalf("got %+v, want %s %s", got, tt.status, tt.record)
			}
			if strings.Contains(got.Record+got.Message, "opaque") {
				t.Fatal("returned opaque DNS data")
			}
		})
	}
}

func TestCAAMissingIssuerAndExempt(t *testing.T) {
	var r *Resolver
	names := []string{"one.test", "*.two.test"}
	for _, result := range r.CheckCAA(t.Context(), names, nil, false) {
		if result.Status != CAAUnchecked {
			t.Fatalf("unknown issuer: %+v", result)
		}
	}
	for _, result := range r.CheckCAA(t.Context(), names, nil, true) {
		if result.Status != CAAExempt {
			t.Fatalf("exempt issuer: %+v", result)
		}
	}
}
