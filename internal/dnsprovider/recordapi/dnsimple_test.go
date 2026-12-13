package recordapi

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestDNSimpleRequiresCanonicalAccount(t *testing.T) {
	for _, invalid := range []string{"", "0", "012", "+1", "-1", "1.0", "1/../2", "1?x", "1#x", "1%2F2", " 12", "18446744073709551616"} {
		fields := vault.SecretString(fmt.Sprintf(`{"account_id":%q,"api_token":%q}`, invalid, token))
		if _, err := DNSimple().New(fields, testEnv()); err == nil || strings.Contains(err.Error(), token) {
			t.Error("unsafe account validation")
		}
	}
}

func TestDNSimpleLimitsRemovalToGlobalStandaloneTXT(t *testing.T) {
	f := fixtures[2]
	quoted := strings.Replace(f.row(), f.data, strconv.Quote(strconv.Quote(value)), 1)
	for _, foreign := range []string{
		strings.Replace(quoted, zone, "elsewhere.example.test", 1),
		strings.Replace(quoted, ".test", ".te\u017ft", 1),
		strings.Replace(quoted, "global", "AMS", 1),
		strings.Replace(quoted, "false", "true", 1),
		strings.Replace(quoted, "false", "null", 1),
		strings.Replace(quoted, "null", "7", 1),
		strings.Replace(quoted, `,"parent_id":null`, "", 1),
	} {
		// A foreign record also cannot prove that a concurrent create
		// succeeded. An ID that has changed scope may never be deleted.
		changed := f.get()
		changed.body = f.one(foreign)
		p := f.server(t, f.list(foreign), f.list(quoted), changed)()
		checkError(t, p.Present(t.Context(), fqdn, value), remote.Retryable, cause.DNSResponseInvalid)
		checkError(t, p.CleanUp(t.Context(), fqdn, value), remote.Retryable, cause.DNSResponseInvalid)
	}
	created, get := f.create(), f.get()
	created.body, get.body = f.one(quoted), f.one(quoted)
	p := f.server(t, f.list(), created, f.list(quoted), get, f.delete(), f.list())()
	if err := p.Present(t.Context(), fqdn, value); err != nil {
		t.Fatal(err)
	}
	if err := p.CleanUp(t.Context(), fqdn, value); err != nil {
		t.Fatal(err)
	}
}

func TestDNSimpleQuotaReset(t *testing.T) {
	f := fixtures[2]
	now := testEnv().Now()
	for _, c := range []struct {
		name, reset, retryAfter string
		want                    time.Duration
	}{
		{"hourly quota without Retry-After", strconv.FormatInt(now.Add(37*time.Minute).Unix(), 10), "", 37 * time.Minute},
		{"later Retry-After", strconv.FormatInt(now.Add(time.Minute).Unix(), 10), "120", 2 * time.Minute},
		{"later reset", strconv.FormatInt(now.Add(2*time.Minute).Unix(), 10), "60", 2 * time.Minute},
		{"past reset", strconv.FormatInt(now.Add(-time.Minute).Unix(), 10), "", 0},
		{"invalid reset", token, "30", 30 * time.Second},
		{"far future", strconv.FormatInt(now.Add(72*time.Hour).Unix(), 10), "", 24 * time.Hour},
	} {
		t.Run(c.name, func(t *testing.T) {
			quota := f.list()
			quota.status, quota.body = 429, token+value
			quota.headers = map[string]string{"X-RateLimit-Reset": c.reset, "X-RateLimit-Remaining": "0"}
			if c.retryAfter != "" {
				quota.headers["Retry-After"] = c.retryAfter
			}
			p := f.server(t, quota)()
			err := checkError(t, p.Present(t.Context(), fqdn, value), remote.RateLimited, cause.DNSProviderThrottled)
			if err.RetryAfter != c.want {
				t.Errorf("retry after %s, want %s", err.RetryAfter, c.want)
			}
		})
	}
}

func TestDNSimpleCleanupRechecksAfterThrottleAndCredentialRefusal(t *testing.T) {
	f := fixtures[2]
	del := f.delete()
	del.status, del.body = 429, token
	del.headers = map[string]string{"X-RateLimit-Reset": strconv.FormatInt(testEnv().Now().Add(time.Hour).Unix(), 10)}
	refused := f.get()
	refused.status, refused.body = 401, token
	found := f.list(f.row())
	changed := f.list(strings.Replace(f.row(), value, "another-order", 1))
	open := f.server(t, found, f.get(), del, found, refused, changed)
	err := checkError(t, open().CleanUp(t.Context(), fqdn, value), remote.RateLimited, cause.DNSProviderThrottled)
	if err.RetryAfter != time.Hour {
		t.Errorf("cleanup retry after %s, want one hour", err.RetryAfter)
	}
	checkError(t, open().CleanUp(t.Context(), fqdn, value), remote.Unauthorized, cause.DNSProviderAuth)
	if err := open().CleanUp(t.Context(), fqdn, value); err != nil {
		t.Fatal(err)
	}
}

func TestDNSimpleRefusesAmbiguousEmptyResponses(t *testing.T) {
	f := fixtures[2]
	valid := f.list()
	for _, change := range [][2]string{
		{`"current_page":1`, `"current_page":2`},
		{`"total_entries":0`, `"total_entries":null`},
		{`"total_pages":1`, `"total_pages":null`},
		{`"per_page":100`, `"per_page":0`},
		{`"data":[]`, `"data":null`},
	} {
		reply := valid
		reply.body = strings.Replace(reply.body, change[0], change[1], 1)
		p := f.server(t, reply)()
		checkError(t, p.Present(t.Context(), fqdn, value), remote.Retryable, cause.DNSResponseInvalid)
	}
}
