package recordapi

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// No real resolver is used, even to exercise production endpoint policy.
type loopback struct{}

func (loopback) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func TestGuardAndResponseClassification(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.id, func(t *testing.T) {
			env := testEnv()
			env.Guard.Resolver = loopback{}
			env.Policy.PublicOnly = true
			guarded, err := f.api.newProvider(f.credential(), env)
			if err != nil {
				t.Fatal(err)
			}
			checkError(t, guarded.Present(t.Context(), fqdn, value), remote.Terminal, cause.DNSUpdateRefused)

			for _, c := range []struct {
				status int
				write  bool
				kind   remote.Kind
				code   string
			}{
				{0, false, remote.Retryable, cause.DNSProviderUnavailable},
				{307, false, remote.Terminal, cause.DNSUpdateRefused},
				{401, false, remote.Unauthorized, cause.DNSProviderAuth},
				{403, true, remote.Unauthorized, cause.DNSProviderAuth},
				{404, false, remote.Terminal, cause.DNSUpdateRefused},
				{408, false, remote.Retryable, cause.DNSProviderUnavailable},
				{408, true, remote.Unknown, cause.DNSWriteUnknown},
				{429, false, remote.RateLimited, cause.DNSProviderThrottled},
				{429, true, remote.RateLimited, cause.DNSProviderThrottled},
				{500, false, remote.Retryable, cause.DNSProviderUnavailable},
				{503, true, remote.Unknown, cause.DNSWriteUnknown},
				{200, false, remote.Retryable, cause.DNSResponseInvalid},
				{201, true, remote.Unknown, cause.DNSWriteUnknown},
				{202, true, remote.Unknown, cause.DNSWriteUnknown},
			} {
				t.Run(fmt.Sprintf("status%d/write%t", c.status, c.write), func(t *testing.T) {
					var steps []step
					reply := f.list()
					if c.write {
						steps = append(steps, reply)
						reply = f.create()
					}
					reply.status, reply.body = c.status, token+value
					p := f.server(t, append(steps, reply)...)()
					e := checkError(t, p.Present(t.Context(), fqdn, value), c.kind, c.code)
					if e.Host != p.Hosts()[0] || (c.status != 0 && c.kind != remote.Unauthorized && c.kind != remote.Terminal && e.RetryAfter != time.Minute) {
						t.Error("lost provider host or Retry-After based on the injected clock")
					}
				})
			}
		})
	}
}

func TestInvalidListingsNeverAuthorizeWrites(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.id, func(t *testing.T) {
			for _, body := range []string{
				`{}`, `{"meta":{"total":0}}`, `{"` + f.plural + `":[]}`,
				`{"` + f.plural + `":null,"meta":{"total":0}}`,
				f.list(f.row(), f.row()).body,
				f.list(strings.Replace(f.row(), f.recordID, `"../other"`, 1)).body,
				f.list(strings.Replace(f.row(), f.data, `null`, 1)).body,
				f.page(1, 2, "", "", f.row()).body,
				f.page(1, 0, "", "next").body,
				f.page(1, pageSize*maxPages+1, "", "next", f.row()).body,
				f.list().body + strings.Repeat(" ", maxBody),
			} {
				reply := f.list()
				reply.body = body
				p := f.server(t, reply, reply)()
				checkError(t, p.Present(t.Context(), fqdn, value), remote.Retryable, cause.DNSResponseInvalid)
				checkError(t, p.CleanUp(t.Context(), fqdn, value), remote.Retryable, cause.DNSResponseInvalid)
			}
			first := f.page(1, 3, "", "next", f.row())
			for _, last := range []step{
				f.page(2, 3, "next", "next", f.other(1)),
				f.page(2, 3, "next", "third", f.row()),
				f.page(2, 2, "next", "", f.other(1)),
				f.page(2, 3, "next", "third"),
			} {
				p := f.server(t, first, last)()
				checkError(t, p.CleanUp(t.Context(), fqdn, value), remote.Retryable, cause.DNSResponseInvalid)
			}
			var pages []step
			cursor := ""
			for i := 1; i <= maxPages; i++ {
				next := fmt.Sprintf("cursor-%d", i)
				pages = append(pages, f.page(i, maxPages+1, cursor, next, f.other(i)))
				cursor = next
			}
			p := f.server(t, pages...)()
			checkError(t, p.Present(t.Context(), fqdn, value), remote.Retryable, cause.DNSResponseInvalid)
		})
	}
}

func TestConcurrentChangeAndMissingRecord(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.id, func(t *testing.T) {
			found := f.list(f.row())
			for _, changed := range []string{
				f.other(3),
				strings.Replace(f.row(), name, name+".other", 1),
				strings.Replace(f.row(), "shop", "\u017fhop", 1),
				strings.Replace(f.row(), "TXT", "CNAME", 1),
				strings.Replace(f.row(), value, "foreign", 1),
			} {
				read := f.get()
				read.body = f.one(changed)
				p := f.server(t, found, read)()
				checkError(t, p.CleanUp(t.Context(), fqdn, value), remote.Retryable, cause.DNSResponseInvalid)
			}
			for _, gone := range []step{f.get(), f.delete()} {
				steps := []step{found}
				if gone.method == "DELETE" {
					steps = append(steps, f.get())
				}
				gone.status, gone.body = 404, token
				steps = append(steps, gone, f.list())
				if err := f.server(t, steps...)().CleanUp(t.Context(), fqdn, value); err != nil {
					t.Fatal(err)
				}
			}
			del := f.delete()
			del.status, del.body = 503, token
			p := f.server(t, found, f.get(), del)()
			checkError(t, p.CleanUp(t.Context(), fqdn, value), remote.Unknown, cause.DNSWriteUnknown)
			p = f.server(t, found, f.get(), f.delete(), f.list(f.other(3)))()
			checkError(t, p.CleanUp(t.Context(), fqdn, value), remote.Retryable, cause.DNSProviderUnavailable)
		})
	}
}

func TestCreateConflictRequiresExactReadBack(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.id, func(t *testing.T) {
			create := f.create()
			create.body = f.one(strings.Replace(f.row(), value, "other", 1))
			p := f.server(t, f.list(), create)()
			checkError(t, p.Present(t.Context(), fqdn, value), remote.Unknown, cause.DNSWriteUnknown)
			for _, status := range []int{400, 409, 422} {
				create.status, create.body = status, token+value
				p := f.server(t, f.list(), create, f.list(f.row()))()
				if err := p.Present(t.Context(), fqdn, value); err != nil {
					t.Fatal(err)
				}
				p = f.server(t, f.list(), create, f.list(strings.Replace(f.row(), value, "other", 1)))()
				checkError(t, p.Present(t.Context(), fqdn, value), remote.Terminal, cause.DNSUpdateRefused)
			}
		})
	}
}
