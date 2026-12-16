package route53

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	credential = `{"hosted_zone_id":"Z123","access_key_id":"ASIASYNTHETIC123","secret_access_key":"sample","session_token":"session"}`
	zoneXML    = `<GetHostedZoneResponse><HostedZone><Id>/hostedzone/Z123</Id><Name>example.test.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone></GetHostedZoneResponse>`
	okXML      = `<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C123</Id><Status>INSYNC</Status></ChangeInfo></ChangeResourceRecordSetsResponse>`
	owner      = "_acme-challenge.example.test."
	value      = "0123456789012345678901234567890123456789012"
)

type double func(*http.Request) (*http.Response, error)

func (d double) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	return d(r)
}

func env() dnsprovider.Env {
	return dnsprovider.Env{Guard: &netguard.Guard{}, Zones: []string{"example.test"}, Now: func() time.Time { return time.Unix(1800000000, 0) }}
}

func create(t *testing.T, d double) dnsprovider.Provider {
	t.Helper()
	p, err := DefinitionForTest(d).New(vault.SecretString(credential), env())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func response(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}
func list(items string) string {
	return "<ListResourceRecordSetsResponse><IsTruncated>false</IsTruncated><ResourceRecordSets>" + items + "</ResourceRecordSets></ListResourceRecordSetsResponse>"
}

type localResolver struct{}

func (localResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func TestGuardRejectsLocalEndpoint(t *testing.T) {
	e := env()
	e.Guard.Resolver = localResolver{}
	e.Policy.AllowLoopback = true
	p, err := Definition().New(vault.SecretString(credential), e)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Present(t.Context(), owner, value); !errors.Is(err, netguard.ErrPublicOnly) {
		t.Fatal("expected a refusal before dialing")
	}
}

func TestEmptySetCreateAndDelete(t *testing.T) {
	var records string
	writes := 0
	p := create(t, func(r *http.Request) (*http.Response, error) {
		if r.Method == "GET" {
			if strings.HasSuffix(r.URL.Path, "/rrset") {
				return response(200, list(records)), nil
			}
			return response(200, zoneXML), nil
		}
		var b batch
		if xml.NewDecoder(r.Body).Decode(&b) != nil || len(b.Changes) != 1 {
			t.Fatal("expected one change")
		}
		c := b.Changes[0]
		if len(c.Set.Values) != 2 || *c.Set.TTL != 60 || c.Set.Name != owner || c.Set.Type != "TXT" {
			t.Fatal("wrong temporary record")
		}
		type ResourceRecordSet recordSet
		raw, err := xml.Marshal(ResourceRecordSet(c.Set))
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case c.Action == "CREATE" && records == "":
			records = string(raw)
		case c.Action == "DELETE" && records == string(raw):
			records = ""
		default:
			t.Fatal("unexpected set replacement")
		}
		writes++
		return response(200, okXML), nil
	})
	for range 2 {
		if err := p.Present(t.Context(), owner, value); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := p.CleanUp(t.Context(), owner, value); err != nil {
			t.Fatal(err)
		}
	}
	if writes != 2 || records != "" {
		t.Fatal("non-idempotent empty set lifecycle")
	}
}

func TestProfileAndOwnerBounds(t *testing.T) {
	def := Definition()
	if !def.SingleZone || def.LabOnly || len(def.Fields) != 4 {
		t.Fatal("incorrect provider metadata")
	}
	for _, bad := range []string{
		strings.Replace(credential, "Z123", "Z123/../Z1", 1),
		strings.Replace(credential, "session\"", "\"", 1),
		strings.Replace(credential, "ASIA", `ASIA\n`, 1),
		strings.Replace(credential, "sample", "", 1),
	} {
		if _, err := def.New(vault.SecretString(bad), env()); err == nil {
			t.Error("accepted invalid credential")
		}
	}
	e := env()
	e.Zones = append(e.Zones, "other.test")
	if _, err := def.New(vault.SecretString(credential), e); err == nil {
		t.Error("accepted two zones")
	}
	p := create(t, func(r *http.Request) (*http.Response, error) { t.Fatal("unexpected network request"); return nil, nil })
	for _, bad := range []string{"example.test.", "_acme-challenge.notexample.test.", "_acme-challenge.a/../b.example.test.", "_acme-challenge.K.example.test."} {
		if remote.KindOf(p.Present(t.Context(), bad, value)) != remote.Terminal {
			t.Error("invalid name accepted")
		}
	}
	if remote.KindOf(p.CleanUp(t.Context(), owner, "invalid")) != remote.Terminal {
		t.Error("invalid value accepted")
	}
}

func TestUnusableReadsNeverAuthorizeWrites(t *testing.T) {
	for _, tc := range []struct {
		name, zone, records string
		kind                remote.Kind
	}{
		{"wrong zone", strings.Replace(zoneXML, "Z123", "Z456", 1), "", remote.Terminal},
		{"wrong apex", strings.Replace(zoneXML, "example", "other", 1), "", remote.Terminal},
		{"private", strings.Replace(zoneXML, "false", "true", 1), "", remote.Terminal},
		{"bad XML", zoneXML, "<truncated>", remote.Retryable},
		{"missing sets", zoneXML, "<ListResourceRecordSetsResponse/>", remote.Retryable},
		{"oversize", zoneXML, strings.Repeat("x", 1<<20+1), remote.Retryable},
		{"routing policy", zoneXML, list("<ResourceRecordSet><Name>" + owner + "</Name><Type>TXT</Type><SetIdentifier>eu</SetIdentifier></ResourceRecordSet>"), remote.Terminal},
		{"multivalue routing", zoneXML, list("<ResourceRecordSet><Name>" + owner + "</Name><Type>TXT</Type><MultiValueAnswer>true</MultiValueAnswer></ResourceRecordSet>"), remote.Terminal},
		{"empty record", zoneXML, list("<ResourceRecordSet><Name>" + owner + "</Name><Type>TXT</Type><TTL>60</TTL></ResourceRecordSet>"), remote.Retryable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := create(t, func(r *http.Request) (*http.Response, error) {
				if r.Method != "GET" {
					t.Fatal("unsafe change")
				}
				if strings.HasSuffix(r.URL.Path, "/rrset") {
					return response(200, tc.records), nil
				}
				return response(200, tc.zone), nil
			})
			if err := p.Present(t.Context(), owner, value); remote.KindOf(err) != tc.kind {
				t.Errorf("unexpected result: %v", err)
			}
		})
	}
}

func TestConditionalChangeAndCleanupAfterLostReply(t *testing.T) {
	const second = "1123456789012345678901234567890123456789012"
	foreign := record{Value: `"keep" "chunks"`}
	var set recordSet
	writes := 0
	d := double(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-Amz-Security-Token") != "session" {
			t.Fatal("missing session token")
		}
		if r.Method == "GET" {
			if !strings.HasSuffix(r.URL.Path, "/rrset") {
				return response(200, zoneXML), nil
			}
			if set.Name == "" {
				return response(200, list("<ResourceRecordSet><Name>next.example.test.</Name><Type>TXT</Type></ResourceRecordSet>")), nil
			}
			type ResourceRecordSet recordSet
			data, err := xml.Marshal(ResourceRecordSet(set))
			if err != nil {
				t.Fatal(err)
			}
			return response(200, list(string(data))), nil
		}
		writes++
		var b batch
		if xml.NewDecoder(r.Body).Decode(&b) != nil || len(b.Changes) == 0 {
			t.Fatal("invalid batch")
		}
		if len(set.Values) > 0 {
			c := b.Changes[0]
			if c.Action != "DELETE" || !slices.Equal(c.Set.Values, set.Values) || *c.Set.TTL != *set.TTL {
				t.Fatal("missing exact precondition")
			}
			b.Changes = b.Changes[1:]
		}
		if writes == 1 {
			if len(b.Changes) != 1 || b.Changes[0].Action != "CREATE" {
				t.Fatal("neighbour should not be changed")
			}
			// A different writer won the create race.
			ttl := uint32(322)
			set = recordSet{Name: owner, Type: "TXT", TTL: &ttl, Values: []record{foreign}}
			return response(400, "<ErrorResponse><Error><Code>InvalidChangeBatch</Code></Error></ErrorResponse>"), nil
		}
		if len(b.Changes) != 1 || b.Changes[0].Action != "CREATE" || *b.Changes[0].Set.TTL != 322 || !slices.Contains(b.Changes[0].Set.Values, foreign) {
			t.Fatal("foreign TXT or TTL lost")
		}
		set = b.Changes[0].Set
		if writes == 4 {
			return response(200, "<bad>"), nil
		}
		return response(200, okXML), nil
	})
	p := create(t, d)
	ctx := t.Context()
	if err := p.Present(ctx, owner, value); remote.KindOf(err) != remote.Retryable || cause.Of(err).Code != cause.DNSETagConflict || writes != 1 {
		t.Fatal("unsafe conflict handling")
	}
	for _, v := range []string{value, second, second} {
		if err := p.Present(ctx, owner, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.CleanUp(ctx, owner, value); err == nil || remote.KindOf(err) != remote.Unknown {
		t.Fatal("expected uncertain cleanup")
	}
	p = create(t, d)
	if err := p.CleanUp(ctx, owner, value); err != nil || writes != 4 || !slices.Contains(set.Values, record{Value: `"` + second + `"`}) {
		t.Fatal("replayed cleanup or lost sibling challenge")
	}
	if err := p.CleanUp(ctx, owner, second); err != nil || !slices.Equal(set.Values, []record{foreign}) {
		t.Fatal("cleanup failed")
	}
	// A pre-existing identical value has no marker and must never be taken over.
	set.Values = append(set.Values, record{Value: `"` + value + `"`})
	for _, action := range []func(context.Context, string, string) error{p.Present, p.CleanUp} {
		if err := action(ctx, owner, value); remote.KindOf(err) != remote.Conflict || cause.Of(err).Code != cause.DNSOwnershipConflict || writes != 5 {
			t.Fatal("claimed another writer's challenge")
		}
	}
}

func TestRejectedExistingSetIsComparedBeforeRetry(t *testing.T) {
	for _, race := range []bool{false, true} {
		ttl := uint32(200)
		foreign := []record{{`"keep"`}, {`"second"`}}
		reads, writes := 0, 0
		p := create(t, func(r *http.Request) (*http.Response, error) {
			if r.Method == "GET" {
				if !strings.HasSuffix(r.URL.Path, "/rrset") {
					return response(200, zoneXML), nil
				}
				reads++
				type ResourceRecordSet recordSet
				no := false
				raw, err := xml.Marshal(ResourceRecordSet{Name: owner, Type: "TXT", TTL: &ttl, Values: foreign, MultiValueAnswer: &no})
				if err != nil {
					t.Fatal(err)
				}
				return response(200, strings.Replace(list(string(raw)), "<ListResourceRecordSetsResponse>", `<ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">`, 1)), nil
			}
			writes++
			var b batch
			if xml.NewDecoder(r.Body).Decode(&b) != nil || len(b.Changes) != 2 || b.Changes[0].Action != "DELETE" || b.Changes[1].Action != "CREATE" {
				t.Fatal("missing conditional replacement")
			}
			before, after := b.Changes[0].Set, b.Changes[1].Set
			if *before.TTL != ttl || *after.TTL != ttl || !slices.Equal(before.Values, foreign) || len(after.Values) != len(foreign)+2 || !slices.Equal(after.Values[:len(foreign)], foreign) {
				t.Fatal("lost foreign values or TTL")
			}
			if writes == 1 {
				slices.Reverse(foreign)
				if race {
					ttl = 456
					foreign = append(foreign, record{`"new"`})
				}
				return response(400, `<ErrorResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><Error><Code>InvalidChangeBatch</Code><Message>private detail</Message></Error></ErrorResponse>`), nil
			}
			return response(200, okXML), nil
		})
		err := p.Present(t.Context(), owner, value)
		if err == nil || reads != 2 || writes != 1 || strings.Contains(err.Error(), "private detail") {
			t.Fatal("wrong rejection handling")
		}
		if !race {
			if remote.KindOf(err) != remote.Terminal || cause.Of(err).Code != cause.DNSChangeRejected {
				t.Fatal("reordering incorrectly diagnosed as a concurrent write")
			}
		} else if cause.Of(err).Code != cause.DNSETagConflict || remote.KindOf(err) != remote.Retryable || p.Present(t.Context(), owner, value) != nil || writes != 2 {
			t.Fatal("did not preserve the new set on retry")
		}
	}
}

func TestOrphanMarkerNeverGrantsOwnership(t *testing.T) {
	var marker string
	p := create(t, func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" {
			t.Fatal("orphan marker triggered a write")
		}
		if !strings.HasSuffix(r.URL.Path, "/rrset") {
			return response(200, zoneXML), nil
		}
		return response(200, list("<ResourceRecordSet><Name>"+owner+"</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>\""+marker+"\"</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>")), nil
	})
	marker = p.(dnsprovider.MarkedTest).TestMarker(strings.ToUpper(strings.TrimSuffix(owner, ".")), value)
	if remote.KindOf(p.Present(t.Context(), owner, value)) != remote.Conflict || remote.KindOf(p.CleanUp(t.Context(), owner, value)) != remote.Conflict {
		t.Fatal("orphan marker did not stay open")
	}
}

func TestClassifiedErrorsAndNoRedirect(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		code   string
		kind   remote.Kind
		cause  string
	}{
		{"rate limit", 400, "Throttling", remote.RateLimited, cause.DNSProviderThrottled},
		{"busy", 400, "PriorRequestNotComplete", remote.RateLimited, cause.DNSProviderThrottled},
		{"batch with pause", 400, "InvalidChangeBatch", remote.Retryable, cause.DNSChangeRejected},
		{"access", 403, "", remote.Unauthorized, cause.DNSProviderAuth},
		{"redirect", 307, "", remote.Unknown, cause.DNSWriteUnknown},
		{"server", 503, "", remote.Unknown, cause.DNSWriteUnknown},
		{"timeout", 408, "", remote.Unknown, cause.DNSWriteUnknown},
		{"network", 0, "", remote.Unknown, cause.DNSWriteUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			p := create(t, func(r *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					return response(200, zoneXML), nil
				}
				if calls == 2 {
					return response(200, list("")), nil
				}
				if calls > 3 {
					t.Fatal("replayed signed request")
				}
				if tc.status == 0 {
					return nil, errors.New("sample")
				}
				res := response(tc.status, "<ErrorResponse><Error><Code>"+tc.code+"</Code><Message>sample</Message></Error></ErrorResponse>")
				res.Header.Set("Location", "https://elsewhere.test/")
				res.Header.Set("Retry-After", "15")
				return res, nil
			})
			err := p.Present(t.Context(), owner, value)
			e, ok := remote.As(err)
			if !ok || e.Kind != tc.kind || cause.Of(err).Code != tc.cause || e.Host != host || strings.Contains(err.Error(), "sample") || calls != 3 {
				t.Errorf("unexpected classification: %v", err)
			}
			if tc.kind == remote.RateLimited && e.RetryAfter != 15*time.Second {
				t.Fatal("retry delay ignored")
			}
		})
	}
}
