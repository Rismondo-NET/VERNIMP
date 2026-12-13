package cloudflare_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/cloudflare"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/cloudflaredouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

var clk = clock.NewFake(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))

type fixture struct {
	d    *cloudflaredouble.Double
	prov dnsprovider.Provider
	zone string
	id   string
}

// start makes a provider for the double with the credential given as JSON
// (%s is the zone's id).
func start(t *testing.T, cred func(zoneID string) string, zones ...string) fixture {
	t.Helper()
	d := cloudflaredouble.Start(t)
	var firstID string
	for i, z := range zones {
		id := d.AddZone(z)
		if i == 0 {
			firstID = id
		}
	}
	env := dnsprovider.Env{Guard: &netguard.Guard{LoopbackForTests: true}, Now: clk.Now, Zones: zones}
	prov, err := cloudflare.Definition(d.URL).New(vault.SecretString(cred(firstID)), env)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{d: d, prov: prov, zone: zones[0], id: firstID}
}

func token(string) string { return fmt.Sprintf(`{"api_token":%q}`, cloudflaredouble.Token) }

func kind(t *testing.T, err error) remote.Kind {
	t.Helper()
	e, ok := remote.As(err)
	if !ok {
		t.Fatalf("not a remote error: %v", err)
	}
	return e.Kind
}

func TestPresentAndCleanUp(t *testing.T) {
	f := start(t, token, "example.test")
	ctx := context.Background()
	name := "_acme-challenge.a.example.test."
	if err := f.prov.Present(ctx, name, "v1"); err != nil {
		t.Fatal(err)
	}
	// Present twice writes once; the other value is a record of its own.
	if err := f.prov.Present(ctx, name, "v1"); err != nil {
		t.Fatal(err)
	}
	if err := f.prov.Present(ctx, name, "v2"); err != nil {
		t.Fatal(err)
	}
	if got := f.d.Records(); got != 2 {
		t.Fatalf("%d records", got)
	}
	if err := f.prov.CleanUp(ctx, name, "v1"); err != nil {
		t.Fatal(err)
	}
	if got := f.d.TXT(name); len(got) != 1 || got[0] != "v2" {
		t.Fatalf("clean up removed the wrong record: %v", got)
	}
	if err := f.prov.CleanUp(ctx, name, "v1"); err != nil {
		t.Fatalf("removing what is gone is not an error: %v", err)
	}
}

func TestListingsFollowThePages(t *testing.T) {
	f := start(t, token, "example.test")
	f.d.SetPageLimits(50, 2) // a page of records holds two
	ctx := context.Background()
	name := "_acme-challenge.a.example.test."
	// Five records at the same name by somebody else, ours is on the last page.
	for i := range 5 {
		f.d.AddRecord("example.test", name, fmt.Sprintf("other-%d", i))
	}
	if err := f.prov.Present(ctx, name, "mine"); err != nil {
		t.Fatal(err)
	}
	if err := f.prov.Present(ctx, name, "mine"); err != nil {
		t.Fatal(err)
	}
	if got := f.d.Calls("POST /zones/"); got != 1 {
		t.Fatalf("%d creations: a record on a later page was not found", got)
	}
	// Presented once, then removed from the last page.
	if err := f.prov.CleanUp(ctx, name, "mine"); err != nil {
		t.Fatal(err)
	}
	if got := f.d.TXT(name); len(got) != 5 {
		t.Fatalf("%v", got)
	}
	if got := f.d.Calls("GET /zones/" + f.id + "/dns_records"); got < 6 {
		t.Fatalf("only %d listing requests, so the pages were not followed", got)
	}
}

func TestTheZoneIsFoundWithOneResultPerPage(t *testing.T) {
	// Pages of one item: the listing has to work through the paging.
	d := cloudflaredouble.Start(t)
	d.SetPageLimits(1, 100)
	d.AddZone("a.example.test")
	d.AddZone("example.test")
	env := dnsprovider.Env{Guard: &netguard.Guard{LoopbackForTests: true}, Now: clk.Now, Zones: []string{"example.test"}}
	prov, err := cloudflare.Definition(d.URL).New(vault.SecretString(token("")), env)
	if err != nil {
		t.Fatal(err)
	}
	if err := prov.Present(context.Background(), "_acme-challenge.example.test.", "v"); err != nil {
		t.Fatal(err)
	}
}

func TestClassificationFollowsTheStatusNotTheText(t *testing.T) {
	cases := []struct {
		name   string
		faults cloudflaredouble.Faults
		want   remote.Kind
	}{
		{"401", cloudflaredouble.Faults{Status: 401}, remote.Unauthorized},
		{"403", cloudflaredouble.Faults{Status: 403}, remote.Unauthorized},
		{"429", cloudflaredouble.Faults{Status: 429, RetryAfter: "30"}, remote.RateLimited},
		{"408 on a read", cloudflaredouble.Faults{Status: 408, RetryAfter: "1800"}, remote.Retryable},
		{"408 on a write", cloudflaredouble.Faults{CreateStatus: 408}, remote.Unknown},
		{"accepted without completion", cloudflaredouble.Faults{Status: 202, RetryAfter: "1800"}, remote.Retryable},
		{"503 on a read", cloudflaredouble.Faults{Status: 503}, remote.Retryable},
		{"404", cloudflaredouble.Faults{Status: 404}, remote.Terminal},
		{"400", cloudflaredouble.Faults{Status: 400}, remote.Terminal},
		{"a wrong token answered with 400 and an authentication code", cloudflaredouble.Faults{BadTokenStatus: 400}, remote.Unauthorized},
		{"a wrong token answered with 401", cloudflaredouble.Faults{BadTokenStatus: 401}, remote.Unauthorized},
		{"a 2xx answer that is not JSON on a read", cloudflaredouble.Faults{NotJSON: true}, remote.Retryable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			creds := token
			if c.faults.BadTokenStatus != 0 {
				creds = func(string) string { return `{"api_token":"wrong-token"}` }
			}
			f := start(t, creds, "example.test")
			f.d.SetFaults(c.faults)
			err := f.prov.Present(context.Background(), "_acme-challenge.a.example.test.", "v")
			if err == nil {
				t.Fatal("no error")
			}
			if got := kind(t, err); got != c.want {
				t.Fatalf("classified as %v, want %v: %v", got, c.want, err)
			}
			if c.faults.RetryAfter != "" {
				if e, _ := remote.As(err); e.RetryAfter <= 0 {
					t.Errorf("no Retry-After was taken: %+v", e)
				}
			}
			if strings.Contains(err.Error(), cloudflaredouble.Token) {
				t.Errorf("the token is in the error: %v", err)
			}
		})
	}
}

func TestAServerErrorOnACreateLeavesItsOutcomeUnknown(t *testing.T) {
	f := start(t, token, "example.test")
	f.d.SetFaults(cloudflaredouble.Faults{CreateStatus: 503})
	err := f.prov.Present(context.Background(), "_acme-challenge.a.example.test.", "v")
	if err == nil || kind(t, err) != remote.Unknown {
		t.Fatalf("%v", err)
	}
}

func TestAnExistingRecordThatTheListingMissedIsNotAFailure(t *testing.T) {
	f := start(t, token, "example.test")
	name := "_acme-challenge.a.example.test."
	f.d.AddRecord("example.test", name, "v")
	f.d.SetFaults(cloudflaredouble.Faults{HideFromListOnce: true})
	if err := f.prov.Present(context.Background(), name, "v"); err != nil {
		t.Fatalf("the create was refused as a duplicate and that was taken for a failure: %v", err)
	}
	if got := f.d.Calls("POST /zones/"); got != 1 {
		t.Fatalf("%d creates, the duplicate was not attempted", got)
	}
	if got := f.d.Records(); got != 1 {
		t.Fatalf("%d records", got)
	}
}

func TestADuplicateRefusalWithTheRecordNotThereIsAFailure(t *testing.T) {
	f := start(t, token, "example.test")
	f.d.SetFaults(cloudflaredouble.Faults{CreateStatus: 400, CreateCode: 81058})
	err := f.prov.Present(context.Background(), "_acme-challenge.a.example.test.", "v")
	if err == nil || kind(t, err) != remote.Terminal {
		t.Fatalf("%v", err)
	}
}

func TestDelete404IsRecheckedBeforeCleanupSucceeds(t *testing.T) {
	f := start(t, token, "example.test")
	name := "_acme-challenge.a.example.test."
	f.d.AddRecord("example.test", name, "v")
	f.d.SetFaults(cloudflaredouble.Faults{DeleteStatus: http.StatusNotFound})
	if err := f.prov.CleanUp(context.Background(), name, "v"); err == nil || kind(t, err) != remote.Retryable {
		t.Fatalf("a 404 with the challenge still present: %v", err)
	}
	f.d.SetFaults(cloudflaredouble.Faults{DeleteStatus: http.StatusBadGateway})
	if err := f.prov.CleanUp(context.Background(), name, "v"); err == nil {
		t.Fatal("a 502 on delete was swallowed")
	}
	f.d.SetFaults(cloudflaredouble.Faults{VanishBeforeDelete: true})
	if err := f.prov.CleanUp(t.Context(), name, "v"); err != nil || f.d.Records() != 0 {
		t.Fatalf("a 404 after the challenge disappeared should reconcile: %v", err)
	}
}

func TestCleanupHoldsAnEditedRecord(t *testing.T) {
	f := start(t, token, "example.test")
	name := "_acme-challenge.a.example.test."
	f.d.AddRecord("example.test", name, "v")
	f.d.SetFaults(cloudflaredouble.Faults{EditAfterList: "other"})
	err := f.prov.CleanUp(t.Context(), name, "v")
	if err == nil || kind(t, err) != remote.Retryable || f.d.Calls("DELETE ") != 0 || !slices.Equal(f.d.TXT(name), []string{"other"}) {
		t.Fatalf("did not preserve the edited record: %v, %v", err, f.d.TXT(name))
	}
	if err := f.prov.CleanUp(t.Context(), name, "v"); err != nil || f.d.Calls("DELETE ") != 0 {
		t.Fatalf("retry should see the original value is gone: %v", err)
	}
}

func TestCleanupDoesNotFoldUnicodeIntoASCII(t *testing.T) {
	f := start(t, token, "example.test")
	f.d.AddRecord("example.test", "_acme-challenge.ſhop.example.test", "v")
	if err := f.prov.CleanUp(t.Context(), "_acme-challenge.shop.example.test.", "v"); err != nil {
		t.Fatal(err)
	}
	if f.d.Calls("DELETE ") != 0 || f.d.Records() != 1 {
		t.Fatal("cleanup removed a different owner's record")
	}
}

func TestExactTXTComparison(t *testing.T) {
	f := start(t, token, "example.test")
	name := "_acme-challenge.a.example.test."
	others := []string{"\"v\"", "\"v", "v\"", "V", "v-other"}
	for _, v := range others {
		f.d.AddRecord("example.test", name, v)
	}
	if err := f.prov.Present(t.Context(), name, "v"); err != nil || f.d.Calls("POST ") != 1 {
		t.Fatalf("an unrelated record was taken for our value: %v", err)
	}
	if err := f.prov.CleanUp(t.Context(), name, "v"); err != nil || !slices.Equal(f.d.TXT(name), others) {
		t.Fatalf("unrelated records changed: %v, %v", err, f.d.TXT(name))
	}
}

func TestCloudflareIncompleteResultsAndConflictRecovery(t *testing.T) {
	for _, tc := range []struct {
		name         string
		list, create string
		want         remote.Kind
		writes       int32
	}{
		{"null listing", `{"success":true,"result":null}`, "", remote.Retryable, 0},
		{"partial listing", `{"success":true,"result":[],"result_info":{"page":1,"count":0,"total_count":1,"total_pages":2,"per_page":1}}`, "", remote.Retryable, 0},
		{"wrong page", `{"success":true,"result":[],"result_info":{"page":3,"count":0,"total_count":0,"total_pages":0,"per_page":100}}`, "", remote.Retryable, 0},
		{"duplicate ID", `{"success":true,"result":[{"id":"rec1","type":"TXT","name":"_acme-challenge.a.example.test","content":"v"},{"id":"rec1","type":"TXT","name":"_acme-challenge.a.example.test","content":"other"}]}`, "", remote.Retryable, 0},
		{"missing TXT value", `{"success":true,"result":[{"id":"rec1","type":"TXT","name":"_acme-challenge.a.example.test"}]}`, "", remote.Retryable, 0},
		{"unconfirmed write", "", `{"success":true,"result":{"id":"rec1","type":"TXT","name":"wrong.example.test","content":"v"}}`, remote.Unknown, 1},
		{"rate limit during reconciliation", "", "", remote.RateLimited, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/zones":
					fmt.Fprint(w, `{"success":true,"result":[{"id":"zone1","name":"example.test"}]}`)
				case r.Method == http.MethodPost:
					posts.Add(1)
					if tc.create != "" {
						fmt.Fprint(w, tc.create)
						return
					}
					w.WriteHeader(400)
					fmt.Fprint(w, `{"success":false,"errors":[{"code":81058}]}`)
				case posts.Load() > 0:
					w.Header().Set("Retry-After", "90")
					w.WriteHeader(429)
				case tc.list != "":
					fmt.Fprint(w, tc.list)
				default:
					fmt.Fprint(w, `{"success":true,"result":[]}`)
				}
			}))
			defer srv.Close()
			env := dnsprovider.Env{Guard: &netguard.Guard{LoopbackForTests: true}, Now: clk.Now, Zones: []string{"example.test"}}
			p, err := cloudflare.Definition(srv.URL).New(vault.SecretString(token("")), env)
			if err != nil {
				t.Fatal(err)
			}
			err = p.Present(t.Context(), "_acme-challenge.a.example.test.", "v")
			if err == nil || kind(t, err) != tc.want || posts.Load() != tc.writes {
				t.Fatalf("got %v and %d writes, want %s and %d", err, posts.Load(), tc.want, tc.writes)
			}
			if tc.want == remote.RateLimited {
				if e, _ := remote.As(err); e.RetryAfter != 90*time.Second {
					t.Fatal("lost Retry-After")
				}
			}
		})
	}
}

func TestTheZoneIDMustBeTheZoneOfTheName(t *testing.T) {
	d := cloudflaredouble.Start(t)
	other := d.AddZone("other.test")
	d.AddZone("example.test")
	env := dnsprovider.Env{Guard: &netguard.Guard{LoopbackForTests: true}, Now: clk.Now, Zones: []string{"example.test"}}
	cred := fmt.Sprintf(`{"api_token":%q,"zone_id":%q}`, cloudflaredouble.Token, other)
	prov, err := cloudflare.Definition(d.URL).New(vault.SecretString(cred), env)
	if err != nil {
		t.Fatal(err)
	}
	err = prov.Present(context.Background(), "_acme-challenge.a.example.test.", "v")
	if err == nil || kind(t, err) != remote.Terminal || !strings.Contains(err.Error(), "other.test") {
		t.Fatalf("a zone_id of another zone was used: %v", err)
	}
	if d.Records() != 0 || d.Calls("POST") != 0 {
		t.Fatal("a record was written into the wrong zone")
	}
	// The right id is accepted, and checked once for this provider.
	right := d.AddZone("fresh.test")
	cred = fmt.Sprintf(`{"api_token":%q,"zone_id":%q}`, cloudflaredouble.Token, right)
	env.Zones = []string{"fresh.test"}
	prov, err = cloudflare.Definition(d.URL).New(vault.SecretString(cred), env)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := prov.Present(context.Background(), "_acme-challenge.a.fresh.test.", "v"); err != nil {
			t.Fatal(err)
		}
	}
	if got := d.Calls("GET /zones/" + right); got != 1+2 { // one id check, two listings
		t.Fatalf("%d requests for the zone", got)
	}
}

func TestANameOutsideTheZonesOfTheProfileIsRefusedWithoutAsking(t *testing.T) {
	f := start(t, token, "example.test")
	err := f.prov.Present(context.Background(), "_acme-challenge.a.elsewhere.org.", "v")
	if err == nil || kind(t, err) != remote.Terminal {
		t.Fatalf("%v", err)
	}
	if got := f.d.Calls(""); got != 0 {
		t.Fatalf("%d requests were made", got)
	}
}

func TestACredentialThatIsNotUsableIsRefusedWhenBuilt(t *testing.T) {
	d := cloudflaredouble.Start(t)
	env := dnsprovider.Env{Guard: &netguard.Guard{}, Now: clk.Now, Zones: []string{"a.test", "b.test"}}
	for name, cred := range map[string]string{
		"not JSON":                `x`,
		"no token":                `{}`,
		"a token with a space":    `{"api_token":"a b"}`,
		"a zone id and two zones": `{"api_token":"t","zone_id":"z"}`,
	} {
		if _, err := cloudflare.Definition(d.URL).New(vault.SecretString(cred), env); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// A wildcard and its base name share one challenge name with two live values,
// next to an unrelated old value. A lost create answer is reconciled by the
// next Present, and each cleanup removes only its own value, in either order.
func TestWildcardAndBaseShareTheChallengeName(t *testing.T) {
	for _, order := range [][2]string{{"wild", "base"}, {"base", "wild"}} {
		t.Run(order[0]+"-first", func(t *testing.T) {
			f := start(t, token, "example.test")
			ctx := t.Context()
			name := "_acme-challenge.a.example.test."
			f.d.AddRecord("example.test", name, "old")
			f.d.SetFaults(cloudflaredouble.Faults{LoseCreateAnswer: true})
			if err := f.prov.Present(ctx, name, "wild"); err == nil || kind(t, err) != remote.Unknown {
				t.Fatalf("lost create answer: expected unknown outcome, got %v", err)
			}
			f.d.SetFaults(cloudflaredouble.Faults{})
			for _, v := range []string{"wild", "base", "wild", "base"} {
				if err := f.prov.Present(ctx, name, v); err != nil {
					t.Fatalf("present %s: %v", v, err)
				}
			}
			if got := f.d.Calls("POST /zones/"); got != 2 {
				t.Fatalf("%d creates, want 2: the lost create was repeated or a value presented twice", got)
			}
			have := f.d.TXT(name)
			slices.Sort(have)
			if !slices.Equal(have, []string{"base", "old", "wild"}) {
				t.Fatalf("records %v", have)
			}
			want := []string{"base", "old", "wild"}
			for _, v := range order {
				if err := f.prov.CleanUp(ctx, name, v); err != nil {
					t.Fatalf("clean up %s: %v", v, err)
				}
				want = slices.DeleteFunc(want, func(s string) bool { return s == v })
				have := f.d.TXT(name)
				slices.Sort(have)
				if !slices.Equal(have, want) {
					t.Fatalf("after cleaning %s: %v, want %v", v, have, want)
				}
			}
		})
	}
}
