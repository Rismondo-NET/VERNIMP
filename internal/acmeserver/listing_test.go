package acmeserver

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/listing"
)

// The lists cover every row of the profile, beyond the 500 the plain ones return.
func TestAccountAndOrderPagesCoverTheProfile(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), func(context.Context, Profile, Proof) error { return nil })
	profile, other := f.profile(t, "Servers", dns01), f.profile(t, "Other", dns01)
	f.enroll(t, profile)
	f.enroll(t, other)
	run := func(query string, args ...any) {
		t.Helper()
		if _, err := f.server.db().ExecContext(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	const count = 620
	run(`UPDATE acmes_accounts SET contacts='["mailto:servers@example.test"]' WHERE profile_id=?`, profile.ID)
	// Every order but the newest has expired. One belongs to the other profile.
	run(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
		INSERT INTO acmes_orders(id,profile_id,account_id,identifiers,created_ms,expires_ms)
		SELECT printf('order_%05d',i),a.profile_id,a.id,json_array(json_object('type','dns','value','web'||i||'.example.test')),i,i FROM n JOIN acmes_accounts a ON a.profile_id=?`, count, profile.ID)
	run(`INSERT INTO acmes_orders(id,profile_id,account_id,identifiers,created_ms,expires_ms)
		SELECT 'foreign',profile_id,id,'[{"type":"dns","value":"web1.example.test"}]',1,1 FROM acmes_accounts WHERE profile_id=?`, other.ID)
	orders := func(query, status string) ListPage[Order] {
		t.Helper()
		values, _ := url.ParseQuery(query)
		ask, err := ParseOrders(values)
		if err != nil {
			t.Fatal(err)
		}
		got, err := f.server.OrderPage(f.ctx, profile.ID, status, ask)
		if err != nil {
			t.Fatal(err)
		}
		if got.All != count {
			t.Errorf("%s: %d orders in all", query, got.All)
		}
		return got
	}
	if plain, err := f.server.Orders(f.ctx, profile.ID); err != nil || len(plain) != recentRows {
		t.Fatalf("the plain list has %d orders, %v", len(plain), err)
	}
	if got := orders("q=WEB1.example", ""); got.Total != 1 || got.Items[0].ID != "order_00001" || got.Items[0].Status != "invalid" {
		t.Errorf("the oldest order: %+v", got)
	}
	if got := orders("q=expired&sort=identifiers&limit=3", "invalid"); got.Total != count || got.Items[2].Identifiers[0].Value != "web3.example.test" || got.Next == "" {
		t.Errorf("expired orders by name: %+v", got)
	}
	if got := orders("", "valid"); got.Total != 0 || len(got.Items) != 0 {
		t.Errorf("valid orders: %+v", got)
	}
	// A writer at work neither waits for the list nor holds it up.
	if err := f.server.ca.DB.Tx(f.ctx, func(*sql.Tx) error {
		if got := orders("limit=1", ""); got.Total != count {
			t.Errorf("beside a writer: %d orders", got.Total)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for next := ""; ; {
		got := orders("sort=-status&limit=200&after="+next, "")
		for _, o := range got.Items {
			seen[o.ID] = true
		}
		if next = got.Next; next == "" {
			break
		}
	}
	if len(seen) != count || seen["foreign"] {
		t.Errorf("the pages hold %d different orders", len(seen))
	}
	if got := orders("q="+url.QueryEscape(`'; DROP TABLE acmes_orders; --`), "' OR 1=1 --"); got.Total != 0 {
		t.Errorf("SQL in the request found %d orders", got.Total)
	}
	for _, bad := range []string{"sort=csr_hash", "sort=created;DROP", "limit=0", "after=x"} {
		values, _ := url.ParseQuery(strings.ReplaceAll(bad, ";", "%3B"))
		if _, err := ParseOrders(values); !errors.Is(err, listing.ErrQuery) {
			t.Errorf("%s: %v", bad, err)
		}
	}

	ask, err := ParseAccounts(url.Values{"q": {"servers@example"}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.server.AccountPage(f.ctx, profile.ID, "valid", true, ask)
	if err != nil || got.Total != 1 || got.All != 1 || got.Items[0].Contacts == nil {
		t.Errorf("accounts by contact: %+v, %v", got, err)
	}
	// A reader who may not see contacts learns nothing about them from a search.
	if got, err := f.server.AccountPage(f.ctx, profile.ID, "", false, ask); err != nil || got.Total != 0 || got.All != 1 {
		t.Errorf("accounts by a hidden contact: %+v, %v", got, err)
	}
}
