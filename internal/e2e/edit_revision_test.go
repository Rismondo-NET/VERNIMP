package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

func TestConcurrentAdminEdits(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{})
	a, b := setScanAllowlist(w, "127.0.0.1/32"), w.user("admin")
	type body = map[string]any
	teams := "/api/v1/teams"
	team := id(w, a.must(201, "POST", teams, body{"name": "Original"}))
	hook := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	channel := id(w, a.must(201, "POST", channelPath, webhookInput("Hook", hook, "")))
	monitors := discoveryAPI + "/monitored-endpoints"
	monitor := func(name string) body { return body{"name": name, "address": "127.0.0.1:443"} }
	mon := id(w, a.must(201, "POST", monitors, monitor("Original")))
	scans := discoveryAPI + "/scan-jobs"
	scan := id(w, a.must(201, "POST", scans, scanInput(443, "127.0.0.1")))
	dns := "/api/v1/dns-profiles"
	credential := func() body {
		return body{"credential": body{"management_url": w.ca.ManagementURL, "dns_address": w.ca.DNSAddress}}
	}
	cert, consumer := "/api/v1/certificates/"+w.certID, "/api/v1/consumers/"+w.consumerID
	for _, tc := range []struct {
		name, read, list, id, field, write string
		status                             int
		first, second                      body
	}{
		{"team", teams, "teams", team, "revision", teams + "/" + team, 200, body{"name": "East"}, body{"name": "West"}},
		{"channel", channelPath + "/" + channel, "", channel, "revision", channelPath + "/" + channel, 200, webhookInput("Hook", hook, newNotificationSecret()), webhookInput("West", hook, newNotificationSecret())},
		{"monitor", monitors, "endpoints", mon, "revision", monitors + "/" + mon, 200, monitor("East"), monitor("West")},
		{"scan", scans, "items", scan, "revision", scans + "/" + scan, 200, scanInput(444, "127.0.0.1"), scanInput(445, "127.0.0.1")},
		{"dns", dns, "dnsProfiles", w.dnsID, "credentialRevision", dns + "/" + w.dnsID + "/credential", 204, credential(), credential()},
		{"certificate", cert, "", w.certID, "ownerRevision", cert + "/owner-team", 204, body{"teamId": team}, body{"teamId": ""}},
		{"consumer", consumer, "", w.consumerID, "ownerRevision", consumer + "/owner-team", 204, body{"teamId": team}, body{"teamId": ""}},
		{"binding", consumer, "bindings", w.bindingID, "reviewToken", endpointsPath(w.consumerID, w.bindingID), 204, w.endpointList(endpoint{444, "lab.example.test"}), w.endpointList(endpoint{445, "lab.example.test"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := func(c *client) any {
				row := c.must(200, "GET", tc.read, nil)
				if tc.list == "" {
					return row[tc.field]
				}
				for _, r := range objects(row[tc.list]) {
					if r["id"] == tc.id {
						return r[tc.field]
					}
				}
				t.Fatal("missing row")
				return nil
			}
			ra, rb := read(a), read(b)
			if ra != rb {
				t.Fatal("different initial revisions")
			}
			if ra != nil {
				tc.first["revision"] = ra
				tc.second["revision"] = rb
			}
			a.must(tc.status, "PUT", tc.write, tc.first)
			current := read(a)
			var n int
			cellOK(t, w.app.DB.SQL().QueryRow("SELECT count(*) FROM audit_log").Scan(&n))
			status, out := b.do("PUT", tc.write, tc.second, nil)
			if status != 409 {
				t.Fatalf("stale edit got %d, want 409", status)
			}
			if len(out) != 2 || out["code"] != "settings_changed" || !strings.Contains(out["error"].(string), "Someone else") {
				t.Fatal("unexpected conflict")
			}
			auditCount(t, w.app.DB.SQL(), n, "1=1")
			if ra == nil || ra == "" || current == ra || read(b) != current {
				t.Fatal("revision missing or stale edit changed row")
			}
			delete(tc.second, "revision")
			b.must(tc.status, "PUT", tc.write, tc.second)
		})
	}
}

// A local account may be known only to the platform until a team names it.
func TestConcurrentAdminTeamMember(t *testing.T) {
	s := newTenantSite(t)
	admin := s.person("customer", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	other := s.person("second", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	s.person("member", map[string]authz.Role{"beta": authz.Viewer}, "beta")
	user := s.userID("member")
	cellOK(t, store.CreateTenantMember(s.ctx, s.a.Platform.DB.SQL(), store.TenantMember{UserID: user, Target: "alpha", Role: "viewer", Created: s.clk.Now()}))
	path := "/api/v1/teams"
	id := admin.must(t, 201, "POST", path, map[string]any{"name": "Original"})["id"].(string)
	read := func(c cellClient) any {
		for _, team := range objects(c.must(t, 200, "GET", path, nil)["teams"]) {
			if team["id"] == id {
				return team["revision"]
			}
		}
		t.Fatal("missing team")
		return nil
	}
	ra, rb := read(admin), read(other)
	admin.must(t, 200, "PUT", path+"/"+id, map[string]any{"name": "Original", "revision": ra, "allowedNamePatterns": []string{"*.example.test"}})
	body := map[string]any{"name": "West", "revision": rb, "memberSources": []map[string]string{{"source": "local", "principal": user, "access": "read"}}}
	copies := func() int { return s.count(s.cell("alpha"), "SELECT count(*) FROM users WHERE id=?", user) }
	if copies() != 0 {
		t.Fatal("account already present")
	}
	other.must(t, 409, "PUT", path+"/"+id, body)
	if copies() != 0 {
		t.Fatal("stale edit copied an account into the tenant")
	}
	body["revision"] = read(other)
	other.must(t, 200, "PUT", path+"/"+id, body)
	if copies() != 1 {
		t.Fatal("successful edit did not copy the member")
	}
}
