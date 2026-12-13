package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestExpiryDigestFollowsServedLeafAfterReissue(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.issue()
	w.drive()
	cert := "/api/v1/certificates/" + w.certID
	served := objects(w.bindingView(w.consumerID, binding)["endpoints"])[0]
	w.expect(served, "fingerprintMatch", true)
	expiry, err := time.Parse(time.RFC3339, served["servedNotAfter"].(string))
	backupOK(t, err)
	admin := w.admin()
	receiver := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	ch := id(w, admin.must(201, "POST", channelPath, webhookInput("Expiry", receiver, "")))
	for _, rule := range objects(admin.must(200, "GET", rulePath, nil)["rules"]) {
		admin.must(204, "DELETE", rulePath+"/"+rule["id"].(string), nil)
	}
	input := map[string]any{
		"name": "Daily expiry", "events": []string{"expiry_digest"}, "channel_ids": []string{ch}, "delivery": "summary",
		"expiry_days": 365, "send_empty": true, "schedule": map[string]any{"frequency": "daily", "time_zone": "UTC", "hour": 9},
	}
	digest := func(id string) *notify.ExpiryWindow {
		t.Helper()
		input["certificate_ids"] = []string{id}
		api := w.admin()
		rule := api.must(201, "POST", rulePath, input)
		at, err := time.Parse(time.RFC3339, rule["next_at"].(string))
		backupOK(t, err)
		index := len(receiver.Requests())
		w.clk.Set(at)
		notifyTick(w)
		w.admin().must(204, "DELETE", rulePath+"/"+rule["id"].(string), nil)
		return m14Digest(t, receiver, index)
	}
	if got := digest(w.certID).UpcomingExpiries; len(got) != 1 || got[0].Object.Type != "certificate" {
		t.Fatal("matching live certificate should not duplicate inventory")
	}
	w.admin().must(202, "POST", cert+"/force-renew", map[string]any{"delivery": "later"})
	w.drive()
	w.expect(w.get(cert), "currentVersion", float64(2))
	got := digest(w.certID).UpcomingExpiries
	// Pebble may give the two different certificates identical expiry seconds.
	if len(got) == 2 && got[1].Object.Type == "consumer" {
		got[0], got[1] = got[1], got[0]
	}
	if len(got) != 2 || got[0].Object.Type != "consumer" || got[0].Object.ID != w.consumerID ||
		!got[0].At.Equal(expiry) || !strings.HasSuffix(got[0].URL, "/#consumers/"+w.consumerID) || got[1].Object.ID != w.certID {
		t.Fatal("new inventory version hid the expiry of the certificate still served")
	}
	other := m14AddCertificate(w, "Other certificate", "other.lab.example.test")
	if got := digest(other); len(got.UpcomingExpiries)+len(got.Expired) != 0 {
		t.Fatal("served expiry escaped its certificate scope")
	}
	w.clk.Set(expiry)
	found := false
	for _, item := range digest(w.certID).Expired {
		found = found || item.Object.ID == w.consumerID && item.At.Equal(expiry)
	}
	if !found {
		t.Fatal("expired leaf missing from consumer digest")
	}
	// Reuse the observed plan as a restored-place fixture. A removed explicit
	// endpoint must stay out even if rollback preserved a historical address.
	q := w.app.DB.SQL()
	_, err = q.ExecContext(w.ctx, `UPDATE deployment_bindings SET state='restored' WHERE binding_id=?`, binding)
	backupOK(t, err)
	_, err = q.ExecContext(w.ctx, `UPDATE bindings SET endpoints='[]' WHERE id=?`, binding)
	backupOK(t, err)
	gotDigest := digest(w.certID)
	for _, item := range append(gotDigest.Expired, gotDigest.UpcomingExpiries...) {
		if item.Object.Type == "consumer" {
			t.Fatal("removed endpoint still contributes a served expiry")
		}
	}
	// For a manifest-discovered endpoint the same empty binding is expected.
	// Only the saved delivery plan has its TLS address, even after rollback.
	_, err = q.ExecContext(w.ctx, `UPDATE consumers SET adapter=? WHERE id=?`, hostagent.Type, w.consumerID)
	backupOK(t, err)
	_, err = q.ExecContext(w.ctx, `UPDATE bindings SET kind=? WHERE id=?`, workerchan.LDAPSBinding, binding)
	backupOK(t, err)
	for _, item := range digest(w.certID).Expired {
		if item.Object.ID == w.consumerID && item.At.Equal(expiry) {
			return
		}
	}
	t.Fatal("lost expiry evidence from the adapter-discovered endpoint")
}
