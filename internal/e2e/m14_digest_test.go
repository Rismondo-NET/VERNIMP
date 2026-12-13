package e2e_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

func TestM14ExpiryDigestHorizonAndSchedule(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	admin := w.admin()
	receiver := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	ch := id(w, admin.must(201, "POST", channelPath, webhookInput("Expiry", receiver, "")))
	for _, r := range objects(admin.must(200, "GET", rulePath, nil)["rules"]) {
		admin.must(204, "DELETE", rulePath+"/"+r["id"].(string), nil)
	}
	scope := []string{w.certID}
	input := map[string]any{
		"name": "Daily expiry", "events": []string{"expiry_digest"}, "channel_ids": []string{ch}, "delivery": "summary",
		"certificate_ids": scope, "schedule": map[string]any{"frequency": "daily", "time_zone": "UTC", "hour": 9},
	}
	input["expiry_days"] = 0
	admin.must(400, "POST", rulePath, input)
	input["expiry_days"] = 366
	admin.must(400, "POST", rulePath, input)
	delete(input, "expiry_days")
	rule := admin.must(201, "POST", rulePath, input)
	if rule["expiry_days"] != float64(30) {
		t.Fatal("omitted horizon did not default to 30 days")
	}
	at, _ := time.Parse(time.RFC3339, rule["next_at"].(string))
	w.clk.Set(at)
	notifyTick(w)
	if len(receiver.Requests()) != 0 {
		t.Fatal("empty digest was sent by default")
	}
	cert := m14AddCertificate(w, "Other certificate", "other.lab.example.test")
	m14Version(w, cert, at.AddDate(0, 0, 10))
	m14Version(w, w.certID, at.AddDate(0, 0, 40))
	w.clk.Advance(24 * time.Hour)
	notifyTick(w)
	if len(receiver.Requests()) != 0 {
		t.Fatal("digest included an unscoped certificate or one beyond the horizon")
	}
	if err := w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "certificate", w.certID, "renewal_too_soon", "Raw error from receiver"); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(24 * time.Hour)
	notifyTick(w)
	msg := m14Digest(t, receiver, 0)
	if len(msg.UpcomingExpiries) != 0 || len(msg.RenewalAttention) != 1 || msg.RenewalAttention[0].Object.ID != w.certID {
		t.Fatal("open renewal attention outside the expiry horizon was omitted")
	}
	if err := w.app.Audit.CloseAlert(w.ctx, w.app.DB.SQL(), "certificate", w.certID, "renewal_too_soon"); err != nil {
		t.Fatal(err)
	}
	input["expiry_days"] = 60
	admin = w.admin()
	rule = admin.must(200, "PUT", rulePath+"/"+rule["id"].(string), input)
	at, _ = time.Parse(time.RFC3339, rule["next_at"].(string))
	w.clk.Set(at)
	notifyTick(w)
	msg = m14Digest(t, receiver, 1)
	if len(msg.UpcomingExpiries) != 1 || msg.UpcomingExpiries[0].Object.ID != w.certID || len(msg.RenewalAttention) != 0 {
		t.Fatal("expiry digest did not apply the new horizon and certificate filter")
	}
	input["expiry_days"], input["send_empty"] = 1, true
	input["schedule"] = map[string]any{"frequency": "weekly", "time_zone": "UTC", "hour": 9, "weekday": int(at.Weekday())}
	rule = w.admin().must(200, "PUT", rulePath+"/"+rule["id"].(string), input)
	next, _ := time.Parse(time.RFC3339, rule["next_at"].(string))
	if !next.Equal(at.AddDate(0, 0, 7)) {
		t.Fatalf("unexpected weekly digest date: %s", next)
	}
	w.clk.Set(next)
	notifyTick(w)
	msg = m14Digest(t, receiver, 2)
	if len(msg.UpcomingExpiries) != 0 || len(msg.RenewalAttention) != 0 {
		t.Fatal("explicit empty digest contained an item")
	}
}

func m14Digest(t *testing.T, d *notifydouble.Webhook, i int) *notify.ExpiryWindow {
	t.Helper()
	r := d.Requests()
	if len(r) != i+1 {
		t.Fatalf("digest requests = %d, want %d", len(r), i+1)
	}
	var m notify.Message
	if err := json.Unmarshal(r[i].Body, &m); err != nil || m.Event != "expiry_digest" || m.ExpiryWindow == nil {
		t.Fatalf("invalid expiry digest: %s", r[i].Body)
	}
	return m.ExpiryWindow
}

func m14AddCertificate(w *world, name, domain string) string {
	w.t.Helper()
	certID := store.NewID("cert")
	if err := store.CreateCertificate(w.ctx, w.app.DB.SQL(), store.Certificate{
		ID: certID, Name: name, Names: []string{domain}, Environment: "lab", KeyPolicy: "ecdsa-p256",
		CAProfileID: w.caID, DNSProfileIDs: []string{w.dnsID}, Created: w.clk.Now(),
	}); err != nil {
		w.t.Fatal(err)
	}
	return certID
}

func m14Version(w *world, certID string, expires time.Time) string {
	w.t.Helper()
	v := store.Version{
		ID: store.NewID("ver"), CertificateID: certID, OrderID: store.NewID("order"),
		NotBefore: expires.AddDate(0, 0, -90), NotAfter: expires, Created: expires.AddDate(0, 0, -90),
	}
	if err := store.CreateVersion(w.ctx, w.app.DB.SQL(), v); err != nil {
		w.t.Fatal(err)
	}
	return v.ID
}
