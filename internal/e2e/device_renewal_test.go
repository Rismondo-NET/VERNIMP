package e2e_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

// The scheduler, Alerts and Overview must agree even if the device has
// never reached HTTP. A change of diagnosis must not open another alert.
func deviceWarning(w *world, cert, diagnosis, next string, period int) {
	w.t.Helper()
	scheduleRenewal(w)
	c := w.admin()
	a := openAlertFor(c, cert, "expiring")
	if period == 0 {
		if a != nil {
			w.t.Error("unexpected expiry alert")
		}
		return
	}
	if a == nil {
		w.t.Fatal("no expiry alert")
	}
	if a["occurrences"] != float64(period) || !strings.Contains(a["cause"].(map[string]any)["summary"].(string), diagnosis) ||
		!strings.Contains(a["nextStep"].(string), next) {
		w.t.Errorf("period %d: %v, %v, %v", period, a["occurrences"], a["cause"], a["nextStep"])
	}
	count := 0
	for _, row := range objects(c.must(200, "GET", "/api/v1/incidents", nil)["incidents"]) {
		for _, ref := range objects(row["alerts"]) {
			if ref["id"] == a["id"] {
				count++
				if !strings.Contains(row["nextStep"].(string), next) {
					w.t.Errorf("Overview: %v", row["nextStep"])
				}
			}
		}
	}
	if count != 1 {
		w.t.Errorf("%d matters for one device", count)
	}
}

func TestESTDeviceRenewalWarning(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	srv := enableEST(w)
	admin := w.admin()
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Network CA", "environment": "lab"}))
	body := estBody(ca, "Access points")
	body["validityDays"], body["renewalDays"] = 2, 1
	p := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + p["id"].(string)
	d := newESTDevice(w, srv, p["url"].(string), "ap.lab.example.test")
	secret := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{d.name}})["challenge"].(string)
	status, first := d.send("simpleenroll", secret)
	if status != http.StatusOK {
		t.Fatalf("first: %d", status)
	}
	cert := scepHistory(admin, path)[0]["certificateId"].(string)
	d.use(first)
	deviceWarning(w, cert, "", "", 0)
	w.clk.Set(first.NotAfter.Add(-14 * time.Hour))
	deviceWarning(w, cert, "EST", "attempts", 1)
	admin = w.admin()
	// Listener diagnostics can be read only with the same permission as
	// unassigned attempts. The source address alone never identifies a leaf.
	const peer = "192.0.2.1:1234"
	matched := func(c *client) bool {
		a := openAlertFor(c, cert, "expiring")
		cause := a["cause"].(map[string]any)
		return strings.Contains(cause["summary"].(string), "handshake") && strings.Contains(cause["evidence"].(map[string]any)["detail"].(string), "handshake")
	}
	w.app.API.Unmatched.KeyFailure(w.clk.Now(), peer, pki.Fingerprint(srv.Certificate()))
	if matched(admin) {
		t.Error("another leaf attributed to this device")
	}
	w.app.API.Unmatched.KeyFailure(w.clk.Now(), peer, pki.Fingerprint(first))
	if !matched(admin) || matched(w.user("viewer")) {
		t.Error("wrong audience for an unassigned handshake failure")
	}
	for _, reader := range []*client{admin, w.user("viewer")} {
		detail := reader.must(200, "GET", "/api/v1/certificates/"+cert, nil)
		cause := detail["trouble"].(map[string]any)["cause"].(map[string]any)
		if cause["page"] != "settings/scep/"+p["id"].(string) || strings.Contains(cause["summary"].(string), "handshake") != (reader == admin) {
			t.Errorf("certificate alert for reader: %v", cause)
		}
	}
	body["enabled"] = false
	admin.must(200, "PUT", path, body)
	deviceWarning(w, cert, "off", "profile", 1)
	body["enabled"] = true
	admin.must(200, "PUT", path, body)
	// The simulated issuing CA has no active signing certificate.
	w.exec("UPDATE issuing_ca_generations SET active=0 WHERE ca_profile_id=?", ca)
	if status, _ := d.send("simplereenroll", ""); status < 400 || w.versionCount() != 1 {
		t.Fatalf("missing CA: %d", status)
	}
	deviceWarning(w, cert, "CA", "CA", 1)
	w.exec("UPDATE issuing_ca_generations SET active=1 WHERE ca_profile_id=?", ca)
	status, second := d.send("simplereenroll", "")
	if status != http.StatusOK || bytes.Equal(first.RawSubjectPublicKeyInfo, second.RawSubjectPublicKeyInfo) {
		t.Fatalf("renewal: %d", status)
	}
	deviceWarning(w, cert, "", "", 0)
	d.use(second)
	w.clk.Set(second.NotAfter.Add(-13 * time.Hour))
	deviceWarning(w, cert, "EST", "attempts", 2)
	w.clk.Set(second.NotAfter.Add(time.Hour))
	deviceWarning(w, cert, "ended", "again", 2)
	if status, _ := d.send("simplereenroll", ""); status != http.StatusForbidden || w.versionCount() != 2 {
		t.Fatalf("after expiry: %d", status)
	}
}

func TestDeviceRenewalWindowNotice(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true, noCA: true, noDev: true})
	srv := enableEST(w)
	admin := w.admin()
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Network CA", "environment": "lab"}))
	body := estBody(ca, "Access points")
	body["renewalDays"] = 6
	p := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + p["id"].(string)
	d := newESTDevice(w, srv, p["url"].(string), "ap.lab.example.test")
	secret := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{d.name}})["challenge"].(string)
	status, first := d.send("simpleenroll", secret)
	if status != http.StatusOK {
		t.Fatalf("enrollment: %d", status)
	}
	cert := scepHistory(admin, path)[0]["certificateId"].(string)
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	ch := id(w, admin.must(201, "POST", channelPath, webhookInput("Warnings", h, "")))
	for _, r := range objects(admin.must(200, "GET", rulePath, nil)["rules"]) {
		admin.must(204, "DELETE", rulePath+"/"+r["id"].(string), nil)
	}
	admin.must(201, "POST", rulePath, map[string]any{"name": "Device warnings", "events": []string{notify.Warning}, "delivery": notify.Immediately, "certificate_ids": []string{cert}, "channel_ids": []string{ch}})
	check := func(want int, next string) {
		t.Helper()
		notifyTick(w)
		var messages []notify.Message
		for _, req := range h.Requests() {
			var m notify.Message
			if err := json.Unmarshal(req.Body, &m); err != nil {
				t.Fatal(err)
			}
			if m.Event == notify.Warning && m.Cause.Code == "expiring" {
				messages = append(messages, m)
			}
		}
		if len(messages) != want {
			t.Fatalf("got %d warnings, want %d", len(messages), want)
		}
		if !strings.Contains(messages[want-1].NextAction, next) {
			t.Errorf("last advice: %s", messages[want-1].NextAction)
		}
	}
	w.clk.Set(first.NotAfter.Add(-9 * 24 * time.Hour))
	deviceWarning(w, cert, "window", "window", 1)
	check(1, "If it does not, check Enrollments.")
	// Simulate the evidence stored before window notifications existed.
	w.exec("UPDATE alerts SET renewal_evidence=json_remove(renewal_evidence,'$.deviceWindow') WHERE object_id=? AND condition='expiring'", cert)
	w.restart()
	w.clk.Set(first.NotAfter.Add(-5 * 24 * time.Hour))
	deviceWarning(w, cert, "EST", "attempts", 1)
	check(2, "attempts")
	w.restart()
	w.app.Service.ESTOrigin = srv.URL
	enableSCEP(w)
	deviceWarning(w, cert, "EST", "attempts", 1)
	// Changing the window back and forth must not send another notice.
	admin = w.admin()
	body["renewalDays"] = 3
	admin.must(200, "PUT", path, body)
	deviceWarning(w, cert, "window", "window", 1)
	w.clk.Set(first.NotAfter.Add(-2 * 24 * time.Hour))
	deviceWarning(w, cert, "EST", "attempts", 1)
	body["enabled"] = false
	admin = w.admin()
	admin.must(200, "PUT", path, body)
	deviceWarning(w, cert, "off", "profile", 1)
	w.clk.Set(first.NotAfter.Add(time.Hour))
	deviceWarning(w, cert, "ended", "profile", 1)
	check(2, "attempts")
}

func TestSCEPDeviceRenewalWarning(t *testing.T) {
	for _, scenario := range []string{"static", "intune", "intune-refusal"} {
		t.Run(scenario, func(t *testing.T) {
			auth, _, _ := strings.Cut(scenario, "-")
			w := newWorldWith(t, worldOptions{loopback: true, noCA: true, noDev: true})
			w.clk.StepBack(40 * time.Hour) // CMS signing time must be inside the first certificate
			var service *intunedouble.Double
			if auth == "intune" {
				service = intunedouble.Start(t, w.clk)
				w.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: w.clk, Test: service.Network()}
			}
			enableSCEP(w)
			admin := w.admin()
			ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Office CA", "environment": "lab"}))
			body := scepBody(ca, "Laptops", auth)
			body["validityDays"], body["renewalDays"] = 2, 1
			if service != nil {
				body["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}
			}
			p := admin.must(201, "POST", scepProfiles, body)
			path := scepProfiles + "/" + p["id"].(string)
			const name = "laptop.lab.example.test"
			challenge, _ := p["challenge"].(string)
			nextStep := "attempts"
			if service != nil {
				service.Register(p["intuneCertificate"].(map[string]any)["pem"].(string))
				challenge, nextStep = "first", "Intune"
				service.Issue(challenge, name)
			}
			d := newSCEPDevice(w, p["url"].(string))
			first := d.enroll(name, challenge)
			if first.PKIStatus != wire.SUCCESS {
				t.Fatal("no first certificate")
			}
			d.cert = first.Certificate
			cert := scepHistory(admin, path)[0]["certificateId"].(string)
			w.clk.Set(d.cert.NotAfter.Add(-14 * time.Hour))
			deviceWarning(w, cert, "SCEP", nextStep, 1)
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			challenge = ""
			if service != nil {
				if d.send(wire.RenewalReq, key, name, "refused").PKIStatus != wire.FAILURE || w.versionCount() != 1 {
					t.Fatal("bad challenge renewed")
				}
				deviceWarning(w, cert, "SCEP", nextStep, 1)
				challenge = "second"
				service.Issue(challenge, name)
			}
			// Start the summary period just before the renewal.
			h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
			admin = w.admin()
			ch := id(w, admin.must(201, "POST", channelPath, webhookInput("Renewals", h, "")))
			admin.must(201, "POST", rulePath, map[string]any{"name": "Issued", "events": []string{notify.Success}, "channel_ids": []string{ch}, "delivery": notify.Immediately})
			if service != nil {
				const report = "successNotification"
				older := func() {
					t.Helper()
					detail := admin.must(200, "GET", "/api/v1/certificates/"+cert, nil)
					cause := detail["trouble"].(map[string]any)["cause"].(map[string]any)
					if cause["evidence"].(map[string]any)["expiresAt"] != first.Certificate.NotAfter.UTC().Format(time.RFC3339) || detail["currentVersion"] != float64(2) {
						t.Error("wrong device expiry or inventory version")
					}
				}
				if scenario == "intune-refusal" {
					service.Answer(report, "ChallengeExpired")
					if d.send(wire.RenewalReq, key, name, challenge).PKIStatus != wire.FAILURE || w.versionCount() != 2 {
						t.Fatal("expected a withheld renewal")
					}
					deviceWarning(w, cert, "did not accept", "challenge", 1)
					older()
					w.clk.Set(first.Certificate.NotAfter.Add(time.Hour))
					deviceWarning(w, cert, "ended", "challenge", 1)
					return
				}
				service.Fail(report, http.StatusBadGateway)
				if d.send(wire.RenewalReq, key, name, challenge).PKIStatus != wire.PENDING || w.versionCount() != 2 {
					t.Fatal("expected a pending renewal")
				}
				deviceWarning(w, cert, "pending", "Enrollments", 1)
				older()
				service.Fail(report, 0)
				if err := w.app.Service.SCEP.Sweep(w.ctx); err != nil {
					t.Fatal(err)
				}
			}
			reply := d.send(wire.RenewalReq, key, name, challenge)
			if reply.PKIStatus != wire.SUCCESS || !reply.Certificate.PublicKey.(*rsa.PublicKey).Equal(key.Public()) || w.versionCount() != 2 {
				t.Fatal("no replacement on new key")
			}
			if service != nil && scepHistory(admin, path)[0]["report"] != "sent" {
				t.Fatal("missing report to Intune")
			}
			deviceWarning(w, cert, "", "", 0)
			notifyTick(w)
			w.clk.Set(reply.Certificate.NotAfter.Add(-12 * time.Hour))
			deviceWarning(w, cert, "SCEP", nextStep, 2)
			rules, err := w.app.Service.Notifications.Rules(w.ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rules {
				if r.NextAt != nil {
					w.clk.Set(*r.NextAt)
				}
			}
			notifyTick(w)
			var successes, summaries int
			for _, req := range h.Requests() {
				var m notify.Message
				if err := json.Unmarshal(req.Body, &m); err != nil {
					t.Fatal(err)
				}
				if m.Event == notify.Success {
					successes++
					if m.Cause.Code != "device_certificate_issued" || !strings.Contains(m.Cause.Summary, "installation") || !strings.Contains(m.NextAction, "device") {
						t.Errorf("success: %s %s", m.Cause.Code, m.Cause.Summary)
					}
				}
				if m.Summary != nil {
					for _, item := range m.Summary.Renewals {
						summaries++
						if !strings.Contains(item.Detail, "installation") || strings.Contains(item.Detail, "verified") {
							t.Errorf("digest: %s", item.Detail)
						}
					}
				}
			}
			if successes != 1 || summaries != 1 {
				t.Errorf("got %d immediate and %d summary items", successes, summaries)
			}
			if service == nil {
				nextStep = "again"
			}
			if end := reply.Certificate.NotAfter.Add(time.Hour); w.clk.Now().Before(end) {
				w.clk.Set(end)
			}
			deviceWarning(w, cert, "ended", nextStep, 2)
		})
	}
}
