package e2e_test

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"strconv"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

var refusedByCA = pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondWith, Times: 100, Status: 400,
	Body: `{"type":"urn:ietf:params:acme:error:rejectedIdentifier","status":400,"detail":"policy forbids this name"}`}

func (w *world) openIssuanceAlerts() int {
	w.t.Helper()
	return w.count("SELECT count(*) FROM alerts WHERE condition='issuance_failed' AND state='open'")
}

// A device keeps asking after the public CA refused its order. It gets the
// refusal, and the CA gets another order only after an hour, then after two. A
// corrected CA serves the device without a person.
func TestESTRefusedOrderIsRepeatedWithGrowingWaits(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	srv := enableEST(w)
	admin := w.admin()
	body := publicBody(w, "Public gateways", "one_time")
	body["protocol"], body["maxPerHour"] = "est", 1
	created := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + created["id"].(string)
	secret := func(names ...string) string {
		return admin.must(201, "POST", path+"/challenges", map[string]any{"names": names})["challenge"].(string)
	}
	const name = "gateway.lab.example.test"
	first := secret(name)
	d := newESTDevice(w, srv, created["url"].(string), name)
	orders := func(want int) {
		t.Helper()
		if n := w.ca.Requests(pebbletest.PathNewOrder); n != want {
			t.Fatalf("%d orders, want %d\n%s", n, want, w.jobs())
		}
	}
	step := func(want int) {
		t.Helper()
		if status, _ := d.send("simpleenroll", first); status != want {
			t.Fatalf("simpleenroll = %d, want %d\n%s", status, want, w.jobs())
		}
	}
	w.ca.Inject(refusedByCA)
	step(http.StatusAccepted)
	w.drive()
	for range 3 {
		step(http.StatusForbidden)
		w.drive()
	}
	orders(1)
	if h := scepHistory(admin, path); len(h) != 1 || h[0]["state"] != "refused" || h[0]["cause"] != "acme_order" || w.openIssuanceAlerts() != 1 {
		t.Fatalf("%d alerts, history = %v", w.openIssuanceAlerts(), h)
	}
	// The refused order counts towards the hourly limit of the profile.
	other := newESTDevice(w, srv, created["url"].(string), "other.lab.example.test")
	if status, _ := other.send("simpleenroll", secret("other.lab.example.test")); status != http.StatusTooManyRequests {
		t.Fatalf("a second order within the hour = %d", status)
	}
	w.clk.Advance(59 * time.Minute)
	step(http.StatusForbidden)
	orders(1)
	w.clk.Advance(2 * time.Minute)
	step(http.StatusAccepted)
	w.drive()
	step(http.StatusForbidden)
	orders(2)
	if n := w.openIssuanceAlerts(); n != 1 {
		t.Fatalf("%d alerts after the second refusal", n)
	}
	w.clk.Advance(110 * time.Minute)
	step(http.StatusForbidden)
	orders(2)

	w.ca.ClearFaults()
	w.clk.Advance(11 * time.Minute)
	step(http.StatusAccepted)
	w.drive()
	status, _ := d.send("simpleenroll", first)
	if status != http.StatusOK || w.openIssuanceAlerts() != 0 {
		t.Fatalf("after the CA was corrected: %d, %d alerts\n%s", status, w.openIssuanceAlerts(), w.jobs())
	}
	orders(3)
}

// A device that was switched off finds its order again some days after the
// secret expired, but not forever.
func TestESTRefusedOrderResumesForAWeekAfterTheSecretExpired(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	srv := enableEST(w)
	admin := w.admin()
	body := publicBody(w, "Public gateways", "one_time")
	body["protocol"] = "est"
	created := admin.must(201, "POST", scepProfiles, body)
	secret := admin.must(201, "POST", scepProfiles+"/"+created["id"].(string)+"/challenges", map[string]any{"names": []string{"gateway.lab.example.test"}, "validMinutes": 60})["challenge"].(string)
	d := newESTDevice(w, srv, created["url"].(string), "gateway.lab.example.test")
	w.ca.Inject(refusedByCA)
	for _, step := range []struct {
		wait time.Duration
		want int
	}{{0, http.StatusAccepted}, {6 * 24 * time.Hour, http.StatusAccepted}, {2 * 24 * time.Hour, http.StatusUnauthorized}} {
		w.clk.Advance(step.wait)
		if status, _ := d.send("simpleenroll", secret); status != step.want {
			t.Fatalf("after %s: %d, want %d", step.wait, status, step.want)
		}
		w.drive()
	}
}

// The answer says how long to wait. A new secret shows that a person took care
// of the device, so it does not wait.
func TestESTANewSecretOrdersAtOnce(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	srv := enableEST(w)
	admin := w.admin()
	body := publicBody(w, "Public gateways", "one_time")
	body["protocol"] = "est"
	created := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + created["id"].(string)
	const name = "gateway.lab.example.test"
	secret := func(uses int) string {
		return admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{name}, "maxUses": uses})["challenge"].(string)
	}
	several := secret(5)
	d := newESTDevice(w, srv, created["url"].(string), name)
	w.ca.Inject(refusedByCA)
	if status, _ := d.send("simpleenroll", several); status != http.StatusAccepted {
		t.Fatalf("simpleenroll = %d", status)
	}
	w.drive()
	w.ca.ClearFaults()
	d.newKey() // some clients create one for each attempt
	if status, _ := d.send("simpleenroll", several); status != http.StatusForbidden || w.ca.Requests(pebbletest.PathNewOrder) != 1 {
		t.Fatalf("a new key for the same names = %d", status)
	}
	status, header, _ := d.call(http.MethodPost, "simpleenroll", several, d.request())
	if wait, err := strconv.Atoi(header.Get("Retry-After")); status != http.StatusForbidden || err != nil || wait < 3500 || wait > 3600 {
		t.Fatalf("answer = %d, Retry-After %q", status, header.Get("Retry-After"))
	}
	fresh := secret(1)
	if status, _ := d.send("simpleenroll", fresh); status != http.StatusAccepted {
		t.Fatalf("with a new secret = %d", status)
	}
	w.drive()
	if status, _ := d.send("simpleenroll", fresh); status != http.StatusOK {
		t.Fatalf("after the order = %d\n%s", status, w.jobs())
	}
}

func TestSCEPRefusedOrderIsRepeatedWithGrowingWaits(t *testing.T) {
	w, admin := publicSCEP(t)
	created := admin.must(201, "POST", scepProfiles, publicBody(w, "Public printers", "one_time"))
	path := scepProfiles + "/" + created["id"].(string)
	const name = "printer.lab.example.test"
	challenge := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
	device := newSCEPDevice(w, created["url"].(string))
	want := func(reply *wire.PKIMessage, status wire.PKIStatus, orders int) {
		t.Helper()
		if n := w.ca.Requests(pebbletest.PathNewOrder); reply.PKIStatus != status || n != orders {
			t.Fatalf("answer %v %v with %d orders, want %v with %d\n%s", reply.PKIStatus, reply.FailInfo, n, status, orders, w.jobs())
		}
	}
	w.ca.Inject(refusedByCA)
	want(device.enroll(name, challenge), wire.PENDING, 0)
	w.drive()
	want(device.enroll(name, challenge), wire.FAILURE, 1)
	w.ca.ClearFaults()
	want(device.enroll(name, challenge), wire.FAILURE, 1)
	w.clk.Advance(61 * time.Minute)
	want(device.enroll(name, challenge), wire.PENDING, 1)
	w.drive()
	want(device.enroll(name, challenge), wire.SUCCESS, 2)
}

func TestRefusedRenewalsAreRepeatedWithGrowingWaits(t *testing.T) {
	renewals(t, func(w *world, renew func(names ...string) string) {
		w.ca.Inject(refusedByCA)
		before := w.ca.Requests(pebbletest.PathNewOrder)
		step := func(want string, orders int) {
			w.t.Helper()
			if got := renew(); got != want || w.ca.Requests(pebbletest.PathNewOrder)-before != orders {
				w.t.Fatalf("answer %s with %d orders, want %s with %d\n%s", got, w.ca.Requests(pebbletest.PathNewOrder)-before, want, orders, w.jobs())
			}
			w.drive()
		}
		step("waits", 0)
		step("refused", 1)
		step("refused", 1)
		if n := w.openIssuanceAlerts(); n != 1 {
			w.t.Fatalf("%d alerts", n)
		}
		w.clk.Advance(61 * time.Minute)
		step("waits", 1)
		step("refused", 2)
		w.clk.Advance(61 * time.Minute)
		step("refused", 2)
		w.ca.ClearFaults()
		w.clk.Advance(time.Hour)
		step("waits", 2)
		step("issued", 3)
	})
}

// A profile with a limit of two has the first certificate and the refused
// renewal, so another device waits until the hour is over.
func TestARefusedRenewalCountsForTheHourlyLimit(t *testing.T) {
	w, admin := publicSCEP(t)
	body := publicBody(w, "Public printers", "one_time")
	body["maxPerHour"] = 2
	created := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + created["id"].(string)
	enroll := func(d *scepDevice, name, challenge string) *wire.PKIMessage {
		d.enroll(name, challenge)
		w.drive()
		return d.enroll(name, challenge)
	}
	challenge := func(name string) string {
		return admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
	}
	d := newSCEPDevice(w, created["url"].(string))
	reply := enroll(d, "one.lab.example.test", challenge("one.lab.example.test"))
	if reply.PKIStatus != wire.SUCCESS {
		t.Fatalf("no certificate\n%s", w.jobs())
	}
	d.cert = reply.Certificate
	next, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	w.ca.Inject(refusedByCA)
	d.send(wire.RenewalReq, next, "one.lab.example.test", "")
	w.drive()
	if reply := d.send(wire.RenewalReq, next, "one.lab.example.test", ""); reply.PKIStatus != wire.FAILURE {
		t.Fatalf("the refused renewal answers %v", reply.PKIStatus)
	}
	w.ca.ClearFaults()
	other, secret := newSCEPDevice(w, created["url"].(string)), challenge("two.lab.example.test")
	if reply := enroll(other, "two.lab.example.test", secret); reply.PKIStatus != wire.FAILURE || scepHistory(admin, path)[0]["cause"] != "limit" {
		t.Fatalf("a third order within the hour = %v, %v", reply.PKIStatus, scepHistory(admin, path)[0])
	}
	w.clk.Advance(61 * time.Minute)
	if reply := enroll(other, "two.lab.example.test", secret); reply.PKIStatus != wire.SUCCESS {
		t.Fatalf("after the hour = %v\n%s", reply.PKIStatus, w.jobs())
	}
}

// Many clients keep their key, sign with the certificate they have and poll. The
// poll tells them about the refusal. A new challenge orders at once.
func TestSCEPNewChallengeEndsTheWaitOfARenewal(t *testing.T) {
	w, admin := publicSCEP(t)
	created := admin.must(201, "POST", scepProfiles, publicBody(w, "Public servers", "one_time"))
	const name = "server.lab.example.test"
	challenge := func() string {
		return admin.must(201, "POST", scepProfiles+"/"+created["id"].(string)+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
	}
	d := newSCEPDevice(w, created["url"].(string))
	want := func(reply *wire.PKIMessage, status wire.PKIStatus, orders int) {
		t.Helper()
		if n := w.ca.Requests(pebbletest.PathNewOrder); reply.PKIStatus != status || n != orders {
			t.Fatalf("answer %v with %d orders, want %v with %d\n%s", reply.PKIStatus, n, status, orders, w.jobs())
		}
	}
	poll := func() *wire.PKIMessage { return d.send(wire.CertPoll, d.key, name, "") }
	want(d.enroll(name, challenge()), wire.PENDING, 0)
	w.drive()
	first := poll()
	want(first, wire.SUCCESS, 1)
	d.cert = first.Certificate

	w.ca.Inject(refusedByCA)
	want(d.send(wire.RenewalReq, d.key, name, ""), wire.PENDING, 1)
	want(poll(), wire.PENDING, 1)
	w.drive()
	want(poll(), wire.FAILURE, 2)
	want(d.send(wire.RenewalReq, d.key, name, ""), wire.FAILURE, 2)
	second := challenge()
	want(d.enroll(name, second), wire.PENDING, 2)
	w.drive()
	want(poll(), wire.FAILURE, 3)
	want(d.enroll(name, second), wire.FAILURE, 3) // the same challenge waits
	w.ca.ClearFaults()
	third := challenge()
	want(d.enroll(name, third), wire.PENDING, 3)
	w.drive()
	next := poll()
	want(next, wire.SUCCESS, 4)
	if next.Certificate.Equal(first.Certificate) {
		t.Fatal("the poll returned the old certificate")
	}
	again := d.enroll(name, third)
	want(again, wire.SUCCESS, 4)
	if !again.Certificate.Equal(next.Certificate) {
		t.Fatal("the repeated request got another certificate")
	}
}

func TestANewIntuneChallengeEndsTheWait(t *testing.T) {
	w := newWorld(t)
	w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	w.configure(options{noBinding: true})
	service := intunedouble.Start(t, w.clk)
	w.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: w.clk, Test: service.Network()}
	enableSCEP(w)
	admin := w.admin()
	body := publicBody(w, "Managed servers", "intune")
	body["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}
	created := admin.must(201, "POST", scepProfiles, body)
	service.Register(created["intuneCertificate"].(map[string]any)["pem"].(string))
	const name = "laptop.lab.example.test"
	for _, c := range []string{"first", "second"} {
		service.Issue(c, name)
	}
	url := created["url"].(string)
	want := func(d *scepDevice, challenge string, status wire.PKIStatus, orders int) {
		t.Helper()
		reply := d.enroll(name, challenge)
		if n := w.ca.Requests(pebbletest.PathNewOrder); reply.PKIStatus != status || n != orders {
			t.Fatalf("%s: answer %v with %d orders, want %v with %d\n%s", challenge, reply.PKIStatus, n, status, orders, w.jobs())
		}
		w.drive()
	}
	d, other := newSCEPDevice(w, url), newSCEPDevice(w, url)
	w.ca.Inject(refusedByCA)
	want(d, "first", wire.PENDING, 0)
	want(d, "first", wire.FAILURE, 1)
	want(other, "first", wire.FAILURE, 1) // some platforms make a new key for each attempt
	want(d, "invented", wire.FAILURE, 1)
	w.ca.ClearFaults()
	want(d, "second", wire.PENDING, 1)
	want(d, "second", wire.SUCCESS, 2)
}

// Many devices keep sending the challenge from their configuration. If its only
// order was refused, it must not end the renewals of the device.
func TestARefusedChallengeDoesNotEndTheRenewals(t *testing.T) {
	const name = "device.lab.example.test"
	w, admin := publicSCEP(t)
	created := admin.must(201, "POST", scepProfiles, publicBody(w, "Public printers", "one_time"))
	challenge := func() string {
		return w.admin().must(201, "POST", scepProfiles+"/"+created["id"].(string)+"/challenges", map[string]any{"names": []string{name}, "validMinutes": 60})["challenge"].(string)
	}
	d := newSCEPDevice(w, created["url"].(string))
	d.enroll(name, challenge())
	w.drive()
	d.cert = d.send(wire.CertPoll, d.key, name, "").Certificate
	if d.cert == nil {
		t.Fatalf("no certificate\n%s", w.jobs())
	}
	w.ca.Inject(refusedByCA)
	spent := challenge()
	d.enroll(name, spent)
	w.drive()
	if reply := d.send(wire.CertPoll, d.key, name, ""); reply.PKIStatus != wire.FAILURE {
		t.Fatalf("poll after the refusal = %v", reply.PKIStatus)
	}
	w.ca.ClearFaults()
	w.clk.Advance(8 * 24 * time.Hour) // the challenge can no longer be used again
	for i := range 2 {
		if reply := d.enroll(name, spent); reply.PKIStatus != wire.PENDING {
			t.Fatalf("renewal %d with the old challenge = %v %v", i, reply.PKIStatus, scepHistory(w.admin(), scepProfiles+"/"+created["id"].(string))[0]["cause"])
		}
		w.drive()
		reply := d.send(wire.CertPoll, d.key, name, "")
		if reply.PKIStatus != wire.SUCCESS || reply.Certificate.Equal(d.cert) {
			t.Fatalf("poll %d = %v\n%s", i, reply.PKIStatus, w.jobs())
		}
		d.cert = reply.Certificate
		w.clk.Advance(d.cert.NotAfter.Sub(w.clk.Now()) - 5*24*time.Hour)
	}
}

// The device would otherwise wait for a certificate that it did not ask for.
func TestOtherNamesAreRefusedWhileARenewalWaits(t *testing.T) {
	renewals(t, func(w *world, renew func(names ...string) string) {
		if first, other, again := renew(), renew("more.lab.example.test"), renew(); first != "waits" || other != "refused" || again != "waits" {
			w.t.Fatalf("answers = %s, %s, %s", first, other, again)
		}
	})
}

// renewals runs check for a device of each protocol that got a certificate from
// the public CA. renew asks for the next one, always with the same new key.
func renewals(t *testing.T, check func(w *world, renew func(names ...string) string)) {
	const name = "device.lab.example.test"
	t.Run("EST", func(t *testing.T) {
		w := newWorld(t)
		w.configure(options{noBinding: true})
		srv := enableEST(w)
		admin := w.admin()
		body := publicBody(w, "Public gateways", "one_time")
		body["protocol"] = "est"
		created := admin.must(201, "POST", scepProfiles, body)
		secret := admin.must(201, "POST", scepProfiles+"/"+created["id"].(string)+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
		d := newESTDevice(w, srv, created["url"].(string), name)
		d.send("simpleenroll", secret)
		w.drive()
		_, cert := d.send("simpleenroll", secret)
		if cert == nil {
			t.Fatalf("no certificate\n%s", w.jobs())
		}
		d.use(cert)
		check(w, func(names ...string) string {
			status, _ := d.send("simplereenroll", "", names...)
			switch status {
			case http.StatusOK:
				return "issued"
			case http.StatusAccepted:
				return "waits"
			case http.StatusBadRequest, http.StatusForbidden:
				return "refused"
			}
			return strconv.Itoa(status)
		})
	})
	t.Run("SCEP", func(t *testing.T) {
		w, admin := publicSCEP(t)
		created := admin.must(201, "POST", scepProfiles, publicBody(w, "Public printers", "one_time"))
		challenge := admin.must(201, "POST", scepProfiles+"/"+created["id"].(string)+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
		device := newSCEPDevice(w, created["url"].(string))
		device.enroll(name, challenge)
		w.drive()
		reply := device.enroll(name, challenge)
		if reply.PKIStatus != wire.SUCCESS {
			t.Fatalf("no certificate\n%s", w.jobs())
		}
		device.cert = reply.Certificate
		next, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		check(w, func(names ...string) string {
			reply := device.send(wire.RenewalReq, next, append(names, name)[0], "")
			return map[wire.PKIStatus]string{wire.SUCCESS: "issued", wire.PENDING: "waits", wire.FAILURE: "refused"}[reply.PKIStatus]
		})
	})
}
