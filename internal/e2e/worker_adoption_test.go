package e2e_test

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
)

// Bulk enrollment codes and code-free adoption: an administrator hands one code
// to many hosts, or an agent asks to be adopted without any code. Either way
// a host gets no client certificate until an administrator has compared its key
// fingerprint.

const (
	enrollmentCodes = "/api/v1/hosts/enrollment-codes"
	// Field names of the host view for how a host asked to be enrolled.
	fieldEnrollmentMethod = "enrollmentMethod"
	fieldBulkCodeName     = "bulkCodeName"
)

// refillBootstrap waits out the per-source bootstrap allowance that enrol and
// claim share, so a test can make more than one burst of requests.
func refillBootstrap(w *world) { w.clk.Advance(time.Minute) }

func wantRefusal(t *testing.T, what string, status int) {
	t.Helper()
	if status < 400 || status > 499 {
		t.Fatalf("%s: status %d, want a refusal (4xx)", what, status)
	}
}

func wantWorkerRefusal(t *testing.T, what string, status int, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	wantRefusal(t, what, status)
}

func newWorkerDouble(t *testing.T, w *world, s *httptest.Server, name string) *workerdouble.Double {
	t.Helper()
	d, err := workerdouble.New(s.URL, name, w.app.CA.Certificate(), w.clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// createEnrollmentCode creates a bulk code and returns the view and the code,
// which the console shows this once.
func createEnrollmentCode(t *testing.T, c *client, body map[string]any) (map[string]any, string) {
	t.Helper()
	out := c.must(201, "POST", enrollmentCodes, body)
	code, _ := out["code"].(string)
	if len(code) != 43 {
		t.Fatalf("enrollment code is %d characters, want 43", len(code))
	}
	if id, _ := out["id"].(string); id == "" {
		t.Fatal("enrollment code has no id")
	}
	for _, k := range []string{"name", "environment"} {
		if out[k] != body[k] {
			t.Fatalf("enrollment code %s = %v, want %v", k, out[k], body[k])
		}
	}
	if _, err := time.Parse(time.RFC3339, str(out["createdAt"])); err != nil {
		t.Fatalf("enrollment code createdAt %v: %v", out["createdAt"], err)
	}
	if out["uses"] != float64(0) {
		t.Fatalf("new enrollment code has uses %v", out["uses"])
	}
	if str(out["revokedAt"]) != "" {
		t.Fatalf("new enrollment code is revoked: %v", out["revokedAt"])
	}
	return out, code
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// listedCode returns the listed entry for id and checks that no entry carries
// a code.
func listedCode(t *testing.T, c *client, id, code string) map[string]any {
	t.Helper()
	var found map[string]any
	for _, item := range objects(c.must(200, "GET", enrollmentCodes, nil)["items"]) {
		if _, ok := item["code"]; ok {
			t.Fatal("enrollment code list carries a code")
		}
		for k, v := range item {
			if s, ok := v.(string); ok && code != "" && strings.Contains(s, code) {
				t.Fatalf("enrollment code list carries the code in %s", k)
			}
		}
		if item["id"] == id {
			found = item
		}
	}
	if found == nil {
		t.Fatalf("enrollment code %s is not listed", id)
	}
	return found
}

func hostView(t *testing.T, w *world, id string) map[string]any {
	t.Helper()
	return w.admin().must(200, "GET", "/api/v1/hosts/"+id, nil)
}

// wantPendingWithoutCertificate checks that the host waits for confirmation and
// that the channel gives it nothing to work with.
func wantPendingWithoutCertificate(t *testing.T, w *world, d *workerdouble.Double) {
	t.Helper()
	if h := hostView(t, w, d.ID); h["state"] != "pending" {
		t.Fatalf("host %s is %v before confirmation, want pending", d.ID, h["state"])
	}
	status, raw, err := d.Request(w.ctx, workerPrefix+"claim", map[string]string{"receipt": d.Receipt}, nil)
	wantWorkerStatus(t, 202, status, err)
	if strings.Contains(string(raw), "certificate") {
		t.Fatal("pending host was given a certificate")
	}
	if d.Peer.Leaf != nil {
		t.Fatal("double holds a client certificate before confirmation")
	}
	status, _, err = d.Request(w.ctx, workerPrefix+"poll", struct{}{}, nil)
	wantWorkerStatus(t, 401, status, err)
}

func TestBulkEnrollmentCodeLifecycle(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	s := workerServer(t, w)
	admin := w.admin()

	view, code := createEnrollmentCode(t, admin, map[string]any{"name": "Lab rollout", "environment": "lab"})
	codeID := view["id"].(string)
	if str(view["expiresAt"]) != "" {
		t.Fatalf("code without expiry has expiresAt %v", view["expiresAt"])
	}
	if listed := listedCode(t, admin, codeID, code); listed["uses"] != float64(0) || listed["name"] != "Lab rollout" || listed["environment"] != "lab" {
		t.Fatalf("listed code does not match the created one: %v", listed)
	}

	// The same code enrols more than one host; each waits for review.
	first := newWorkerDouble(t, w, s, "bulk-one.lab.test")
	second := newWorkerDouble(t, w, s, "bulk-two.lab.test")
	for _, d := range []*workerdouble.Double{first, second} {
		refillBootstrap(w)
		status, err := d.Enrol(w.ctx, code)
		wantWorkerStatus(t, 202, status, err)
		h := hostView(t, w, d.ID)
		if h[fieldEnrollmentMethod] != "bulk" || h[fieldBulkCodeName] != "Lab rollout" || h["environment"] != "lab" || h["hostname"] != d.Name {
			t.Fatalf("bulk-enrolled host view: %v", h)
		}
		wantPendingWithoutCertificate(t, w, d)
	}
	if listed := listedCode(t, admin, codeID, code); listed["uses"] != float64(2) {
		t.Fatalf("code used by two hosts lists uses %v", listed["uses"])
	}

	// Confirmation by fingerprint is unchanged for bulk hosts: no environment
	// is asked, it comes from the code.
	refillBootstrap(w)
	status, _ := admin.do("POST", "/api/v1/hosts/"+first.ID+"/confirm", map[string]string{"fingerprint": strings.Repeat("0", 64)}, nil)
	wantRefusal(t, "confirm with another fingerprint", status)
	wantPendingWithoutCertificate(t, w, first)
	confirmed := admin.must(200, "POST", "/api/v1/hosts/"+first.ID+"/confirm", map[string]string{"fingerprint": first.Fingerprint()})
	if confirmed["environment"] != "lab" || confirmed["state"] != "active" {
		t.Fatalf("confirmed bulk host: %v", confirmed)
	}
	status, err := first.Claim(w.ctx)
	wantWorkerStatus(t, 200, status, err)
	_, status, err = first.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)

	// Rejecting the other bulk request leaves it without a certificate.
	admin.must(204, "POST", "/api/v1/hosts/"+second.ID+"/reject", nil)
	status, err = second.Claim(w.ctx)
	if err != nil || status == 200 {
		t.Fatalf("rejected bulk host claimed a certificate: %d %v", status, err)
	}

	// Revocation blocks new requests and keeps the record.
	admin.must(204, "DELETE", enrollmentCodes+"/"+codeID, nil)
	listed := listedCode(t, admin, codeID, code)
	if _, err := time.Parse(time.RFC3339, str(listed["revokedAt"])); err != nil {
		t.Fatalf("revoked code revokedAt %v: %v", listed["revokedAt"], err)
	}
	refillBootstrap(w)
	late := newWorkerDouble(t, w, s, "bulk-late.lab.test")
	status, err = late.Enrol(w.ctx, code)
	wantWorkerRefusal(t, "enrol with a revoked code", status, err)
	if late.ID != "" {
		t.Fatal("revoked code created a host")
	}
	if listed := listedCode(t, admin, codeID, code); listed["uses"] != float64(2) {
		t.Fatalf("refused request counted as a use: %v", listed["uses"])
	}
	// The host confirmed before the revocation keeps working.
	_, status, err = first.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)

	// The code was shown once, in the answer that created it.
	admin.must(200, "GET", "/api/v1/hosts", nil)
	admin.must(200, "GET", "/api/v1/audit", nil)
	if n := strings.Count(w.answers.String(), code); n != 1 {
		t.Fatalf("enrollment code appears in %d API answers, want only the one that created it", n)
	}
	if strings.Contains(w.logs.String(), code) {
		t.Fatal("enrollment code is in the logs")
	}
}

func TestBulkEnrollmentCodeExpiresAtItsDeadline(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	s := workerServer(t, w)
	admin := w.admin()

	deadline := w.clk.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	view, code := createEnrollmentCode(t, admin, map[string]any{"name": "Short window", "environment": "lab", "expiresAt": deadline.Format(time.RFC3339)})
	if got, err := time.Parse(time.RFC3339, str(view["expiresAt"])); err != nil || !got.Equal(deadline) {
		t.Fatalf("expiresAt %v, want %s: %v", view["expiresAt"], deadline.Format(time.RFC3339), err)
	}
	codeID := view["id"].(string)

	w.clk.Advance(deadline.Sub(w.clk.Now()) - time.Second)
	before := newWorkerDouble(t, w, s, "before.lab.test")
	status, err := before.Enrol(w.ctx, code)
	wantWorkerStatus(t, 202, status, err)

	w.clk.Advance(deadline.Sub(w.clk.Now()))
	at := newWorkerDouble(t, w, s, "at-deadline.lab.test")
	status, err = at.Enrol(w.ctx, code)
	wantWorkerRefusal(t, "enrol at the deadline", status, err)
	w.clk.Advance(time.Hour)
	status, err = at.Enrol(w.ctx, code)
	wantWorkerRefusal(t, "enrol after the deadline", status, err)

	admin = w.admin() // The original console session expired during the jump.
	listed := listedCode(t, admin, codeID, code)
	if listed["uses"] != float64(1) || str(listed["revokedAt"]) != "" {
		t.Fatalf("expired code: %v", listed)
	}
	// The host that enrolled in time still waits for review.
	wantPendingWithoutCertificate(t, w, before)

	admin.must(204, "DELETE", enrollmentCodes+"/"+codeID+"/record", nil)
	wantDevices(t, "expired bulk code", codesByID(t, admin, enrollmentCodes+"?includeDeleted=true")[codeID], map[string]string{before.ID: "revoked"})
	var wasActive bool
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT json_extract(detail,'$.was_active') FROM audit_log
		WHERE action='worker.bulk_code_deleted' AND object_id=?`, codeID).Scan(&wasActive))
	if wasActive {
		t.Fatal("deletion audit described an expired code as active")
	}

	// A deadline that has passed, or is not a time, is refused.
	for _, expires := range []any{w.clk.Now().UTC().Add(-time.Minute).Format(time.RFC3339), "tomorrow", nil} {
		status, _ := admin.do("POST", enrollmentCodes, map[string]any{"name": "Bad deadline", "environment": "lab", "expiresAt": expires}, nil)
		wantRefusal(t, "create with an invalid expiresAt", status)
	}
}

func TestBulkEnrollmentCodesAreForAdministrators(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	admin, operator, viewer := w.admin(), w.user("operator"), w.user("viewer")

	view, code := createEnrollmentCode(t, admin, map[string]any{"name": strings.Repeat("n", 64), "environment": "lab"})
	codeID := view["id"].(string)
	for name, c := range map[string]*client{"operator": operator, "viewer": viewer} {
		c.must(403, "GET", enrollmentCodes, nil)
		c.must(403, "POST", enrollmentCodes, map[string]any{"name": "By " + name, "environment": "lab"})
		c.must(403, "DELETE", enrollmentCodes+"/"+codeID, nil)
	}
	if listed := listedCode(t, admin, codeID, code); str(listed["revokedAt"]) != "" {
		t.Fatal("a denied role revoked the code")
	}
	if n := len(objects(admin.must(200, "GET", enrollmentCodes, nil)["items"])); n != 1 {
		t.Fatalf("denied roles changed the codes: %d listed", n)
	}

	for what, body := range map[string]map[string]any{
		"name of 65 characters": {"name": strings.Repeat("n", 65), "environment": "lab"},
		"empty name":            {"name": "", "environment": "lab"},
		"no environment":        {"name": "No environment"},
		"unknown environment":   {"name": "Nowhere", "environment": "nowhere"},
	} {
		status, _ := admin.do("POST", enrollmentCodes, body, nil)
		wantRefusal(t, "create with "+what, status)
	}
	if n := len(objects(admin.must(200, "GET", enrollmentCodes, nil)["items"])); n != 1 {
		t.Fatalf("refused creations left codes: %d listed", n)
	}
	if strings.Count(w.answers.String(), code) != 1 {
		t.Fatal("enrollment code appears in more than the answer that created it")
	}
}

func TestCodeFreeAdoptionNeedsEnvironmentAtConfirmation(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	s := workerServer(t, w)
	admin, operator := w.admin(), w.user("operator")

	// Without a code a request has to ask for adoption.
	plain := newWorkerDouble(t, w, s, "plain.lab.test")
	status, err := plain.EnrolWithoutCode(w.ctx)
	wantWorkerRefusal(t, "code-free request without adoption", status, err)

	refillBootstrap(w)
	d := newWorkerDouble(t, w, s, "adopted.lab.test")
	status, err = d.Adopt(w.ctx)
	wantWorkerStatus(t, 202, status, err)
	h := hostView(t, w, d.ID)
	if h[fieldEnrollmentMethod] != "adoption" || str(h[fieldBulkCodeName]) != "" || h["hostname"] != d.Name {
		t.Fatalf("adoption host view: %v", h)
	}
	wantPendingWithoutCertificate(t, w, d)
	status, _ = operator.do("POST", "/api/v1/hosts/"+d.ID+"/inspect", nil, nil)
	wantRefusal(t, "inspect a pending adoption", status)
	operator.must(403, "POST", "/api/v1/hosts/"+d.ID+"/confirm", map[string]string{"fingerprint": d.Fingerprint(), "environment": "lab"})

	// Review must confirm the environment determined from the source address.
	path := "/api/v1/hosts/" + d.ID + "/confirm"
	for what, body := range map[string]map[string]string{
		"no environment":        {"fingerprint": d.Fingerprint()},
		"unknown environment":   {"fingerprint": d.Fingerprint(), "environment": "nowhere"},
		"different environment": {"fingerprint": d.Fingerprint(), "environment": "staging"},
		"another fingerprint":   {"fingerprint": strings.Repeat("0", 64), "environment": "lab"},
	} {
		status, _ := admin.do("POST", path, body, nil)
		wantRefusal(t, "confirm adoption with "+what, status)
	}
	refillBootstrap(w)
	wantPendingWithoutCertificate(t, w, d)

	confirmed := admin.must(200, "POST", path, map[string]string{"fingerprint": d.Fingerprint(), "environment": "lab"})
	if confirmed["environment"] != "lab" || confirmed["state"] != "active" || confirmed["mode"] != "inspect" {
		t.Fatalf("confirmed adoption: %v", confirmed)
	}
	status, err = d.Claim(w.ctx)
	wantWorkerStatus(t, 200, status, err)
	_, status, err = d.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	if h := hostView(t, w, d.ID); h[fieldEnrollmentMethod] != "adoption" || h["environment"] != "lab" || h["mode"] != "inspect" {
		t.Fatalf("adopted host after confirmation: %v", h)
	}
	operator.must(202, "POST", "/api/v1/hosts/"+d.ID+"/inspect", nil)

	// A rejected adoption never gets a certificate.
	refillBootstrap(w)
	other := newWorkerDouble(t, w, s, "unwanted.lab.test")
	status, err = other.Adopt(w.ctx)
	wantWorkerStatus(t, 202, status, err)
	admin.must(204, "POST", "/api/v1/hosts/"+other.ID+"/reject", nil)
	status, err = other.Claim(w.ctx)
	if err != nil || status == 200 {
		t.Fatalf("rejected adoption claimed a certificate: %d %v", status, err)
	}
	status, _ = admin.do("POST", "/api/v1/hosts/"+other.ID+"/confirm", map[string]string{"fingerprint": other.Fingerprint(), "environment": "lab"}, nil)
	wantRefusal(t, "confirm a rejected adoption", status)
}

func TestAdoptionRejectsUnassignedSourceWhenSwitchedOffWithoutCreatingAHost(t *testing.T) {
	w := newWorldWith(t, worldOptions{labNetworks: []string{"127.0.0.1/32"}, productionDevices: []string{"127.0.0.2/32"}, loopback: true})
	w.cfg.DisableUnassignedWorkerAdoption = true
	enableWorkers(w)
	s := workerServer(t, w)
	d := newWorkerDouble(t, w, s, "unassigned.example.test")
	d.Source = "127.0.0.4"
	status, err := d.Adopt(w.ctx)
	wantWorkerStatus(t, 403, status, err)
	if len(objects(w.admin().must(200, "GET", "/api/v1/hosts", nil)["hosts"])) != 0 {
		t.Fatal("address refusal left a pending host")
	}
}

func TestBulkDevicesShowApprovalAndIdentityDeadlines(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	s := workerServer(t, w)
	admin := w.admin()
	item, code := createEnrollmentCode(t, admin, map[string]any{"name": "Temporary fleet", "environment": "lab"})
	id := str(item["id"])
	active := enrol0(t, w, s, "approved.lab.test", code)
	pending := enrol0(t, w, s, "waiting.lab.test", code)
	if active.ID == "" || pending.ID == "" {
		t.Fatal("expected two pending hosts")
	}
	admin.must(200, "POST", "/api/v1/hosts/"+active.ID+"/confirm", map[string]string{"fingerprint": active.Fingerprint()})
	status, err := active.Claim(w.ctx)
	wantWorkerStatus(t, 200, status, err)

	w.clk.Advance(24 * time.Hour)
	wantDevices(t, "approval deadline", codesByID(t, w.admin(), enrollmentCodes)[id],
		map[string]string{active.ID: "active", pending.ID: "request_expired"})
	w.clk.Advance(30 * 24 * time.Hour)
	wantDevices(t, "identity expired", codesByID(t, w.admin(), enrollmentCodes)[id],
		map[string]string{active.ID: "expired", pending.ID: "request_expired"})
}

func TestAdoptionRequiresTheProductionHostApproval(t *testing.T) {
	w := newWorldWith(t, worldOptions{labNetworks: []string{"127.0.0.1/32"}, productionDevices: []string{"127.0.0.2/32"}, loopback: true, workers: true, noCA: true, noDev: true})
	s := workerServer(t, w)
	c := w.admin()
	d := newWorkerDouble(t, w, s, "adoption.example.test")
	d.Source = "127.0.0.2"
	status, err := d.Adopt(w.ctx)
	wantWorkerStatus(t, 202, status, err)
	path := "/api/v1/hosts/" + d.ID + "/confirm"
	c.must(409, "POST", path, map[string]string{"fingerprint": d.Fingerprint(), "environment": "lab"})
	body := map[string]string{"fingerprint": d.Fingerprint(), "environment": "production"}
	c.must(403, "POST", path, body)
	wantPendingWithoutCertificate(t, w, d)
	w.singleUse(c, approval.ActionConfirmWorker, [2]string{"worker_host", d.ID})
	h := c.must(200, "POST", path, body)
	if h["environment"] != "production" || h["mode"] != "inspect" {
		t.Fatal("unexpected adopted environment or mode")
	}
	status, err = d.Claim(w.ctx)
	wantWorkerStatus(t, 200, status, err)
}

func TestRestoreDiscardsBulkEnrollmentCodes(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	c := w.admin()
	item, code := createEnrollmentCode(t, c, map[string]any{"name": "Fleet", "environment": "lab"})
	_, archive := w.copyBackup()
	c.must(204, "DELETE", enrollmentCodes+"/"+str(item["id"]), nil)
	w.restoreFrom(archive)
	if str(listedCode(t, w.admin(), str(item["id"]), code)["revokedAt"]) == "" {
		t.Fatal("restore revived the bulk code")
	}
	var n int
	backupOK(t, w.app.DB.SQL().QueryRow("SELECT COUNT(*) FROM worker_bulk_codes WHERE digest IS NOT NULL").Scan(&n))
	if n != 0 {
		t.Fatal("restored a usable code digest")
	}
}

func TestPreparedEnrollmentOnlyAndBulkRevocation(t *testing.T) {
	w := newWorld(t)
	w.cfg.DisableWorkerAdoption = true
	enableWorkers(w)
	c := w.admin()
	if c.must(200, "GET", "/api/v1/hosts", nil)["adoptionDisabled"] != true {
		t.Fatal("Hosts did not report that adoption was disabled")
	}
	s := workerServer(t, w)
	d := newWorkerDouble(t, w, s, "adoption.lab.test")
	status, err := d.Adopt(w.ctx)
	wantWorkerStatus(t, 401, status, err)
	item, code := createEnrollmentCode(t, c, map[string]any{"name": "Fleet", "environment": "lab"})
	b := newWorkerDouble(t, w, s, "managed.lab.test")
	status, err = b.Enrol(w.ctx, code)
	wantWorkerStatus(t, 202, status, err)
	c.must(204, "DELETE", enrollmentCodes+"/"+str(item["id"]), nil)
	c.must(409, "POST", "/api/v1/hosts/"+b.ID+"/confirm", map[string]string{"fingerprint": b.Fingerprint()})
	status, err = b.Claim(w.ctx)
	wantWorkerStatus(t, 401, status, err)
	if h := hostView(t, w, b.ID); h["state"] != "revoked" || h["adoptionDisabled"] != true {
		t.Fatal("host detail did not reflect revocation and disabled adoption")
	}
}

// codesByID lists the codes at path and indexes them by id. Every entry must
// carry a devices array, never null, whose entries hold only id, hostname and
// state.
func codesByID(t *testing.T, c *client, path string) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for _, item := range objects(c.must(200, "GET", path, nil)["items"]) {
		devices, ok := item["devices"].([]any)
		if !ok {
			t.Fatalf("code %v has devices %v, want an array", item["id"], item["devices"])
		}
		for _, d := range objects(devices) {
			if len(d) != 3 || str(d["id"]) == "" || str(d["hostname"]) == "" || str(d["state"]) == "" {
				t.Fatalf("code %v lists device %v, want only id, hostname and state", item["id"], d)
			}
		}
		out[str(item["id"])] = item
	}
	return out
}

// codeDevices maps device id to state for one listed code.
func codeDevices(item map[string]any) map[string]string {
	out := map[string]string{}
	devices, _ := item["devices"].([]any)
	for _, d := range objects(devices) {
		out[str(d["id"])] = str(d["state"])
	}
	return out
}

func wantDevices(t *testing.T, what string, item map[string]any, want map[string]string) {
	t.Helper()
	got := codeDevices(item)
	if len(got) != len(want) {
		t.Fatalf("%s lists devices %v, want %v", what, got, want)
	}
	for id, state := range want {
		if got[id] != state {
			t.Fatalf("%s lists devices %v, want %v", what, got, want)
		}
	}
}

func TestDeletingBulkEnrollmentCodeKeepsEnrolledDevices(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	s := workerServer(t, w)
	admin := w.admin()

	// Two codes share a name. Devices belong to the code they used, not the name.
	first, firstCode := createEnrollmentCode(t, admin, map[string]any{"name": "Fleet", "environment": "lab"})
	second, secondCode := createEnrollmentCode(t, admin, map[string]any{"name": "Fleet", "environment": "lab"})
	unused, _ := createEnrollmentCode(t, admin, map[string]any{"name": "Unused", "environment": "lab"})
	firstID, secondID, unusedID := str(first["id"]), str(second["id"]), str(unused["id"])
	if d, ok := unused["devices"].([]any); !ok || len(d) != 0 {
		t.Fatalf("created code has devices %v, want an empty array", unused["devices"])
	}

	enrol := func(name, code string) *workerdouble.Double {
		d := enrol0(t, w, s, name, code)
		if d.ID == "" {
			t.Fatalf("enrolment of %s with a fresh code was refused", name)
		}
		return d
	}
	confirmed := enrol("fleet-confirmed.lab.test", firstCode)
	pending := enrol("fleet-pending.lab.test", firstCode)
	other := enrol("fleet-other.lab.test", secondCode)
	admin.must(200, "POST", "/api/v1/hosts/"+confirmed.ID+"/confirm", map[string]string{"fingerprint": confirmed.Fingerprint()})
	status, err := confirmed.Claim(w.ctx)
	wantWorkerStatus(t, 200, status, err)

	codes := codesByID(t, admin, enrollmentCodes)
	wantDevices(t, "first Fleet code", codes[firstID], map[string]string{confirmed.ID: "active", pending.ID: "pending"})
	wantDevices(t, "second Fleet code", codes[secondID], map[string]string{other.ID: "pending"})
	wantDevices(t, "unused code", codes[unusedID], map[string]string{})
	if strings.Contains(w.answers.String(), `"devices":null`) {
		t.Fatal("a code was listed with devices null")
	}

	// Only administrators delete codes or list deleted ones.
	for _, c := range []*client{w.user("operator"), w.user("viewer")} {
		c.must(403, "DELETE", enrollmentCodes+"/"+firstID+"/record", nil)
		c.must(403, "GET", enrollmentCodes+"?includeDeleted=true", nil)
	}
	admin.must(404, "DELETE", enrollmentCodes+"/bec_missing/record", nil)
	if status, _ := admin.do("GET", enrollmentCodes+"?includeDeleted=yes", nil, nil); status != 400 {
		t.Fatalf("includeDeleted=yes: %d, want 400", status)
	}

	// Deleting an active code revokes it, rejects its pending request and
	// hides it from the list. The confirmed host keeps working.
	admin.must(204, "DELETE", enrollmentCodes+"/"+firstID+"/record", nil)
	codes = codesByID(t, admin, enrollmentCodes)
	if _, ok := codes[firstID]; ok {
		t.Fatal("deleted code is still listed")
	}
	if str(codes[secondID]["revokedAt"]) != "" || str(codes[secondID]["deletedAt"]) != "" {
		t.Fatalf("deleting one Fleet code changed the other: %v", codes[secondID])
	}
	wantDevices(t, "second Fleet code after the first was deleted", codes[secondID], map[string]string{other.ID: "pending"})
	all := codesByID(t, admin, enrollmentCodes+"?includeDeleted=true")
	deleted := all[firstID]
	if deleted == nil {
		t.Fatal("includeDeleted=true omits the deleted code")
	}
	for _, field := range []string{"deletedAt", "revokedAt"} {
		if _, err := time.Parse(time.RFC3339, str(deleted[field])); err != nil {
			t.Fatalf("deleted code %s %v: %v", field, deleted[field], err)
		}
	}
	if !w.clk.Now().Truncate(time.Millisecond).Equal(mustTime(t, str(deleted["deletedAt"]))) {
		t.Fatalf("deletedAt %v is not the injected clock %s", deleted["deletedAt"], w.clk.Now())
	}
	wantDevices(t, "deleted code", deleted, map[string]string{confirmed.ID: "active", pending.ID: "revoked"})
	if str(all[secondID]["deletedAt"]) != "" {
		t.Fatal("includeDeleted marked a live code deleted")
	}
	_, status, err = confirmed.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	if h := hostView(t, w, confirmed.ID); h[fieldBulkCodeName] != "Fleet" || h["state"] != "active" {
		t.Fatalf("confirmed host lost its code reference: %v", h)
	}
	status, err = pending.Claim(w.ctx)
	if err != nil || status == 200 {
		t.Fatalf("pending host of a deleted code claimed a certificate: %d %v", status, err)
	}
	late := enrol0(t, w, s, "fleet-late.lab.test", firstCode)
	if late.ID != "" {
		t.Fatal("deleted code created a host")
	}
	var digests int
	backupOK(t, w.app.DB.SQL().QueryRow("SELECT COUNT(*) FROM worker_bulk_codes WHERE id=? AND digest IS NOT NULL", firstID).Scan(&digests))
	if digests != 0 {
		t.Fatal("deleted code kept its digest")
	}

	// Deleting again changes nothing.
	before := deleted["deletedAt"]
	w.clk.Advance(time.Minute)
	admin.must(204, "DELETE", enrollmentCodes+"/"+firstID+"/record", nil)
	if again := codesByID(t, admin, enrollmentCodes+"?includeDeleted=true")[firstID]; again["deletedAt"] != before {
		t.Fatalf("second delete moved deletedAt from %v to %v", before, again["deletedAt"])
	}

	// The older DELETE still only revokes. Deleting a revoked code keeps its
	// revocation time.
	admin.must(204, "DELETE", enrollmentCodes+"/"+secondID, nil)
	revoked := codesByID(t, admin, enrollmentCodes)[secondID]
	if revoked == nil || str(revoked["revokedAt"]) == "" || str(revoked["deletedAt"]) != "" {
		t.Fatalf("revocation by the older DELETE: %v", revoked)
	}
	w.clk.Advance(time.Minute)
	admin.must(204, "DELETE", enrollmentCodes+"/"+secondID+"/record", nil)
	gone := codesByID(t, admin, enrollmentCodes+"?includeDeleted=true")[secondID]
	if gone["revokedAt"] != revoked["revokedAt"] || str(gone["deletedAt"]) == "" {
		t.Fatalf("deleting a revoked code: %v, revoked at %v", gone, revoked["revokedAt"])
	}
	wantDevices(t, "deleted revoked code", gone, map[string]string{other.ID: "revoked"})

	admin.must(200, "GET", "/api/v1/audit", nil)
	if n := strings.Count(w.answers.String(), "worker.bulk_code_deleted"); n < 2 {
		t.Fatalf("audit answer shows %d deletions, want at least 2", n)
	}
	for _, code := range []string{firstCode, secondCode} {
		if strings.Count(w.answers.String(), code) != 1 {
			t.Fatal("an enrollment code appears in more than the answer that created it")
		}
		if strings.Contains(w.logs.String(), code) {
			t.Fatal("an enrollment code is in the logs")
		}
	}
}

func TestRestoreKeepsDeletedBulkEnrollmentCodeDeleted(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	s := workerServer(t, w)
	c := w.admin()
	item, code := createEnrollmentCode(t, c, map[string]any{"name": "Fleet", "environment": "lab"})
	id := str(item["id"])
	d := enrol0(t, w, s, "restored.lab.test", code)
	if d.ID == "" {
		t.Fatal("enrolment with a fresh code failed")
	}
	activateWorker(t, w, d)
	c.must(204, "DELETE", enrollmentCodes+"/"+id+"/record", nil)
	_, archive := w.copyBackup()
	w.restoreFrom(archive)
	admin := w.admin()
	if _, ok := codesByID(t, admin, enrollmentCodes)[id]; ok {
		t.Fatal("restore listed a deleted code again")
	}
	restored := codesByID(t, admin, enrollmentCodes+"?includeDeleted=true")[id]
	if restored == nil || str(restored["deletedAt"]) == "" {
		t.Fatalf("restored deleted code: %v", restored)
	}
	wantDevices(t, "restored devices", restored, map[string]string{d.ID: "suspended"})
}

// enrol0 asks to enrol with code and returns the double. Its ID is empty when
// the request was refused.
func enrol0(t *testing.T, w *world, s *httptest.Server, name, code string) *workerdouble.Double {
	t.Helper()
	refillBootstrap(w)
	d := newWorkerDouble(t, w, s, name)
	status, err := d.Enrol(w.ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	if status != 202 && d.ID != "" {
		t.Fatalf("refused enrolment %d left a host id", status)
	}
	return d
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}
