package e2e_test

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3filter"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

// Agent-backed certificate requests. An active agent shows a short code on its
// host. Someone at the host gives the console the hostname and that code,
// without signing in, or the agent asks over its own mTLS channel. Either way
// the request waits for an administrator, and approving it neither issues nor
// delivers anything: issuance and delivery keep their own approvals.
//
// The request code is a credential. No failure message in this file prints
// one, and every test checks that the console did not write it to its logs,
// audit or answers.

const deviceRequestsPath = "/api/v1/device-requests"

// deviceWorld is a lab world with the worker listener.
func deviceWorld(t *testing.T) (*world, *httptest.Server) {
	t.Helper()
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	return w, workerServer(t, w)
}

func activeDevice(t *testing.T, w *world, s *httptest.Server, name string) *workerdouble.Double {
	t.Helper()
	d := pendingWorker(t, w, s, name, "lab")
	activateWorker(t, w, d)
	return d
}

// pollCode polls as the agent and returns the request code of the answer,
// which must be well formed.
func pollCode(t *testing.T, w *world, d *workerdouble.Double) string {
	t.Helper()
	code, status, err := d.PollRequestCode(w.ctx)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		t.Fatalf("poll status %d, want 200 or 204", status)
	}
	if !workerdouble.ValidRequestCode(code) {
		t.Fatalf("poll answer %d has no well-formed %s (%d characters)", status, workerdouble.RequestCodeHeader, len(code))
	}
	return code
}

// otherCode returns a well-formed code that differs from code.
func otherCode(code string) string {
	a := workerdouble.RequestCodeAlphabet
	b := []byte(code)
	i := strings.IndexByte(a, b[0])
	b[0] = a[(i+1)%len(a)]
	return string(b)
}

// guest sends POST /api/v1/device-requests as a browser on the console's own
// page that nobody signed in to. headers override the defaults; an empty value
// removes one. code is redacted from any failure message.
func guest(w *world, body any, headers map[string]string, code string) (int, []byte, http.Header) {
	w.t.Helper()
	return guestAt(w, deviceRequestsPath, body, headers, code)
}

const deviceOptionsPath = deviceRequestsPath + "/options"

// guestAt is guest for any public device request route.
func guestAt(w *world, path string, body any, headers map[string]string, code string) (int, []byte, http.Header) {
	t := w.t
	t.Helper()
	redact := func(s string) string {
		if code == "" {
			return s
		}
		return strings.ReplaceAll(s, code, "[request code]")
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	build := func() *http.Request {
		req, err := http.NewRequestWithContext(w.ctx, http.MethodPost, w.srv.URL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", w.srv.URL)
		for k, v := range headers {
			if v == "" {
				req.Header.Del(k)
			} else {
				req.Header.Set(k, v)
			}
		}
		return req
	}
	// No cookie jar: whatever the console sets, the next call does not send.
	h := *w.srv.Client()
	h.Jar = nil
	resp, err := h.Do(build())
	if err != nil {
		t.Fatalf("POST %s: %s", path, redact(err.Error()))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.answers.Write(data)
	_, _ = w.answers.Write([]byte("\n"))

	check := build()
	route, params, err := w.spec.FindRoute(check)
	if err != nil {
		t.Fatalf("POST %s is not described by openapi.yaml: %s", path, redact(err.Error()))
	}
	options := &openapi3filter.Options{IncludeResponseStatus: true, AuthenticationFunc: openapi3filter.NoopAuthenticationFunc}
	input := &openapi3filter.RequestValidationInput{Request: check, PathParams: params, Route: route, Options: options}
	if resp.StatusCode < 300 {
		if err := openapi3filter.ValidateRequest(w.ctx, input); err != nil {
			t.Fatalf("POST %s: accepted a request the spec does not allow: %s", path, redact(err.Error()))
		}
		w.markExercised("POST " + route.Path)
	}
	out := &openapi3filter.ResponseValidationInput{RequestValidationInput: input, Status: resp.StatusCode, Header: resp.Header, Options: options}
	out.SetBodyBytes(data)
	if err := openapi3filter.ValidateResponse(w.ctx, out); err != nil {
		t.Fatalf("POST %s: response %d does not match openapi.yaml: %s", path, resp.StatusCode, redact(err.Error()))
	}
	return resp.StatusCode, data, resp.Header
}

func deviceBody(hostname, code, destination string) map[string]any {
	return map[string]any{"hostname": hostname, "code": code, "destination": destination}
}

// guestAccepted submits a request that has to be accepted: 202, no body, and no
// session.
func guestAccepted(t *testing.T, w *world, d *workerdouble.Double, code, destination string) {
	t.Helper()
	status, body, header := guest(w, deviceBody(d.Name, code, destination), nil, code)
	if status != http.StatusAccepted {
		t.Fatalf("guest device request (%s): status %d, want 202", destination, status)
	}
	if len(bytes.TrimSpace(body)) != 0 {
		t.Fatalf("accepted guest device request has a %d-byte body, want none", len(body))
	}
	if cookies := header.Values("Set-Cookie"); len(cookies) != 0 {
		t.Fatal("guest device request set a cookie: it must not sign anyone in")
	}
}

// guestRefused submits a request that has to be refused with want and
// returns the body. The body must not tell the caller anything about a host.
func guestRefused(t *testing.T, w *world, what string, body map[string]any, headers map[string]string, code string, want int, hosts ...*workerdouble.Double) []byte {
	t.Helper()
	status, data, header := guest(w, body, headers, code)
	if status != want {
		t.Fatalf("%s: status %d, want %d", what, status, want)
	}
	if cookies := header.Values("Set-Cookie"); len(cookies) != 0 {
		t.Fatalf("%s: refusal set a cookie", what)
	}
	for _, d := range hosts {
		for _, secret := range []string{d.ID, d.Name, d.Source, d.Fingerprint()} {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatalf("%s: refusal tells the caller about a host", what)
			}
		}
	}
	if code != "" && bytes.Contains(data, []byte(code)) {
		t.Fatalf("%s: refusal repeats the request code", what)
	}
	return data
}

// pendingDeviceRequests lists the pending requests as an administrator and
// checks the shape of each item.
func pendingDeviceRequests(t *testing.T, w *world, codes ...string) []map[string]any {
	t.Helper()
	return w.admin().pendingDeviceRequests(t, codes...)
}

func (c *client) pendingDeviceRequests(t *testing.T, codes ...string) []map[string]any {
	t.Helper()
	status, out := c.do("GET", deviceRequestsPath, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET %s: status %d, want 200", deviceRequestsPath, status)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range codes {
		if bytes.Contains(raw, []byte(code)) {
			t.Fatal("the pending list shows a request code")
		}
	}
	if _, ok := out["items"].([]any); !ok {
		t.Fatalf("GET %s has no items list", deviceRequestsPath)
	}
	items := objects(out["items"])
	for _, item := range items {
		for _, k := range []string{"id", "hostId", "hostname", "environment", "destination", "createdAt"} {
			if str(item[k]) == "" {
				t.Fatalf("pending device request has no %s: %v", k, item)
			}
		}
		if _, ok := item["code"]; ok {
			t.Fatal("pending device request carries a code field")
		}
		if _, err := time.Parse(time.RFC3339, str(item["createdAt"])); err != nil {
			t.Fatalf("pending device request createdAt %v: %v", item["createdAt"], err)
		}
	}
	return items
}

// onlyPending checks that the one pending request belongs to d, is for
// destination and was made now, and returns its id.
func onlyPending(t *testing.T, w *world, d *workerdouble.Double, destination string, codes ...string) string {
	t.Helper()
	return w.admin().onlyPending(t, d, destination, codes...)
}

func (c *client) onlyPending(t *testing.T, d *workerdouble.Double, destination string, codes ...string) string {
	t.Helper()
	items := c.pendingDeviceRequests(t, codes...)
	if len(items) != 1 {
		t.Fatalf("%d pending device requests, want 1: %v", len(items), items)
	}
	item := items[0]
	want := map[string]string{"hostId": d.ID, "hostname": d.Name, "environment": "lab", "destination": destination}
	for k, v := range want {
		if item[k] != v {
			t.Fatalf("pending device request %s = %v, want %v", k, item[k], v)
		}
	}
	created, _ := time.Parse(time.RFC3339, str(item["createdAt"]))
	if diff := created.Sub(c.w.clk.Now()); math.Abs(float64(diff)) > float64(time.Second) {
		t.Fatalf("pending device request createdAt is %s from the console's clock", diff)
	}
	return str(item["id"])
}

func wantNoPending(t *testing.T, w *world, codes ...string) {
	t.Helper()
	w.admin().wantNoPending(t, codes...)
}

func (c *client) wantNoPending(t *testing.T, codes ...string) {
	t.Helper()
	if items := c.pendingDeviceRequests(t, codes...); len(items) != 0 {
		t.Fatalf("%d pending device requests, want none: %v", len(items), items)
	}
}

func decide(w *world, c *client, id, decision string) int {
	w.t.Helper()
	status, _ := c.do("POST", deviceRequestsPath+"/"+id+"/decision", map[string]string{"decision": decision}, nil)
	return status
}

// codesStayPrivate checks that no code reached the logs, the audit or any
// answer of the console API.
func codesStayPrivate(t *testing.T, w *world, codes ...string) {
	t.Helper()
	logs, answers := w.logs.String(), w.answers.String()
	for _, code := range codes {
		if strings.Contains(logs, code) {
			t.Error("a request code is in the console log")
		}
		if strings.Contains(answers, code) {
			t.Error("a request code is in an answer of the console API")
		}
		if w.count(`SELECT COUNT(*) FROM audit_log WHERE instr(COALESCE(detail,''), ?) > 0 OR instr(COALESCE(object_id,''), ?) > 0`, code, code) != 0 {
			t.Error("a request code is in the audit log")
		}
	}
}

func TestDeviceRequestCodeComesOnlyWithAuthenticatedPoll(t *testing.T) {
	w, s := deviceWorld(t)

	// A host that is not yet confirmed has no client certificate: its poll is
	// refused and carries no code.
	pending := pendingWorker(t, w, s, "waiting.lab.test", "lab")
	code, status, err := pending.PollRequestCode(w.ctx)
	if err != nil || status != http.StatusUnauthorized {
		t.Fatalf("poll without a client certificate: status %d, %v; want 401", status, err)
	}
	if code != "" || pending.RequestDestinations != "" || pending.RequestStatus != "" {
		t.Fatal("a refused poll carries request metadata")
	}

	d := activeDevice(t, w, s, "codes.lab.test")
	idle := pollCode(t, w, d) // 204: nothing to do
	if d.RequestDestinations != "auto,windows_store" || d.RequestStatus != "none" {
		t.Fatal("204 poll lacks default destinations or empty request status")
	}

	// A poll that hands out work carries a code as well.
	w.admin().must(202, "POST", "/api/v1/hosts/"+d.ID+"/inspect", nil)
	backupOK(t, w.driveUntil(func() bool {
		return w.count(`SELECT COUNT(*) FROM worker_operations WHERE host_id=? AND state='offered'`, d.ID) != 0
	}))
	code, status, err = d.PollRequestCode(w.ctx)
	if err != nil || status != http.StatusOK {
		t.Fatalf("poll with an offered operation: status %d, %v; want 200", status, err)
	}
	if d.RequestDestinations != "auto,windows_store" || d.RequestStatus != "none" {
		t.Fatal("200 poll lacks default destinations or empty request status")
	}
	if !workerdouble.ValidRequestCode(code) {
		t.Fatalf("200 poll answer has no well-formed request code (%d characters)", len(code))
	}
	if !workerdouble.ValidRequestCode(idle) || strings.ContainsAny(idle+code, "-_ 01IOabcdefghijklmnopqrstuvwxyz") {
		t.Fatal("request code uses a character outside the published alphabet")
	}
	// Polling never creates a request by itself.
	wantNoPending(t, w, idle, code)
	codesStayPrivate(t, w, idle, code)
}

func TestGuestDeviceRequestWithoutSignInAndNoReplay(t *testing.T) {
	w, s := deviceWorld(t)
	d := activeDevice(t, w, s, "ldaps.lab.test")
	code := pollCode(t, w, d)

	// A Windows code cannot suggest a service, even after inspection.
	status, data, _ := guest(w, deviceBody(d.Name, code, "windows_ldaps"), nil, code)
	if status != http.StatusConflict || !bytes.Contains(data, []byte("not offered for this host now")) {
		t.Fatalf("windows_ldaps before an inspection: status %d, %s", status, data)
	}
	wantNoPending(t, w, code)
	inspectWindows(t, w, s, d, "read")
	status, _, _ = guest(w, deviceBody(d.Name, code, "windows_ldaps"), nil, code)
	if status != http.StatusConflict {
		t.Fatal("a Windows code suggested a service")
	}
	guestAccepted(t, w, d, code, "auto")
	id := onlyPending(t, w, d, "auto", code)
	if w.count(`SELECT COUNT(*) FROM audit_log WHERE action='device_request.submitted' AND object_id=? AND json_extract(detail,'$.method')='local_code' AND length(json_extract(detail,'$.source'))>0`, id) != 1 {
		t.Fatal("missing source address or local code method in audit")
	}

	// The same code is spent.
	guestRefused(t, w, "the same code a second time", deviceBody(d.Name, code, "auto"), nil, code, http.StatusForbidden, d)
	guestRefused(t, w, "the same code for another destination", deviceBody(d.Name, code, "windows_ldaps"), nil, code, http.StatusForbidden, d)
	if again := onlyPending(t, w, d, "auto", code); again != id {
		t.Fatal("a refused replay replaced the pending request")
	}

	// The agent's own channel sees the pending request as a conflict, and is
	// told what to do.
	status, data, err := d.RequestCertificate(w.ctx, "windows_ldaps")
	wantWorkerStatus(t, http.StatusConflict, status, err)
	if !bytes.Contains(data, []byte("already waiting for review")) {
		t.Fatalf("the agent's conflict does not say why: %s", data)
	}
	onlyPending(t, w, d, "auto", code)

	// A new code can request administrator selection again.
	if status := decide(w, w.admin(), id, "decline"); status != http.StatusNoContent {
		t.Fatalf("decline: status %d, want 204", status)
	}
	auto := pollCode(t, w, d)
	guestAccepted(t, w, d, auto, "auto")
	onlyPending(t, w, d, "auto", code, auto)
	codesStayPrivate(t, w, code, auto)
}

func TestGuestDeviceRequestRefusalsTellNothing(t *testing.T) {
	w, s := deviceWorld(t)
	a := activeDevice(t, w, s, "first.lab.test")
	b := activeDevice(t, w, s, "second.lab.test")
	codeA := pollCode(t, w, a)
	codeB := pollCode(t, w, b)

	// A code is good only for the host it was shown on. Another host's name and
	// a name nobody enrolled get the same answer.
	// Each attempt uses a live code: a code tried once is spent either way.
	other := guestRefused(t, w, "code of one host with another's name", deviceBody(b.Name, codeA, "auto"), nil, codeA, http.StatusForbidden, a, b)
	codeA2 := pollCode(t, w, a)
	if codeA2 == codeA {
		t.Fatal("a code tried with the wrong host name is shown again")
	}
	unknown := guestRefused(t, w, "code with an unknown host name", deviceBody("nobody.lab.test", codeA2, "auto"), nil, codeA2, http.StatusForbidden, a, b)
	if !bytes.Equal(other, unknown) {
		t.Fatal("refusals for an enrolled and an unknown host name differ: the answer reveals which hosts exist")
	}
	wrong := guestRefused(t, w, "a well-formed code the console never issued", deviceBody(a.Name, otherCode(codeA), "auto"), nil, "", http.StatusForbidden, a, b)
	if !bytes.Equal(other, wrong) {
		t.Fatal("refusals for a wrong code and a wrong host differ")
	}
	refillBootstrap(w) // refused attempts cost the source; the codes are still fresh

	// Malformed input is refused, and refusals never name a host.
	codeA = pollCode(t, w, a)
	for what, body := range map[string]map[string]any{
		"a code with a separator": deviceBody(a.Name, codeA[:5]+"-"+codeA[5:], "auto"),
		"a short code":            deviceBody(a.Name, codeA[:9], "auto"),
		"no code":                 {"hostname": a.Name, "destination": "auto"},
		"no hostname":             {"code": codeA, "destination": "auto"},
		"an unknown destination":  deviceBody(a.Name, codeA, "linux_file"),
		"no destination":          {"hostname": a.Name, "code": codeA},
	} {
		status, data, _ := guest(w, body, nil, codeA)
		wantRefusal(t, what, status)
		for _, secret := range []string{a.ID, b.ID, codeA} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatalf("%s: refusal tells the caller about a host or repeats the code", what)
			}
		}
	}
	refillBootstrap(w)

	// Browser rules of the console apply to the public route as well.
	guestRefused(t, w, "a cross-site request", deviceBody(b.Name, codeB, "auto"), map[string]string{"Sec-Fetch-Site": "cross-site"}, codeB, http.StatusForbidden, a, b)
	guestRefused(t, w, "a form post", deviceBody(b.Name, codeB, "auto"), map[string]string{"Content-Type": "text/plain"}, codeB, http.StatusUnsupportedMediaType, a, b)
	wantNoPending(t, w, codeA, codeA2, codeB)

	// A host that is no longer active cannot use a code it was shown before.
	_, err := w.app.DB.SQL().Exec(`UPDATE worker_hosts SET suspension_reason='host_suspended_after_restore' WHERE id=?`, b.ID)
	backupOK(t, err)
	guestRefused(t, w, "code of a suspended host", deviceBody(b.Name, codeB, "auto"), nil, codeB, http.StatusForbidden, a, b)
	wantNoPending(t, w, codeA, codeB)

	// The Windows destinations are for Windows hosts.
	refillBootstrap(w)
	linux := activeDevice(t, w, s, "linux.lab.test")
	linux.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/web-tls"}, Units: []string{"nginx.service"}}
	codeL := pollCode(t, w, linux)
	for _, destination := range []string{"windows_store", "windows_ldaps"} {
		status, _, _ := guest(w, deviceBody(linux.Name, codeL, destination), nil, codeL)
		wantRefusal(t, "a Windows destination for a Linux host", status)
	}
	wantNoPending(t, w, codeA, codeA2, codeB, codeL)
	codesStayPrivate(t, w, codeA, codeA2, codeB, codeL)
}

// deviceOptions asks which destinations fit the host and returns them.
func deviceOptions(t *testing.T, w *world, hostname, code string) []string {
	t.Helper()
	status, data, header := guestAt(w, deviceOptionsPath, map[string]any{"hostname": hostname, "code": code}, nil, code)
	if status != http.StatusOK {
		t.Fatalf("device request options: status %d, want 200", status)
	}
	if len(header.Values("Set-Cookie")) != 0 {
		t.Fatal("device request options set a cookie")
	}
	if bytes.Contains(data, []byte(code)) {
		t.Fatal("device request options repeat the request code")
	}
	var out struct {
		Destinations []string `json:"destinations"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("device request options are not JSON: %v", err)
	}
	return out.Destinations
}

// inspectWindows reports a Windows inspection for d whose directory listener
// coverage is ldaps, and waits for it to be recorded.
func inspectWindows(t *testing.T, w *world, s *httptest.Server, d *workerdouble.Double, ldaps string) {
	t.Helper()
	d.PayloadVersion = "1.1.31"
	d.Discovery = &workerchan.Discovery{Coverage: map[string]string{
		"personal_store": "read", "iis": "absent", "http_sys": "read", "rdgw": "absent",
		"rdp_listener": "absent", "winrm_https": "unavailable", "ldaps": ldaps, "sstp": "unavailable", "rds_role": "unsupported",
	}, Uses: []workerchan.CertificateUse{}}
	wd := &workerDelivery{world: w, worker: d, listener: s}
	job := w.admin().must(202, "POST", "/api/v1/hosts/"+d.ID+"/inspect", nil)["jobId"].(string)
	wd.run(func() bool {
		j, err := w.app.Engine.Job(w.ctx, job)
		backupOK(t, err)
		return j.State == engine.JobSucceeded
	})
}

func TestDeviceRequestUsesLatestWindowsServiceInspection(t *testing.T) {
	w, s := deviceWorld(t)
	win := activeDevice(t, w, s, "directory.lab.test")
	win.PayloadVersion = "1.1.31"
	wd := &workerDelivery{world: w, worker: win, listener: s}
	check := func(want ...string) {
		t.Helper()
		code := pollCode(t, w, win)
		if !slices.Equal(deviceOptions(t, w, win.Name, code), []string{"auto"}) {
			t.Fatal("Windows code offers service hints")
		}
		if got := strings.Split(win.RequestDestinations, ","); !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	check("auto", "windows_store")
	for _, coverage := range []string{"partial", "absent"} {
		win.Discovery = &workerchan.Discovery{Coverage: map[string]string{
			"personal_store": "read", "iis": "absent", "http_sys": "read", "rdgw": "absent",
			"rdp_listener": "absent", "winrm_https": "unavailable", "ldaps": coverage, "sstp": "unavailable", "rds_role": "unsupported",
		}, Uses: []workerchan.CertificateUse{}}
		job := w.admin().must(202, "POST", "/api/v1/hosts/"+win.ID+"/inspect", nil)["jobId"].(string)
		wd.run(func() bool {
			j, err := w.app.Engine.Job(w.ctx, job)
			backupOK(t, err)
			return j.State == engine.JobSucceeded
		})
		if coverage == "absent" {
			check("auto", "windows_store")
		} else {
			check("auto", "windows_store", "windows_ldaps")
		}
	}
}

func TestDeviceRequestOptionsShowPlatformDestinationsWithoutSpendingTheCode(t *testing.T) {
	w, s := deviceWorld(t)
	win := activeDevice(t, w, s, "options-windows.lab.test")
	linux := activeDevice(t, w, s, "options-linux.lab.test")
	linux.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/web-tls"}, Units: []string{"nginx.service"}}
	codeW, codeL := pollCode(t, w, win), pollCode(t, w, linux)

	got := deviceOptions(t, w, win.Name, codeW)
	if !slices.Equal(got, []string{"auto"}) {
		t.Fatalf("Windows code options %v", got)
	}
	for _, d := range deviceOptions(t, w, linux.Name, codeL) {
		if strings.HasPrefix(d, "windows_") {
			t.Fatalf("Linux host is offered the Windows destination %s", d)
		}
	}

	// A wrong name and an unknown code get the same answer and name no host.
	wrongHost := guestRefusedAt(t, w, deviceOptionsPath, "options for a code with another host's name", map[string]any{"hostname": linux.Name, "code": codeW}, codeW, win, linux)
	wrongCode := guestRefusedAt(t, w, deviceOptionsPath, "options for a code never issued", map[string]any{"hostname": win.Name, "code": otherCode(codeW)}, "", win, linux)
	if !bytes.Equal(wrongHost, wrongCode) {
		t.Fatal("options refusals for a wrong host and a wrong code differ")
	}

	// Looking at the options does not spend the code; submitting does.
	guestAccepted(t, w, win, codeW, "auto")
	onlyPending(t, w, win, "auto", codeW, codeL)
	guestRefusedAt(t, w, deviceOptionsPath, "options for a spent code", map[string]any{"hostname": win.Name, "code": codeW}, codeW, win, linux)
	codesStayPrivate(t, w, codeW, codeL)
}

// guestRefusedAt checks a 403 refusal on a public device request route that
// names no host and does not repeat the code, and returns its body.
func guestRefusedAt(t *testing.T, w *world, path, what string, body map[string]any, code string, hosts ...*workerdouble.Double) []byte {
	t.Helper()
	status, data, header := guestAt(w, path, body, nil, code)
	if status != http.StatusForbidden {
		t.Fatalf("%s: status %d, want 403", what, status)
	}
	if len(header.Values("Set-Cookie")) != 0 {
		t.Fatalf("%s: refusal set a cookie", what)
	}
	for _, d := range hosts {
		for _, secret := range []string{d.ID, d.Name, d.Source, d.Fingerprint()} {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatalf("%s: refusal tells the caller about a host", what)
			}
		}
	}
	if code != "" && bytes.Contains(data, []byte(code)) {
		t.Fatalf("%s: refusal repeats the request code", what)
	}
	return data
}

func TestDeviceRequestCodeExpires(t *testing.T) {
	w, s := deviceWorld(t)
	d := activeDevice(t, w, s, "expiry.lab.test")

	stale := pollCode(t, w, d)
	w.clk.Advance(11*time.Minute + time.Second)
	guestRefused(t, w, "a code older than its lifetime", deviceBody(d.Name, stale, "auto"), nil, stale, http.StatusForbidden, d)
	wantNoPending(t, w, stale)

	// A code used well within its lifetime works.
	fresh := pollCode(t, w, d)
	w.clk.Advance(9 * time.Minute)
	guestAccepted(t, w, d, fresh, "auto")
	onlyPending(t, w, d, "auto", stale, fresh)
	codesStayPrivate(t, w, stale, fresh)
}

func TestWorkerCertificateRequestOverMTLS(t *testing.T) {
	w, s := deviceWorld(t)

	// Without an active client certificate the channel refuses the request.
	pending := pendingWorker(t, w, s, "unconfirmed.lab.test", "lab")
	status, _, err := pending.RequestCertificate(w.ctx, "auto")
	wantWorkerStatus(t, http.StatusUnauthorized, status, err)
	wantNoPending(t, w)

	d := activeDevice(t, w, s, "agent.lab.test")
	status, _, err = d.RequestCertificate(w.ctx, "bogus")
	wantWorkerRefusal(t, "an unknown destination", status, err)
	// Until an authenticated poll has reported the platform, only auto fits.
	status, _, err = d.RequestCertificate(w.ctx, "windows_store")
	wantWorkerRefusal(t, "a Windows destination before the agent reported its platform", status, err)
	wantNoPending(t, w)

	// No code, no hostname: the client certificate names the host.
	status, body, err := d.RequestCertificate(w.ctx, "auto")
	wantWorkerStatus(t, http.StatusAccepted, status, err)
	if len(bytes.TrimSpace(body)) != 0 && !json.Valid(body) {
		t.Fatal("accepted certificate request answered with something other than JSON")
	}
	id := onlyPending(t, w, d, "auto")
	if w.count(`SELECT COUNT(*) FROM audit_log WHERE action='device_request.submitted' AND object_id=? AND json_extract(detail,'$.method')='agent' AND length(json_extract(detail,'$.source'))>0`, id) != 1 {
		t.Fatal("missing source address or agent method in audit")
	}

	// Asking again for the same destination is the same request; asking for
	// another one conflicts with it. Neither makes a second request.
	status, _, err = d.RequestCertificate(w.ctx, "auto")
	wantWorkerStatus(t, http.StatusAccepted, status, err)
	if again := onlyPending(t, w, d, "auto"); again != id {
		t.Fatal("a repeated request replaced the pending one")
	}
	_, status, err = d.Poll(w.ctx)
	wantWorkerStatus(t, http.StatusNoContent, status, err)
	status, _, err = d.RequestCertificate(w.ctx, "windows_store")
	wantWorkerStatus(t, http.StatusConflict, status, err)
	if again := onlyPending(t, w, d, "auto"); again != id {
		t.Fatal("a conflicting request replaced the pending one")
	}

	// A guest with a fresh code meets the same pending request, not a second one.
	code := pollCode(t, w, d)
	if status, _, _ := guest(w, deviceBody(d.Name, code, "auto"), nil, code); status == http.StatusAccepted {
		if items := pendingDeviceRequests(t, w, code); len(items) != 1 {
			t.Fatalf("%d pending requests for one host, want 1", len(items))
		}
	}

	if status := decide(w, w.admin(), id, "decline"); status != http.StatusNoContent {
		t.Fatalf("decline: status %d, want 204", status)
	}
	wantNoPending(t, w, code)
	status, _, err = d.RequestCertificate(w.ctx, "auto")
	wantWorkerStatus(t, http.StatusAccepted, status, err)
	onlyPending(t, w, d, "auto", code)
	codesStayPrivate(t, w, code)
}

func TestDeviceRequestStatusFollowsOnlyTheAuthenticatedHost(t *testing.T) {
	w, s := deviceWorld(t)
	d := activeDevice(t, w, s, "requester.lab.test")
	other := activeDevice(t, w, s, "another.lab.test")
	check := func(host *workerdouble.Double, want string) {
		t.Helper()
		pollCode(t, w, host)
		if host.RequestStatus != want {
			t.Fatalf("poll did not carry exactly %q for its authenticated host", want)
		}
	}
	check(d, "none")
	// Discard the response, as on a connection lost after submission.
	if _, _, err := d.RequestCertificate(w.ctx, "auto"); err != nil {
		t.Fatal(err)
	}
	check(d, "pending")
	check(other, "none")
	if decide(w, w.admin(), onlyPending(t, w, d, "auto"), "approve") != http.StatusNoContent {
		t.Fatal("approval failed")
	}
	check(d, "approved")
	check(other, "none")
	// A browser code is a request for the same host. The fixture clock
	// need not advance for the second row to supersede the first one.
	guestAccepted(t, w, d, pollCode(t, w, d), "auto")
	check(d, "pending")
	if decide(w, w.admin(), onlyPending(t, w, d, "auto"), "decline") != http.StatusNoContent {
		t.Fatal("decline failed")
	}
	check(d, "declined")
	check(other, "none")
}

func TestDeviceRequestDecisionsAreAdminOnlyAndHaveNoSideEffects(t *testing.T) {
	w, s := deviceWorld(t)
	d := activeDevice(t, w, s, "decide.lab.test")
	code := pollCode(t, w, d)
	status, _, err := d.RequestCertificate(w.ctx, "windows_store")
	wantWorkerStatus(t, http.StatusAccepted, status, err)
	changeOption(w.admin(), "windowsDestinations", false, 200)
	id := onlyPending(t, w, d, "windows_store", code)
	decision := deviceRequestsPath + "/" + id + "/decision"

	// Only administrators can list or decide requests.
	anonymous := w.newClient()
	if status, _ := anonymous.do("GET", deviceRequestsPath, nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("anonymous list: status %d, want 401", status)
	}
	if status, _ := anonymous.do("POST", decision, map[string]string{"decision": "approve"}, nil); status != http.StatusUnauthorized {
		t.Fatalf("anonymous decision: status %d, want 401", status)
	}
	for _, role := range []string{"viewer", "requester"} {
		c := w.user(role)
		if status, _ := c.do("GET", deviceRequestsPath, nil, nil); status != http.StatusForbidden {
			t.Fatalf("%s list: status %d, want 403", role, status)
		}
		if status := decide(w, c, id, "approve"); status != http.StatusForbidden {
			t.Fatalf("%s decision: status %d, want 403", role, status)
		}
	}
	onlyPending(t, w, d, "windows_store", code)

	admin := w.admin()
	if status := decide(w, admin, id, "maybe"); status != http.StatusBadRequest {
		t.Fatalf("unknown decision: status %d, want 400", status)
	}
	if status := decide(w, admin, "drq_doesnotexist", "approve"); status != http.StatusNotFound && status != http.StatusConflict {
		t.Fatalf("decision on an unknown request: status %d, want 404 or 409", status)
	}

	versions, jobs, deployments := w.versionCount(), w.jobCount(), w.count(`SELECT COUNT(*) FROM deployments`)
	operations := w.count(`SELECT COUNT(*) FROM worker_operations WHERE host_id=?`, d.ID)
	ca, device := w.outbound()

	if status := decide(w, admin, id, "approve"); status != http.StatusNoContent {
		t.Fatalf("approve: status %d, want 204", status)
	}
	wantNoPending(t, w, code)
	wantRefusal(t, "a second decision on a decided request", decide(w, admin, id, "decline"))

	// Approval is a record, not an issuance or a delivery.
	w.drive()
	if got := w.versionCount(); got != versions {
		t.Fatalf("approving a device request issued: %d versions, was %d", got, versions)
	}
	if got := w.jobCount(); got != jobs {
		t.Fatalf("approving a device request started work: %d jobs, was %d\n%s", got, jobs, w.jobs())
	}
	if got := w.count(`SELECT COUNT(*) FROM deployments`); got != deployments {
		t.Fatalf("approving a device request delivered: %d deployments, was %d", got, deployments)
	}
	if got := w.count(`SELECT COUNT(*) FROM worker_operations WHERE host_id=?`, d.ID); got != operations {
		t.Fatalf("approving a device request queued work for the host: %d operations, was %d", got, operations)
	}
	if gotCA, gotDevice := w.outbound(); gotCA != ca || gotDevice != device {
		t.Fatalf("approving a device request reached the CA (%d→%d) or a device (%d→%d)", ca, gotCA, device, gotDevice)
	}
	if _, status, err := d.Poll(w.ctx); err != nil || status != http.StatusNoContent {
		t.Fatalf("poll after approval: status %d, %v; want 204 with nothing to do", status, err)
	}
	if len(d.Writes) != 0 {
		t.Fatalf("approving a device request wrote to the host: %v", d.Writes)
	}

	// A declined request is gone as well, and the host may ask again.
	status, _, err = d.RequestCertificate(w.ctx, "auto")
	wantWorkerStatus(t, http.StatusAccepted, status, err)
	second := onlyPending(t, w, d, "auto", code)
	if second == id {
		t.Fatal("a new request reused the decided request's id")
	}
	if status := decide(w, admin, second, "decline"); status != http.StatusNoContent {
		t.Fatalf("decline: status %d, want 204", status)
	}
	wantNoPending(t, w, code)
	if got := w.versionCount(); got != versions {
		t.Fatal("declining a device request issued")
	}
	codesStayPrivate(t, w, code)
}

func TestOldAgentAndRequestPortalUnaffectedByDeviceRequests(t *testing.T) {
	w, s := deviceWorld(t)
	d := activeDevice(t, w, s, "legacy.lab.test")

	// An agent that ignores the code keeps working: idle poll, an inspection
	// offered, applied and reported.
	_, status, err := d.Poll(w.ctx)
	wantWorkerStatus(t, http.StatusNoContent, status, err)
	w.admin().must(202, "POST", "/api/v1/hosts/"+d.ID+"/inspect", nil)
	backupOK(t, w.driveUntil(func() bool {
		return w.count(`SELECT COUNT(*) FROM worker_operations WHERE host_id=? AND state='offered'`, d.ID) != 0
	}))
	if err := d.Once(w.ctx); err != nil {
		t.Fatalf("an agent that ignores request codes could not work an inspection: %v", err)
	}
	if len(d.Trace) == 0 {
		t.Fatal("the inspection was not offered to the agent")
	}
	wantNoPending(t, w)

	// The request portal does not list device requests and still answers.
	requester := w.user("requester")
	requester.must(200, "GET", "/api/v1/requests", nil)
	status, _, err = d.RequestCertificate(w.ctx, "auto")
	wantWorkerStatus(t, http.StatusAccepted, status, err)
	onlyPending(t, w, d, "auto")
	portal := requester.must(200, "GET", "/api/v1/requests", nil)
	raw, err := json.Marshal(portal)
	backupOK(t, err)
	if bytes.Contains(raw, []byte(d.ID)) || bytes.Contains(raw, []byte(d.Name)) {
		t.Fatal("the request portal lists an agent's certificate request")
	}
	adminPortal := w.admin().must(200, "GET", "/api/v1/requests", nil)
	if raw, err = json.Marshal(adminPortal); err != nil || bytes.Contains(raw, []byte(d.ID)) {
		t.Fatal("the request portal shows an administrator an agent's certificate request")
	}
}

func TestDeviceRequestsConsoleRestriction(t *testing.T) {
	w := newWorld(t)
	enableWorkers(w)
	d := activeDevice(t, w, workerServer(t, w), "pause.lab.test")
	admin := w.admin()
	code := pollCode(t, w, d)
	changeOption(admin, "requests", false, 200)
	fresh, status, err := d.PollRequestCode(w.ctx)
	wantWorkerStatus(t, http.StatusNoContent, status, err)
	if fresh != "" || d.RequestDestinations != "" {
		t.Fatal("request code offered while paused")
	}
	status, _, err = d.RequestCertificate(w.ctx, "auto")
	wantWorkerStatus(t, http.StatusForbidden, status, err)
	guestRefused(t, w, "paused requests", deviceBody(d.Name, code, "auto"), nil, "", http.StatusForbidden, d)
	wantNoPending(t, w)
	changeOption(admin, "requests", true, 200)
	guestAccepted(t, w, d, pollCode(t, w, d), "auto")
	pending := onlyPending(t, w, d, "auto")
	changeOption(admin, "requests", false, 200)
	if decide(w, admin, pending, "approve") != http.StatusConflict || onlyPending(t, w, d, "auto") != pending {
		t.Fatal("a paused device request must remain pending after a refused approval")
	}
	if decide(w, admin, pending, "decline") != http.StatusNoContent {
		t.Fatal("could not decline a pending device request during the pause")
	}
	fresh, status, err = d.PollRequestCode(w.ctx)
	wantWorkerStatus(t, http.StatusNoContent, status, err)
	if fresh != "" || d.RequestDestinations != "" || d.RequestStatus != "declined" {
		t.Fatal("paused requests should report the decision without offering new requests")
	}
	wantNoPending(t, w)
}

func TestDeviceRequestsOffSwitch(t *testing.T) {
	w := newWorld(t)
	w.cfg.RequestPolicy.Disabled = true
	enableWorkers(w)
	s := workerServer(t, w)
	d := activeDevice(t, w, s, "switched-off.lab.test")

	// With requests switched off the agent is shown no code and its own channel
	// is refused; the agent itself keeps working.
	code, status, err := d.PollRequestCode(w.ctx)
	wantWorkerStatus(t, http.StatusNoContent, status, err)
	if code != "" {
		t.Fatal("a poll carries a request code although requests are switched off")
	}
	status, _, err = d.RequestCertificate(w.ctx, "auto")
	wantWorkerStatus(t, http.StatusForbidden, status, err)
	guestRefused(t, w, "a guest request while requests are switched off", deviceBody(d.Name, "ABCDEFGHJK", "auto"), nil, "", http.StatusForbidden, d)
	wantNoPending(t, w)
}

func init() {
	// The route inventory needs each device request route to succeed once.
	registerEndpointChecks(afterSignOut, "agent device requests", func(w *world, _ *client) {
		t := w.t
		enableWorkers(w)
		d := activeDevice(t, w, workerServer(t, w), "device-request.lab.test")
		code := pollCode(t, w, d)
		deviceOptions(t, w, d.Name, code)
		guestAccepted(t, w, d, code, "auto")
		if status := decide(w, w.admin(), onlyPending(t, w, d, "auto", code), "approve"); status != http.StatusNoContent {
			t.Fatalf("approve device request: status %d, want 204", status)
		}
	})
}
