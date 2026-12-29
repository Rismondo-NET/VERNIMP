package e2e_test

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

// Every destination name a host of any platform can be offered.
var everyDestination = []string{"auto", "windows_store", "windows_ldaps", "iis", "rdp_listener", "rdgw", "winrm_https", "sstp", "rds_role",
	"nginx", "tomcat", "openclaw", "files"}

// requireOffered checks the agent offer and the code route separately.
// A Windows code may only request administrator selection. A refused
// destination is a conflict that leaves the guest's code valid; nothing
// silently becomes another destination.
func requireOffered(t *testing.T, w *world, d *workerdouble.Double, want ...string) {
	t.Helper()
	refillBootstrap(w)
	code := pollCode(t, w, d)
	guestWant := want
	header := ""
	if d.Linux == nil {
		guestWant = []string{"auto"}
		header = strings.Join(want, ",")
	} else if d.RequestStatus != "" {
		t.Fatal("a Linux poll received the Windows tray status")
	}
	if d.RequestDestinations != header {
		t.Fatalf("agent offered %q, want %q", d.RequestDestinations, header)
	}
	if got := deviceOptions(t, w, d.Name, code); !slices.Equal(got, guestWant) {
		t.Fatalf("%s guest is offered %v, want %v", d.Name, got, guestWant)
	}
	// One poll per minute for 13 destinations fits in a session. Keep
	// inspection and decisions in separate signed-in clients throughout.
	reader, reviewer := w.admin(), w.admin()
	for _, destination := range everyDestination {
		offered := slices.Contains(guestWant, destination)
		refillBootstrap(w)
		code := pollCode(t, w, d)
		status, data, _ := guest(w, deviceBody(d.Name, code, destination), nil, code)
		switch {
		case offered && status == http.StatusAccepted:
			decide(w, reviewer, reader.onlyPending(t, d, destination, code), "decline")
		case offered:
			t.Fatalf("guest %s for %s: status %d, want 202", destination, d.Name, status)
		case status != http.StatusConflict || !bytes.Contains(data, []byte("not offered for this host now")):
			t.Fatalf("guest %s for %s: status %d (%s), want 409 naming no other destination", destination, d.Name, status, data)
		default:
			reader.wantNoPending(t, code)
			// The code was not spent by the refusal.
			deviceOptions(t, w, d.Name, code)
		}
		offered = slices.Contains(want, destination)
		status, data, err := d.RequestCertificate(w.ctx, destination)
		switch {
		case err != nil:
			t.Fatal(err)
		case offered && status == http.StatusAccepted:
			decide(w, reviewer, reader.onlyPending(t, d, destination), "decline")
		case offered:
			t.Fatalf("agent %s for %s: status %d, want 202", destination, d.Name, status)
		case status != http.StatusConflict || !bytes.Contains(data, []byte("not offered for this host now")):
			t.Fatalf("agent %s for %s: status %d (%s), want 409", destination, d.Name, status, data)
		default:
			reader.wantNoPending(t)
		}
	}
}

func TestDeviceRequestDestinationsAreTheOfferedOnesOnBothRoutes(t *testing.T) {
	w, s := deviceWorld(t)

	// Windows: local administrators can suggest the store or a service the
	// inspection read. Only auto is left once the console turns that off.
	win := activeDevice(t, w, s, "uninspected.lab.test")
	requireOffered(t, w, win, "auto", "windows_store")
	changeOption(w.admin(), "windowsDestinations", false, 200)
	requireOffered(t, w, win, "auto")
	changeOption(w.admin(), "windowsDestinations", true, 200)
	requireOffered(t, w, win, "auto", "windows_store")
	inspectWindows(t, w, s, win, "unavailable")
	requireOffered(t, w, win, "auto", "windows_store")
	inspectWindows(t, w, s, win, "read")
	requireOffered(t, w, win, "auto", "windows_store", "windows_ldaps")

	// Linux: only what the locally granted scope can serve.
	nginx := activeDevice(t, w, s, "nginx.lab.test")
	nginx.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/web-tls"}, Units: []string{"nginx.service"}}
	requireOffered(t, w, nginx, "auto", "files", "nginx")
	every := activeDevice(t, w, s, "every.lab.test")
	every.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/web-tls"},
		Units:       []string{"gateway.service", "nginx.service", "tomcat.service"},
		PKCS12Units: []string{"tomcat.service"}, OpenClawUnits: []string{"gateway.service"}}
	requireOffered(t, w, every, "auto", "files", "nginx", "tomcat", "openclaw")
	profiles := activeDevice(t, w, s, "profiles.lab.test")
	profiles.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/web-tls"},
		Units: []string{"tomcat.service"}, PKCS12Units: []string{"tomcat.service"}}
	requireOffered(t, w, profiles, "auto", "files", "tomcat")
	// The console offers no request for a unit without a live check.
	vpn := activeDevice(t, w, s, "vpn.lab.test")
	vpn.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/web-tls"},
		Units: []string{"openvpn-server@site.service"}, UncheckedUnits: []string{"openvpn-server@site.service"}}
	requireOffered(t, w, vpn, "auto", "files")
	empty := activeDevice(t, w, s, "noscope.lab.test")
	empty.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{}, Units: []string{}}
	requireOffered(t, w, empty, "auto")

	// Before the agent reported its platform only auto fits, on its own channel.
	fresh := activeDevice(t, w, s, "unreported.lab.test")
	status, data, err := fresh.RequestCertificate(w.ctx, "windows_store")
	wantWorkerStatus(t, http.StatusConflict, status, err)
	if !bytes.Contains(data, []byte("not offered for this host now")) {
		t.Fatalf("refusal before the platform is known: %s", data)
	}
	status, _, err = fresh.RequestCertificate(w.ctx, "bogus")
	wantWorkerStatus(t, http.StatusBadRequest, status, err)
	wantNoPending(t, w)
}

// A request that cannot be taken as asked leaves the guest's code valid when
// the person can fix it: an unknown destination, one not offered, or another
// request already waiting. A taken request spends the code.
func TestAGuestCodeSurvivesRefusalsThePersonCanFix(t *testing.T) {
	w, s := deviceWorld(t)
	d := activeDevice(t, w, s, "keep.lab.test")
	d.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/web-tls"}, Units: []string{}}
	code := pollCode(t, w, d)

	status, _, _ := guest(w, deviceBody(d.Name, code, "linux_file"), nil, code)
	if status != http.StatusBadRequest {
		t.Fatalf("unknown destination: status %d, want 400", status)
	}
	refillBootstrap(w)
	status, _, _ = guest(w, deviceBody(d.Name, code, "iis"), nil, code)
	if status != http.StatusConflict {
		t.Fatalf("destination not offered: status %d, want 409", status)
	}
	refillBootstrap(w)

	// The agent asked first; the guest's different destination waits behind it.
	status, _, err := d.RequestCertificate(w.ctx, "auto")
	wantWorkerStatus(t, http.StatusAccepted, status, err)
	status, data, _ := guest(w, deviceBody(d.Name, code, "files"), nil, code)
	if status != http.StatusConflict || !bytes.Contains(data, []byte("already waiting for review")) {
		t.Fatalf("a second destination while one waits: status %d (%s), want 409", status, data)
	}
	if bytes.Contains(data, []byte(d.Name)) || bytes.Contains(data, []byte(d.ID)) || bytes.Contains(data, []byte(code)) {
		t.Fatal("the pending-request refusal names the host or repeats the code")
	}
	id := onlyPending(t, w, d, "auto", code)

	// The same destination is the same request and spends the code.
	guestAccepted(t, w, d, code, "auto")
	if again := onlyPending(t, w, d, "auto", code); again != id {
		t.Fatal("a repeated request replaced the pending one")
	}
	guestRefusedAt(t, w, deviceOptionsPath, "options for the spent code", map[string]any{"hostname": d.Name, "code": code}, code, d)

	// After the decision the next code can ask for another destination.
	decide(w, w.admin(), id, "decline")
	refillBootstrap(w)
	next := pollCode(t, w, d)
	guestAccepted(t, w, d, next, "files")
	onlyPending(t, w, d, "files", code, next)
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='device_request.submitted'`); n != 2 {
		t.Fatalf("%d submissions audited, want 2", n)
	}
	codesStayPrivate(t, w, code, next)
}

// Looking at the options with a valid code gives back the token of the shared
// anonymous budget; refused looks keep costing it.
func TestDeviceRequestOptionsRefundTheSignInBudgetOnlyOnSuccess(t *testing.T) {
	w, s := deviceWorld(t)
	d := activeDevice(t, w, s, "budget.lab.test")
	code := pollCode(t, w, d)
	for i := range 25 {
		status, _, _ := guestAt(w, deviceOptionsPath, map[string]any{"hostname": d.Name, "code": code}, nil, code)
		if status != http.StatusOK {
			t.Fatalf("options call %d with a valid code: status %d, want 200", i+1, status)
		}
	}
	limited := false
	for range 25 {
		status, _, _ := guestAt(w, deviceOptionsPath, map[string]any{"hostname": d.Name, "code": otherCode(code)}, nil, "")
		if status == http.StatusTooManyRequests {
			limited = true
			break
		}
		if status != http.StatusForbidden {
			t.Fatalf("options with a wrong code: status %d, want 403", status)
		}
	}
	if !limited {
		t.Fatal("refused options calls were never limited")
	}
	codesStayPrivate(t, w, code)
}
