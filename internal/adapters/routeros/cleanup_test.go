package routeros

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/routerosdouble"
)

func TestCleanupKeepsWhatIsUsedOrCannotBeRead(t *testing.T) {
	d, device, r := target(t)
	a, ctx := New(), t.Context()
	name, fp := deliver(t, device, r).ObjectName, r.Fingerprint
	kept := func(what, code, place string, err error) {
		t.Helper()
		got := cause.Of(err)
		if err == nil || d.Counts().Deletes != 0 || code != "" && (got.Code != code || !strings.Contains(cause.Sentence(got, false), place+" ") && !strings.Contains(cause.Sentence(got, false), place+",")) {
			t.Errorf("%s: %v, %q, deletes %d", what, err, cause.Sentence(got, false), d.Counts().Deletes)
		}
	}
	try := func(what, code, place string) {
		t.Helper()
		kept(what, code, place, a.RetireImport(ctx, device, name, fp, func() error {
			t.Errorf("%s: the gate was asked", what)
			return nil
		}))
		// The recovery after an unknown outcome asks the same way.
		if absent, err := a.ImportAbsent(ctx, device, name, fp); absent || err == nil {
			t.Errorf("%s: absent %v %v", what, absent, err)
		}
	}
	for _, menu := range references {
		// The name of the setting does not matter, nor does a list of names.
		d.SetMenu(menu, map[string]string{".id": "*1", "name": "first"}, map[string]string{".id": "*2", "some-certificate": "other," + name})
		try(menu, cause.RouterOSCertificateUsed, menu)
		d.SetMenu(menu)
		if singleton(menu) {
			d.SetMenu(menu, map[string]string{"certificate": none})
		}
	}
	// The setting is named, its value is not. An ID counts in a certificate
	// setting only.
	certs := d.Certificates()
	id := certs[slices.IndexFunc(certs, func(c routerosdouble.Certificate) bool { return c.Name == name })].ID
	for field, value := range map[string]string{"comment": "was " + name + "-old", "security.eap-tls-certificate": id, "certificates": "*F0, " + id} {
		d.SetMenu("/interface/wifi", map[string]string{".id": "*1", field: value})
		try(field, cause.RouterOSCertificateUsed, "/interface/wifi")
		_, err := a.ImportAbsent(ctx, device, name, fp)
		if got := cause.Sentence(cause.Of(err), false); !strings.HasPrefix(got, "Possible use") || !strings.Contains(got, "field "+field+".") || strings.Contains(got+err.Error(), value) {
			t.Errorf("%s: %q, %v", field, got, err)
		}
	}
	d.SetMenu("/interface/wifi", map[string]string{".id": id, "mtu": id})
	if absent, err := a.ImportAbsent(ctx, device, name, fp); absent || err != nil {
		t.Errorf("an ID of another menu: %v %v", absent, err)
	}
	d.SetMenu("/interface/wifi")
	for _, service := range []string{"api-ssl", "reverse-proxy", "sstp-server"} {
		d.SetService(service, "certificate", name)
		menu := serviceMenu
		if service == "sstp-server" {
			menu = sstpMenu
		}
		try(service, cause.RouterOSCertificateUsed, menu)
		d.SetService(service, "certificate", "none")
	}
	for _, menu := range []string{"/radius", sstpMenu, serviceMenu, certificateMenu} {
		for what, fault := range map[string]routerosdouble.Faults{"server error": {FailMenu: menu}, "404": {NotFoundMenu: menu}, "null": {NullMenu: menu},
			"null record": {NullRecord: menu}, "null value": {NullValue: menu}} {
			d.SetFaults(fault)
			try(menu+" answers "+what, cause.RouterOSUseUnread, menu)
		}
	}
	d.SetFaults(routerosdouble.Faults{})
	for _, nothing := range []string{"", none} {
		d.SetService("www-ssl", "certificate", nothing)
		try("web server without a certificate", cause.RouterOSUseUnread, serviceMenu)
	}
	d.SetService("www-ssl", "certificate", "webfig")
	// An answer that does not state the setting does not say "none".
	// Another setting about certificates does not say it either.
	d.SetService("sstp-server", "verify-client-certificate", "no")
	for service, menu := range map[string]string{"api-ssl": serviceMenu, "reverse-proxy": serviceMenu, "sstp-server": sstpMenu} {
		d.OmitSetting(service, "certificate")
		try(service+" without the setting", cause.RouterOSUseUnread, menu)
		d.SetService(service, "certificate", none)
	}
	for _, menu := range []string{"/interface/wifi/cap", "/interface/wifi/capsman"} {
		for what, records := range map[string][]map[string]string{"nothing": {}, "a blank": {{"certificate": ""}}, "another setting": {{"require-peer-certificate": "no"}}} {
			d.SetMenu(menu, records...)
			try(menu+" answers "+what, cause.RouterOSUseUnread, menu)
		}
		d.SetMenu(menu, map[string]string{"certificate": "auto"})
	}
	d.SetMenu("/user-manager", map[string]string{})
	try("empty answer", cause.RouterOSUseUnread, "/user-manager")
	d.SetMenu("/user-manager", map[string]string{"enabled": "no"})
	try("answer without a certificate setting", cause.RouterOSUseUnread, "/user-manager")
	d.SetMenu("/user-manager", map[string]string{"enabled": "no", "certificate": "*0"})
	if absent, err := a.ImportAbsent(ctx, device, name, fp); absent || err != nil {
		t.Errorf("a menu without records and without a selection: %v %v", absent, err)
	}

	no := func() error { t.Error("the gate was asked"); return nil }
	kept("foreign name", "", "", a.RetireImport(ctx, device, "webfig", d.CurrentFingerprint(), no))
	kept("name of another fingerprint", "", "", a.RetireImport(ctx, device, name, fp[:24]+strings.Repeat("0", 40), no))
	middle := pki.Fingerprint(r.Bundle.Chain[0])
	kept("intermediate", "", "", a.RetireImport(ctx, device, chainName(middle), middle, no))
	kept("no gate", "", "", a.RetireImport(ctx, device, name, fp, nil))
	other := routerosdouble.Start(t, clock.Real()).Certificates()[0]
	d.Replace(name, other.Leaf, other.Key)
	try("another certificate under the name", "", "")
}

// The certificate is VERNIMP's only with its key, under its name and as the
// same entry from the first read to the last.
func TestCleanupKeepsAnotherCopy(t *testing.T) {
	d, device, r := target(t)
	a, ctx := New(), t.Context()
	name, fp := deliver(t, device, r).ObjectName, r.Fingerprint
	kept := func(what, code string) {
		t.Helper()
		err := a.RetireImport(ctx, device, name, fp, func() error { t.Errorf("%s: the gate was asked", what); return nil })
		if cause.Of(err).Code != code || remote.KindOf(err) != remote.Conflict || d.Counts().Deletes != 0 {
			t.Errorf("%s: %v, deletes %d", what, err, d.Counts().Deletes)
		}
	}
	during := func(change func()) {
		done := false
		d.Before(func(_, path string) {
			if path == "/radius" && !done {
				done = true
				change()
			}
		})
	}
	during(func() { d.Reinstall(name) })
	kept("imported again during the check", cause.RouterOSCertificateReplaced)
	during(func() { d.Rename(name, "kept-by-hand") })
	kept("renamed during the check", cause.RouterOSCertificateRenamed)
	d.Before(nil)
	kept("renamed before", cause.RouterOSCertificateRenamed)
	// The step that confirms the removal must not take it for one.
	if absent, err := a.ImportAbsent(ctx, device, name, fp); absent || !strings.Contains(cause.Sentence(cause.Of(err), false), "another name: kept-by-hand.") {
		t.Errorf("renamed: absent %v, %v", absent, err)
	}
	d.Rename("kept-by-hand", name)
	d.Replace(name, r.Bundle.Leaf, nil)
	kept("only the public certificate", cause.RouterOSCertificateReplaced)
	if absent, err := a.ImportAbsent(ctx, device, name, fp); absent || err == nil {
		t.Errorf("only the public certificate: absent %v, %v", absent, err)
	}
}

// The reviewer's case: a rule selects the certificate in a menu that was read
// already, while the router answers slowly.
func TestCleanupGivesUpOnASlowRouter(t *testing.T) {
	d, device, r := target(t)
	a, ctx := New(), t.Context()
	name, fp := deliver(t, device, r).ObjectName, r.Fingerprint
	at := device.Now()
	device.Now = func() time.Time { return at }
	slow := func(err error) {
		t.Helper()
		if cause.Of(err).Code != cause.RouterOSTooSlow || remote.KindOf(err) != remote.Retryable || d.Counts().Deletes != 0 {
			t.Fatalf("%v, deletes %d", err, d.Counts().Deletes)
		}
	}
	d.SetMenu("/ip/reverse-proxy", map[string]string{".id": "*1", "certificate": none})
	d.Before(func(_, path string) {
		if path == "/radius" {
			d.SetMenu("/ip/reverse-proxy", map[string]string{".id": "*1", "certificate": name})
			at = at.Add(2 * longestCheck)
		}
	})
	slow(a.RetireImport(ctx, device, name, fp, func() error { return nil }))
	d.SetMenu("/ip/reverse-proxy", map[string]string{".id": "*1", "certificate": none})
	// The time that the last check of VERNIMP takes counts as well.
	d.Before(nil)
	slow(a.RetireImport(ctx, device, name, fp, func() error { at = at.Add(2 * longestCheck); return nil }))
	// Time before the first menu does not.
	first := true
	d.Before(func(_, path string) {
		if path == certificateMenu && first {
			first, at = false, at.Add(2*longestCheck)
		}
	})
	if err := a.RetireImport(ctx, device, name, fp, func() error { at = at.Add(longestCheck / 2); return nil }); err != nil || d.Counts().Deletes != 1 {
		t.Fatalf("%v, deletes %d", err, d.Counts().Deletes)
	}
}

// The gate comes after the last read and before the removal, and the listeners
// are the last thing read.
func TestCleanupAsksTheGateLast(t *testing.T) {
	d, device, r := target(t)
	a, ctx := New(), t.Context()
	name, fp := deliver(t, device, r).ObjectName, r.Fingerprint
	var calls []string
	d.Before(func(method, path string) { calls = append(calls, method+" "+path) })
	closed := errors.New("closed")
	if err := a.RetireImport(ctx, device, name, fp, func() error { calls = append(calls, "gate"); return closed }); !errors.Is(err, closed) || d.Counts().Deletes != 0 {
		t.Fatalf("removed against the gate: %v", err)
	}
	last := []string{"GET /certificate", "GET " + sstpMenu, "GET " + serviceMenu, "gate"}
	if len(calls) != len(references)+5 || !slices.Equal(calls[len(calls)-4:], last) {
		t.Fatalf("%d calls: %v", len(calls), calls)
	}

	// An administrator selects the certificate again while the menus are read.
	for _, late := range []string{"/radius", certificateMenu, sstpMenu} {
		calls = nil
		d.Before(func(_, path string) {
			if calls = append(calls, path); path == late && len(calls) > 1 {
				d.SetService("api-ssl", "certificate", name)
			}
		})
		if err := a.RetireImport(ctx, device, name, fp, func() error { t.Error("the gate was asked"); return nil }); cause.Of(err).Code != cause.RouterOSCertificateUsed || d.Counts().Deletes != 0 {
			t.Fatalf("a certificate that came into use at %s: %v", late, err)
		}
		d.SetService("api-ssl", "certificate", "none")
	}

	calls = nil
	d.Before(func(method, path string) {
		calls = append(calls, method+" "+strings.TrimRight(path, "0123456789ABCDEF"))
	})
	d.SetFaults(routerosdouble.Faults{LostDelete: true})
	if err := a.RetireImport(ctx, device, name, fp, func() error { calls = append(calls, "gate"); return nil }); remote.KindOf(err) != remote.Unknown {
		t.Fatalf("lost answer: %v", err)
	}
	if want := []string{"GET " + serviceMenu, "gate", http.MethodDelete + " /certificate/*"}; !slices.Equal(calls[len(calls)-3:], want) {
		t.Fatalf("%v", calls[len(calls)-3:])
	}
	if absent, err := a.ImportAbsent(ctx, device, name, fp); !absent || err != nil {
		t.Fatalf("%v %v", absent, err)
	}
	if err := a.RetireImport(ctx, device, name, fp, func() error { t.Error("the gate was asked"); return nil }); err != nil || d.Counts().Deletes != 1 {
		t.Fatalf("removed twice: %v", err)
	}
	// The one that serves and the intermediate are still there.
	left := []string{}
	for _, c := range d.Certificates() {
		left = append(left, c.Name)
	}
	if !slices.Equal(left, []string{"webfig", chainName(pki.Fingerprint(r.Bundle.Chain[0]))}) {
		t.Fatalf("left on the router: %v", left)
	}
}

func TestCleanupWithoutTheRight(t *testing.T) {
	d, device, r := target(t)
	name := deliver(t, device, r).ObjectName
	d.SetFaults(routerosdouble.Faults{NoWrite: true})
	err := New().RetireImport(t.Context(), device, name, r.Fingerprint, func() error { return nil })
	if cause.Of(err).Code != cause.RouterOSPermissionMissing || remote.KindOf(err) != remote.Terminal || d.Counts().Deletes != 0 {
		t.Fatal(err)
	}
}
