package scep

import (
	"encoding/asn1"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/monitor"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// lookup asks for the one stored certificate by its serial number.
func (d *client) lookup() answer {
	d.w.t.Helper()
	var pem string
	d.w.ok(d.w.s.db().QueryRowContext(d.w.ctx, "SELECT leaf_pem FROM versions").Scan(&pem))
	certs, err := pki.ParseCertificatesPEM([]byte(pem))
	d.w.ok(err)
	query, err := asn1.Marshal(struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}{asn1.RawValue{FullBytes: certs[0].RawIssuer}, certs[0].SerialNumber})
	d.w.ok(err)
	return d.send(d.message(wire.GetCert, query, wrapping{}))
}

// signedOnly leaves deviceOne with a certificate that is signed and that no
// device got yet. told says that Intune already has the report about it.
func signedOnly(t *testing.T, told bool) (*world, *intunedouble.Double, Profile, *client) {
	t.Helper()
	w, service, p := proven(t, 0, store.EnvLab)
	service.Fail(succeeded, http.StatusBadGateway)
	d := w.asking(p, service, 1, "first", identityRequest(deviceOne))
	d.csr()
	if got := d.enroll(); got.status != wire.PENDING {
		t.Fatalf("answer = %+v", got)
	}
	service.Fail(succeeded, 0)
	if told && !w.s.report(w.ctx, p, "") {
		t.Fatal("the report was not sent")
	}
	return w, service, p, d
}

func loses(w *world, service *intunedouble.Double, p Profile) {
	service.Configurations("", []any{markedProfile("own", w.mark(p)), otherProfile("other", "CN={{DeviceName}}")})
	w.check(p)
	w.wantState(p, proofOpen, proofOpen)
}

func renewsMark(w *world, _ *intunedouble.Double, p Profile) {
	_, err := w.s.NewDeviceMark(w.ctx, "admin", p.ID)
	w.ok(err)
}

// A certificate leaves VERNIMP for the first time only while the decision that
// it was signed under still holds, whichever way the device takes.
func TestACertificateIsCheckedAgainBeforeItsFirstRelease(t *testing.T) {
	t.Parallel()
	for change, c := range map[string]struct {
		do     func(*world, *intunedouble.Double, Profile)
		reason string
	}{"a new mark": {renewsMark, "mark"}, "a lost mark": {loses, "lost"}, "a list without the device": {func(w *world, _ *intunedouble.Double, p Profile) {
		in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
		in.WithoutList, in.Names.CommonNames = false, []string{deviceTwo}
		_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
		w.ok(err)
	}, "not_listed"}, "a lost mark and then a list with the device": {func(w *world, service *intunedouble.Double, p Profile) {
		loses(w, service, p)
		in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
		in.WithoutList, in.Names.CommonNames = false, []string{deviceOne}
		_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
		w.ok(err)
	}, "lost"}} {
		for _, told := range []bool{false, true} {
			for path, ask := range map[string]func(*client) answer{"a poll": (*client).poll, "GetCert": (*client).lookup, "the same request": (*client).enroll, "after the sweep": func(d *client) answer {
				d.w.ok(d.w.s.Sweep(d.w.ctx))
				return d.poll()
			}} {
				name := change + ", " + path
				if told {
					name += ", reported before"
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					w, service, p, d := signedOnly(t, told)
					c.do(w, service, p)
					got := ask(d)
					if got.status == wire.SUCCESS || got.cert != nil {
						t.Fatalf("the device got the certificate: %+v", got)
					}
					w.ok(w.s.Sweep(w.ctx))
					cause := causeDeviceID + ":certificate:" + c.reason
					d.wantRefusal(d.poll(), wire.BadRequest, cause)
					d.wantRefusal(d.enroll(), wire.BadRequest, cause)
					if got := d.lookup(); got.status == wire.SUCCESS {
						t.Fatal("GetCert gives the withheld certificate")
					}
					if n := w.count("SELECT count(*) FROM scep_requests WHERE state='refused' AND cause=? AND version_id IS NULL AND certificate_id IS NOT NULL", cause); n != 1 || w.count("SELECT count(*) FROM versions") != 1 {
						t.Fatalf("%d withheld requests", n)
					}
					stopped := w.load(p)
					if stopped.Status != "stopped" || len(stopped.Stopped.Certificates) != 1 || w.count("SELECT count(*) FROM alerts WHERE condition=? AND state='open' AND message LIKE '%before its device got it%'", stopCondition) != 1 {
						t.Fatalf("the administrator does not hear of it: %s, %+v", stopped.Status, stopped.Stopped)
					}
					reports := service.Reports()
					if last := reports[len(reports)-1]; len(reports) != 1 || last.Success != told {
						t.Fatalf("Intune has %+v", reports)
					}
				})
			}
		}
	}
}

// A certificate that a device already has can be collected again.
func TestAReleasedCertificateCanBeCollectedAgain(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*world, *intunedouble.Double, Profile){"a new mark": renewsMark, "a lost mark": loses} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, service, p := proven(t, 0, store.EnvLab)
			d := w.asking(p, service, 1, "first", identityRequest(deviceOne))
			raw := d.message(wire.PKCSReq, d.csr(), wrapping{})
			first := d.send(raw)
			if first.status != wire.SUCCESS {
				t.Fatalf("answer = %+v", first)
			}
			change(w, service, p)
			w.ok(w.s.Sweep(w.ctx))
			for how, got := range map[string]answer{"the same request": d.send(raw), "a poll": d.poll(), "GetCert": d.lookup()} {
				if got.status != wire.SUCCESS || !got.cert.Equal(first.cert) {
					t.Errorf("%s: %+v", how, got)
				}
			}
			if status := w.load(p).Status; status == "stopped" {
				t.Fatal("the profile is stopped")
			}
		})
	}
}

// While VERNIMP cannot prove the decision, the device waits. The certificate is
// neither given out nor withheld for good, until
// its report is too old, as for every other Intune profile.
func TestACertificateWaitsForTheProof(t *testing.T) {
	t.Parallel()
	for _, told := range []bool{false, true} {
		w, service, p, d := signedOnly(t, told)
		service.Fail("deviceConfigurations", http.StatusServiceUnavailable)
		w.clk.Advance(6 * time.Minute)
		if got := d.poll(); got.status != wire.PENDING {
			t.Fatalf("without a proof: %+v", got)
		}
		service.Fail("deviceConfigurations", 0)
		w.clk.Advance(2 * time.Minute)
		if got := d.poll(); got.status != wire.SUCCESS || got.cert.Subject.CommonName != deviceOne {
			t.Fatalf("with a proof: %+v", got)
		}
		if w.load(p).Status == "stopped" {
			t.Fatal("the profile is stopped")
		}
	}
	w, service, p, d := signedOnly(t, false)
	service.Fail("deviceConfigurations", http.StatusServiceUnavailable)
	w.clk.Advance(reportLife + time.Hour)
	w.ok(w.s.Sweep(w.ctx))
	if got := d.poll(); got.status != wire.FAILURE || len(service.Reports()) != 0 {
		t.Fatalf("after the report got too old: %+v", got)
	}
	if w.load(p).Status == "stopped" {
		t.Fatal("an outage stopped the profile")
	}
}

// What no device got yet, an operator cannot download either, also after the
// report about it got too old. It counts as the current version all the same.
func TestACertificateThatNoDeviceGotCannotBeDownloaded(t *testing.T) {
	t.Parallel()
	w, service, _, d := signedOnly(t, false)
	var certificate, version string
	w.ok(w.s.db().QueryRowContext(w.ctx, "SELECT certificate_id,id FROM versions").Scan(&certificate, &version))
	download := func(when string, released bool) {
		t.Helper()
		m := &monitor.Service{DB: w.s.ca.DB, Clock: w.clk, Audit: w.s.ca.Audit}
		_, err := m.Export(w.ctx, "operator", certificate, version, monitor.ExportOptions{Format: "certificate"}, vault.Secret{}, nil)
		if released != (err == nil) || err != nil && !strings.Contains(err.Error(), "not released") {
			t.Fatalf("%s: %v", when, err)
		}
		if current, err := store.CurrentVersion(w.ctx, w.s.db(), certificate); err != nil || current.ID != version {
			t.Fatalf("%s: current version %q, %v", when, current.ID, err)
		}
	}
	download("signed", false)
	if got := d.poll(); got.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", got)
	}
	download("released", true)

	w, service, _, _ = signedOnly(t, false)
	w.ok(w.s.db().QueryRowContext(w.ctx, "SELECT certificate_id,id FROM versions").Scan(&certificate, &version))
	service.Fail("deviceConfigurations", http.StatusServiceUnavailable)
	w.clk.Advance(reportLife + time.Hour)
	w.ok(w.s.Sweep(w.ctx))
	if w.count("SELECT count(*) FROM scep_requests WHERE state='issued' AND report_state='failed' AND released_ms IS NULL") != 1 {
		t.Fatal("the report did not end")
	}
	download("after the report got too old", false)
}

// The words for a withheld certificate name what happened.
func TestTheReasonOfALateRefusal(t *testing.T) {
	for _, reason := range []string{"lost", "mark", "not_listed"} {
		if text := deviceIDText("certificate:" + reason); !strings.Contains(text, "before the device got it") || strings.Contains(text, "carries more") {
			t.Errorf("%s: %s", reason, text)
		}
	}
	if text := deviceIDText("certificate:usage"); !strings.Contains(text, "carries more") {
		t.Error(text)
	}
}
