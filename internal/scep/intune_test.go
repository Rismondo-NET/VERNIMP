package scep

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
)

const (
	validated  = "validateRequest"
	succeeded  = "successNotification"
	failedCall = "failureNotification"
)

// managed is a world whose profile belongs to a tenant that uses Intune, with
// the certificate of the profile registered.
func managed(t *testing.T, daysAgo int) (*world, *intunedouble.Double, Profile) {
	t.Helper()
	w := newWorldAt(t, daysAgo, store.EnvLab, nil)
	d := intunedouble.Start(t, w.clk)
	w.s.opts.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: w.clk, Test: d.Network()}
	p, _ := w.profile("Managed devices", AuthIntune, func(in *ProfileInput) {
		in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
	})
	p, err := w.s.Profile(w.ctx, p.ID)
	w.ok(err)
	if p.Status != "active" || p.IntuneCertificate == nil || !strings.HasPrefix(p.IntuneCertificate.PEM, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("profile = %+v", p)
	}
	d.Register(p.IntuneCertificate.PEM)
	return w, d, p
}

// refusedForNow sends an enrollment that gets an HTTP error instead of an
// answer, so that the device repeats it.
func (d *client) refusedForNow(cause string) {
	d.w.t.Helper()
	status, _ := d.w.post(d.profile.URL, d.message(wire.PKCSReq, d.csr(), wrapping{}))
	if status != http.StatusServiceUnavailable {
		d.w.t.Fatalf("status = %d", status)
	}
	if n := d.w.count("SELECT count(*) FROM scep_requests WHERE profile_id=? AND state='refused' AND cause=?", d.profile.ID, cause); n == 0 {
		d.w.t.Fatalf("the history does not name %q", cause)
	}
}

func TestManualApprovalAfterConnectingIntune(t *testing.T) {
	t.Parallel()
	w, service, _ := managed(t, 0)
	p, _ := w.profile("Tablets", AuthManual, nil)
	d := w.device(p, 1, "", "tablet.example.test")
	if got := d.enroll(); got.status != wire.PENDING {
		t.Fatalf("manual request = %v", got.status)
	}
	history, err := w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
	in.Authorization = AuthIntune
	in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
	_, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	w.ok(err)
	w.ok(w.s.Approve(w.ctx, "admin", p.ID, history[0].ID))
	if w.count("SELECT count(*) FROM scep_requests WHERE profile_id=? AND state='issued' AND report_state='' AND material IS NULL", p.ID) != 1 {
		t.Error("the manually approved request kept a report for Intune")
	}
	// A server upgraded with this report already queued must also keep it local.
	_, err = w.s.db().ExecContext(w.ctx, "UPDATE scep_requests SET report_state='pending',material=? WHERE id=?", []byte("{}"), history[0].ID)
	w.ok(err)
	if w.s.report(w.ctx, p, "") {
		t.Fatal("sent a legacy manual report")
	}
	w.ok(w.s.Sweep(w.ctx))
	got := d.send(d.message(wire.CertPoll, []byte{0x30, 0x00}, wrapping{}))
	if got.status != wire.SUCCESS || service.Calls(validated)+service.Calls(succeeded)+service.Calls(failedCall) != 0 {
		t.Fatalf("manual request after connecting Intune = %v, reports %d", got.status, len(service.Reports()))
	}
}

func TestIntuneValidatesAndGetsTheReport(t *testing.T) {
	t.Parallel()
	w, service, p := managed(t, 0)
	service.Issue("intune-challenge", "phone.example.test")
	d := w.device(p, 1, "intune-challenge", "phone.example.test")
	got := d.enroll()
	if got.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", got)
	}
	reports := service.Reports()
	if len(reports) != 1 || !reports[0].Success || reports[0].Transaction != d.id || reports[0].Serial != strings.ToUpper(hex.EncodeToString(got.cert.SerialNumber.Bytes())) ||
		len(reports[0].Thumbprint) != 40 || !strings.HasSuffix(reports[0].Expires, "Z") || !strings.Contains(reports[0].Issuer, "SCEP Test CA") {
		t.Fatalf("reports = %+v", reports)
	}
	if raw, err := base64.StdEncoding.DecodeString(reports[0].Request); err != nil || digestOf(raw) == "" {
		t.Fatal(err)
	}
	// A repeated request changes nothing at Intune either.
	if again := d.enroll(); again.cert == nil || !again.cert.Equal(got.cert) || service.Calls(validated) != 1 || service.Calls(succeeded) != 1 {
		t.Fatalf("repeated: %+v, %d validations, %d reports", again, service.Calls(validated), service.Calls(succeeded))
	}
	if w.count("SELECT count(*) FROM scep_requests WHERE material IS NOT NULL OR report_state<>'sent'") != 0 {
		t.Fatal("the request with its challenge is still stored after the report")
	}

	other := w.device(p, 2, "invented", "phone.example.test")
	other.id = "txn-other"
	other.wantRefusal(other.enroll(), wire.BadRequest, "intune:ChallengeDecryptionError")
	other.challenge = ""
	calls := service.Calls(validated)
	other.wantRefusal(other.enroll(), wire.BadRequest, causeChallenge)
	if service.Calls(validated) != calls {
		t.Fatal("a request without a challenge reached Intune")
	}
	stolen := w.device(p, 3, "intune-challenge", "other.example.test")
	stolen.wantRefusal(stolen.enroll(), wire.BadRequest, "intune:SubjectNameMismatch")
	service.Answer(validated, "SomethingNew\n")
	stolen.wantRefusal(stolen.enroll(), wire.BadRequest, "intune:Unknown")
	if w.count("SELECT count(*) FROM versions") != 1 || len(service.Reports()) != 1 {
		t.Fatal("a refused challenge led to a certificate or a report")
	}
}

func TestIntuneLearnsAboutRefusalsOfThisProfile(t *testing.T) {
	t.Parallel()
	w, service, p := managed(t, 0)
	service.Issue("wide", "outside.example.com")
	d := w.device(p, 1, "wide", "outside.example.com")
	d.wantRefusal(d.enroll(), wire.BadRequest, causeName)
	w.ok(w.s.Sweep(w.ctx))
	reports := service.Reports()
	if len(reports) != 1 || reports[0].Success || reports[0].Result != intune.RefusedByPolicy || reports[0].Description == "" || reports[0].Transaction != d.id {
		t.Fatalf("reports = %+v", reports)
	}
	// Nobody can make VERNIMP report a request Intune did not create.
	d = w.device(p, 2, "invented", "outside.example.com")
	d.wantRefusal(d.enroll(), wire.BadRequest, causeName)
	w.ok(w.s.Sweep(w.ctx))
	if len(service.Reports()) != 1 || w.count("SELECT count(*) FROM scep_requests WHERE material IS NOT NULL") != 0 {
		t.Fatalf("reports = %+v", service.Reports())
	}
}

func TestNoCertificateWithoutTheReportToIntune(t *testing.T) {
	t.Parallel()
	w, service, p := managed(t, 0)
	service.Issue("one", "one.example.test")
	d := w.device(p, 1, "one", "one.example.test")
	service.Fail(succeeded, http.StatusBadGateway)
	for range 2 {
		if got := d.enroll(); got.status != wire.PENDING {
			t.Fatalf("answer = %+v", got)
		}
	}
	history, err := w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	if len(history) != 1 || history[0].State != "issued" || history[0].Report != "pending" {
		t.Fatalf("history = %+v", history)
	}
	service.Fail(succeeded, 0)
	if got := d.send(d.message(wire.CertPoll, []byte{0x30, 0x00}, wrapping{})); got.status != wire.SUCCESS {
		t.Fatalf("after the report: %+v", got)
	}
	if service.Calls(validated) != 1 || w.count("SELECT count(*) FROM versions") != 1 {
		t.Fatal("the lost report led to a second validation or certificate")
	}

	// A definite refusal keeps the certificate back for good.
	service.Issue("two", "two.example.test")
	service.Answer(succeeded, "ChallengeExpired")
	d = w.device(p, 2, "two", "two.example.test")
	d.enroll()
	if got := d.enroll(); got.status != wire.FAILURE {
		t.Fatalf("answer = %+v", got)
	}
	history, err = w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	i := 0
	for i < len(history) && history[i].State != "issued" {
		i++
	}
	if history[i].Report != "failed" || history[i].Cause != causeIntuneReport {
		t.Fatalf("history = %+v", history[i])
	}
}

func TestIntuneOutOfReachLeavesTheRequestOpen(t *testing.T) {
	t.Parallel()
	w, service, p := managed(t, 0)
	service.Issue("one", "one.example.test")
	d := w.device(p, 1, "one", "one.example.test")
	service.Fail("token", http.StatusBadGateway)
	d.refusedForNow(causeIntuneError)
	service.Fail("token", 0)
	service.Fail("endpoints", http.StatusForbidden)
	d.refusedForNow(causeIntuneSetup)
	service.Fail("endpoints", 0)
	service.Fail(validated, http.StatusForbidden)
	d.refusedForNow(causeIntuneSetup)
	service.Fail(validated, 0)
	service.Address = "https://intune.example.test/ScepRequestValidationFEService"
	d.refusedForNow(causeIntuneError)
	service.Address = "https://fef.unit01.manage.microsoft.com/StatelessScep/ScepRequestValidationFEService"
	if w.count("SELECT count(*) FROM versions") != 0 {
		t.Fatal("issued without a validation")
	}
	if got := d.enroll(); got.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", got)
	}
}

// A profile asks only the Entra tenant it names, with a certificate of its own.
func TestIntuneOfOneCustomerDoesNotDecideForAnother(t *testing.T) {
	t.Parallel()
	w, service, first := managed(t, 0)
	profile := func(name, tenant string) Profile {
		p, _ := w.profile(name, AuthIntune, func(in *ProfileInput) { in.Intune = &Intune{TenantID: tenant, ClientID: intunedouble.Client} })
		p, err := w.s.Profile(w.ctx, p.ID)
		w.ok(err)
		return p
	}
	service.Issue("first", "one.example.test")
	other := profile("Another customer", "99999999-2222-4333-8444-555555555555")
	service.Register(first.IntuneCertificate.PEM, other.IntuneCertificate.PEM)
	w.device(other, 1, "first", "one.example.test").refusedForNow(causeIntuneSetup)
	if service.Calls("other-tenant") == 0 || service.Calls("token") != 0 || service.Calls(validated) != 0 {
		t.Fatal("a profile asked the Entra tenant of another customer")
	}
	// The certificate of one profile does not open the app for another one.
	same := profile("Same customer", intunedouble.Tenant)
	if same.IntuneCertificate.Fingerprint == first.IntuneCertificate.Fingerprint {
		t.Fatal("two profiles share a certificate")
	}
	w.device(same, 2, "first", "one.example.test").refusedForNow(causeIntuneSetup)
	if service.Calls(validated) != 0 || w.count("SELECT count(*) FROM versions") != 0 {
		t.Fatal("a profile used the certificate of another one")
	}
	if got := w.device(first, 3, "first", "one.example.test").enroll(); got.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", got)
	}
}

func TestIntuneRenewalNeedsANewChallenge(t *testing.T) {
	t.Parallel()
	w, service, p := managed(t, 26)
	service.Issue("first", "laptop.example.test")
	d := w.device(p, 1, "first", "laptop.example.test")
	first := d.enroll()
	w.clk.Advance(25 * 24 * time.Hour)
	d.renewal(first.cert, 2)
	d.id, d.challenge = "renewal", ""
	send := func() answer { return d.send(d.message(wire.RenewalReq, d.csr(), wrapping{})) }
	d.wantRefusal(send(), wire.BadRequest, causeChallenge)
	service.Issue("second", "laptop.example.test")
	d.challenge = "second"
	if got := send(); got.status != wire.SUCCESS || got.cert.Equal(first.cert) {
		t.Fatalf("renewal = %+v", got)
	}
	if service.Calls(validated) != 2 || len(service.Reports()) != 2 {
		t.Fatalf("%d validations, %d reports", service.Calls(validated), len(service.Reports()))
	}
}

func TestIntuneCertificateIsReplacedWithoutAGap(t *testing.T) {
	t.Parallel()
	w, service, p := managed(t, 0)
	check := func(ok bool, text string) {
		t.Helper()
		got, err := w.s.CheckIntune(w.ctx, "admin", p.ID)
		w.ok(err)
		if got.OK != ok || !strings.Contains(got.Message, text) {
			t.Fatalf("check = %+v", got)
		}
	}
	check(true, "Entra ID accepts")
	old := p.IntuneCertificate
	next, err := w.s.ReplaceIntuneCertificate(w.ctx, "admin", p.ID)
	w.ok(err)
	if !next.IntuneCertificate.Replacing || next.IntuneCertificate.Fingerprint == old.Fingerprint {
		t.Fatalf("certificate = %+v", next.IntuneCertificate)
	}
	check(true, "Entra ID accepts") // still with the old one
	// Replacing a certificate nobody has registered keeps the working one.
	next, err = w.s.ReplaceIntuneCertificate(w.ctx, "admin", p.ID)
	w.ok(err)
	check(true, "Entra ID accepts")
	service.Register(next.IntuneCertificate.PEM)
	check(true, "Entra ID accepts")
	if now, err := w.s.Profile(w.ctx, p.ID); err != nil || now.IntuneCertificate.Replacing || w.count("SELECT count(*) FROM scep_credentials WHERE kind='intune'") != 1 {
		t.Fatalf("the old certificate is still kept: %+v %v", now.IntuneCertificate, err)
	}
	service.Register()
	check(false, "Upload the current certificate")
	service.Fail("endpoints", http.StatusForbidden)
	service.Register(next.IntuneCertificate.PEM)
	check(false, "Application.Read.All")

	w.clk.Advance(340 * 24 * time.Hour)
	w.ok(w.s.Sweep(w.ctx))
	if w.count("SELECT count(*) FROM alerts WHERE condition=? AND state='open'", intuneCondition) != 1 {
		t.Fatal("no alert before the certificate expires")
	}
	w.clk.Advance(30 * 24 * time.Hour)
	if now, err := w.s.Profile(w.ctx, p.ID); err != nil || now.Status != "credential_needed" {
		t.Fatalf("status = %q %v", now.Status, err)
	}
	// Leaving Intune removes the key.
	in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
	in.Authorization = AuthManual
	_, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	w.ok(err)
	if w.count("SELECT count(*) FROM scep_credentials WHERE kind='intune'")+w.count("SELECT count(*) FROM secrets WHERE purpose='scep-intune-key'")+
		w.count("SELECT count(*) FROM alerts WHERE condition=? AND state='open'", intuneCondition) != 0 {
		t.Fatal("the key or the alert outlives the use of Intune")
	}
}

// Another app registration of the same tenant goes on with the open reports.
// Another tenant knows nothing about them, so a used profile does not move.
// Only the certificate that Entra ID accepted, and only while it is still the
// one of this connection, ends the one it replaced. The time for the whole call
// covers that too.
func TestIntuneKeepsTheReplacedCertificateUnlessTheNewOneIsProven(t *testing.T) {
	t.Parallel()
	type call struct {
		w   *world
		d   *intunedouble.Double
		p   Profile
		app intune.App
	}
	ask := func(ctx context.Context, c call) error {
		return c.w.s.opts.Intune.Validate(ctx, c.app, "transaction", []byte("request"))
	}
	replace := func(c call) {
		_, err := c.w.s.ReplaceIntuneCertificate(c.w.ctx, "admin", c.p.ID)
		c.w.ok(err)
	}
	down := func(err error, step string) bool {
		var down *intune.Unavailable
		return errors.As(err, &down) && down.Step == step
	}
	for name, c := range map[string]struct {
		during func(context.Context, call) error
		kept   bool
	}{
		"an answer": {during: ask},
		"no answer of Intune in time": {func(ctx context.Context, c call) error {
			c.w.ok(c.w.s.opts.Intune.Check(ctx, c.app))
			defer c.d.Hold()()
			err := ask(ctx, c)
			if !down(err, intune.StepService) || ctx.Err() != nil {
				t.Errorf("one slow answer = %v, %v", err, ctx.Err())
			}
			return err
		}, false},
		"no sign-in": {func(ctx context.Context, c call) error {
			c.d.Fail("token", http.StatusServiceUnavailable)
			defer c.d.Fail("token", 0)
			return ask(ctx, c)
		}, true},
		"a fault that proves nothing": {func(context.Context, call) error { return errors.New("fault") }, true},
		"replaced again, an answer": {func(ctx context.Context, c call) error {
			err := ask(ctx, c)
			replace(c)
			return err
		}, true},
		"replaced again, no answer of Intune in time": {func(ctx context.Context, c call) error {
			c.w.ok(c.w.s.opts.Intune.Check(ctx, c.app))
			replace(c)
			defer c.d.Hold()()
			return ask(ctx, c)
		}, true},
		"replaced again, the whole time is over": {func(ctx context.Context, c call) error {
			c.w.ok(c.w.s.opts.Intune.Check(ctx, c.app))
			replace(c)
			<-ctx.Done()
			return ask(ctx, c)
		}, true},
		"the whole time is over": {func(ctx context.Context, c call) error {
			c.w.ok(c.w.s.opts.Intune.Check(ctx, c.app))
			<-ctx.Done()
			err := ask(ctx, c)
			if !down(err, intune.StepService) {
				t.Errorf("after the end = %v", err)
			}
			return err
		}, true},
		"another app registration": {func(ctx context.Context, c call) error {
			err := ask(ctx, c)
			in := ProfileInput{Name: c.p.Name, CAID: c.p.CAID, Settings: c.p.Settings}
			in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: "00000000-0000-4000-8000-000000000009"}
			_, _, e := c.w.s.UpdateProfile(c.w.ctx, "admin", c.p.ID, in)
			c.w.ok(e)
			return err
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, d, p := managed(t, 0)
			first := p.IntuneCertificate.Fingerprint
			next, err := w.s.ReplaceIntuneCertificate(w.ctx, "admin", p.ID)
			w.ok(err)
			d.Register(p.IntuneCertificate.PEM, next.IntuneCertificate.PEM)
			_ = w.s.askIntune(w.ctx, next, func(ctx context.Context, app intune.App) error {
				return c.during(ctx, call{w, d, p, app})
			})
			kept := false
			rows, err := w.s.db().QueryContext(w.ctx, "SELECT cert_der FROM scep_credentials WHERE profile_id=? AND kind='intune'", p.ID)
			w.ok(err)
			defer rows.Close()
			credentials := 0
			for ; rows.Next(); credentials++ {
				var der []byte
				w.ok(rows.Scan(&der))
				cert, err := x509.ParseCertificate(der)
				w.ok(err)
				kept = kept || pki.Fingerprint(cert) == first
			}
			w.ok(rows.Err())
			if keys := w.count("SELECT count(*) FROM secrets WHERE purpose='scep-intune-key'"); kept != c.kept || keys != credentials {
				t.Fatalf("the replaced certificate is kept: %t, want %t; %d credentials, %d keys", kept, c.kept, credentials, keys)
			}
			if name == "another app registration" {
				return // the double knows only one
			}
			if got, err := w.s.CheckIntune(w.ctx, "admin", p.ID); err != nil || !got.OK {
				t.Errorf("the next check = %+v %v", got, err)
			}
		})
	}
}

func TestIntuneProfileStaysWithItsTenant(t *testing.T) {
	t.Parallel()
	w, service, p := managed(t, 0)
	change := func(app Intune) error {
		in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
		in.Intune = &app
		_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
		return err
	}
	const other = "00000000-0000-4000-8000-0000000000cc"
	// A mistyped tenant can be corrected as long as nothing was issued.
	w.ok(change(Intune{TenantID: other, ClientID: intunedouble.Client}))
	before, err := w.s.Profile(w.ctx, p.ID)
	w.ok(err)
	w.ok(change(Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}))
	// A background run that read the profile before the correction still reports
	// to the tenant that asked.
	service.Issue("wide", "outside.example.com")
	wide := w.device(p, 2, "wide", "outside.example.com")
	wide.wantRefusal(wide.enroll(), wire.BadRequest, causeName)
	if !w.s.report(w.ctx, before, "") || service.Calls("other-tenant") != 0 || len(service.Reports()) != 1 {
		t.Fatalf("%d calls to the other tenant, %d reports", service.Calls("other-tenant"), len(service.Reports()))
	}

	service.Issue("one", "one.example.test")
	service.Fail(succeeded, http.StatusBadGateway)
	d := w.device(p, 1, "one", "one.example.test")
	if got := d.enroll(); got.status != wire.PENDING {
		t.Fatalf("answer = %+v", got)
	}
	if err := change(Intune{TenantID: other, ClientID: intunedouble.Client}); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "stays with its Entra tenant") {
		t.Fatalf("moved to another tenant: %v", err)
	}
	poll := func() answer { return d.send(d.message(wire.CertPoll, []byte{0x30, 0x00}, wrapping{})) }
	w.ok(change(Intune{TenantID: intunedouble.Tenant, ClientID: other}))
	if got := poll(); got.status != wire.PENDING {
		t.Fatalf("a certificate without its report: %+v", got)
	}
	w.ok(change(Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}))
	service.Fail(succeeded, 0)
	if got := poll(); got.status != wire.SUCCESS || len(service.Reports()) != 2 {
		t.Fatalf("after the report: %+v, %d reports", got, len(service.Reports()))
	}
}

// What one tenant says about a request does not count for the next one, and
// the next one never hears of it.
func TestIntuneAnswerForAnotherTenant(t *testing.T) {
	t.Parallel()
	for name, host := range map[string]string{"allowed": "slow.example.test", "refused by the profile": "slow.example.com"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, service, p := managed(t, 0)
			service.Issue("slow", host)
			release := service.Hold()
			defer release()
			d := w.device(p, 1, "slow", host)
			raw := d.message(wire.PKCSReq, d.csr(), wrapping{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				if resp, err := w.http.Client().Post(p.URL+"?operation=PKIOperation", pkiType, bytes.NewReader(raw)); err == nil {
					resp.Body.Close()
				}
			}()
			service.Arrived()
			in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
			in.Intune = &Intune{TenantID: "00000000-0000-4000-8000-0000000000cc", ClientID: intunedouble.Client}
			_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
			w.ok(err)
			release()
			<-done
			w.ok(w.s.Sweep(w.ctx))
			if service.Calls(validated) != 1 || service.Calls("other-tenant") != 0 || w.count("SELECT count(*) FROM versions") != 0 ||
				w.count("SELECT count(*) FROM scep_requests WHERE state='refused' AND report_state='' AND material IS NULL") != 1 {
				t.Fatalf("%d validations, %d calls to the other tenant, %d certificates", service.Calls(validated), service.Calls("other-tenant"), w.count("SELECT count(*) FROM versions"))
			}
		})
	}
}
