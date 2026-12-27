package flytimp

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/flytimpdouble"
)

const external = "packages.proxy.example.test"

func startSTYRIMP(t *testing.T, names ...string) *fixture {
	t.Helper()
	return startWith(t, NewSTYRIMP(), flytimpdouble.StartSTYRIMP(t, clock.Real(), hostname), names...)
}

func TestSTYRIMPDelivery(t *testing.T) {
	f := startSTYRIMP(t)
	if id, err := f.a.Identity(t.Context(), f.target); err != nil || id != "styrimp-"+f.Instance() {
		t.Fatalf("identity %q: %v", id, err)
	}
	p, err := f.plan()
	if err != nil || len(p.Changes) != 1 || !strings.Contains(p.Changes[0], "the STYRIMP console for "+hostname+". STYRIMP does not restart; sessions continue.") {
		t.Fatalf("plan %+v: %v", p, err)
	}
	for range 2 { // a repeat installs nothing
		if err := f.upload(); err != nil {
			t.Fatal(err)
		}
	}
	if o, err := f.outcome(); err != nil || !o.Ended || o.Failure != nil {
		t.Fatalf("outcome: %+v, %v", o, err)
	}
	st, err := f.a.ReadBack(t.Context(), f.target, f.change.To, []adapters.Binding{place})
	if err != nil || !st.Selects(place.Key(), f.change.To) || st.ServedFingerprints[place.Key()] != f.change.To {
		t.Fatalf("read back %+v: %v", st, err)
	}
	if c := f.Counts(); c.Installs != 1 || c.Deliveries != 1 {
		t.Fatalf("%+v", c)
	}
}

func TestSTYRIMPFailuresHaveTheirOwnCause(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(*fixture)
		kind remote.Kind
		code string
	}{
		"busy":       {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{Busy: 1}) }, remote.Retryable, cause.STYRIMPBusy},
		"running":    {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{Running: 1}) }, remote.Retryable, cause.STYRIMPDeploymentRunning},
		"installing": {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{Accepted: 1, Polls: 1}) }, remote.Unknown, cause.STYRIMPInstalling},
		"changed":    {func(f *fixture) { f.Replace(f.t) }, remote.Conflict, cause.STYRIMPCertificateChanged},
		"no host":    {func(f *fixture) { f.SetHostname("") }, remote.Terminal, cause.STYRIMPHostnameNotSet},
		"saved":      {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{SavedDiffers: true}) }, remote.Conflict, cause.STYRIMPCertificateChanged},
		"chain":      {func(f *fixture) { f.req.Roots = nil }, remote.Terminal, cause.STYRIMPCertificateRefused},
		"no write":   {func(f *fixture) { f.SetActions(flytimpdouble.ActionRead) }, remote.Unauthorized, cause.STYRIMPActionMissing},
		"old":        {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{Old: true}) }, remote.Terminal, cause.STYRIMPVersionUnsupported},
		"no service": {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{NotManaged: true}) }, remote.Terminal, cause.STYRIMPHTTPSNotManaged},
		"proxy":      {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{Proxy: true}) }, remote.Terminal, cause.STYRIMPNotDirect},
		"restored":   {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{State: "restored", Code: "INTERRUPTED"}) }, remote.Terminal, cause.STYRIMPCertificateRestored},
		"failed":     {func(f *fixture) { f.SetFaults(flytimpdouble.Faults{State: "failed", Code: "RESTORE_FAILED"}) }, remote.Unknown, cause.STYRIMPCertificateUncertain},
	} {
		t.Run(name, func(t *testing.T) {
			f := startSTYRIMP(t)
			c.set(f)
			before := f.CurrentFingerprint()
			err := f.upload()
			f.want(err, c.kind, c.code)
			if s := cause.Sentence(cause.Of(err), false); !strings.Contains(s, "STYRIMP") || strings.Contains(s+err.Error(), "FLYTIMP") {
				t.Fatalf("%q, %v", s, err)
			}
			if f.CurrentFingerprint() != before || f.Counts().Installs != 0 {
				t.Fatal("the certificate changed")
			}
		})
	}
	f := startSTYRIMP(t)
	if err := f.upload(); err != nil {
		t.Fatal(err)
	}
	f.change.From, f.change.To = f.change.To, f.FactoryFingerprint()
	_, err := f.outcome()
	f.want(err, remote.Conflict, cause.STYRIMPDeploymentConflict)
}

// STYRIMP refuses every read while it has no host name, and the first contact already says so.
func TestSTYRIMPWithoutHostnameIsNamedAtTheFirstRead(t *testing.T) {
	f := startSTYRIMP(t)
	f.SetHostname("")
	_, identity := f.a.Identity(t.Context(), f.target)
	_, plan := f.plan()
	for _, err := range []error{identity, plan} {
		f.want(err, remote.Terminal, cause.STYRIMPHostnameNotSet)
	}
	if f.Counts().Deliveries != 0 {
		t.Fatal("wrote")
	}
}

// The web server of STYRIMP answers without a code. After a 502 the delivery may have happened.
func TestSTYRIMPWebServerAnswers(t *testing.T) {
	for status, kind := range map[int]remote.Kind{http.StatusRequestEntityTooLarge: remote.Terminal, http.StatusUnsupportedMediaType: remote.Terminal, http.StatusBadGateway: remote.Unknown} {
		f := startSTYRIMP(t)
		f.SetFaults(flytimpdouble.Faults{WebStatus: status})
		if err := f.upload(); remote.KindOf(err) != kind {
			t.Fatalf("%d: %v", status, err)
		}
		o, err := f.outcome()
		if installed := kind == remote.Unknown; err != nil || o.Ended != installed || (f.Counts().Installs == 1) != installed {
			t.Fatalf("%d: %+v, %v", status, o, err)
		}
	}
}

// STYRIMP needs its external host name in the certificate too. The preview
// names it before anything is sent, or the refusal does if STYRIMP does not report it.
func TestSTYRIMPExternalHostname(t *testing.T) {
	f := startSTYRIMP(t)
	f.SetExternal(external)
	_, err := f.plan()
	f.want(err, remote.Terminal, cause.STYRIMPHostnameMismatch)
	if s := cause.Sentence(cause.Of(err), false); !strings.Contains(s, "("+external+")") {
		t.Fatal(s)
	}
	f.want(f.upload(), remote.Terminal, cause.STYRIMPHostnameMismatch)
	if f.Counts().Installs != 0 {
		t.Fatal("installed")
	}
	f = startSTYRIMP(t, hostname, external)
	f.SetExternal(external)
	if p, err := f.plan(); err != nil || !strings.Contains(p.Changes[0], hostname+" and "+external) {
		t.Fatalf("%+v: %v", p, err)
	}
	if err := f.upload(); err != nil {
		t.Fatal(err)
	}
}

// The token of one product never travels to the other.
func TestTokenOfTheOtherProductIsNotSent(t *testing.T) {
	f, s := start(t), startSTYRIMP(t)
	f.target.Token, s.target.Token = s.target.Token, f.target.Token
	for _, x := range []*fixture{f, s} {
		if _, err := x.a.Identity(t.Context(), x.target); remote.KindOf(err) != remote.Terminal || !strings.Contains(err.Error(), "begins with "+x.a.p.token) {
			t.Fatal(err)
		}
		if x.Counts() != (flytimpdouble.Counts{}) {
			t.Fatal("contacted")
		}
	}
}
