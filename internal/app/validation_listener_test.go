package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestValidationListenAddressesAreChecked(t *testing.T) {
	base := Config{Listen: "10.0.0.10:8443", WorkerListen: "10.0.0.10:8444"}
	for _, tc := range []struct{ http, tls, want string }{
		{"", "", ""}, {"0.0.0.0:80", "[::]:443", ""}, {"203.0.113.10:8080", "", ""},
		{"port 80", "", "http_validation_listen"},
		{"0.0.0.0:80", "0.0.0.0:80", "http_validation_listen and tls_validation_listen name the same address"},
		{base.Listen, "", "listen and http_validation_listen name the same address"},
		{"", base.WorkerListen, "worker_listen and tls_validation_listen name the same address"},
	} {
		cfg := base
		cfg.HTTPValidationListen, cfg.TLSValidationListen = tc.http, tc.tls
		if _, err := validationIndex(cfg, Options{}); (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q %q: %v", tc.http, tc.tls, err)
		}
	}
}

// A web server that has the port does not stop the console, and the listener
// opens by itself once the port is free.
func TestAValidationListenerWithoutItsPortIsAnAlertUntilItOpens(t *testing.T) {
	t.Parallel()
	for _, split := range []bool{false, true} {
		t.Run(fmt.Sprintf("split=%t", split), func(t *testing.T) { listenerWithoutItsPort(t, split) })
	}
}

func listenerWithoutItsPort(t *testing.T, split bool) {
	t.Parallel()
	var s *site
	var opt Options
	if split {
		s, opt = splitSite(t, 2)
	} else {
		s = newInitializedSite(t)
		opt = constructionOptions(s)
	}
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	cfg := s.cfg
	cfg.HTTPValidationListen = other.Addr().String()
	a, err := New(t.Context(), cfg, opt)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); a.serveValidation(ctx) }()
	defer func() { cancel(); <-done }()
	wait := func(want bool) {
		t.Helper()
		for ctx.Err() == nil {
			open, err := store.HasOpenAlert(ctx, a.DB.SQL(), ConditionValidationListener)
			if err != nil {
				t.Fatal(err)
			}
			if open == want {
				return
			}
			s.clk.Advance(listenerRetry)
			_ = clock.Real().Sleep(ctx, 5*time.Millisecond)
		}
	}
	wait(true)
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	wait(false)
	res, err := http.Get("http://" + cfg.HTTPValidationListen + "/api/v1/session")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNotFound || res.Header.Get("Server") != "" {
		t.Errorf("the listener answers %d %v", res.StatusCode, res.Header)
	}
}

// The first look at the names comes with the start, not ten minutes later. Here
// it closes the alert of a certificate that nobody renews any more.
func TestTheNamesAreLookedAtWhenTheServiceStarts(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	defer func() { requireDestination(t, a.Close()) }()
	for _, stmt := range []string{
		`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','Check','https://ca.example.test','lab',1)`,
		`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms,paused) VALUES('crt','Check','["www.example.test"]','ca','{}','lab',1,1)`,
	} {
		_, err := a.DB.SQL().ExecContext(t.Context(), stmt)
		requireDestination(t, err)
	}
	requireDestination(t, a.Audit.RaiseAlert(t.Context(), a.DB.SQL(), "certificate", "crt", cause.NameUnreachable, "is off"))
	ctx, cancel := context.WithCancel(t.Context())
	scheduler := processwork.NewScheduler(s.clk)
	stop := a.registerBackground(ctx, scheduler, time.Minute)
	joined := make(chan struct{})
	go func() { defer close(joined); scheduler.Run(ctx) }()
	defer func() { cancel(); <-joined; stop() }()
	eventually(t, "the first look at the names", func() bool {
		open, err := store.HasOpenAlert(ctx, a.DB.SQL(), cause.NameUnreachable)
		return err == nil && !open
	})
}

func TestOnlyTheDefaultTenantAnswersThroughTheSharedListeners(t *testing.T) {
	t.Parallel()
	const name = "www.example.test"
	s, opt := splitSite(t, 2)
	s.cfg.HTTPValidationListen = "127.0.0.1:1"
	a, err := New(t.Context(), s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	def, added := a.splitCells[0], a.splitCells[1]
	present := func(b *App, value string) (string, error) {
		d, err := b.Issuer.DNS.Lookup(dnsprovider.HTTP01)
		splitCheck(t, err)
		p, err := d.New(vault.NewSecret([]byte("{}")), dnsprovider.Env{Zones: []string{name}})
		splitCheck(t, err)
		return d.Problem, p.Present(t.Context(), name, value)
	}
	answer := func(token string) int {
		r := httptest.NewRequest(http.MethodGet, "http://"+name+"/.well-known/acme-challenge/"+token, nil)
		w := httptest.NewRecorder()
		a.validation.ServeHTTP(w, r)
		return w.Code
	}
	var wait *engine.Wait
	if _, err := present(def, "one.key"); !errors.As(err, &wait) || answer("one") != http.StatusNotFound {
		t.Errorf("without a permission: %v", err)
	}
	splitCheck(t, a.Platform.DB.Tx(t.Context(), func(tx *sql.Tx) error {
		return store.PutListenerName(t.Context(), tx, store.ListenerName{TenantID: string(def.ID), Name: name, State: store.ListenerNameAllowed})
	}))
	if problem, err := present(def, "one.key"); problem != "" || err != nil || answer("one") != http.StatusOK {
		t.Errorf("the default tenant: %q %v", problem, err)
	}
	problem, err := present(added, "two.key")
	if !strings.Contains(problem, "use a DNS provider") || err == nil || !strings.Contains(err.Error(), problem) || answer("two") != http.StatusNotFound {
		t.Errorf("an added tenant: %q %v", problem, err)
	}
	combined := &App{Cell: &tenancy.Cell{}}
	if problem := combined.validationProblem(); problem != "" {
		t.Errorf("an ordinary installation: %s", problem)
	}
}
