package authn

import (
	"context"
	"database/sql"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

func TestVerifiedSplitSAMLBeforeClaim(t *testing.T) {
	t.Parallel()
	s := newVerifiedEntry(t)
	// All refusals must leave exactly this one flow available.
	for _, mode := range []string{"cookie", "state", "request", "other tenant", "audience", "recipient", "signer", "encoding", "mixed code", "description", "missing groups", "overage", "too many groups", "bad group", "bad role", "old auth", "future auth", "cancel", "unbound context", "combined request"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			in, l := s.in, s.login
			idp := s.idp
			switch mode {
			case "cookie":
				in.Cookie += "x"
			case "state":
				in.State += "x"
			case "request":
				l.RequestID += "x"
			case "other tenant":
				l.TenantID = accessGuest
			case "audience":
				l.EntityID += "/other"
			case "recipient":
				l.ACS += "/other"
			case "signer":
				idp = samldouble.New(t, accessDirectory, s.clk.Now())
			case "encoding":
				in.SAMLResponse = "!"
			case "mixed code":
				in.Code = "a"
			case "description":
				in.Description = "a"
			case "missing groups":
				l.Groups = nil
				l.Roles = []string{"Viewer"}
			case "overage":
				l.GroupsOverage = true
			case "too many groups":
				l.Groups = make([]string, 151)
				for i := range l.Groups {
					l.Groups[i] = accessGroup
				}
			case "bad group":
				l.Groups = []string{"invalid"}
			case "bad role":
				l.Roles = []string{" "}
			case "old auth":
				l.AuthnInstant = l.IssueInstant.Add(-time.Second - time.Millisecond)
			case "future auth":
				l.AuthnInstant = l.IssueInstant.Add(time.Millisecond)
			case "cancel":
				child, cancel := context.WithCancel(ctx)
				cancel()
				ctx = child
			case "unbound context":
				ctx = context.WithoutCancel(ctx)
			case "combined request":
				l.RequestID = "_" + derive(in.Cookie, "saml")
			}
			if mode != "encoding" {
				in.SAMLResponse = idp.Response(t, l)
			}
			if got, err := s.fed.VerifySplitSAML(ctx, in); err != store.ErrConflict || got.entry != nil {
				t.Fatal("unverified callback accepted")
			}
			s.checkFlow(t, store.FlowPending)
		})
	}
	_, err := s.fed.VerifySplitSAML(t.Context(), s.in)
	accessOK(t, err)
}

func TestVerifiedSplitSAMLWriter(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"preparing", "wrong role", "wrong protocol", "disabled", "expired", "stale config", "foreign instance", "unexpected user", "bad type", "trigger", "ignored", "wrong service"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			s := newVerifiedEntry(t)
			var query string
			switch mode {
			case "preparing":
				query = "UPDATE database_role SET preparing=1"
			case "wrong role":
				query = "UPDATE database_role SET role='combined'"
			case "wrong protocol":
				query = "UPDATE sign_in_settings SET protocol='oidc'"
			case "disabled":
				query = "UPDATE sign_in_settings SET active=0"
			case "expired":
				s.clk.Advance(SignInFlowLifetime)
			case "stale config":
				query = "UPDATE sign_in_settings SET version=version+1"
			case "foreign instance":
				_, err := s.service.DB.SQL().ExecContext(ctx, "UPDATE instance SET instance_id=?", store.NewID("inst"))
				accessOK(t, err)
			case "unexpected user":
				query = "UPDATE sign_in_flows SET user_id='other'"
			case "bad type":
				query = "UPDATE sign_in_flows SET request=cast(request AS blob)"
			case "trigger":
				query = "CREATE TRIGGER extra AFTER UPDATE ON sign_in_flows BEGIN UPDATE users SET disabled=1; END"
			case "ignored":
				query = "CREATE TRIGGER nope BEFORE UPDATE ON sign_in_flows BEGIN SELECT RAISE(IGNORE); END"
			case "wrong service":
				s.service.split = false
			}
			if query != "" {
				_, err := s.service.DB.SQL().ExecContext(ctx, query)
				accessOK(t, err)
			}
			if got, err := s.fed.VerifySplitSAML(ctx, s.in); err != store.ErrConflict || got.entry != nil {
				t.Fatal("changed exchange accepted")
			}
			s.checkFlow(t, store.FlowPending)
			if samlCount(t, s.service.DB.SQL(), "SELECT count(*) FROM users WHERE disabled=1") != 0 {
				t.Fatal("extra changes committed")
			}
			switch mode {
			case "preparing", "wrong role", "wrong protocol", "disabled", "wrong service":
				if _, err := s.fed.StartSplitSAML(ctx); !errors.Is(err, store.ErrConflict) {
					t.Fatal("started on ineligible platform")
				}
			}
		})
	}
}

func TestVerifiedSplitSAMLConsume(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"nil decision", "cancel", "other scope", "other federation", "acs", "expiry", "settings", "instance", "flow", "no opener", "live pool", "reader error", "observe error", "cancel during observe"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s := newVerifiedEntry(t)
			d, err := s.fed.VerifySplitSAML(ctx, s.in)
			accessOK(t, err)
			other := d
			scope, f, open := ctx, s.fed, s.reader
			var observed bool
			observe := func(tx *sql.Tx, o SplitSAMLObservation) error {
				observed = true
				if mode == "cancel during observe" {
					cancel()
					return nil
				}
				return errors.New("stop")
			}
			switch mode {
			case "nil decision":
				d = VerifiedSplitSAML{}
			case "cancel":
				cancel()
			case "other scope":
				scope = t.Context()
			case "other federation":
				otherFed := *s.fed
				f = &otherFed
			case "acs":
				f.RedirectURI += "/other"
			case "expiry":
				s.clk.Advance(SignInFlowLifetime)
			case "settings":
				_, err = s.service.DB.SQL().ExecContext(ctx, "UPDATE sign_in_settings SET session_minutes=session_minutes+1")
			case "instance":
				_, err = s.service.DB.SQL().ExecContext(ctx, "UPDATE instance SET instance_id=?", store.NewID("inst"))
			case "flow":
				err = store.FinishSignInFlow(ctx, s.service.DB.SQL(), s.start.FlowID, store.FlowFailed, "expired", time.Time{})
			case "no opener":
				open = nil
			case "live pool":
				open = func(context.Context) (*store.DB, error) { return s.service.DB, nil }
			case "reader error":
				open = func(context.Context) (*store.DB, error) { return nil, errors.New("stop") }
			}
			accessOK(t, err)
			if err := d.Consume(scope, f, open, observe); err != store.ErrConflict || observed != (mode == "observe error" || mode == "cancel during observe") {
				t.Fatal("failed consumption exposed or accepted unchecked identity")
			}
			if mode == "nil decision" {
				return
			}
			if !other.entry.spent.Load() {
				t.Fatal("failed attempt did not consume")
			}
			if err := other.Consume(ctx, s.fed, s.reader, func(*sql.Tx, SplitSAMLObservation) error { return nil }); err != store.ErrConflict {
				t.Fatal("consumed again")
			}
			if err := s.service.DB.SQL().PingContext(t.Context()); err != nil {
				t.Fatal("closed live pool")
			}
		})
	}
}

func TestVerifiedSplitSAMLSeparateFlows(t *testing.T) {
	t.Parallel()
	s := newVerifiedEntry(t)
	ctx := t.Context()
	legacy, err := s.fed.StartSignIn(ctx)
	accessOK(t, err)
	req := samldouble.ParseRequest(t, legacy.URL)
	if req.ForceAuthn {
		t.Fatal("ordinary sign-in changed")
	}
	// Even a valid fresh assertion naming a split request cannot convert
	// a conventional sign-in flow into an explicit split departure.
	l := s.login
	l.RequestID = splitRequestID(legacy.Cookie, req.RelayState, s.platformID)
	in := Callback{State: req.RelayState, Cookie: legacy.Cookie, SAMLResponse: s.idp.Response(t, l)}
	if d, err := s.fed.VerifySplitSAML(ctx, in); err != store.ErrConflict || d.entry != nil {
		t.Fatal("split verifier accepted ordinary flow")
	}
	row, err := store.GetSignInFlow(ctx, s.service.DB.SQL(), legacy.FlowID)
	accessOK(t, err)
	if row.State != store.FlowPending {
		t.Fatal("consumed ordinary flow")
	}
	got, err := s.fed.Complete(ctx, s.in)
	accessOK(t, err)
	if got.FlowID != "" || got.Session != nil || got.Problem == "" {
		t.Fatal("ordinary completion accepted split flow")
	}
	s.checkFlow(t, store.FlowPending)
	_, err = s.fed.VerifySplitSAML(ctx, s.in)
	accessOK(t, err)
}

func TestVerifiedSplitSAMLConcurrent(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newVerifiedEntry(t)
	results := make(chan VerifiedSplitSAML, 2)
	for range 2 {
		go func() { d, _ := s.fed.VerifySplitSAML(ctx, s.in); results <- d }()
	}
	a, b := <-results, <-results
	if (a.entry == nil) == (b.entry == nil) {
		t.Fatal("expected one successful claim")
	}
	if a.entry == nil {
		a = b
	}
	var count atomic.Int32
	done := make(chan error, 2)
	for range 2 {
		go func(d VerifiedSplitSAML) {
			done <- d.Consume(ctx, s.fed, s.reader, func(*sql.Tx, SplitSAMLObservation) error { count.Add(1); return nil })
		}(a)
	}
	x, y := <-done, <-done
	if (x == nil) == (y == nil) || count.Load() != 1 {
		t.Fatal("expected one successful observation")
	}
	s.checkFlow(t, store.FlowExchanging)
}
