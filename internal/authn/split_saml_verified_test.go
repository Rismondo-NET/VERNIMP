package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

type verifiedEntrySite struct {
	splitSAMLFixture
	fed   *Federation
	start Departure
	in    Callback
	login samldouble.Login
}

func newVerifiedEntry(t *testing.T) verifiedEntrySite {
	t.Helper()
	f, _ := activeGuestPlatform(t)
	fed := &Federation{Service: f.service, RedirectURI: "https://console.example.test" + SignInCallbackPath}
	start, err := fed.StartSplitSAML(t.Context())
	accessOK(t, err)
	req := samldouble.ParseRequest(t, start.URL)
	if !req.ForceAuthn || req.ACS != fed.RedirectURI || req.RelayState == "" || req.ID == "" {
		t.Fatal("missing fresh request binding")
	}
	f.clk.Advance(time.Second)
	login := samldouble.Login{RequestID: req.ID, EntityID: req.Issuer, ACS: req.ACS, ObjectID: accessGuest, Name: "Guest", Groups: []string{accessGroup}, IssueInstant: f.clk.Now(), SignBoth: true}
	return verifiedEntrySite{f, fed, start, Callback{State: req.RelayState, Cookie: start.Cookie, SAMLResponse: f.idp.Response(t, login)}, login}
}

func (s verifiedEntrySite) reader(ctx context.Context) (*store.DB, error) {
	return store.OpenReadOnly(ctx, s.service.DB.Path())
}

func (s verifiedEntrySite) checkFlow(t *testing.T, state string) {
	t.Helper()
	row, err := store.GetSignInFlow(t.Context(), s.service.DB.SQL(), s.start.FlowID)
	accessOK(t, err)
	if row.State != state || row.Problem != "" || row.Result != "" || !row.AuthTime.IsZero() {
		t.Fatal("unexpected flow mutation")
	}
}

func TestVerifiedSplitSAML(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"new", "existing", "platform group", "other flow"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			s := newVerifiedEntry(t)
			db := s.service.DB.SQL()
			count := 1
			switch mode {
			case "existing":
				u := store.User{ID: store.NewID("usr"), Username: SourceDirectory + ":" + accessDirectory + ":" + accessGuest, IDPTenant: accessDirectory, IDPSubject: accessGuest, Role: "viewer", Created: s.clk.Now()}
				accessOK(t, store.CreateUser(ctx, db, u))
				count++
			case "platform group":
				s.lossMapping(t, store.PlatformTarget, accessGroup, authz.Admin)
			case "other flow":
				_, err := s.fed.StartSplitSAML(ctx)
				accessOK(t, err)
			}
			before, err := s.service.Audit.Head(ctx)
			accessOK(t, err)
			d, err := s.fed.VerifySplitSAML(ctx, s.in)
			accessOK(t, err)
			if raw, err := json.Marshal(d); err != nil || string(raw) != "{}" {
				t.Fatal("decision exposed fields")
			}
			other := d
			called := 0
			observe := func(tx *sql.Tx, o SplitSAMLObservation) error {
				called++
				if raw, err := json.Marshal(o); err != nil || string(raw) != "{}" {
					t.Fatal("observation exposed fields")
				}
				if o.IDPTenant != accessDirectory || o.IDPSubject != accessGuest || o.Name != s.login.Name || o.FlowID != s.start.FlowID || o.PlatformInstanceID != s.platformID || o.ConfigVersion != 1 || !o.AuthTime.Equal(s.login.IssueInstant) || !slices.Equal(o.Claims, []store.DirectoryClaim{{Source: SourceDirectory, Kind: "group", Value: accessGroup}}) {
					t.Fatal("wrong observation")
				}
				if !samlReceiptReader(ctx, tx) || samlCount(t, tx, "SELECT count(*) FROM users") != count || samlCount(t, tx, "SELECT count(*) FROM sessions") != 0 || samlCount(t, tx, "SELECT count(*) FROM platform_verified_groups") != 0 {
					t.Fatal("unexpected account or session change")
				}
				o.Claims[0].Value = ""
				return nil
			}
			accessOK(t, d.Consume(ctx, s.fed, s.reader, observe))
			if !errors.Is(other.Consume(ctx, s.fed, s.reader, observe), store.ErrConflict) || called != 1 || d.entry.claims[0].Value != accessGroup {
				t.Fatal("copy bypassed single use or changed identity")
			}
			if next, err := s.fed.VerifySplitSAML(ctx, s.in); !errors.Is(err, store.ErrConflict) || next.entry != nil {
				t.Fatal("callback replay")
			}
			s.checkFlow(t, store.FlowExchanging)
			after, err := s.service.Audit.Head(ctx)
			accessOK(t, err)
			if before != after {
				t.Fatal("unexpected audit change")
			}
		})
	}
}
