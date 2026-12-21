package app

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestSplitLocalReview(t *testing.T) {
	t.Parallel()
	for _, used := range []bool{false, true} {
		name := "first"
		if used {
			name = "existing"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			var s *site
			var password string
			if used {
				s, password = usedLocalSite(t)
			} else {
				password = store.NewID("test")
				s = prepareRegisterSite(t, password).copySite(t)
			}
			a := s.open()
			secret := vault.SecretString(password)
			defer secret.Zero()
			session, err := a.Auth.Login(ctx, "admin", secret, splitLoginSource)
			splitCheck(t, err)
			id := a.InstanceID(ctx)
			splitCheck(t, a.Close())
			r := splitLocalReview{database: s.cfg.Database, keyFile: s.cfg.KEKFile, installation: id,
				version: "0.1.37", admin: session.User.ID, name: "Example", usedLocal: used, clock: s.clk}
			deadline := s.clk.Now().Add(time.Minute)
			anchor := r.database + ".audit-anchor"
			read := func(path string) []byte {
				t.Helper()
				b, e := os.ReadFile(path)
				splitCheck(t, e)
				return b
			}
			db, before := read(r.database), read(anchor)
			refuse := func(e error) {
				t.Helper()
				if !errors.Is(e, tenancy.ErrUnavailable) {
					t.Fatal("invalid review was accepted or disclosed a private error")
				}
			}
			never := func(splitrecovery.Plan) error {
				t.Fatal("ineligible source reached review")
				return nil
			}
			wrong := r
			wrong.usedLocal = !used
			refuse(wrong.review(ctx, session.Token, deadline, never))
			wrong = r
			wrong.installation = store.NewID("inst")
			refuse(wrong.review(ctx, session.Token, deadline, never))
			refuse(r.review(ctx, store.NewID("test"), deadline, never))
			refuse(r.review(authz.WithReadScope(ctx, authz.Scope{}), session.Token, deadline, never))
			count := 0
			show := func(p splitrecovery.Plan) error {
				count++
				if p.InstallationID != id || p.AdminID != r.admin || p.TenantName != r.name ||
					!used && p.H0.Seq != 6 || used && p.H0.Seq != 13 {
					t.Fatal("wrong preview")
				}
				if lock, e := instancelock.AcquireOffline(r.database+".lock", nil); e == nil {
					_ = lock.Release()
					t.Fatal("source lock released during review")
				} else if !errors.Is(e, instancelock.ErrHeld) {
					t.Fatal("source contention was not established")
				}
				return nil
			}
			splitCheck(t, r.review(ctx, session.Token, deadline, show))
			refuse(r.review(ctx, session.Token, deadline, func(p splitrecovery.Plan) error {
				_ = show(p)
				return errors.New("private rejection")
			}))
			refuse(r.review(ctx, session.Token, deadline, func(p splitrecovery.Plan) error {
				_ = show(p)
				splitCheck(t, os.Rename(anchor, anchor+".old"))
				splitCheck(t, os.WriteFile(anchor, before, 0600))
				return nil
			}))
			refuse(r.review(ctx, session.Token, deadline, func(p splitrecovery.Plan) error {
				_ = show(p)
				s.clk.Advance(time.Minute)
				return nil
			}))
			if count != 4 || !bytes.Equal(before, read(anchor)) || !bytes.Equal(db, read(r.database)) {
				t.Fatal("review changed the source or repeated the presentation")
			}
			// A shorter valid prefix history on the same inode still has
			// the expected terminal head. The original bytes must also match.
			tail := before[bytes.IndexByte(before, '\n')+1:]
			if len(tail) == 0 || len(tail) == len(before) {
				t.Fatal("missing earlier anchor")
			}
			refuse(r.review(ctx, session.Token, s.clk.Now().Add(time.Minute), func(p splitrecovery.Plan) error {
				_ = show(p)
				splitCheck(t, os.WriteFile(anchor, tail, 0600))
				return nil
			}))
			splitCheck(t, r.review(ctx, session.Token, s.clk.Now().Add(time.Minute), show))
			splitCheck(t, os.WriteFile(anchor, before, 0600))
			alias := r.database + ".held"
			refuse(r.review(ctx, session.Token, s.clk.Now().Add(time.Minute), func(p splitrecovery.Plan) error {
				_ = show(p)
				splitCheck(t, os.Link(r.database+".lock", alias))
				return nil
			}))
			splitCheck(t, os.Remove(alias))
			refuse(r.review(ctx, session.Token, s.clk.Now().Add(time.Minute), func(p splitrecovery.Plan) error {
				_ = show(p)
				writer, e := store.OpenExisting(ctx, r.database)
				splitCheck(t, e)
				splitCheck(t, store.DeleteUserSessions(ctx, writer.SQL(), r.admin))
				return writer.Close()
			}))
			if count != 8 {
				t.Fatal("session revocation was not exercised")
			}
		})
	}
}

func TestSplitLocalReviewChoices(t *testing.T) {
	t.Parallel()
	password := store.NewID("test")
	seed := prepareRegisterSite(t, password)
	for _, choice := range []authn.LoginChoices{{OrderInstall: true}, {Renewal: true}, {HostAdoption: true}, {}} {
		s := seed.copySite(t)
		ctx := t.Context()
		a := s.open()
		secret := vault.SecretString(password)
		session, err := a.Auth.LoginWithChoices(ctx, "admin", secret, splitLoginSource, choice)
		secret.Zero()
		splitCheck(t, err)
		splitCheck(t, a.Close())
		r := splitLocalReview{database: s.cfg.Database, keyFile: s.cfg.KEKFile, installation: seed.installation,
			version: "0.1.37", admin: seed.adminID, name: "Example", clock: s.clk}
		reject := func() {
			t.Helper()
			err = r.review(ctx, session.Token, s.clk.Now().Add(time.Minute), func(splitrecovery.Plan) error {
				t.Fatal("presented a login with extra confirmations")
				return nil
			})
			if !errors.Is(err, tenancy.ErrUnavailable) {
				t.Fatal("expected an ineligible login")
			}
		}
		change := func(install, renewal, adoption bool) {
			t.Helper()
			db, e := store.OpenExisting(ctx, r.database)
			splitCheck(t, e)
			defer func() { splitCheck(t, db.Close()) }()
			res, e := db.SQL().ExecContext(ctx, "UPDATE sessions SET order_install_confirm=?, renewal_confirm=?, host_adoption_confirm=?", install, renewal, adoption)
			splitCheck(t, e)
			if n, e := res.RowsAffected(); e != nil || n != 1 {
				t.Fatal("session change was not applied")
			}
		}
		if choice != (authn.LoginChoices{}) {
			reject()
			change(false, false, false)
			reject() // Only the signed-in event retains the extra choice.
			continue
		}
		change(true, false, false)
		reject()
		change(false, true, false)
		reject()
		change(false, false, true)
		reject()
		change(false, false, false)
		splitCheck(t, r.review(ctx, session.Token, s.clk.Now().Add(time.Minute), func(splitrecovery.Plan) error { return nil }))
		shown := 0
		err = r.review(ctx, session.Token, s.clk.Now().Add(time.Minute), func(splitrecovery.Plan) error {
			shown++
			change(false, true, false)
			return nil
		})
		if !errors.Is(err, tenancy.ErrUnavailable) || shown != 1 {
			t.Fatal("session choice changed during review")
		}
	}
}
