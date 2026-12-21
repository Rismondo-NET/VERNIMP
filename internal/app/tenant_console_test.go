package app

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/setupguide"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type conversionCatalog struct{ next *updates.Candidate }

func (c conversionCatalog) Latest(context.Context, string, vault.Secret) (*updates.Candidate, error) {
	return c.next, nil
}

func TestConsoleOrder(t *testing.T) {
	ctx := t.Context()
	password := store.NewID("test")
	site := newSeededSite(t)
	bootstrap := tokenLine.FindStringSubmatch(site.mustInit())[1]
	a := site.open()
	defer func() {
		if a != nil {
			_ = a.Close()
		}
	}()
	u := a.Service.Updates
	next := &updates.Candidate{Version: "0.1.38", ReleaseID: 11, AssetID: 22, Size: 100, Commit: strings.Repeat("a", 40), Digest: strings.Repeat("b", 64)}
	u.Source, u.Repository, u.Version, u.Dir = conversionCatalog{next}, "example/checks", "0.1.36", t.TempDir()
	inbox := filepath.Join(u.Dir, updates.Inbox)
	splitCheck(t, os.Mkdir(inbox, 0700))
	pw := vault.SecretString(password)
	defer pw.Zero()
	_, err := a.Auth.Bootstrap(ctx, vault.SecretString(bootstrap), "admin", pw)
	splitCheck(t, err)
	splitCheck(t, u.Check(ctx, "system:update", true))
	session, err := a.Auth.Login(ctx, "admin", pw, splitLoginSource)
	splitCheck(t, err)
	guide := setupguide.Progress{DB: a.DB, Audit: a.Audit, Clock: site.clk}
	_, err = guide.Change(ctx, session.User.ID, 0, "show")
	splitCheck(t, err)
	// Exercise the real persistent request and audit encodings, with only
	// the privileged installer and catalog replaced by synthetic inputs.
	for _, action := range []string{"prepare", "install"} {
		splitCheck(t, u.Request(ctx, session.User.ID, action, next.Version, next.ReleaseID))
		path := filepath.Join(inbox, updates.RequestFile)
		raw, e := os.ReadFile(path)
		splitCheck(t, e)
		req, e := updates.ParseRequest(raw)
		splitCheck(t, e)
		splitCheck(t, os.Remove(path))
		s := updates.Status{RequestID: req.ID, State: updates.Prepared, Installed: u.Version, Candidate: next, ChangedAt: site.clk.Now()}
		if action == "install" {
			_, e = backup.Create(ctx, backup.CreateOptions{Database: site.cfg.Database, Out: t.TempDir(), KEKFile: site.cfg.KEKFile, ServerVersion: u.Version, Clock: site.clk})
			splitCheck(t, e)
			s.State, s.Installed = updates.Complete, next.Version
			u.Source, u.Version = conversionCatalog{}, next.Version
		}
		raw, e = updates.MarshalStatus(s, nil)
		splitCheck(t, e)
		splitCheck(t, os.WriteFile(filepath.Join(u.Dir, updates.StatusFile), raw, 0600))
		splitCheck(t, u.RecordOutcome(ctx))
	}
	splitCheck(t, a.Auth.Logout(ctx, session.Token, session.User.ID))
	session, err = a.Auth.Login(ctx, "admin", pw, splitLoginSource)
	splitCheck(t, err)
	site.clk.Advance(time.Second)
	splitCheck(t, u.Check(ctx, session.User.ID, false))
	order := consoleOrder{Admin: session.User.ID, Version: "0.1.38", Name: "Amber", Source: splitLoginSource, Issued: site.clk.Now().UnixMilli()}
	if reason := a.checkConsoleOrder(ctx, site.cfg, session.Token, &order); reason != "ready" {
		t.Fatalf("combined check: %s", reason)
	}
	id := "update_1234567890abcdef1234567890abcdef"
	packet, err := order.seal(a.Platform.Vault, id, session.Token, pw)
	splitCheck(t, err)
	err = a.Close()
	a = nil
	splitCheck(t, err)
	cold := coldTestDir(t)
	called := false
	run := func(instance string, c LocalConversion, token string, confirm func(splitrecovery.Plan) (vault.Secret, error)) error {
		called = true
		if instance != order.Installation || c.Name != "Amber" || token != session.Token || c.Admin != session.User.ID {
			t.Fatal("different confirmation")
		}
		plan := splitrecovery.Plan{IntentRef: splitrecovery.IntentRef{InstallationID: instance}, AdminID: c.Admin, ServerVersion: order.Version, TenantName: c.Name, H0: order.Head, ProjectionSHA256: order.Projection, DeadlineMS: c.Deadline.UnixMilli()}
		p, e := confirm(plan)
		defer p.Zero()
		if e != nil || string(p.Reveal()) != password {
			t.Fatal("confirmation refused")
		}
		plan.H0.Seq++
		if _, e = confirm(plan); e == nil {
			t.Fatal("accepted different inventory")
		}
		opt := constructionOptions(site)
		opt.Version = order.Version
		l := TenantLaunch{Version: opt.Version, Installation: instance, Attempt: coldTestDir(t), State: coldTestDir(t), Records: coldTestDir(t), External: coldTestDir(t), First: coldTestDir(t)}
		for _, path := range []string{filepath.Join(l.Attempt, "backup"), filepath.Join(l.State, "reserved"), filepath.Join(l.State, "restart")} {
			splitCheck(t, os.Mkdir(path, 0700))
		}
		var retained TenantLaunch
		start := func(scope context.Context, attempt string) (io.WriteCloser, io.ReadCloser, func() error, error) {
			reader, input := io.Pipe()
			output, writer := io.Pipe()
			done := make(chan error, 1)
			go func() {
				err := retained.WriteConversion(scope, site.cfg, site.clk, opt.Version, attempt, reader, writer)
				_ = reader.Close()
				_ = writer.Close()
				done <- err
			}()
			return input, output, func() error { return <-done }, nil
		}
		splitCheck(t, l.ProvisionAndConvert(ctx, site.cfg, opt, c, token, confirm, start, func(bound TenantLaunch) error { retained = bound; return nil }))
		return retained.CheckFirst(ctx, site.cfg, site.clk)
	}
	submit := func(ctx context.Context, key string) (bool, error) {
		return WithConsoleOrder(ctx, site.cfg, site.clk, order.Version, key, cold, packet, run)
	}
	if started, e := submit(ctx, id[:len(id)-1]+"0"); e == nil || started || called {
		t.Fatal("accepted a different request")
	}
	for _, refusal := range []error{ErrNotAdmitted, errAdmissionUnknown} {
		invoked := false
		started, e := WithConsoleOrder(ctx, site.cfg, site.clk, order.Version, id, coldTestDir(t), packet,
			func(string, LocalConversion, string, func(splitrecovery.Plan) (vault.Secret, error)) error {
				invoked = true
				return refusal
			})
		if !invoked || e == nil || started != (refusal == errAdmissionUnknown) {
			t.Fatal("wrong recovery decision", refusal)
		}
	}
	if started, e := submit(ctx, id); e != nil || !started || !called {
		t.Fatal("stopped handoff refused", e)
	}
}
