package app

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type conversionCatalog struct{}

func (conversionCatalog) Latest(context.Context, string, vault.Secret) (*updates.Candidate, error) {
	return nil, nil
}

func TestConsoleOrder(t *testing.T) {
	ctx := t.Context()
	password := store.NewID("test")
	site := newSeededSite(t)
	bootstrap := tokenLine.FindStringSubmatch(site.mustInit())[1]
	a := site.open()
	u := a.Service.Updates
	u.Source, u.Repository, u.Version = conversionCatalog{}, "example/checks", "0.1.38"
	splitCheck(t, u.Check(ctx, "system:update", true))
	pw := vault.SecretString(password)
	defer pw.Zero()
	_, err := a.Auth.Bootstrap(ctx, vault.SecretString(bootstrap), "admin", pw)
	splitCheck(t, err)
	session, err := a.Auth.Login(ctx, "admin", pw, splitLoginSource)
	splitCheck(t, err)
	splitCheck(t, u.Check(ctx, "system:update", true))
	order := consoleOrder{Admin: session.User.ID, Version: "0.1.38", Name: "Amber", Source: splitLoginSource, Issued: site.clk.Now().UnixMilli()}
	if reason := a.checkConsoleOrder(ctx, site.cfg, session.Token, &order); reason != "ready" {
		t.Fatalf("combined check: %s", reason)
	}
	id := "update_1234567890abcdef1234567890abcdef"
	packet, err := order.seal(a.Platform.Vault, id, session.Token, pw)
	splitCheck(t, err)
	splitCheck(t, a.Close())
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
	if started, e := submit(ctx, id); e != nil || !started || !called {
		t.Fatal("stopped handoff refused", e)
	}
}
