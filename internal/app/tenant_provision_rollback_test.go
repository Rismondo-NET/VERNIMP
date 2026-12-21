package app

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestTenantProvisionRollback(t *testing.T) {
	ctx := t.Context()
	password := store.NewID("test")
	site := prepareRegisterSite(t, password).copySite(t)
	a := site.open()
	secret := vault.SecretString(password)
	session, err := a.Auth.Login(ctx, "admin", secret, splitLoginSource)
	secret.Zero()
	splitCheck(t, err)
	private := func() string { dir := t.TempDir(); splitCheck(t, os.Chmod(dir, 0700)); return dir }
	opt := constructionOptions(site)
	opt.Version = "0.1.37"
	l := TenantLaunch{Version: opt.Version, Installation: a.InstanceID(ctx), Attempt: private(), State: private(), Records: private(), External: private(), First: private()}
	splitCheck(t, a.Close())
	for _, path := range []string{filepath.Join(l.Attempt, "backup"), filepath.Join(l.State, "reserved"), filepath.Join(l.State, "restart")} {
		splitCheck(t, os.Mkdir(path, 0700))
	}
	c := LocalConversion{Admin: session.User.ID, Name: "Default", Source: splitLoginSource, Cold: private(), Deadline: site.clk.Now().Add(time.Minute)}
	for _, suffix := range []string{"", ".audit-anchor"} {
		data, err := os.ReadFile(site.cfg.Database + suffix)
		splitCheck(t, err)
		splitCheck(t, os.WriteFile(filepath.Join(c.Cold, "database"+suffix), data, 0600))
	}
	var saved TenantLaunch
	confirms, retains := 0, 0
	confirm := func(plan splitrecovery.Plan) (vault.Secret, error) {
		confirms++
		if plan.AdminID != c.Admin || plan.InstallationID != l.Installation {
			t.Fatal("plan mismatch")
		}
		return vault.SecretString(password), nil
	}
	retain := func(got TenantLaunch) error {
		retains++
		want := l
		want.Enrollment = got.Enrollment
		if want != got || got.Enrollment == [32]byte{} || !got.storage(site.cfg).readyForFirst(ctx, got.First) {
			t.Fatal("unbound external slot")
		}
		saved = got
		return io.ErrShortWrite
	}
	start := func(context.Context, string) (io.WriteCloser, io.ReadCloser, func() error, error) {
		t.Fatal("writer started before retention")
		return nil, nil, nil, io.ErrClosedPipe
	}
	attempt := func(in TenantLaunch) error {
		return in.ProvisionAndConvert(ctx, site.cfg, opt, c, session.Token, confirm, start, retain)
	}
	for _, bad := range []func(*TenantLaunch){
		func(p *TenantLaunch) { p.Enrollment[0] = 1 },
		func(p *TenantLaunch) { p.External = p.Records },
		func(p *TenantLaunch) { p.External = p.First },
		func(p *TenantLaunch) { p.Records = c.Cold },
		func(p *TenantLaunch) { p.External = p.State },
	} {
		in := l
		bad(&in)
		if attempt(in) == nil || confirms != 0 || retains != 0 {
			t.Fatal("invalid request reached authorization")
		}
	}
	if err := attempt(l); !errors.Is(err, errAdmissionUnknown) || confirms != 1 || retains != 1 {
		t.Fatal("failed retention not classified")
	}
	if attempt(l) == nil || attempt(saved) == nil || confirms != 1 || retains != 1 {
		t.Fatal("repeated enrollment")
	}
	if saved.CheckFirst(ctx, site.cfg, site.clk) == nil {
		t.Fatal("uncommitted enrollment authorized startup")
	}
	db, err := store.OpenReadOnly(ctx, site.cfg.Database)
	splitCheck(t, err)
	defer db.Close()
	var intact bool
	splitCheck(t, db.SQL().QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sessions)=1
 AND NOT EXISTS(SELECT 1 FROM split_attempts) AND NOT EXISTS(SELECT 1 FROM approvals)
 AND NOT EXISTS(SELECT 1 FROM audit_log WHERE action IN ('migration.authorized','approval.created','approval.used'))`).Scan(&intact))
	if !intact {
		t.Fatal("failed retention left admission effects")
	}
}
