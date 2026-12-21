package app

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/monitor"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type manualInput struct {
	usedLocalInput
	Anchor string
}

func manualSite(t *testing.T) (*site, manualInput, store.Version) {
	t.Helper()
	return observeManualSite(t, nil)
}

func observeManualSite(t *testing.T, observe func(*App)) (*site, manualInput, store.Version) {
	t.Helper()
	ctx := t.Context()
	pass := store.NewID("test")
	seed := prepareRegisterSite(t, pass)
	s := seed.copySite(t)
	now := s.clk.Now().Truncate(time.Second)
	key, err := pki.GenerateKey(pki.ECDSAP256)
	splitCheck(t, err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example test issuer"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
	splitCheck(t, err)
	root, err := x509.ParseCertificate(der)
	splitCheck(t, err)
	anchor := pki.SPKIFingerprint(root)
	s.cfg.IssuingCAAnchors.Staging = []string{anchor}
	a := s.open()
	password := vault.SecretString(pass)
	defer password.Zero()
	session, err := a.Auth.Login(ctx, "admin", password, splitLoginSource)
	splitCheck(t, err)
	actor := a.Service.As(lifecycle.Actor{ID: session.User.ID, Role: authz.Admin})
	const host = "manual.example.test"
	c, err := actor.CreateManualCertificate(ctx, monitor.ManualInput{Name: "Sample", Names: []string{host}, Environment: store.EnvStaging, KeyPolicy: pki.ECDSAP256})
	splitCheck(t, err)
	if c.Pending == nil {
		t.Fatal("no request")
	}
	csrPEM, err := actor.DownloadManualCSR(ctx, c.ID, c.Pending.ID)
	splitCheck(t, err)
	raw, err := pki.DecodeCSRPEM(csrPEM)
	splitCheck(t, err)
	csr, err := x509.ParseCertificateRequest(raw)
	splitCheck(t, err)
	splitCheck(t, csr.CheckSignature())
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: csr.Subject, DNSNames: csr.DNSNames,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(80 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err = x509.CreateCertificate(rand.Reader, tpl, root, csr.PublicKey, key)
	splitCheck(t, err)
	leaf, err := x509.ParseCertificate(der)
	splitCheck(t, err)
	_, err = actor.UploadManualCertificate(ctx, c.ID, c.Pending.ID, string(pki.EncodeCertificatesPEM(leaf, root)), false)
	splitCheck(t, err)
	v, err := store.LatestVersion(ctx, a.DB.SQL(), c.ID)
	splitCheck(t, err)
	if observe != nil {
		observe(a)
	}
	splitCheck(t, a.Auth.Logout(ctx, session.Token, session.User.ID))
	head, err := a.Audit.Head(ctx)
	splitCheck(t, err)
	if head.Seq != 10 {
		t.Fatalf("unexpected pre-login sequence %d", head.Seq)
	}
	splitCheck(t, a.Close())
	return s, manualInput{usedLocalInput{s.dir, pass, seed.installation, seed.adminID, s.clk.Now().UnixMilli()}, anchor}, v
}

func TestSplitManualInstallation(t *testing.T) {
	const test = "TestSplitManualInstallation"
	ctx := t.Context()
	if n := len(os.Args); n >= 3 && os.Args[n-2] == "--" && os.Args[n-1] == "manual" {
		var in manualInput
		splitCheck(t, json.NewDecoder(os.Stdin).Decode(&in))
		s := newSite(t)
		s.cfg = siteConfig(in.Directory)
		s.clk = clock.NewFake(time.UnixMilli(in.NowMS))
		seed := registerSite{initializedSiteSeed: s.closedSeed(), installation: in.Installation, adminID: in.Admin, usedLocal: true,
			anchors: authz.IssuingCAAnchors{Staging: []string{in.Anchor}}}
		password := vault.SecretString(in.Password)
		defer password.Zero()
		seed.exercise(t, "exitAfter", "coordinator", password)
		t.Fatal("manual coordinator returned")
	}
	t.Parallel()
	var original manualRows
	source, input, version := observeManualSite(t, func(a *App) { original = readManualRows(t, a.DB.SQL()) })
	seed := registerSite{initializedSiteSeed: source.closedSeed(), installation: input.Installation,
		adminID: input.Admin, usedLocal: true, anchors: source.cfg.IssuingCAAnchors}
	password := vault.SecretString(input.Password)
	defer password.Zero()
	for _, scenario := range []string{"previewManualDrift", "manualDrift", "snapshotManualDrift"} {
		seed.exercise(t, scenario, "", password)
	}
	slot := filepath.Join(t.TempDir(), "first")
	splitCheck(t, os.Mkdir(slot, 0700))
	var storage splitRuntimeStore
	cfg := runSplitChild(t, test, "manual", input, 87, func(cfg restartConfig) bool {
		if cfg.Installation != input.Installation || !cfg.beforeCommit(t) {
			return false
		}
		storage = newRuntimeStore(t, cfg.paths())
		return storage.retainFirstStart(ctx, slot, cfg.First) == nil
	})
	config := source.cfg
	config.Database, config.KEKFile = cfg.Original, cfg.KeyFile
	opt := constructionOptions(source)
	opt.Clock = clock.NewFake(time.UnixMilli(cfg.NowMS).Add(24 * time.Hour))
	opt.Version, opt.Split = "0.1.37", true
	launch := tenantLaunchForTest(storage, opt.Version)
	launch.First = slot
	a, err := launch.open(ctx, config, opt)
	splitCheck(t, err)
	defer func() {
		if a != nil {
			splitCheck(t, a.Close())
		}
	}()
	for i := range 2 {
		if len(a.splitCells) != 1 {
			t.Fatal("missing tenant")
		}
		cell := a.splitCells[0]
		original.check(t, cell.DB.SQL())
		got, err := store.GetVersion(ctx, cell.DB.SQL(), version.ID)
		splitCheck(t, err)
		if got != version {
			t.Fatal("version changed")
		}
		var absent bool
		splitCheck(t, a.DB.SQL().QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM versions)
			AND NOT EXISTS(SELECT 1 FROM ca_profiles)
			AND NOT EXISTS(SELECT 1 FROM manual_certificate_profiles)
			AND NOT EXISTS(SELECT 1 FROM manual_certificate_requests)
			AND NOT EXISTS(SELECT 1 FROM certificates) AND NOT EXISTS(SELECT 1 FROM secrets WHERE id=?)`, version.KeySecretID).Scan(&absent))
		if !absent {
			t.Fatal("platform contains tenant material")
		}
		splitCheck(t, cell.DB.Tx(ctx, func(tx *sql.Tx) error {
			if !checkSplitLeaf(ctx, tx, cell.Keys.Vault, got) || checkSplitLeaf(ctx, tx, a.Platform.Keys.Vault, got) {
				t.Fatal("wrong key custody")
			}
			return nil
		}))
		original.checkAPI(t, a, input, string(cell.ID), version)
		if i == 0 {
			stop, err := storage.stop(ctx, a)
			splitCheck(t, err)
			a = nil
			splitCheck(t, launch.CheckStop(ctx, config, opt.Clock, stop.digest()))
			a, err = storage.start(ctx, config, opt, stop.digest())
			splitCheck(t, err)
		}
	}
}

func TestSplitManualEvidence(t *testing.T) {
	t.Parallel()
	s, in, version := manualSite(t)
	db, err := store.OpenExisting(t.Context(), s.cfg.Database)
	splitCheck(t, err)
	defer db.Close()
	key, err := vault.Load(s.cfg.KEKFile, 1)
	splitCheck(t, err)
	defer key.Zero()
	src := splitPreviewSource{usedLocal: true, keys: &keystore.Keystore{Vault: key}, anchors: s.cfg.IssuingCAAnchors}
	ctx := t.Context()
	splitCheck(t, db.Tx(ctx, func(tx *sql.Tx) error {
		if !src.manualOK(ctx, tx) {
			t.Fatal("valid upload rejected")
		}
		plain := src
		plain.anchors = authz.IssuingCAAnchors{}
		if plain.manualOK(ctx, tx) {
			t.Fatal("missing anchor accepted")
		}
		original, err := splitrecovery.PlanProjectionSHA256(ctx, tx, in.Installation, in.Admin)
		splitCheck(t, err)
		for _, change := range []struct {
			query string
			valid bool
		}{
			{"UPDATE manual_certificate_requests SET csr_der=zeroblob(length(csr_der))", false},
			{"UPDATE versions SET chain_pem=''", false},
			{"UPDATE certificates SET name='Replacement'", true},
			{"UPDATE manual_certificate_profiles SET subject='{}'", true},
		} {
			_, err = tx.ExecContext(ctx, "SAVEPOINT drift")
			splitCheck(t, err)
			result, err := tx.ExecContext(ctx, change.query)
			splitCheck(t, err)
			if n, err := result.RowsAffected(); err != nil || n != 1 || src.manualOK(ctx, tx) != change.valid {
				t.Fatal("unexpected manual evidence result")
			}
			changed, err := splitrecovery.PlanProjectionSHA256(ctx, tx, in.Installation, in.Admin)
			if err == nil && changed == original {
				t.Fatal("uncommitted metadata changed without changing the plan")
			}
			_, err = tx.ExecContext(ctx, "ROLLBACK TO drift")
			splitCheck(t, err)
			_, err = tx.ExecContext(ctx, "RELEASE drift")
			splitCheck(t, err)
		}
		checkManualSignedVariants(t, src, tx, version)
		if !src.manualOK(ctx, tx) {
			t.Fatal("original manual upload lost after variants")
		}
		return nil
	}))
}
