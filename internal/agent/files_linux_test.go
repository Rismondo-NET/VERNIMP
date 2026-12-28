//go:build linux

package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/mysqlwire"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
	"golang.org/x/sys/unix"
)

func TestLinuxConfigMustFitOnRestart(t *testing.T) {
	t.Parallel()
	config := linuxConfig{Server: "https://worker.lab.test", Hostname: "host.lab.test",
		InstalledDigest: linuxDigest([]byte("old")), InstalledVersion: "1.2.3",
		Units: map[string]linuxUnit{"web.service": {Profile: linuxbinding.Generic, Action: "reload", Test: []string{"/usr/bin/check", "ok"}}}}
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	config.Units["web.service"].Test[1] = strings.Repeat("x", 64<<10)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := linuxWriteJSON(path, config); err != nil {
		t.Fatal(err)
	}
	var reloaded linuxConfig
	if err := linuxLoadJSON(path, &reloaded); err == nil {
		t.Fatal("oversized fixture unexpectedly loaded")
	}
	if err := config.validate(); err == nil {
		t.Fatal("allow accepted a configuration which prevents the service from restarting")
	}
}

func TestLinuxUpdateRefusesUntrustedDigestBeforeDownloading(t *testing.T) {
	t.Parallel()
	u, target := linuxStageFixture(t, "1.2.3", "1.2.4", true)
	target.SHA256 = linuxDigest([]byte("untrusted"))
	if err := u.stage(target, u.clock.Now().Add(time.Minute)); err == nil {
		t.Fatal("untrusted digest admitted")
	}
}

func TestLinuxStageRequiresCommittedRunningVersion(t *testing.T) {
	t.Parallel()
	testLinuxStageWithTrust(t, "1.2.2", "1.2.4", true)
}

func TestLinuxStageProductionTrustRefusesUnapprovedDigest(t *testing.T) {
	t.Parallel()
	testLinuxStageWithTrust(t, "1.2.3", "1.2.4", false)
}

func TestLinuxStageRefusesVersionOutsideLocalTrust(t *testing.T) {
	t.Parallel()
	testLinuxStageWithTrust(t, "1.2.3", "1.2.5", true)
}

func testLinuxStageWithTrust(t *testing.T, installed, approvedVersion string, approve bool) {
	t.Helper()
	u, target := linuxStageFixture(t, installed, approvedVersion, approve)
	if err := u.stage(target, u.clock.Now().Add(time.Minute)); err == nil {
		t.Fatal("stage accepted an unauthorized update")
	}
}

func linuxStageFixture(t *testing.T, installed, approvedVersion string, approve bool) (linuxUpdater, updateTarget) {
	t.Helper()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	state := t.TempDir()
	target := updateTarget{ID: "wau_test", Version: "1.2.4", SHA256: linuxDigest([]byte("next"))}
	config := linuxConfig{InstalledVersion: installed, InstalledDigest: linuxDigest([]byte("old")), UpdateVersions: map[string]string{target.SHA256: approvedVersion}}
	if approve {
		config.UpdateDigests = []string{target.SHA256}
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := linuxWriteJSON(path, config); err != nil {
		t.Fatal(err)
	}
	u := linuxUpdater{clock: c, ctx: t.Context(), state: state, trustPath: path, version: "1.2.3", pinsPath: filepath.Join(filepath.Dir(path), publisherPinsFile), download: func(context.Context, updateTarget) ([]byte, error) {
		t.Fatal("download started without committed local trust")
		return nil, nil
	}}
	u.activePath = filepath.Join(filepath.Dir(path), "service")
	if err := linuxAtomic(u.activePath, []byte("old"), 0700); err != nil {
		t.Fatal(err)
	}
	return u, target
}

func TestLinuxStageRequiresTrustedRollbackImage(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"before", "during"} {
		t.Run(when, func(t *testing.T) {
			u, target := linuxStageFixture(t, "1.2.3", "1.2.4", true)
			replace := func() {
				t.Helper()
				if err := linuxAtomic(u.activePath, []byte("different build"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if when == "before" {
				replace()
			}
			downloaded := false
			u.download = func(context.Context, updateTarget) ([]byte, error) {
				downloaded = true
				replace()
				return []byte("next"), nil
			}
			if err := u.stage(target, u.clock.Now().Add(time.Minute)); err == nil || downloaded != (when == "during") {
				t.Fatalf("rollback image changed %s download: downloaded=%t, err=%v", when, downloaded, err)
			}
			if poll, err := u.poll(); err != nil || poll != (updatePoll{}) {
				t.Fatalf("failed staging blocked ordinary polls: %+v, %v", poll, err)
			}
			if files, err := os.ReadDir(u.state); err != nil || len(files) != 0 {
				t.Fatalf("failed staging left files: %v, %v", files, err)
			}
		})
	}
}

func TestLinuxCopyRejectsSubstitutedImage(t *testing.T) {
	t.Parallel()
	u := linuxUpdater{state: t.TempDir()}
	p := updatePlan{ID: "wau_test", NewSHA256: linuxDigest([]byte("approved"))}
	if err := linuxAtomic(u.image(p, updateNext), []byte("substituted"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := u.copyVerified(p, updateNext, updateActive); !errors.Is(err, errLinuxUpdateDigest) {
		t.Fatalf("copied substituted image: %v", err)
	}
}

func TestLinuxPublishRejectsSubstitutedImage(t *testing.T) {
	t.Parallel()
	p := updatePlan{NewSHA256: linuxDigest([]byte("approved")), NextVersion: "1.2.4"}
	dir := t.TempDir()
	paths := linuxInstalledImages{config: filepath.Join(dir, "config.json"), cli: filepath.Join(dir, "cli"), watchdog: filepath.Join(dir, "watchdog")}
	active := filepath.Join(dir, "service")
	if err := linuxAtomic(active, []byte("substituted"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := paths.publish(active, p, linuxConfig{UpdateVersions: map[string]string{p.NewSHA256: p.NextVersion}}); !errors.Is(err, errLinuxUpdateDigest) {
		t.Fatalf("published substituted image: %v", err)
	}
}

func testLinuxWatchPlan(t *testing.T, phase string, approved bool) (linuxUpdater, updatePlan, linuxConfig) {
	t.Helper()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	dir := t.TempDir()
	p := updatePlan{ID: "wau_test", PreviousVersion: "1.2.3", NextVersion: "1.2.4", OldSHA256: linuxDigest([]byte("old")), NewSHA256: linuxDigest([]byte("new")),
		Phase: phase, PreparedUntil: c.Now().Add(time.Minute), Deadline: c.Now().Add(time.Minute)}
	trust := linuxConfig{InstalledVersion: p.PreviousVersion, InstalledDigest: p.OldSHA256, UpdateVersions: map[string]string{p.NewSHA256: p.NextVersion}}
	if approved {
		trust.UpdateDigests = []string{p.NewSHA256}
	}
	u := linuxUpdater{ctx: t.Context(), clock: c, state: dir, protected: &linuxInstalledImages{
		config: filepath.Join(dir, "config.json"), cli: filepath.Join(dir, "cli"), watchdog: filepath.Join(dir, "watchdog"),
	}, run: func(context.Context, []string) error { return nil }}
	if err := linuxWriteJSON(u.protected.config, trust); err != nil {
		t.Fatal(err)
	}
	if err := u.save(p); err != nil {
		t.Fatal(err)
	}
	for slot, data := range map[updateSlot]string{updatePrevious: "old", updateNext: "new", updateActive: "new"} {
		if err := linuxAtomic(u.image(p, slot), []byte(data), 0700); err != nil {
			t.Fatal(err)
		}
	}
	return u, p, trust
}

func TestLinuxTrialAcknowledgementDeadline(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		beforeDeadline time.Duration
		want           string
	}{
		{"on-time", time.Second, updateCommitted},
		{"at deadline", 0, updateRollback},
		{"one minute before trial", updateTrialTime + time.Minute, updateCommitted},
		{"clock stepped back too far", updateTrialTime + time.Minute + time.Nanosecond, updateRollback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, p, _ := testLinuxWatchPlan(t, updateTrial, true)
			u.version = p.NextVersion
			poll, err := u.poll()
			if err != nil || poll.ID != p.ID {
				t.Fatalf("trial poll: %+v, %v", poll, err)
			}
			c := u.clock.(*clock.Fake)
			c.Set(p.Deadline)
			c.StepBack(tc.beforeDeadline)
			if err := u.acknowledge(poll); err != nil {
				t.Fatal(err)
			}
			// A restarted watchdog can read a timely acknowledgement after
			// the deadline. An out-of-window reply must never create one.
			c.Set(p.Deadline.Add(time.Minute))
			if _, err := u.watchStep(); err != nil {
				t.Fatal(err)
			}
			if plan, err := u.load(); err != nil || plan.Phase != tc.want {
				t.Fatalf("watchdog selected %q, want %q: %v", plan.Phase, tc.want, err)
			}
		})
	}
}

func TestLinuxWatchChecksRestoredImageAfterRestart(t *testing.T) {
	t.Parallel()
	u, p, _ := testLinuxWatchPlan(t, updateRolledBack, true)
	if err := linuxAtomic(u.path("update-ready"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if done, err := u.watchStep(); err == nil || done {
		t.Error("watchdog finalized rollback while the trial image was still installed")
	}
	if _, err := os.Lstat(u.path("update-ready")); err != nil {
		t.Errorf("lost watchdog trigger: %v", err)
	}
	if _, err := os.Lstat(u.path("update-refused")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("recorded refusal without a verified rollback: %v", err)
	}
	if err := u.copyVerified(p, updatePrevious, updateActive); err != nil {
		t.Fatal(err)
	}
	if done, err := u.watchStep(); err != nil || !done {
		t.Fatalf("did not finish verified rollback: %v", err)
	}
}

func TestLinuxWatchRejectsDifferentInstalledRelease(t *testing.T) {
	t.Parallel()
	u, p, _ := testLinuxWatchPlan(t, updateCommitted, true)
	p.OldSHA256 = linuxDigest([]byte("unexpected"))
	if err := u.save(p); err != nil {
		t.Fatal(err)
	}
	if _, err := u.watchStep(); err == nil || !strings.Contains(err.Error(), "installed trusted release") {
		t.Fatalf("watchdog accepted different installed release: %v", err)
	}
}

func TestLinuxWatchRejectsUnapprovedCommit(t *testing.T) {
	t.Parallel()
	u, _, _ := testLinuxWatchPlan(t, updateCommitted, false)
	if _, err := u.watchStep(); err == nil || !strings.Contains(err.Error(), "outside local trust") {
		t.Fatalf("watchdog accepted an unapproved commit: %v", err)
	}
}

func TestLinuxWatchRollsBackUnapprovedTrial(t *testing.T) {
	t.Parallel()
	u, p, _ := testLinuxWatchPlan(t, updateTrial, false)
	if _, err := u.watchStep(); err != nil {
		t.Fatal(err)
	}
	got, err := u.load()
	if err != nil || got.Phase != updateRolledBack {
		t.Fatalf("unapproved trial was not rolled back: %s, %v", got.Phase, err)
	}
	if sha, err := linuxImageDigest(u.image(p, updateActive)); err != nil || sha != p.OldSHA256 {
		t.Fatalf("original executable not selected: %v", err)
	}
}

func TestLinuxWatchRejectsForgedVersion(t *testing.T) {
	t.Parallel()
	u, p, _ := testLinuxWatchPlan(t, updateCommitted, true)
	p.NextVersion = "999999999.0.0"
	if err := u.save(p); err != nil {
		t.Fatal(err)
	}
	if _, err := u.watchStep(); err == nil {
		t.Fatal("watchdog accepted forged version")
	}
	var trust linuxConfig
	if err := linuxLoadJSON(u.protected.config, &trust); err != nil || trust.InstalledVersion != p.PreviousVersion {
		t.Fatalf("installed version changed: %q, %v", trust.InstalledVersion, err)
	}
}

func TestLinuxConfigRejectsRuleOutsideScope(t *testing.T) {
	t.Parallel()
	config := linuxConfig{Server: "https://worker.lab.test", Hostname: "host.lab.test", Paths: []string{"/etc/web-tls"},
		PathRules: map[string]linuxPathRule{"/etc/other-tls": {Recursive: true}}}
	if err := config.validate(); !errors.Is(err, errLinuxPath) {
		t.Fatalf("orphan directory rule accepted: %v", err)
	}
}

func TestLinuxConfigTransfersRulesToScope(t *testing.T) {
	t.Parallel()
	config := linuxConfig{Server: "https://worker.lab.test", Hostname: "host.lab.test", Paths: []string{"/etc/web-tls"},
		PathRules: map[string]linuxPathRule{"/etc/web-tls": {Recursive: true, UIDs: []int{123}, GIDs: []int{456}}}}
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	scope := config.scope()
	path := "/etc/web-tls/nested/leaf.pem"
	if err := scope.allowOwner(path, 123, 456, linuxUnit{}); err != nil {
		t.Fatalf("local recursive ownership policy was lost: %v", err)
	}
	if err := scope.allowOwner(path, 0, 0, linuxUnit{}); !errors.Is(err, errLinuxOwnership) {
		t.Fatalf("explicit owners did not replace defaults: %v", err)
	}
}

func TestLinuxApplyRejectsPendingAndUnapprovedOwner(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	tx := linuxTransaction{Binding: "test", Changes: []linuxChange{{Path: "/certs/leaf.pem", After: linuxTestSnapshot("leaf")}}}
	if err := os.WriteFile(s.pending(), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.apply(t.Context(), tx, "", linuxUnit{}); !errors.Is(err, errLinuxUnknown) {
		t.Fatalf("overwrote a pending transaction: %v", err)
	}
	if err := os.Remove(s.pending()); err != nil {
		t.Fatal(err)
	}
	tx.Changes[0].After.UID = os.Getuid() + 1
	if err := s.apply(t.Context(), tx, "", linuxUnit{}); !errors.Is(err, errLinuxOwnership) {
		t.Fatalf("apply admitted an unauthorized owner: %v", err)
	}
}

func TestLinuxApplyRefusesUnapprovedExistingOwner(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	before := linuxTestSnapshot("previous")
	after := linuxTestSnapshot("replacement")
	after.UID++
	s.scope.rules["/certs"] = linuxPathRule{UIDs: []int{after.UID}, GIDs: []int{after.GID}}
	path := filepath.Join(s.state, "certs", "leaf.pem")
	if err := os.WriteFile(path, before.Data, 0600); err != nil {
		t.Fatal(err)
	}
	tx := linuxTransaction{Binding: "fixture", Changes: []linuxChange{{Path: "/certs/leaf.pem", Before: before, After: after}}}
	if err := s.apply(t.Context(), tx, "", linuxUnit{}); !errors.Is(err, errLinuxOwnership) {
		t.Fatalf("want refusal of the existing file's owner, got %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, before.Data) {
		t.Fatalf("refusal changed the file: %v", err)
	}
}

func TestLinuxRestoreRefusesUnapprovedPriorOwner(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	previous := linuxTestSnapshot("previous")
	current := linuxTestSnapshot("current")
	path := filepath.Join(s.state, "certs", "leaf.pem")
	if err := os.WriteFile(path, current.Data, 0600); err != nil {
		t.Fatal(err)
	}
	tx := linuxTransaction{Binding: "fixture", Phase: "writing", Changes: []linuxChange{{Path: "/certs/leaf.pem", Before: previous, After: current}}}
	if err := linuxWriteJSON(s.pending(), tx); err != nil {
		t.Fatal(err)
	}
	// Scope can change while a transaction is held. The original owner is
	// still writable by this process, but local policy no longer permits it.
	s.scope.rules["/certs"] = linuxPathRule{UIDs: []int{previous.UID + 1}, GIDs: []int{previous.GID}}
	if err := s.restore(tx); !errors.Is(err, errLinuxUnknown) {
		t.Fatalf("want a hold for the unapproved prior owner, got %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, current.Data) {
		t.Fatalf("refusal changed the file: %v", err)
	}
	if _, err := os.Stat(s.pending()); err != nil {
		t.Fatalf("refusal lost the journal: %v", err)
	}
}

func TestLinuxUnrelatedReceiptQuarantineDoesNotHoldDelivery(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	bad := s.receipt("unrelated")
	if err := os.WriteFile(bad, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	tx := linuxTransaction{Binding: "test", Changes: []linuxChange{{Path: "/certs/leaf.pem", After: linuxTestSnapshot("leaf")}}}
	if err := s.apply(t.Context(), tx, "", linuxUnit{}); err != nil {
		t.Fatalf("invalid unrelated receipt held delivery: %v", err)
	}
	if err := s.reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(bad + ".quarantined"); err != nil || !s.receiptQuarantined() {
		t.Fatalf("receipt quarantine did not report its cause: %v", err)
	}
}

func testLinuxLeaf(t *testing.T, c clock.Clock, ca bool, signer crypto.Signer, issuer *x509.Certificate) (crypto.Signer, *x509.Certificate) {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture.lab"},
		NotBefore: c.Now().Add(-time.Hour), NotAfter: c.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: ca}
	if ca {
		template.Subject.CommonName = "fixture issuer"
		template.KeyUsage = x509.KeyUsageCertSign
	}
	if signer == nil {
		signer, issuer = key, template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func testLinuxDelivery(t *testing.T) linuxDelivery {
	t.Helper()
	var kek [vault.KeySize]byte
	if _, err := rand.Read(kek[:]); err != nil {
		t.Fatal(err)
	}
	defer clear(kek[:])
	v, err := vault.New(1, kek[:])
	if err != nil {
		t.Fatal(err)
	}
	return linuxDelivery{clock: clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), files: newLinuxFileTest(t), vault: v, cacheMu: new(sync.Mutex)}
}

func testLinuxImport(t *testing.T, d linuxDelivery, key crypto.Signer, bundle pki.Bundle) (linuxLease, linuxDelivery) {
	t.Helper()
	const password = "test-fixture-password"
	value := vault.SecretString(password)
	defer value.Zero()
	data, err := pki.EncodePFX(key, bundle, value)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(data) })
	d.fetch = func(context.Context, linuxLease) ([]byte, error) { return bytes.Clone(data), nil }
	var lease linuxLease
	lease.Operation.Operation = workerchan.Operation{Kind: workerchan.ImportPFX, Fingerprint: pki.Fingerprint(bundle.Leaf)}
	lease.Operation.Password = password
	return lease, d
}

func TestLinuxBindRefusesUnrelatedExistingCompanion(t *testing.T) {
	t.Parallel()
	d := testLinuxDelivery(t)
	_, prev := testLinuxLeaf(t, d.clock, false, nil, nil)
	key, next := testLinuxLeaf(t, d.clock, false, nil, nil)
	lease, d := testLinuxImport(t, d, key, pki.Bundle{Leaf: next})
	if err := d.importPFX(t.Context(), lease); err != nil {
		t.Fatal(err)
	}
	foreign, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Zero()
	if err := os.WriteFile(filepath.Join(d.files.state, "certs", "leaf.pem"), pki.EncodeCertificatesPEM(prev), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.files.state, "certs", "leaf.key"), foreign.Reveal(), 0600); err != nil {
		t.Fatal(err)
	}
	b := workerchan.Binding{Kind: linuxbinding.PEM, Params: map[string]string{
		"certificate_path": "/certs/leaf.pem", "key_path": "/certs/leaf.key", "certificate_uid": strconv.Itoa(os.Getuid()),
		"key_uid": strconv.Itoa(os.Getuid()), "certificate_gid": strconv.Itoa(os.Getgid()), "key_gid": strconv.Itoa(os.Getgid()),
	}}
	from := pki.Fingerprint(prev)
	o := workerchan.Operation{Kind: workerchan.Bind, Binding: &b, Fingerprint: pki.Fingerprint(next), Previous: &from}
	if err := d.bind(t.Context(), o, nil); !errors.Is(err, errLinuxDrift) {
		t.Fatalf("unrelated existing key accepted: %v", err)
	}
}

func TestLinuxBindRejectsUnapprovedOwnerBeforeImportLookup(t *testing.T) {
	t.Parallel()
	d := testLinuxDelivery(t)
	b := workerchan.Binding{Kind: linuxbinding.PEM, Params: map[string]string{
		"certificate_path": "/certs/leaf.pem", "certificate_uid": strconv.Itoa(os.Getuid() + 1),
	}}
	from := ""
	o := workerchan.Operation{Kind: workerchan.Bind, Binding: &b, Fingerprint: linuxDigest([]byte("absent certificate")), Previous: &from}
	if err := d.bind(t.Context(), o, nil); !errors.Is(err, errLinuxOwnership) {
		t.Fatalf("bind did not refuse unauthorized owner: %v", err)
	}
}

func TestLinuxBindingRequiresLocallyConfiguredUnitProfile(t *testing.T) {
	t.Parallel()
	const service = "web.service"
	binding := workerchan.Binding{Kind: linuxbinding.Nginx, Params: map[string]string{
		"unit": service, "certificate_path": "/certs/leaf.pem", "key_path": "/certs/leaf.key",
	}}
	d := linuxDelivery{units: map[string]linuxUnit{service: {Profile: linuxbinding.Nginx, Action: "reload"}}}
	if _, _, err := d.selector(binding); err != nil {
		t.Fatalf("refused the locally configured profile: %v", err)
	}
	d.units[service] = linuxUnit{Profile: linuxbinding.Apache, Action: "reload"}
	if _, _, err := d.selector(binding); !errors.Is(err, errLinuxUnit) {
		t.Errorf("allowed a different profile for the unit: %v", err)
	}
	delete(d.units, service)
	if _, _, err := d.selector(binding); !errors.Is(err, errLinuxUnit) {
		t.Errorf("allowed a unit missing from local scope: %v", err)
	}
}

func TestLinuxImportRejectsRootInArtifact(t *testing.T) {
	t.Parallel()
	d := testLinuxDelivery(t)
	rootKey, root := testLinuxLeaf(t, d.clock, true, nil, nil)
	key, leaf := testLinuxLeaf(t, d.clock, false, rootKey, root)
	lease, d := testLinuxImport(t, d, key, pki.Bundle{Leaf: leaf, Chain: []*x509.Certificate{root}})
	if err := d.importPFX(t.Context(), lease); !errors.Is(err, errLinuxChain) {
		t.Fatalf("root accepted in artifact: %v", err)
	}
}

func TestLinuxImportedRejectsRootInCachedArtifact(t *testing.T) {
	t.Parallel()
	d := testLinuxDelivery(t)
	rootKey, root := testLinuxLeaf(t, d.clock, true, nil, nil)
	key, leaf := testLinuxLeaf(t, d.clock, false, rootKey, root)
	keyBytes, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	defer keyBytes.Zero()
	payload, err := json.Marshal(linuxImported{PEM: pki.EncodeCertificatesPEM(leaf, root), Key: keyBytes.Reveal()})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(payload)
	value := vault.NewSecret(payload)
	defer value.Zero()
	fp := pki.Fingerprint(leaf)
	sealed, err := d.vault.Seal(fp, linuxCachePurpose, value)
	if err != nil {
		t.Fatal(err)
	}
	if err := linuxWriteJSON(d.cachePath(fp), sealed); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.imported(fp); !errors.Is(err, errLinuxChain) {
		t.Fatalf("root accepted from cached artifact: %v", err)
	}
}

func TestLinuxReadRejectsCAAsPreviousLeaf(t *testing.T) {
	t.Parallel()
	d := testLinuxDelivery(t)
	_, root := testLinuxLeaf(t, d.clock, true, nil, nil)
	if err := os.WriteFile(filepath.Join(d.files.state, "certs", "leaf.pem"), pki.EncodeCertificatesPEM(root), 0600); err != nil {
		t.Fatal(err)
	}
	b := workerchan.Binding{Kind: linuxbinding.PEM, Params: map[string]string{"certificate_path": "/certs/leaf.pem"}}
	if _, err := d.read(b, nil); !errors.Is(err, errLinuxCA) {
		t.Fatalf("CA was accepted as an existing leaf: %v", err)
	}
}

func TestLinuxPrunePreservesCurrentlyDeployedReceipt(t *testing.T) {
	t.Parallel()
	d := testLinuxDelivery(t)
	_, leaf := testLinuxLeaf(t, d.clock, false, nil, nil)
	b := workerchan.Binding{Kind: linuxbinding.PEM, Params: map[string]string{"certificate_path": "/certs/leaf.pem"}}
	binding, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(d.files.state, "certs", "leaf.pem")
	pem := pki.EncodeCertificatesPEM(leaf)
	if err := os.WriteFile(path, pem, 0600); err != nil {
		t.Fatal(err)
	}
	receipt := d.files.receipt(string(binding))
	tx := linuxTransaction{Binding: string(binding), Phase: "applied", To: pki.Fingerprint(leaf),
		Changes: []linuxChange{{Path: b.Params["certificate_path"], After: linuxTestSnapshot(string(pem))}}}
	if err := linuxWriteJSON(receipt, tx); err != nil {
		t.Fatal(err)
	}
	keys := []string{linuxDigest(binding)}
	if err := d.files.pruneReceipts(keys); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(receipt); err != nil {
		t.Fatalf("server instruction removed a deployed certificate receipt: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := d.files.pruneReceipts(keys); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(receipt); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inactive receipt was not pruned: %v", err)
	}
}

func TestLinuxCLISelfCheckRequiresProtectedTrustedImage(t *testing.T) {
	t.Parallel()
	image := []byte("installed executable")
	path := filepath.Join(t.TempDir(), "cli")
	if err := os.WriteFile(path, image, 0755); err != nil {
		t.Fatal(err)
	}
	cfg := linuxConfig{InstalledDigest: linuxDigest(image)}
	if err := linuxVerifyImage(path, cfg); err != nil {
		t.Fatal(err)
	}
	if err := linuxVerifyImage(path, linuxConfig{}); err == nil {
		t.Fatal("unapproved CLI digest accepted")
	}
	if err := os.Chmod(path, 0775); err != nil {
		t.Fatal(err)
	}
	if err := linuxVerifyImage(path, cfg); err == nil {
		t.Fatal("group-writable CLI image accepted")
	}
}

func TestLinuxUnitAccountsAndNumericOverrides(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, unit string
		show       []string
		override   bool
		uid, gid   int
		want       error
	}{
		{name: "root defaults", unit: "nginx.service", show: []string{"LoadState=loaded"}},
		{name: "missing unit", unit: "missing.service", show: []string{"LoadState=not-found"}, want: errLinuxUnit},
		{name: "unresolved", unit: "nginx.service", show: []string{"LoadState=loaded", "User=vernimp-no-such-fixture-account"}, want: errLinuxUnitAccount},
		{name: "override", unit: "nginx.service", show: []string{"LoadState=loaded", "User=vernimp-no-such-fixture-account"}, override: true, uid: 123, gid: 456},
		{name: "dynamic", unit: "nginx.service", show: []string{"LoadState=loaded", "DynamicUser=yes"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			show := func(_ context.Context, args []string) ([]byte, error) {
				if args[len(args)-1] != tc.unit || args[2] != "show" {
					t.Fatalf("unexpected systemctl command: %q", args)
				}
				return []byte(strings.Join(tc.show, "\n")), nil
			}
			var uid, gid []int
			if tc.override {
				uid, gid = []int{tc.uid}, []int{tc.gid}
			}
			gotUID, gotGID, err := linuxUnitAccounts(t.Context(), tc.unit, linuxbinding.Generic, uid, gid, show)
			if !errors.Is(err, tc.want) || gotUID != tc.uid || gotGID != tc.gid {
				t.Fatalf("accounts = %d:%d, %v", gotUID, gotGID, err)
			}
		})
	}
}

func TestLinuxParseIDsCanonicalAndBounded(t *testing.T) {
	t.Parallel()
	if got, err := linuxParseIDs("8,0,8,2147483647"); err != nil || !slices.Equal(got, []int{0, 8, 2147483647}) {
		t.Fatalf("parsed IDs: %v, %v", got, err)
	}
	for _, bad := range []string{"0,", "-1", "+0", "01", " 1", "2147483648", strings.Repeat("1,", 16) + "1"} {
		if _, err := linuxParseIDs(bad); err == nil {
			t.Errorf("invalid ID list accepted: %q", bad)
		}
	}
}

func TestLinuxRecoverAppliedRestartsForReconciliation(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	change := linuxChange{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}
	if err := linuxWriteJSON(s.pending(), linuxTransaction{Binding: "test", Phase: "applied", Changes: []linuxChange{change}}); err != nil {
		t.Fatal(err)
	}
	var actions []string
	failed := errors.New("start failed")
	manage := func(_ context.Context, args ...string) error {
		actions = append(actions, args[0])
		if args[0] == "start" {
			return failed
		}
		return nil
	}
	if err := s.recover(t.Context(), io.Discard, manage); !errors.Is(err, failed) || !slices.Equal(actions, []string{"stop", "start"}) {
		t.Fatalf("applied transaction left agent stopped without reporting restart failure: %v, %v", actions, err)
	}
	if tx, err := linuxReadTransaction(s.pending()); err != nil || tx.Phase != "applied" {
		t.Fatalf("lost applied transaction: %s, %v", tx.Phase, err)
	}
}

func TestLinuxRecoverUnreadableChangeStartsAgain(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	if err := os.WriteFile(s.pending(), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	var actions []string
	failed := errors.New("start failed")
	manage := func(_ context.Context, args ...string) error {
		actions = append(actions, args[0])
		if args[0] == "start" {
			return failed
		}
		return nil
	}
	err := s.recover(t.Context(), io.Discard, manage)
	if !errors.Is(err, errLinuxUnknown) || !errors.Is(err, failed) || !strings.Contains(err.Error(), s.pending()) || !slices.Equal(actions, []string{"stop", "start"}) {
		t.Fatalf("%v, %v", actions, err)
	}
	if raw, err := os.ReadFile(s.pending()); err != nil || string(raw) != "{" {
		t.Fatalf("changed the unreadable file: %s, %v", raw, err)
	}
}

func TestLinuxRecoverFilesRestoresHoldWithoutActivation(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	target := filepath.Join(s.state, "certs", "leaf.pem")
	change := linuxChange{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}
	if err := os.WriteFile(target, change.After.Data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := linuxWriteJSON(s.pending(), linuxTransaction{Binding: "test", Phase: "activating", Changes: []linuxChange{change}}); err != nil {
		t.Fatal(err)
	}
	var actions []string
	manage := func(_ context.Context, args ...string) error { actions = append(actions, args[0]); return nil }
	if err := s.recover(t.Context(), io.Discard, manage); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "old" || !slices.Equal(actions, []string{"stop"}) {
		t.Fatalf("unexpected recovery: %s %v %v", got, actions, err)
	}
	if err := s.recover(t.Context(), io.Discard, manage); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(actions, []string{"stop", "stop", "start"}) {
		t.Fatalf("empty recovery did not restart agent: %v", actions)
	}
}

func TestLinuxStateTempCleanup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	temp := filepath.Join(dir, ".vernimp-00000000000000000000000000000000")
	permanent := filepath.Join(dir, "identity.json")
	for _, path := range []string{temp, permanent} {
		if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := linuxCleanStateTemps(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(temp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("startup left stale agent-state temporary file: %v", err)
	}
	if _, err := os.Stat(permanent); err != nil {
		t.Fatalf("startup removed permanent state: %v", err)
	}
	info, err := os.Lstat(filepath.Join(dir, "temp.lock"))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("startup needs a private regular state lock file: %v", err)
	}
}

func TestLinuxFileOperationsIgnoreDirectoryLocks(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	dir := filepath.Join(s.state, "certs")
	handle, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()
	if err := unix.Flock(int(handle.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	next := linuxTestSnapshot("certificate fixture")
	tx := linuxTransaction{Binding: "fixture", Changes: []linuxChange{{Path: "/certs/leaf.pem", After: next}}}
	for _, step := range []struct {
		name string
		run  func() error
	}{
		{"apply", func() error { return s.apply(t.Context(), tx, "", linuxUnit{}) }},
		{"cleanup", s.scope.cleanTemporaryFiles},
		{"atomic", func() error { return linuxAtomic(filepath.Join(dir, "metadata"), []byte("fixture"), 0600) }},
	} {
		done := make(chan error, 1)
		go func() { done <- step.run() }()
		deadline, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
		select {
		case err := <-done:
			cancel()
			if err != nil {
				t.Fatalf("%s failed: %v", step.name, err)
			}
		case <-deadline.Done():
			cancel()
			_ = handle.Close()
			<-done
			t.Fatalf("%s did not proceed with an unrelated shared directory lock", step.name)
		}
	}
}

type linuxLockTestClock struct{ *clock.Fake }

func (c linuxLockTestClock) Sleep(ctx context.Context, delay time.Duration) error {
	c.Advance(delay)
	return ctx.Err()
}

// A program that is being started has a copy of every descriptor until its exec.
func TestLinuxLocksEndWithTheirOwner(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	parent, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(parent)
	for name, lock := range map[string]func() (func(), error){
		"admin.lock": func() (func(), error) { return linuxTryLock(filepath.Join(dir, "admin.lock")) },
		"temp.lock":  func() (func(), error) { return linuxLockStateTemps(parent) },
	} {
		unlock, err := lock()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		copied := -1
		fds, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range fds {
			if to, err := os.Readlink("/proc/self/fd/" + entry.Name()); err != nil || to != path {
				continue
			}
			fd, err := strconv.Atoi(entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			if copied, err = unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0); err != nil {
				t.Fatal(err)
			}
			break
		}
		if copied < 0 {
			t.Fatalf("%s: no descriptor to copy", name)
		}
		if again, err := linuxTryLock(path); err == nil {
			again()
			t.Errorf("%s: not locked", name)
		}
		unlock()
		if again, err := linuxTryLock(path); err != nil {
			t.Errorf("%s: a copy still holds the lock: %v", name, err)
		} else {
			again()
		}
		_ = unix.Close(copied)
	}
}

func TestLinuxAdminWaitsForUpdateLock(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "admin.lock")
	unlock, err := linuxTryLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := linuxLockTestClock{clock.NewFake(start)}
	if _, err := linuxAdminLock(t.Context(), c, path); err == nil || !strings.Contains(err.Error(), "Retry after 2026-01-01T00:01:00Z") {
		t.Fatalf("admin lock did not give retry time: %v", err)
	}
	if c.Now().Sub(start) != 30*time.Second {
		t.Fatalf("waited %v", c.Now().Sub(start))
	}
}

func TestLinuxConfigTestTemplateUsesHostDNS(t *testing.T) {
	t.Parallel()
	data, err := deploy.AgentUnits.ReadFile(linuxConfigTestPrefix + ".service")
	if err != nil {
		t.Fatal(err)
	}
	service := false
	setting := make(map[string]string)
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			service = line == "[Service]"
		}
		if !service || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if key, value, ok := strings.Cut(line, "="); ok {
			setting[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	if _, isolated := setting["PrivateNetwork"]; isolated {
		t.Fatal("the config-test unit needs the host network for DNS resolution")
	}
	if !slices.Equal(strings.Fields(setting["RestrictAddressFamilies"]), []string{"AF_UNIX", "AF_INET", "AF_INET6"}) {
		t.Errorf("unexpected config-test address families: %q", setting["RestrictAddressFamilies"])
	}
	for key, want := range map[string]string{
		"NoNewPrivileges": "yes", "PrivateTmp": "yes", "UMask": "0077", "ProtectHome": "read-only",
		"ProtectKernelTunables": "yes", "ProtectKernelModules": "yes", "ProtectKernelLogs": "yes",
		"ProtectClock": "yes", "ProtectHostname": "yes", "RestrictNamespaces": "yes", "LockPersonality": "yes",
		"SystemCallArchitectures": "native", "ProtectControlGroups": "yes",
	} {
		if got := setting[key]; got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
}

func TestLinuxConfigTestOnlyRunsLocalProfile(t *testing.T) {
	t.Parallel()
	const service = "nginx.service"
	c := linuxConfig{Units: map[string]linuxUnit{service: {Profile: linuxbinding.Nginx}}}
	instance := linuxConfigTestInstance(service)
	wantUnit := "vernimp-config-test@" + instance + ".service"
	if got, err := linuxConfigTestCommand(service); err != nil || !slices.Equal(got, []string{linuxSystemctl, "--no-ask-password", "start", "--", wantUnit}) {
		t.Fatalf("unexpected config test command: %v, %v", got, err)
	}
	if got, err := c.configTestArgs(instance); err != nil || !slices.Equal(got, []string{"/usr/sbin/nginx", "-t"}) {
		t.Fatalf("unexpected local profile: %v, %v", got, err)
	}
	for _, invalid := range []string{"../../nginx", "nginx.service", linuxConfigTestInstance("outside.service")} {
		if _, err := c.configTestArgs(invalid); !errors.Is(err, errLinuxUnit) {
			t.Errorf("instance %q accepted: %v", invalid, err)
		}
	}
	if _, err := linuxConfigTestCommand(wantUnit); !errors.Is(err, errLinuxUnit) {
		t.Fatalf("nested config-test start accepted: %v", err)
	}
	s := linuxFiles{
		run: func(_ context.Context, args []string) error { return errors.New("fixture command failed") },
		show: func(_ context.Context, args []string) ([]byte, error) {
			id := strings.Repeat("a", 32)
			switch {
			case args[0] == linuxSystemctl && args[len(args)-1] == wantUnit:
				return []byte("ExecMainStatus=1\nInvocationID=" + id + "\n"), nil
			case args[0] == linuxJournalctl && args[len(args)-1] == "_SYSTEMD_INVOCATION_ID="+id:
				return []byte("Unclassified content\nConfiguration test failed (exit 4).\n"), nil
			default:
				t.Fatalf("unexpected status or journal query %q", args)
				return nil, nil
			}
		},
	}
	var outcome linuxConfigFailure
	if err := s.testConfig(t.Context(), service); !errors.As(err, &outcome) || outcome.detail != "exit status 4" {
		t.Fatalf("configuration test failure not reported: %v", err)
	}
}

func TestLinuxPathGuardRefusesHardLinks(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	file := filepath.Join(s.state, "certs", "leaf.pem")
	if err := os.WriteFile(file, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, filepath.Join(s.state, "linked")); err != nil {
		t.Fatal(err)
	}
	if target, err := s.scope.open("/certs/leaf.pem"); !errors.Is(err, errLinuxPath) {
		if target != nil {
			target.close()
		}
		t.Fatalf("allowed a hard-linked target: %v", err)
	}
}

func TestLinuxPathGuardRefusesForeignOwnedDirectory(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	s.scope.uid++
	target, err := s.scope.open("/certs/leaf.pem")
	if target != nil {
		target.close()
	}
	if !errors.Is(err, errLinuxPath) {
		t.Fatalf("allowed a directory owned by a different account: %v", err)
	}
}

func TestLinuxPathGuardRefusesNonRegularDestination(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	if err := unix.Mkfifo(filepath.Join(s.state, "certs", "leaf.pem"), 0600); err != nil {
		t.Fatal(err)
	}
	target, err := s.scope.open("/certs/leaf.pem")
	if target != nil {
		target.close()
	}
	if !errors.Is(err, errLinuxPath) {
		t.Fatalf("allowed a FIFO as a certificate destination: %v", err)
	}
}

func linuxNamedReadACL() []byte {
	// Linux POSIX ACL xattr version 2 with an additional named reader.
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range [][3]uint32{{1, 7, ^uint32(0)}, {2, 4, 12345}, {4, 0, ^uint32(0)}, {16, 4, ^uint32(0)}, {32, 0, ^uint32(0)}} {
		acl = binary.LittleEndian.AppendUint16(acl, uint16(entry[0]))
		acl = binary.LittleEndian.AppendUint16(acl, uint16(entry[1]))
		acl = binary.LittleEndian.AppendUint32(acl, entry[2])
	}
	return acl
}

func TestLinuxFileReadRefusesNamedACL(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	name := filepath.Join(s.state, "certs", "leaf.pem")
	if err := os.WriteFile(name, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(name, "system.posix_acl_access", linuxNamedReadACL(), 0); err != nil {
		t.Fatalf("the Linux test filesystem must support POSIX ACLs: %v", err)
	}
	if _, err := s.snapshot("/certs/leaf.pem"); !errors.Is(err, errLinuxPath) {
		t.Fatalf("named ACL admitted: %v", err)
	}
}

func TestLinuxReplacementStripsInheritedACL(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	dir := filepath.Join(s.state, "certs")
	if err := unix.Setxattr(dir, "system.posix_acl_default", linuxNamedReadACL(), 0); err != nil {
		t.Fatalf("the Linux test filesystem must support default POSIX ACLs: %v", err)
	}
	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probe, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if n, err := unix.Getxattr(probe, "system.posix_acl_access", nil); err != nil || n <= 0 {
		t.Fatalf("fixture file did not inherit the directory's default ACL: %v", err)
	}
	next := linuxTestSnapshot("key fixture")
	next.Mode = 0640
	f, err := s.scope.open("/certs/leaf.key")
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	if err := f.replace(next); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Getxattr(filepath.Join(dir, "leaf.key"), "system.posix_acl_access", nil); !errors.Is(err, unix.ENODATA) {
		t.Fatalf("replacement retained the inherited ACL: %v", err)
	}
	got, err := f.read()
	if err != nil || !got.matches(next) {
		t.Fatalf("stripping the ACL changed the requested file or metadata: %v", err)
	}
}

func newLinuxFileTest(t *testing.T) linuxFiles {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "certs"), 0700); err != nil {
		t.Fatal(err)
	}
	return linuxFiles{scope: linuxScope{root: root, uid: uint32(os.Getuid()), paths: []string{"/certs"},
		rules: map[string]linuxPathRule{"/certs": {UIDs: []int{os.Getuid()}, GIDs: []int{os.Getgid()}}}}, state: root}
}

func linuxTestSnapshot(text string) linuxSnapshot {
	return linuxSnapshot{Digest: linuxDigest([]byte(text)), Mode: 0600, UID: os.Getuid(), GID: os.Getgid(), Data: []byte(text)}
}

func TestLinuxWriteRefusesChangedPreviousBytes(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	p := filepath.Join(s.state, "certs", "leaf.pem")
	if err := os.WriteFile(p, []byte("edited"), 0600); err != nil {
		t.Fatal(err)
	}
	c := linuxChange{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}
	if err := s.change(c, false); !errors.Is(err, errLinuxDrift) {
		t.Fatalf("drift was accepted: %v", err)
	}
	if got, err := os.ReadFile(p); err != nil || string(got) != "edited" {
		t.Fatalf("drift changed: %q, %v", got, err)
	}
}

func TestLinuxReconciliationAfterCrash(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"writing", "activating", "applied"} {
		t.Run(phase, func(t *testing.T) {
			s := newLinuxFileTest(t)
			p := filepath.Join(s.state, "certs", "leaf.pem")
			c := linuxChange{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}
			if err := os.WriteFile(p, c.After.Data, 0600); err != nil {
				t.Fatal(err)
			}
			tx := linuxTransaction{Binding: "test", Phase: phase, Changes: []linuxChange{c}}
			if err := linuxWriteJSON(s.pending(), tx); err != nil {
				t.Fatal(err)
			}
			err := s.reconcile()
			want := "new"
			if phase == "writing" {
				want = "old"
			}
			if got, readErr := os.ReadFile(p); readErr != nil || string(got) != want {
				t.Fatalf("file = %q, %v", got, readErr)
			}
			_, pendingErr := os.Stat(s.pending())
			_, receiptErr := os.Stat(s.receipt(tx.Binding))
			if phase == "activating" {
				if !errors.Is(err, errLinuxUnknown) || pendingErr != nil || !errors.Is(receiptErr, os.ErrNotExist) {
					t.Fatalf("activation hold: %v, %v, %v", err, pendingErr, receiptErr)
				}
				return
			}
			if err != nil || !errors.Is(pendingErr, os.ErrNotExist) || (phase == "applied") != (receiptErr == nil) {
				t.Fatalf("settlement: %v, %v, %v", err, pendingErr, receiptErr)
			}
		})
	}
}

func TestLinuxActivationFailureKeepsHold(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	p := filepath.Join(s.state, "certs", "leaf.pem")
	if err := os.WriteFile(p, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	s.run = func(_ context.Context, args []string) error {
		calls = append(calls, args)
		if args[2] == "reload" {
			return errors.New("failed reload")
		}
		return nil
	}
	tx := linuxTransaction{Binding: "test", Changes: []linuxChange{{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}}}
	err := s.apply(t.Context(), tx, "nginx.service", linuxUnit{Profile: linuxbinding.Nginx, Action: "reload"})
	if !errors.Is(err, errLinuxUnknown) || !errors.Is(s.reconcile(), errLinuxUnknown) {
		t.Fatalf("failed reload did not hold: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("reconciler replayed a command: %v", calls)
	}
}

func TestLinuxRestoreChecksEveryFileBeforeWriting(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	var changes []linuxChange
	for _, name := range []string{"a.pem", "b.pem"} {
		p := filepath.Join(s.state, "certs", name)
		live := "new"
		if name == "b.pem" {
			live = "edited"
		}
		if err := os.WriteFile(p, []byte(live), 0600); err != nil {
			t.Fatal(err)
		}
		changes = append(changes, linuxChange{Path: "/certs/" + name, Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")})
	}
	if err := s.restore(linuxTransaction{Changes: changes}); !errors.Is(err, errLinuxUnknown) {
		t.Fatalf("drift not detected: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(s.state, "certs", "a.pem")); err != nil || string(got) != "new" {
		t.Fatalf("restored the first file before detecting drift: %q, %v", got, err)
	}
}

func TestLinuxScopeRefusesUnsafePaths(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for _, dir := range []string{"certs", "certs-evil", "certs/open"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(root, "certs/open"), 0777); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"certs/link": "../certs-evil", "certs/file.pem": "missing", "certs/in-scope": "."} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	scope := linuxScope{root: root, uid: uint32(os.Getuid()), paths: []string{"/certs"}, rules: map[string]linuxPathRule{"/certs": {Recursive: true}}}
	for _, path := range []string{"/certs-evil/a.pem", "/certs/../certs/a.pem", "/certs/link/a.pem", "/certs/open/a.pem", "/certs/file.pem", "/certs/in-scope/a.pem"} {
		t.Run(path, func(t *testing.T) {
			file, err := scope.open(path)
			if !errors.Is(err, errLinuxPath) {
				if file != nil {
					file.close()
				}
				t.Fatalf("unsafe path admitted: %v", err)
			}
		})
	}
	file, err := scope.open("/certs/new.pem")
	if err != nil {
		t.Fatal(err)
	}
	file.close()
}

func TestLinuxInspectRefusesWritesBeforeArtifactRequest(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"inspect", "", "unexpected"} {
		d := linuxDelivery{cacheMu: new(sync.Mutex), fetch: func(context.Context, linuxLease) ([]byte, error) {
			t.Fatal("inspect requested artifact")
			return nil, nil
		}}
		var lease linuxLease
		lease.Operation.Operation = workerchan.Operation{Kind: workerchan.ImportPFX, Fingerprint: linuxDigest([]byte("leaf"))}
		r := d.execute(t.Context(), mode, lease)
		if r.Status != "failed" || string(r.Result) != `{"reason":"worker_read_only"}` {
			t.Fatalf("mode %q: %#v", mode, r)
		}
	}
}

func TestLinuxUpdateDigestMismatchDoesNotStage(t *testing.T) {
	t.Parallel()
	u, target := linuxStageFixture(t, "1.2.3", "1.2.4", true)
	u.download = func(context.Context, updateTarget) ([]byte, error) { return []byte("wrong executable"), nil }
	err := u.stage(target, u.clock.Now().Add(time.Minute))
	if !errors.Is(err, errLinuxUpdateDigest) {
		t.Fatalf("unexpected result: %v", err)
	}
	entries, err := os.ReadDir(u.state)
	if err != nil || len(entries) != 0 {
		t.Fatalf("unverified update left files: %v, %v", entries, err)
	}
}

func TestLinuxProfilesUseFixedArguments(t *testing.T) {
	t.Parallel()
	for profile, want := range map[string][]string{
		linuxbinding.Nginx:   {"/usr/sbin/nginx", "-t"},
		linuxbinding.Apache:  {"/usr/sbin/apachectl", "configtest"},
		linuxbinding.HAProxy: {"/usr/sbin/haproxy", "-c", "-f", "/etc/haproxy/haproxy.cfg"},
		linuxbinding.Generic: {"/usr/sbin/postfix", "check"},
	} {
		t.Run(profile, func(t *testing.T) {
			local := linuxUnit{Profile: profile, Action: "reload", HAProxyConfig: "/etc/haproxy/haproxy.cfg", Test: []string{"/usr/sbin/postfix", "check"}}
			got := local.testArgs()
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
}

func TestLinuxFileRollbackRestoresBytesAndMetadata(t *testing.T) {
	t.Parallel()
	for _, failTest := range []bool{false, true} {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "certs"), 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "certs", "server.pem")
		if err := os.WriteFile(path, []byte("previous certificate and key"), 0640); err != nil {
			t.Fatal(err)
		}
		scope := linuxScope{root: root, uid: uint32(os.Getuid()), paths: []string{"/certs"},
			rules: map[string]linuxPathRule{"/certs": {UIDs: []int{os.Getuid()}, GIDs: []int{os.Getgid()}}}}
		file, err := scope.open("/certs/server.pem")
		if err != nil {
			t.Fatal(err)
		}
		before, err := file.read()
		file.close()
		if err != nil {
			t.Fatal(err)
		}
		after := linuxSnapshot{Digest: linuxDigest([]byte("new certificate and key")), Data: []byte("new certificate and key"), Mode: 0600, UID: os.Getuid(), GID: os.Getgid()}
		tx := linuxTransaction{Binding: "binding", Changes: []linuxChange{{Path: "/certs/server.pem", Before: before, After: after}}}
		var calls []string
		files := linuxFiles{scope: scope, state: root, run: func(_ context.Context, args []string) error {
			calls = append(calls, args[2])
			if failTest && args[2] == "start" {
				return errors.New("test failed")
			}
			return nil
		}}
		unit := linuxUnit{Profile: linuxbinding.Nginx, Action: "reload"}
		err = files.apply(t.Context(), tx, "nginx.service", unit)
		if failTest {
			if !errors.Is(err, errLinuxConfigTest) || !reflect.DeepEqual(calls, []string{"start"}) {
				t.Fatalf("config test failure: %v, %q", err, calls)
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != "new certificate and key" {
				t.Fatalf("new file: %q, %v", got, err)
			}
			if err := files.apply(t.Context(), tx.reverse(), "nginx.service", unit); err != nil {
				t.Fatal(err)
			}
		}
		got, err := os.ReadFile(path)
		info, statErr := os.Stat(path)
		if err != nil || statErr != nil || string(got) != "previous certificate and key" || info.Mode().Perm() != 0640 {
			t.Fatalf("restored file: %q, %v, %v", got, err, statErr)
		}
	}
}

func TestLinuxJavaKeystoreLifecycle(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"renew and roll back", "interrupted first delivery", "interrupted renewal"} {
		t.Run(scenario, func(t *testing.T) { testLinuxJavaKeystore(t, scenario) })
	}
}

func testLinuxJavaKeystore(t *testing.T, scenario string) {
	const unit = "portal.service"
	d := testLinuxDelivery(t)
	argv := []string{"/usr/bin/setpriv", "--reuid=1201", "--regid=1201", "--clear-groups", "--",
		"/usr/bin/java", "-cp", "/usr/local/lib/portal-check", "CheckKeyStore",
		"/certs/portal.p12", "/private/store.pass"}
	d.units = map[string]linuxUnit{unit: {Profile: linuxbinding.PFXUnit, Action: "restart", Test: argv}}
	d.files.units = d.units
	b := workerchan.Binding{Kind: linuxbinding.PFXUnit, Params: map[string]string{
		"unit": unit, "pkcs12_path": "/certs/portal.p12", "password_secret_id": "sec_portal",
		"pkcs12_uid": strconv.Itoa(os.Getuid()), "pkcs12_gid": strconv.Itoa(os.Getgid()), "pkcs12_mode": "0640",
	}}
	passwords := map[string]string{"sec_portal": rand.Text() + rand.Text()}
	path := filepath.Join(d.files.state, "certs", "portal.p12")
	local := filepath.Join(d.files.state, "private", "store.pass")
	if err := os.Mkdir(filepath.Dir(local), 0700); err != nil {
		t.Fatal(err)
	}
	writePassword := func(value string) {
		t.Helper()
		if err := os.WriteFile(local, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writePassword(passwords["sec_portal"])
	check, err := linuxConfigTestCommand(unit)
	if err != nil {
		t.Fatal(err)
	}
	var checked, active, expected string
	var tests, restarts int
	var interrupt bool
	d.files.run = func(_ context.Context, args []string) error {
		switch {
		case slices.Equal(args, check):
			// Resolve the real local test command. Model its two file reads
			// here. The standalone JSSE test executes the Java sources.
			tests++
			instance := strings.TrimSuffix(strings.TrimPrefix(args[len(args)-1], linuxConfigTestPrefix), ".service")
			resolved, err := (linuxConfig{Units: d.units}).configTestArgs(instance)
			if err != nil || !slices.Equal(resolved, argv) {
				t.Fatal("wrong local configuration test")
			}
			store := filepath.Join(d.files.state, resolved[len(resolved)-2])
			secret := filepath.Join(d.files.state, resolved[len(resolved)-1])
			if store != path || secret != local {
				t.Fatal("wrong test paths")
			}
			entries, err := os.ReadDir(filepath.Dir(store))
			if err != nil || len(entries) != 1 {
				return errLinuxConfigTest
			}
			raw, err := os.ReadFile(store)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(raw)
			value, err := os.ReadFile(secret)
			if err != nil {
				t.Fatal(err)
			}
			password := vault.NewSecret(value)
			clear(value)
			defer password.Zero()
			leaf, err := linuxCertificateAt([]linuxbinding.File{{Role: "pkcs12"}},
				func(string) (linuxSnapshot, error) { return linuxTestSnapshot(string(raw)), nil }, password)
			if err != nil {
				return errLinuxConfigTest
			}
			if linuxFingerprint(leaf) != expected {
				t.Fatal("configuration test saw the wrong keystore")
			}
			checked = expected
		case slices.Equal(args, []string{linuxSystemctl, "--no-ask-password", "restart", "--", unit}):
			if checked == "" || checked != expected {
				t.Fatal("restart without a matching configuration test")
			}
			restarts++
			if interrupt {
				return errors.New("restart outcome unavailable")
			}
			active, checked = checked, ""
		default:
			t.Fatal("unexpected service command")
		}
		return nil
	}
	prepare := func(from string) workerchan.Operation {
		t.Helper()
		key, leaf := testLinuxLeaf(t, d.clock, false, nil, nil)
		lease, delivery := testLinuxImport(t, d, key, pki.Bundle{Leaf: leaf})
		if err := delivery.importPFX(t.Context(), lease); err != nil {
			t.Fatal(err)
		}
		expected = pki.Fingerprint(leaf)
		return workerchan.Operation{Kind: workerchan.Bind, Binding: &b, Fingerprint: expected, Previous: &from}
	}
	install := func(op workerchan.Operation) string {
		t.Helper()
		if err := d.bind(t.Context(), op, passwords); err != nil || active != expected {
			t.Fatalf("keystore activation failed: %v", err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0640 {
			t.Fatal("unexpected keystore permissions")
		}
		return expected
	}
	recoverInterrupted := func(op workerchan.Operation, before []byte) {
		t.Helper()
		interrupt = true
		beforeTests, beforeRestarts := tests, restarts
		if err := d.bind(t.Context(), op, passwords); !errors.Is(err, errLinuxUnknown) {
			t.Fatalf("interrupted restart: %v", err)
		}
		var actions []string
		manage := func(_ context.Context, args ...string) error {
			actions = append(actions, args...)
			return nil
		}
		if err := d.files.recover(t.Context(), io.Discard, manage); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(actions, []string{"stop", linuxServiceName}) || tests != beforeTests+1 || restarts != beforeRestarts+1 {
			t.Fatal("recovery must leave the agent stopped and cannot test or restart Java")
		}
		got, err := os.ReadFile(path)
		defer clear(got)
		if before == nil {
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatal("recovery must restore the empty path")
			}
		} else if err != nil || !bytes.Equal(got, before) {
			t.Fatal("recovery must restore the previous keystore")
		}
	}
	initial := prepare("")
	if scenario == "interrupted first delivery" {
		recoverInterrupted(initial, nil)
		return
	}
	first := install(initial)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(original)
	renewal := prepare(first)
	if scenario == "interrupted renewal" {
		recoverInterrupted(renewal, original)
		return
	}
	refuse := func(op workerchan.Operation) {
		t.Helper()
		beforeTests := tests
		err := d.bind(t.Context(), op, passwords)
		if !errors.Is(err, errLinuxConfigTest) || tests != beforeTests+1 || restarts != 1 {
			t.Fatalf("failed preflight must not restart Java: %v", err)
		}
		got, err := os.ReadFile(path)
		defer clear(got)
		if err != nil || !bytes.Equal(got, original) {
			t.Fatal("failed preflight must preserve the previous store")
		}
	}
	writePassword(rand.Text() + rand.Text())
	refuse(renewal)
	writePassword(passwords["sec_portal"])
	b.Params["pkcs12_path"] = "/certs/other.p12"
	empty := ""
	wrongPath := renewal
	wrongPath.Previous = &empty
	refuse(wrongPath)
	if _, err := os.Stat(filepath.Join(d.files.state, "certs", "other.p12")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected second store after failed preflight")
	}
	b.Params["pkcs12_path"] = "/certs/portal.p12"
	second := install(renewal)
	expected = first
	op := workerchan.Operation{Kind: workerchan.Bind, Binding: &b, Fingerprint: first, Previous: &second}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.bind(t.Context(), op, passwords); !errors.Is(err, errLinuxDrift) || active != second || restarts != 2 {
		t.Fatalf("rollback must refuse changed permissions before activation: %v", err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if err := d.bind(t.Context(), op, passwords); err != nil || active != first || restarts != 3 {
		t.Fatalf("rollback failed: %v", err)
	}
	got, err := os.ReadFile(path)
	defer clear(got)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatal("rollback must restore the exact first keystore")
	}
}

func TestLinuxPKCS12DeliveryReadsLeafAndRestoresExactPreviousFile(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"file", "service", "failed test", "uncertain restart"} {
		t.Run(scenario, func(t *testing.T) { testLinuxPKCS12Delivery(t, scenario) })
	}
}

func testLinuxPKCS12Delivery(t *testing.T, scenario string) {
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	state := t.TempDir()
	if err := os.Mkdir(filepath.Join(state, "certs"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(state, "certs", "server.p12")
	password := vault.SecretString("lab-fixture-pfx")
	defer password.Zero()
	makeArtifact := func(serial int64) ([]byte, string) {
		t.Helper()
		key, err := pki.GenerateKey(pki.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: c.Now().Add(-time.Hour), NotAfter: c.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		pfx, err := pki.EncodePFX(key, pki.Bundle{Leaf: leaf}, password)
		if err != nil {
			t.Fatal(err)
		}
		return pfx, pki.Fingerprint(leaf)
	}
	before, from := makeArtifact(1)
	after, to := makeArtifact(2)
	if err := os.WriteFile(path, before, 0600); err != nil {
		t.Fatal(err)
	}
	var key [vault.KeySize]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(1, key[:])
	clear(key[:])
	if err != nil {
		t.Fatal(err)
	}
	d := linuxDelivery{clock: c, vault: v, cacheMu: new(sync.Mutex), files: linuxFiles{scope: linuxScope{root: state, uid: uint32(os.Getuid()), paths: []string{"/certs"},
		rules: map[string]linuxPathRule{"/certs": {UIDs: []int{os.Getuid()}, GIDs: []int{os.Getgid()}}}}, state: state},
		fetch: func(context.Context, linuxLease) ([]byte, error) { return bytes.Clone(after), nil }}
	var lease linuxLease
	lease.Operation.Operation = workerchan.Operation{Kind: workerchan.ImportPFX, Fingerprint: to}
	lease.Operation.Password = string(password.Reveal())
	if r := d.execute(t.Context(), "deliver", lease); r.Status != "ok" {
		t.Fatalf("import: %s", r.Result)
	}
	binding := workerchan.Binding{Kind: linuxbinding.PFX, Params: map[string]string{"pkcs12_path": "/certs/server.p12", "password_secret_id": "sec_local",
		"pkcs12_uid": strconv.Itoa(os.Getuid()), "pkcs12_gid": strconv.Itoa(os.Getgid())}}
	lease = linuxLease{}
	lease.Operation.BindingPasswords = map[string]string{"sec_local": string(password.Reveal())}
	lease.Operation.Operation = workerchan.Operation{Kind: workerchan.Bind, Binding: &binding, Fingerprint: to, Previous: &from}
	var calls int
	if scenario != "file" {
		const name = "app.service"
		binding.Kind = linuxbinding.PFXUnit
		binding.Params["unit"] = name
		check, err := linuxConfigTestCommand(name)
		if err != nil {
			t.Fatal(err)
		}
		d.files.run = func(_ context.Context, args []string) error {
			calls++
			want := check
			if calls%2 == 0 {
				want = []string{linuxSystemctl, "--no-ask-password", "restart", "--", name}
			}
			if !slices.Equal(args, want) {
				t.Fatal("unexpected service command")
			}
			if scenario == "failed test" || scenario == "uncertain restart" && calls == 2 {
				return errors.New("simulated failure")
			}
			return nil
		}
		d.units = map[string]linuxUnit{name: {Profile: linuxbinding.Generic, Action: "restart", Test: []string{"/usr/bin/app-check"}}}
		if err := d.bind(t.Context(), lease.Operation.Operation, lease.Operation.BindingPasswords); !errors.Is(err, errLinuxUnit) {
			t.Fatalf("generic grant allowed service delivery: %v", err)
		}
		d.units[name] = linuxUnit{Profile: linuxbinding.PFXUnit, Action: "restart", Test: []string{"/usr/bin/app-check"}}
		if r := d.execute(t.Context(), "inspect", lease); r.Status != "failed" {
			t.Fatal("inspect-only delivery was allowed")
		}
		if err := d.bind(t.Context(), lease.Operation.Operation, nil); !errors.Is(err, errLinuxPassword) {
			t.Fatalf("missing password: %v", err)
		}
		if calls != 0 {
			t.Fatal("refused operation reached systemd")
		}
		switch scenario {
		case "failed test":
			r := d.execute(t.Context(), "deliver", lease)
			got, err := os.ReadFile(path)
			if r.Status != "failed" || !bytes.Contains(r.Result, []byte(errLinuxConfigTest.Error())) || calls != 1 || err != nil || !bytes.Equal(got, before) {
				t.Fatal("a failed check must restore the old keystore without activating")
			}
			return
		case "uncertain restart":
			for range 2 {
				r := d.execute(t.Context(), "deliver", lease)
				if calls != 2 || r.Status != "failed" || !bytes.Contains(r.Result, []byte(errLinuxUnknown.Error())) {
					t.Fatal("an uncertain restart must hold writes without repeating activation")
				}
			}
			return
		}
	}
	if r := d.execute(t.Context(), "deliver", lease); r.Status != "ok" {
		t.Fatalf("delivery: %s", r.Result)
	}
	if r := d.execute(t.Context(), "deliver", lease); r.Status != "ok" || scenario == "service" && calls != 2 {
		t.Fatal("replaying a delivery must verify its receipt without a second activation")
	}
	leaf, err := d.read(binding, lease.Operation.BindingPasswords)
	if err != nil || linuxFingerprint(leaf) != to {
		t.Fatalf("delivery fingerprint %q, err %v", linuxFingerprint(leaf), err)
	}
	lease.Operation.Fingerprint, lease.Operation.Previous = from, &to
	if r := d.execute(t.Context(), "deliver", lease); r.Status != "ok" {
		t.Fatalf("rollback: %s", r.Result)
	}
	if scenario == "service" && calls != 4 {
		t.Fatal("expected a fresh test and restart for rollback")
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, before) {
		t.Fatalf("rollback changed the original PKCS#12 bytes: %v", err)
	}
	if delay, err := d.pruneExpiredObjects(); err != nil || delay != time.Hour {
		t.Fatalf("cache expiry schedule: %v, %v", delay, err)
	}
	c.Advance(time.Hour)
	if _, err := d.pruneExpiredObjects(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d.cachePath(to)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("object cache retained an expired key: %v", err)
	}
}

func testLinuxWorkerListener(t *testing.T) (*app.App, *clock.Fake, string, []byte) {
	t.Helper()
	ctx := t.Context()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	root := t.TempDir()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	keyPath := filepath.Join(root, "test-kek")
	var key [vault.KeySize]byte
	_, err := rand.Read(key[:])
	check(err)
	check(os.WriteFile(keyPath, key[:], 0600))
	clear(key[:])
	a, err := app.New(ctx, app.Config{Database: filepath.Join(root, "test.sqlite"), KEKFile: keyPath, WorkerListen: "127.0.0.1:0",
		AllowedHosts: []string{"127.0.0.1"}, LabNetworks: []string{"127.0.0.0/8"}}, app.Options{Create: true, Clock: c,
		Adapters: adapters.NewRegistry(hostagent.New()), WorkerAdapter: hostagent.Type, DNS: dnsprovider.NewRegistry(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	check(err)
	t.Cleanup(func() { _ = a.Close() })
	// These tests drive the engine by hand against the simulated clock, so each
	// Tick must finish its pass before the test polls. With the shipped
	// concurrency a pass runs on its own goroutine and waits for the SQLite
	// write lock in wall-clock time; the test's back-to-back polls through the
	// real listener can then hold that lock at every retry of the busy handler
	// until the hand-driven loop has run out of iterations.
	a.Engine.Concurrency = 1
	check(a.EnsureInternalCA(ctx))
	serverLeaf, err := a.CA.IssueServer([]string{"127.0.0.1"}, c.Now(), 48*time.Hour)
	check(err)
	cert, err := tls.X509KeyPair(serverLeaf.CertPEM, serverLeaf.Key.Reveal())
	serverLeaf.Key.Zero()
	check(err)
	listener := httptest.NewUnstartedServer(a.API.WorkerHandler())
	ca := x509.NewCertPool()
	ca.AddCert(a.CA.Certificate())
	listener.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequestClientCert, ClientCAs: ca, Time: c.Now, MinVersion: tls.VersionTLS12}
	listener.StartTLS()
	t.Cleanup(listener.Close)
	return a, c, listener.URL, serverLeaf.CertPEM
}

func TestLinuxRefusedClaimStatus(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	responses := make(chan int, 6)
	for _, status := range []int{403, 403, 403, 403, 429, 503} {
		responses <- status
	}
	close(responses)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := <-responses
		if code == 0 || r.URL.Path != "/worker/v1/claim" {
			t.Error("unexpected request after claim refusal")
			code = http.StatusBadRequest
		}
		w.WriteHeader(code)
	}))
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	status := Status{Condition: "connecting"}
	var messages []string
	wire := linuxTransport{ctx: ctx, clock: c, config: linuxConfig{Server: server.URL}, client: server.Client(),
		identity: linuxIdentity{Receipt: "test-receipt"}, afterIdentity: func(_ string, reply Reply) error {
			return linuxPublishIdentity(path, &status, reply, func(s string) { messages = append(messages, s) })
		}}
	loop := NewLoop(c, wire.exchange, "1.2.3", Reply{})
	for range 4 {
		delay, err := loop.cycle(ctx)
		if err != nil {
			t.Fatal(err)
		}
		c.Advance(delay)
	}
	var saved Status
	if err := linuxLoadJSON(path, &saved); err != nil || saved.Condition != "authentication_refused" || !saved.LastContact.IsZero() ||
		len(messages) != 1 || !strings.Contains(messages[0], "vernimp-agent enroll") || strings.Contains(messages[0], wire.identity.Receipt) {
		t.Fatal("parked claimant did not report the refusal and safe recovery command")
	}
	for _, code := range []int{403, 429, 503} {
		if err := wire.checkReceipt(ctx, true); err == nil {
			t.Fatalf("allowed replacement after HTTP %d", code)
		}
	}
}

func TestLinuxRecoverEnrolmentReceipt(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"before transmission", "expired pending", "expired but active", "claim during stop"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			a, c, server, _ := testLinuxWorkerListener(t)
			admin := a.Service.As(lifecycle.Actor{ID: "admin", Role: authz.Admin})
			cfg := linuxConfig{Hostname: "linux.lab.test", Server: server}
			codeInput := func() *os.File {
				t.Helper()
				code, _, err := admin.CreateWorkerEnrolment(ctx, lifecycle.WorkerEnrolmentInput{Hostname: cfg.Hostname, Address: "127.0.0.1", Environment: "lab"})
				check(err)
				defer code.Zero()
				in, w, err := os.Pipe()
				check(err)
				t.Cleanup(func() { _ = in.Close() })
				_, err = w.Write(code.Reveal())
				check(err)
				check(w.Close())
				return in
			}
			state := t.TempDir()
			key, err := pki.GenerateKey(pki.ECDSAP256)
			check(err)
			der, err := x509.MarshalPKIXPublicKey(key.Public())
			check(err)
			fp := linuxDigest(der)
			secret, err := pki.MarshalPKCS8(key)
			check(err)
			defer secret.Zero()
			keyPath := filepath.Join(state, "identity.pem")
			check(linuxAtomic(keyPath, secret.Reveal(), 0600))
			identity := filepath.Join(state, "identity.json")
			var commands []string
			e := linuxEnrolment{state: state, rootPath: filepath.Join(t.TempDir(), "root.pem"), manage: func(_ context.Context, args ...string) error {
				if len(args) != 2 || args[1] != linuxServiceName {
					t.Fatalf("unexpected service command %v", args)
				}
				commands = append(commands, args[0])
				if scenario == "claim during stop" && args[0] == "stop" {
					return linuxWriteJSON(identity, linuxIdentity{ID: "claimed", Certificate: []byte("claimed"), Expiry: c.Now().Add(time.Hour)})
				}
				return nil
			}}
			check(linuxAtomic(e.rootPath, a.CA.CertificatePEM(), 0600))
			switch scenario {
			case "expired pending", "expired but active":
				// Resuming after just the key was persisted must also keep it.
				check(e.run(ctx, c, cfg, codeInput(), io.Discard))
				hosts, err := admin.ListWorkerHosts(ctx)
				check(err)
				if len(hosts) != 1 || hosts[0].Fingerprint != fp {
					t.Fatal("enrolment replaced the saved key")
				}
				if scenario == "expired but active" {
					_, err = admin.ConfirmWorkerHost(ctx, hosts[0].ID, fp)
					check(err)
				}
				c.Advance(workerchan.ClaimValidity)
				commands = nil
			default:
				var raw [32]byte
				_, err := rand.Read(raw[:])
				check(err)
				check(linuxWriteJSON(identity, linuxIdentity{Receipt: base64.RawURLEncoding.EncodeToString(raw[:])}))
			}
			_, original, err := linuxLoadIdentity(state)
			check(err)
			in := codeInput()
			var out bytes.Buffer
			err = e.run(ctx, c, cfg, in, &out)
			if err == nil || !strings.Contains(err.Error(), "enroll --new-code") || !strings.Contains(out.String(), fp) ||
				strings.Contains(err.Error()+out.String(), original.Receipt) || len(commands) != 0 {
				t.Fatal("ordinary enrol did not report the refused receipt safely")
			}
			_, unchanged, err := linuxLoadIdentity(state)
			check(err)
			if !reflect.DeepEqual(original, unchanged) {
				t.Fatal("ordinary enrol changed the refused receipt")
			}
			// The same pipe still holds the fresh code. Only explicit recovery
			// may consume it, after checking the old receipt again.
			err = e.run(ctx, c, cfg, in, &out, "--new-code")
			if !slices.Equal(commands, []string{"stop", "start"}) {
				t.Fatalf("unexpected recovery commands %v", commands)
			}
			savedKey, keyErr := linuxReadPrivate(keyPath, 4096)
			check(keyErr)
			defer clear(savedKey)
			if !bytes.Equal(savedKey, secret.Reveal()) {
				t.Fatal("recovery changed the machine key")
			}
			_, current, readErr := linuxLoadIdentity(state)
			check(readErr)
			hosts, listErr := admin.ListWorkerHosts(ctx)
			check(listErr)
			switch scenario {
			case "claim during stop":
				if err == nil || current.ID != "claimed" || len(hosts) != 0 {
					t.Fatal("recovery overwrote a concurrent claim or submitted another enrolment")
				}
			case "expired but active":
				if err == nil || !reflect.DeepEqual(original, current) || len(hosts) != 1 || hosts[0].State != "active" {
					t.Fatal("refused replacement lost the old receipt or changed the active host")
				}
			default:
				check(err)
				if !current.pending() || current.Receipt == original.Receipt || strings.Contains(out.String(), current.Receipt) {
					t.Fatal("recovery did not save a new protected receipt")
				}
				pending := 0
				for _, host := range hosts {
					if host.State == "pending" && host.Fingerprint == fp {
						pending++
						_, err = admin.ConfirmWorkerHost(ctx, host.ID, fp)
						check(err)
					}
				}
				if pending != 1 {
					t.Fatalf("found %d matching pending hosts", pending)
				}
				wire, err := openLinuxTransport(ctx, c, cfg, state, a.CA.CertificatePEM(), key, current)
				check(err)
				defer func() { wire.client.CloseIdleConnections() }()
				r, err := wire.receiveIdentity(ctx, "claim")
				check(err)
				if r.Status != http.StatusOK || wire.identity.Receipt != "" {
					t.Fatalf("could not claim the recovered host: %d", r.Status)
				}
			}
		})
	}
}

func TestLinuxAgentClaimsAndInspectsThroughRealWorkerListener(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	a, c, server, leaf := testLinuxWorkerListener(t)
	admin := a.Service.As(lifecycle.Actor{ID: "admin", Role: authz.Admin})
	const hostname = "linux.lab.test"
	code, _, err := admin.CreateWorkerEnrolment(ctx, lifecycle.WorkerEnrolmentInput{Hostname: hostname, Address: "127.0.0.1", Environment: "lab"})
	check(err)
	defer code.Zero()
	state := t.TempDir()
	check(os.Mkdir(filepath.Join(state, "certs"), 0700))
	check(os.WriteFile(filepath.Join(state, "certs", "leaf.pem"), leaf, 0600))
	cfg := linuxConfig{Hostname: hostname, Server: server, Paths: []string{"/certs"}}
	starts := 0
	enrol := linuxEnrolment{state: state, rootPath: filepath.Join(t.TempDir(), "installation-root.pem"), manage: func(_ context.Context, args ...string) error {
		action := "start"
		if starts > 0 {
			action = "restart"
		}
		if !slices.Equal(args, []string{action, linuxServiceName}) {
			t.Fatalf("unexpected service command %v", args)
		}
		starts++
		if starts == 1 {
			return errors.New("service unavailable")
		}
		return nil
	}}
	check(os.WriteFile(enrol.rootPath, a.CA.CertificatePEM(), 0600))
	input, writer, err := os.Pipe()
	check(err)
	defer input.Close()
	_, err = writer.Write(code.Reveal())
	check(err)
	check(writer.Close())
	var out bytes.Buffer
	if err := enrol.run(ctx, c, cfg, input, &out); err == nil || starts != 1 {
		t.Fatal("enrolment did not report failure to start the service")
	}
	hosts, err := admin.ListWorkerHosts(ctx)
	check(err)
	if len(hosts) != 1 || hosts[0].State != "pending" || len(hosts[0].Fingerprint) != 64 {
		t.Fatal("expected one pending host after interrupted enrolment")
	}
	issued := hosts[0]
	_, pending, err := linuxLoadIdentity(state)
	check(err)
	checkOutput := func() {
		t.Helper()
		if !bytes.Contains(out.Bytes(), []byte(issued.Fingerprint)) || bytes.Contains(out.Bytes(), code.Reveal()) ||
			bytes.Contains(out.Bytes(), []byte(pending.Receipt)) || bytes.Contains(out.Bytes(), []byte("PRIVATE KEY")) {
			t.Fatal("missing public fingerprint or exposed protected enrolment data")
		}
	}
	checkOutput()
	out.Reset()
	// Input is exhausted. A retry must use the existing receipt and key.
	check(enrol.run(ctx, c, cfg, input, &out))
	checkOutput()
	refuseReplacement := func() {
		t.Helper()
		err := enrol.run(ctx, c, cfg, input, io.Discard, "--new-code")
		if err == nil || !strings.Contains(err.Error(), "still valid") || starts != 2 {
			t.Fatalf("allowed replacement of a claimable receipt: %v", err)
		}
	}
	refuseReplacement()
	restart := func() *linuxTransport {
		t.Helper()
		key, id, err := linuxLoadIdentity(state)
		check(err)
		wire, err := openLinuxTransport(ctx, c, cfg, state, a.CA.CertificatePEM(), key, id)
		check(err)
		t.Cleanup(func() { wire.client.CloseIdleConnections() })
		return wire
	}
	wire := restart()
	if starts != 2 || wire.identity.Receipt != pending.Receipt {
		t.Fatal("retry did not resume the saved claim")
	}
	if r, err := wire.receiveIdentity(ctx, "claim"); err != nil || r.Status != http.StatusAccepted {
		t.Fatalf("pending claim: %d %v", r.Status, err)
	}
	_, err = admin.ConfirmWorkerHost(ctx, issued.ID, issued.Fingerprint)
	check(err)
	refuseReplacement()
	claimed, err := wire.receiveIdentity(ctx, "claim")
	check(err)
	if claimed.Status != http.StatusOK || claimed.Expiry.IsZero() || wire.identity.Receipt != "" {
		t.Fatalf("invalid active claim: %d", claimed.Status)
	}
	if err := enrol.run(ctx, c, cfg, input, io.Discard); err == nil || starts != 2 {
		t.Fatal("resumed an already enrolled identity")
	}
	if err := enrol.run(ctx, c, cfg, input, io.Discard, "--new-code"); err == nil || starts != 2 {
		t.Fatal("replaced an already enrolled identity")
	}
	wire = restart()
	if wire.identity.ID != issued.ID || wire.identity.Receipt != "" || !wire.identity.Expiry.Equal(claimed.Expiry) {
		t.Fatal("restart did not load the claimed identity")
	}
	wire.delivery = linuxDelivery{clock: c, cacheMu: new(sync.Mutex), files: linuxFiles{scope: linuxScope{root: state, uid: uint32(os.Getuid()), paths: cfg.Paths}, state: state}, fetch: func(context.Context, linuxLease) ([]byte, error) {
		t.Fatal("inspect requested artifact")
		return nil, nil
	}}
	loop := NewLoop(c, wire.exchange, "1.2.3", Reply{Expiry: wire.identity.Expiry, Hostname: hostname, Server: cfg.Server})
	_, err = loop.cycle(ctx)
	check(err)
	if loop.Status().Mode != "inspect" {
		t.Fatalf("default mode %q", loop.Status().Mode)
	}
	// Older agents send no per-profile unit fields. The next poll advertises
	// both grants alongside a full batch of receipts to prune.
	wire.config.Units = map[string]linuxUnit{
		"app.service":       {Profile: linuxbinding.PFXUnit, Action: "restart", Test: []string{"/usr/bin/app-check"}},
		"web.service":       {Profile: linuxbinding.Nginx, Action: "reload"},
		openClawFixtureUnit: {Profile: linuxbinding.OpenClaw, Action: "watch"},
	}
	check(wire.config.validate())
	for i := range workerchan.LinuxReceiptBatch {
		path := "/certs/removed-" + strconv.Itoa(i) + ".pem"
		binding, err := json.Marshal(workerchan.Binding{Kind: linuxbinding.PEM, Params: map[string]string{"certificate_path": path}})
		check(err)
		orphan := wire.delivery.files.receipt(string(binding))
		check(linuxWriteJSON(orphan, linuxTransaction{Binding: string(binding), Phase: "applied",
			Changes: []linuxChange{{Path: path, After: linuxTestSnapshot("old")}}}))
	}
	_, err = loop.cycle(ctx)
	check(err)
	if keys, err := wire.delivery.files.receiptKeys(); err != nil || len(keys) != 0 {
		t.Fatalf("console did not confirm removal of the orphaned receipts: %v", err)
	}
	hosts, err = admin.ListWorkerHosts(ctx)
	check(err)
	if len(hosts) != 1 || hosts[0].Linux == nil || !slices.Equal(hosts[0].Linux.PKCS12Units, []string{"app.service"}) {
		t.Fatal("poll did not preserve the local PKCS#12 unit grant")
	}
	if !slices.Equal(hosts[0].Linux.OpenClawUnits, []string{openClawFixtureUnit}) {
		t.Fatal("poll did not preserve the local OpenClaw unit grant")
	}
	delete(wire.config.Units, openClawFixtureUnit)
	_, err = loop.cycle(ctx)
	check(err)
	hosts, err = admin.ListWorkerHosts(ctx)
	check(err)
	if len(hosts) != 1 || hosts[0].Linux == nil || len(hosts[0].Linux.OpenClawUnits) != 0 ||
		!slices.Equal(hosts[0].Linux.PKCS12Units, []string{"app.service"}) {
		t.Fatal("withdrawing the gateway grant must leave only the approved PKCS#12 unit")
	}
	bad := wire.delivery.files.receipt("invalid receipt")
	check(os.WriteFile(bad, []byte("{}"), 0600))
	wire.delivery.files.quarantineReceipt(bad)
	for range 2 {
		_, err = loop.cycle(ctx)
		check(err)
	}
	var quarantines int
	check(a.DB.SQL().QueryRowContext(ctx, `SELECT occurrences FROM alerts WHERE object_type='worker_host' AND object_id=? AND condition=?`,
		issued.ID, workerchan.LinuxReceiptQuarantined).Scan(&quarantines))
	if quarantines != 1 {
		t.Fatalf("quarantine reported %d times", quarantines)
	}
	job, _, err := admin.InspectWorkerHost(ctx, issued.ID, "linux-test")
	check(err)
	var record engine.Job
	for range 30 {
		_, err = a.Engine.Tick(ctx)
		check(err)
		if running := a.Engine.Running(); running != 0 {
			t.Fatalf("engine pass still running after Tick: %d", running)
		}
		_, err = loop.cycle(ctx)
		check(err)
		record, err = a.Engine.Job(ctx, job.ID)
		check(err)
		if record.State == "succeeded" {
			obs, err := admin.WorkerInventory(ctx, issued.ID)
			check(err)
			if obs.Inventory == nil || !bytes.Contains(obs.Inventory.Result, []byte(`"/certs/leaf.pem"`)) {
				t.Fatal("worker report did not contain the observed file")
			}
			var inventory workerchan.InventoryResult
			check(json.Unmarshal(obs.Inventory.Result, &inventory))
			if len(inventory.Certificates) != 1 || inventory.Certificates[0].Details == nil {
				t.Fatal("explicit inspection did not negotiate and store Linux certificate details")
			}
			return
		}
		c.Advance(2 * time.Second)
	}
	t.Fatalf("live worker inspection did not complete: job %s, next run %s, last error %q",
		record.State, record.NextRun.Format(time.RFC3339), record.LastError)
}

func TestLinuxConfigRefusesReservedScope(t *testing.T) {
	t.Parallel()
	config := linuxConfig{Server: "https://worker.lab.test", Hostname: "host.lab.test"}
	paths := []string{"/", "/etc", "/etc/ssl", "/etc/ssl/certs", "/etc/pki/tls", "/etc/ca-certificates",
		"/etc/ca-trust", "/usr", "/usr/local", "/usr/local/share", "/usr/local/share/ca-certificates", "/usr/share/ca-certificates",
		"/var/lib/ca-certificates", "/etc/systemd/system", "/usr/local/lib", "/var/lib/vernimp-agent"}
	paths = append(paths, "/etc/docker", "/etc/docker/certs.d", "/etc/containerd/certs.d", "/etc/containers/certs.d", "/etc/pki/ca-trust", "/usr/local/share/ca-certificates")
	for _, path := range paths {
		config.Paths = []string{path}
		if err := config.validate(); err == nil {
			t.Errorf("allowed reserved path %s", path)
		}
	}
	config.Paths = []string{"/etc/web-tls"}
	if err := config.validate(); err != nil {
		t.Fatalf("refused dedicated certificate directory: %v", err)
	}
}

func TestLinuxConfigRefusesReservedUnits(t *testing.T) {
	t.Parallel()
	unit := linuxUnit{Profile: linuxbinding.Nginx, Action: "reload"}
	cfg := linuxConfig{Server: "https://worker.lab.test", Hostname: "host.lab.test", Units: map[string]linuxUnit{"web.service": unit}}
	if err := cfg.validate(); err != nil {
		t.Fatalf("refused a regular service: %v", err)
	}
	for _, name := range []string{
		linuxServiceName, linuxWatchdogName, linuxConfigTestPrefix + linuxConfigTestInstance("web.service") + ".service",
	} {
		cfg.Units = map[string]linuxUnit{name: unit}
		if err := cfg.validate(); !errors.Is(err, errLinuxUnit) {
			t.Errorf("allowed reserved unit %q: %v", name, err)
		}
	}
}

func TestLinuxScopesAndOwners(t *testing.T) {
	t.Parallel()
	files := newLinuxFileTest(t)
	scope := files.scope
	unit := linuxUnit{UID: 777, GID: 778}
	if err := os.Mkdir(filepath.Join(files.state, "certs", "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if file, err := scope.open("/certs/nested/leaf.pem"); !errors.Is(err, errLinuxPath) {
		if file != nil {
			file.close()
		}
		t.Fatalf("direct scope admitted a subdirectory: %v", err)
	}
	scope.rules["/certs"] = linuxPathRule{Recursive: true, UIDs: []int{0, 222, 777}, GIDs: []int{0, 333, 778}}
	if file, err := scope.open("/certs/nested/leaf.pem"); err != nil {
		t.Fatal(err)
	} else {
		file.close()
	}
	type ownerCase struct {
		uid, gid int
		allowed  bool
	}
	for _, tc := range []ownerCase{{0, 0, true}, {777, 778, true}, {222, 333, true}, {999, 333, false}, {222, 999, false}} {
		err := scope.allowOwner("/certs/nested/leaf.pem", tc.uid, tc.gid, unit)
		if tc.allowed && err != nil || !tc.allowed && !errors.Is(err, errLinuxOwnership) {
			t.Errorf("owner %d:%d allowed=%t, got %v", tc.uid, tc.gid, tc.allowed, err)
		}
	}
	scope.rules["/certs"] = linuxPathRule{}
	if err := scope.allowOwner("/certs/leaf.pem", 777, 778, unit); err != nil {
		t.Fatalf("default scope refused the unit's own account: %v", err)
	}
	scope.rules["/certs"] = linuxPathRule{UIDs: []int{222}, GIDs: []int{333}}
	if err := scope.allowOwner("/certs/leaf.pem", 777, 778, unit); !errors.Is(err, errLinuxOwnership) {
		t.Fatalf("explicit scope exceeded the configured IDs: %v", err)
	}
}

func TestLinuxProvesCompanionFilesAndRejectsRoots(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	type issued struct {
		cert *x509.Certificate
		key  crypto.Signer
	}
	issue := func(serial int64, ca bool, parent issued) issued {
		t.Helper()
		key, err := pki.GenerateKey(pki.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: strconv.FormatInt(serial, 10)},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: ca}
		if ca {
			tpl.KeyUsage = x509.KeyUsageCertSign
		}
		if parent.cert == nil {
			parent = issued{cert: tpl, key: key}
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent.cert, key.Public(), parent.key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return issued{cert: cert, key: key}
	}
	root := issue(1, true, issued{})
	intermediate := issue(2, true, root)
	leaf := issue(3, false, intermediate)
	unrelated := issue(4, true, root)
	stored := []*x509.Certificate{intermediate.cert, root.cert}
	service, err := workerchan.LinuxServiceChain(leaf.cert, stored)
	if err != nil || !slices.Equal(service, stored[:1]) || len(stored) != 2 || stored[1] != root.cert {
		t.Fatal("expected only the self-signed trust anchor to be omitted from delivery")
	}
	password := vault.SecretString("lab-generated-chain")
	defer password.Zero()
	data, err := pki.EncodePFX(leaf.key, pki.Bundle{Leaf: leaf.cert, Chain: service}, password)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(data)
	_, roundTrip, err := pki.DecodePFX(data, password)
	if err != nil || len(roundTrip.Chain) != 1 || !roundTrip.Chain[0].Equal(intermediate.cert) || !linuxValidChain(roundTrip.Leaf, roundTrip.Chain) {
		t.Fatal("the service PFX lost its intermediate or failed Linux validation")
	}
	for _, invalid := range [][]*x509.Certificate{{intermediate.cert, issue(5, true, issued{}).cert}, {intermediate.cert, root.cert, root.cert}} {
		if _, err := workerchan.LinuxServiceChain(leaf.cert, invalid); err == nil {
			t.Fatal("an unrelated or misplaced root must not be silently removed")
		}
	}
	// An issuer may have the same subject and issuer but be signed with a
	// different key. Name equality alone cannot identify a trust anchor.
	cross := issue(1, true, root)
	crossLeaf := issue(6, false, cross)
	if !linuxValidChain(crossLeaf.cert, []*x509.Certificate{cross.cert}) {
		t.Fatal("discarded a non-self-signed issuer")
	}
	if linuxValidChain(leaf.cert, []*x509.Certificate{unrelated.cert}) {
		t.Fatal("admitted a CA that did not sign the previous leaf")
	}
	if linuxValidChain(leaf.cert, []*x509.Certificate{intermediate.cert, root.cert}) {
		t.Fatal("self-signed root admitted")
	}
	if linuxValidChain(leaf.cert, []*x509.Certificate{leaf.cert}) {
		t.Fatal("non-CA admitted")
	}
	for _, tc := range []struct {
		role  string
		data  []byte
		match bool
	}{
		{"chain", pki.EncodeCertificatesPEM(intermediate.cert), true},
		{"chain", pki.EncodeCertificatesPEM(root.cert), false},
		{"fullchain", pki.EncodeCertificatesPEM(leaf.cert, intermediate.cert), true},
		{"fullchain", pki.EncodeCertificatesPEM(leaf.cert, root.cert), false},
		{"certificate", pki.EncodeCertificatesPEM(intermediate.cert), false},
	} {
		if got := linuxMatchesPEM(tc.role, tc.data, leaf.cert); got != tc.match {
			t.Errorf("%s matched=%t, want %t", tc.role, got, tc.match)
		}
	}
	matching, err := pki.MarshalPKCS8(leaf.key)
	if err != nil {
		t.Fatal(err)
	}
	defer matching.Zero()
	foreign, err := pki.MarshalPKCS8(root.key)
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Zero()
	for _, tc := range []struct {
		data  []byte
		match bool
	}{
		{matching.Reveal(), true}, {foreign.Reveal(), false},
	} {
		key := linuxTestSnapshot(string(tc.data))
		if got := linuxOwnsOutput("/certs/leaf.key", "key", key, linuxTransaction{}, leaf.cert, vault.Secret{}); got != tc.match {
			t.Errorf("existing key matched=%t, want %t", got, tc.match)
		}
		clear(key.Data)
	}
}

func TestLinuxReceiptRetainsOnePreviousSetPerPath(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	for binding, path := range map[string]string{"first": "/certs/leaf.pem", "unrelated": "/certs/other.pem"} {
		if err := s.commit(linuxTransaction{Binding: binding, Phase: "applied", Changes: []linuxChange{
			{Path: path, After: linuxTestSnapshot("old")},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	tx := linuxTransaction{Binding: "new", Phase: "applied", Changes: []linuxChange{
		{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")},
	}}
	if err := s.commit(tx); err != nil {
		t.Fatal(err)
	}
	for binding, retained := range map[string]bool{"first": false, "unrelated": true, "new": true} {
		_, err := os.Stat(s.receipt(binding))
		if retained && err != nil || !retained && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("receipt %s retained=%t, got %v", binding, retained, err)
		}
	}
}

func TestLinuxRemovesOnlyStaleDeliveryTemps(t *testing.T) {
	t.Parallel()
	s := newLinuxFileTest(t)
	tmp := filepath.Join(s.state, "certs", ".vernimp-00000000000000000000000000000000")
	other := filepath.Join(s.state, "certs", ".vernimp-not-a-temp")
	for _, path := range []string{tmp, other} {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.scope.cleanTemporaryFiles(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("startup left a temporary file: %v", err)
	}
	if err := os.WriteFile(tmp, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.apply(t.Context(), linuxTransaction{Binding: "test", Changes: []linuxChange{
		{Path: "/certs/leaf.pem", After: linuxTestSnapshot("leaf")},
	}}, "", linuxUnit{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("transaction left a temporary file: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("cleanup removed an unrelated file: %v", err)
	}
}

func TestLinuxWatchdogPublishesOrRestoresProtectedImages(t *testing.T) {
	t.Parallel()
	for _, acknowledge := range []bool{false, true} {
		t.Run(strconv.FormatBool(acknowledge), func(t *testing.T) {
			c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
			protected := t.TempDir()
			images := &linuxInstalledImages{config: filepath.Join(protected, "config.json"),
				cli: filepath.Join(protected, "cli"), watchdog: filepath.Join(protected, "watchdog")}
			active := filepath.Join(protected, "service")
			prev, next := []byte("previous executable"), []byte("approved executable")
			for path, mode := range map[string]os.FileMode{active: 0700, images.cli: 0755, images.watchdog: 0700} {
				if err := linuxAtomic(path, prev, mode); err != nil {
					t.Fatal(err)
				}
			}
			target := updateTarget{ID: "wau_test", Version: "1.2.4", SHA256: linuxDigest(next)}
			trust := linuxConfig{InstalledVersion: "1.2.3", InstalledDigest: linuxDigest(prev), UpdateDigests: []string{target.SHA256},
				UpdateVersions: map[string]string{target.SHA256: target.Version}}
			if err := linuxWriteJSON(images.config, trust); err != nil {
				t.Fatal(err)
			}
			var commands []string
			u := linuxUpdater{ctx: t.Context(), clock: c, state: t.TempDir(), version: trust.InstalledVersion,
				activePath: active, trustPath: images.config, pinsPath: filepath.Join(t.TempDir(), publisherPinsFile), protected: images, download: func(context.Context, updateTarget) ([]byte, error) {
					return next, nil
				}, run: func(_ context.Context, args []string) error {
					commands = append(commands, args[2])
					if args[2] == "is-active" {
						return errors.New("unit inactive")
					}
					return nil
				}}
			older := target
			older.Version = "1.2.2"
			if err := u.stage(older, c.Now().Add(time.Minute)); err == nil {
				t.Fatal("staged a downgrade")
			}
			if err := u.stage(target, c.Now().Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			step := func() bool {
				t.Helper()
				done, err := u.watchStep()
				if err != nil {
					t.Fatal(err)
				}
				return done
			}
			if step() || step() {
				t.Fatal("watchdog settled before an authenticated poll")
			}
			if got, err := linuxImageDigest(active); err != nil || got != target.SHA256 {
				t.Fatalf("trial image was not activated: %s, %v", got, err)
			}
			if acknowledge {
				u.version = target.Version
				poll, err := u.poll()
				if err != nil || poll.ID != target.ID || poll.Committed {
					t.Fatalf("trial poll: %+v, %v", poll, err)
				}
				if err := u.acknowledge(poll); err != nil {
					t.Fatal(err)
				}
			} else {
				c.Advance(updateTrialTime)
			}
			want := prev
			if acknowledge {
				want = next
			}
			if step() {
				t.Fatal("watchdog settled before publishing the terminal state")
			}
			if acknowledge {
				poll, err := u.poll()
				if err != nil || !poll.Paused || poll.Committed {
					t.Fatalf("reported commit before publishing protected images: %+v, %v", poll, err)
				}
			} else if step() {
				t.Fatal("watchdog settled before recording the restored image")
			}
			if !step() {
				t.Fatal("watchdog did not complete its terminal transition")
			}
			poll, err := u.poll()
			if err != nil || poll.ID != target.ID || poll.Committed != acknowledge || poll.RolledBack == acknowledge {
				t.Fatalf("terminal update poll: %+v, %v", poll, err)
			}
			if !slices.Contains(commands, "stop") || !slices.Contains(commands, "start") {
				t.Fatalf("watchdog did not stop and start the agent: %v", commands)
			}
			for path, mode := range map[string]os.FileMode{active: 0700, images.cli: 0755, images.watchdog: 0700} {
				got, err := linuxReadImage(path, mode)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("protected executable %s was changed incorrectly: %v", path, err)
				}
			}
			trust = linuxConfig{}
			if err := linuxLoadJSON(images.config, &trust); err != nil {
				t.Fatal(err)
			}
			if trust.InstalledDigest != linuxDigest(want) || acknowledge && len(trust.UpdateDigests) != 0 {
				t.Fatal("installed trust did not match the settled executable")
			}
		})
	}
}

func TestTomcatSnapshot(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, "tomcat-inventory.json")
	now := time.Unix(1800000000, 0).UTC()
	if tomcatSnapshot(dir, now).Coverage["tomcat"] != "unsupported" {
		t.Fatal("missing snapshot")
	}
	good := `{"coverage":"read","uses":[{"place":"Tomcat port 8443 alias server","fingerprint":"` + strings.Repeat("a", 64) + `"}]}`
	for _, tt := range []struct {
		name, body string
		age        time.Duration
		valid      bool
	}{
		{"exact", good, time.Hour, true},
		{"stale", good, 24 * time.Hour, false},
		{"future", good, -time.Hour, false},
		{"unknown field", strings.Replace(good, "place", "unexpected", 1), 0, false},
		{"unsafe label", strings.Replace(good, "port", "/etc", 1), 0, false},
		{"oversize", strings.Repeat(" ", 65537) + good, 0, false},
		{"duplicate", strings.Replace(good, `"coverage"`, `"coverage":"partial","coverage"`, 1), 0, false},
		{"case alias", strings.Replace(good, `"place"`, `"Place"`, 1), 0, false},
		{"extra record", good + good, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := os.WriteFile(file, []byte(tt.body), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(file, now.Add(-tt.age), now.Add(-tt.age)); err != nil {
				t.Fatal(err)
			}
			got := tomcatSnapshot(dir, now)
			if tt.valid {
				if got.Coverage["tomcat"] != "read" || len(got.Uses) != 1 || got.Uses[0].Provider != "tomcat" {
					t.Fatal("missing observation")
				}
			} else if got.Coverage["tomcat"] != "unavailable" || len(got.Uses) != 0 {
				t.Fatal("accepted unusable report")
			}
		})
	}
}

const openClawFixtureUnit = "openclaw-gateway.service"

func openClawConfig(unit linuxUnit) linuxConfig {
	return linuxConfig{Server: "https://worker.lab.test", Hostname: "host.lab.test", Paths: []string{"/etc/openclaw/tls"},
		Units: map[string]linuxUnit{openClawFixtureUnit: unit, "web.service": {Profile: linuxbinding.Nginx, Action: "reload"}}}
}

func TestLinuxOpenClawLocalActions(t *testing.T) {
	t.Parallel()
	show := func(context.Context, []string) ([]byte, error) {
		return []byte("LoadState=loaded\nDynamicUser=yes"), nil
	}
	if _, _, err := linuxUnitAccounts(t.Context(), openClawFixtureUnit, linuxbinding.OpenClaw, nil, nil, show); err == nil {
		t.Fatal("accepted a dynamic account for a persistent gateway key")
	}
	show = func(context.Context, []string) ([]byte, error) {
		return []byte("LoadState=loaded\nDynamicUser=no\nUser=" + strconv.Itoa(os.Getuid()) + "\nGroup=" + strconv.Itoa(os.Getgid())), nil
	}
	uid, gid, err := linuxUnitAccounts(t.Context(), openClawFixtureUnit, linuxbinding.OpenClaw, nil, nil, show)
	if err != nil || uid != os.Getuid() || gid != os.Getgid() {
		t.Fatal("gateway key ownership must default to the static service account", err)
	}
	if _, _, err := linuxUnitAccounts(t.Context(), openClawFixtureUnit, linuxbinding.OpenClaw, []int{uid + 1}, []int{gid}, show); err == nil {
		t.Fatal("an override hid the service account that needs to read the key")
	}
	for _, action := range []string{"watch", "restart"} {
		c := openClawConfig(linuxUnit{Profile: linuxbinding.OpenClaw, Action: action})
		if err := c.validate(); err != nil {
			t.Fatal(err)
		}
		scope := c.advertise("amd64")
		if !scope.Valid() || !slices.Equal(scope.OpenClawUnits, []string{openClawFixtureUnit}) || len(scope.PKCS12Units) != 0 {
			t.Fatal("incorrect gateway scope")
		}
		if _, err := c.configTestArgs(linuxConfigTestInstance(openClawFixtureUnit)); err == nil {
			t.Fatal("gateway exposes a root command")
		}
	}
	for _, u := range []linuxUnit{
		{Profile: linuxbinding.OpenClaw, Action: "reload"},
		{Profile: linuxbinding.OpenClaw, Action: "watch", Test: []string{"/usr/bin/openclaw"}},
		{Profile: linuxbinding.Nginx, Action: "watch"},
	} {
		if err := openClawConfig(u).validate(); !errors.Is(err, errLinuxUnit) {
			t.Fatalf("accepted unsafe unit %+v", u)
		}
	}
}

func TestLinuxOpenClawRotatesAndRestoresPair(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"watch", "restart", "restart unresolved", "mismatched key", "unreadable"} {
		t.Run(scenario, func(t *testing.T) {
			d := testLinuxDelivery(t)
			before, prev := testLinuxLeaf(t, d.clock, false, nil, nil)
			key, next := testLinuxLeaf(t, d.clock, false, nil, nil)
			lease, d := testLinuxImport(t, d, key, pki.Bundle{Leaf: next})
			if err := d.importPFX(t.Context(), lease); err != nil {
				t.Fatal(err)
			}
			oldKey, err := pki.MarshalPKCS8(before)
			if err != nil {
				t.Fatal(err)
			}
			defer oldKey.Zero()
			chainPath := filepath.Join(d.files.state, "certs", "gateway.pem")
			keyPath := filepath.Join(d.files.state, "certs", "gateway.key")
			oldChain := pki.EncodeCertificatesPEM(prev)
			if err := os.WriteFile(chainPath, oldChain, 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(keyPath, oldKey.Reveal(), 0600); err != nil {
				t.Fatal(err)
			}
			unit := linuxUnit{Profile: linuxbinding.OpenClaw, Action: "watch", UID: os.Getuid(), GID: os.Getgid()}
			if strings.HasPrefix(scenario, "restart") {
				unit.Action = "restart"
			}
			d.units = map[string]linuxUnit{openClawFixtureUnit: unit}
			calls := 0
			d.files.run = func(_ context.Context, args []string) error {
				calls++
				if !slices.Equal(args, []string{linuxSystemctl, "--no-ask-password", "restart", "--", openClawFixtureUnit}) {
					t.Fatalf("unexpected command %v", args)
				}
				if scenario == "restart unresolved" {
					return errors.New("lost response")
				}
				return nil
			}
			if scenario == "mismatched key" || scenario == "unreadable" {
				tx := linuxTransaction{Binding: "fixture", To: pki.Fingerprint(next), Changes: []linuxChange{
					{Path: "/certs/gateway.pem", After: linuxTestSnapshot(string(pki.EncodeCertificatesPEM(next)))},
					{Path: "/certs/gateway.key", After: linuxTestSnapshot(string(oldKey.Reveal()))},
				}}
				want := errLinuxConfigTest
				if scenario == "unreadable" {
					unit.UID++
					want = errLinuxOwnership
				}
				if err := d.files.apply(t.Context(), tx, openClawFixtureUnit, unit); !errors.Is(err, want) {
					t.Fatalf("expected %v, got %v", want, err)
				}
				if _, err := os.Stat(d.files.pending()); !errors.Is(err, os.ErrNotExist) || calls != 0 {
					t.Fatal("failed validation must precede all changes")
				}
				return
			}
			b := workerchan.Binding{Kind: linuxbinding.OpenClaw, Params: map[string]string{
				"unit": openClawFixtureUnit, "fullchain_path": "/certs/gateway.pem", "key_path": "/certs/gateway.key",
				"fullchain_uid": strconv.Itoa(os.Getuid()), "fullchain_gid": strconv.Itoa(os.Getgid()),
			}}
			from, to := pki.Fingerprint(prev), pki.Fingerprint(next)
			bind := func(current, target string) error {
				return d.bind(t.Context(), workerchan.Operation{Kind: workerchan.Bind, Binding: &b, Fingerprint: target, Previous: &current}, nil)
			}
			err = bind(from, to)
			if scenario == "restart unresolved" {
				if !errors.Is(err, errLinuxUnknown) || !errors.Is(d.files.reconcile(), errLinuxUnknown) || calls != 1 {
					t.Fatalf("unresolved restart: %v, %d calls", err, calls)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if pair, err := tls.LoadX509KeyPair(chainPath, keyPath); err != nil || !bytes.Equal(pair.Certificate[0], next.Raw) {
				t.Fatalf("new key pair: %v", err)
			}
			if err := bind(to, from); err != nil {
				t.Fatal(err)
			}
			gotChain, _ := os.ReadFile(chainPath)
			gotKey, _ := os.ReadFile(keyPath)
			if !bytes.Equal(gotChain, oldChain) || !bytes.Equal(gotKey, oldKey.Reveal()) {
				t.Fatal("rollback did not restore the original files")
			}
			if scenario == "watch" && calls != 0 || scenario == "restart" && calls != 2 {
				t.Fatalf("unexpected activation calls: %d", calls)
			}
		})
	}
}

func TestLinuxOpenClawBindingRequiresLocalProfile(t *testing.T) {
	t.Parallel()
	binding := workerchan.Binding{Kind: linuxbinding.OpenClaw, Params: map[string]string{
		"unit": openClawFixtureUnit, "fullchain_path": "/certs/gateway.pem", "key_path": "/certs/gateway.key",
	}}
	d := linuxDelivery{units: map[string]linuxUnit{openClawFixtureUnit: {Profile: linuxbinding.OpenClaw, Action: "restart", UID: 991, GID: 992}}}
	if s, unit, err := d.selector(binding); err != nil || len(s.Files) != 2 || unit.Action != "restart" {
		t.Fatalf("refused the local profile: %+v %v", s, err)
	} else if key := s.Files[1]; key.Role != "key" || key.UID != 991 || key.GID != 992 || key.Mode != 0600 {
		t.Fatalf("incorrect default service key permissions: %+v", key)
	}
	binding.Params["key_uid"] = "0"
	if s, _, err := d.selector(binding); err != nil || s.Files[1].UID != 0 || s.Files[1].GID != 0 {
		t.Fatalf("overrode explicit key ownership: %+v %v", s, err)
	}
	delete(binding.Params, "key_uid")
	for _, other := range []string{linuxbinding.Generic, linuxbinding.Nginx, linuxbinding.PFXUnit} {
		d.units[openClawFixtureUnit] = linuxUnit{Profile: other, Action: "restart"}
		if _, _, err := d.selector(binding); !errors.Is(err, errLinuxUnit) {
			t.Errorf("%s unit accepted an OpenClaw binding: %v", other, err)
		}
	}
	d.units[openClawFixtureUnit] = linuxUnit{Profile: linuxbinding.OpenClaw, Action: "restart"}
	generic := workerchan.Binding{Kind: linuxbinding.Generic, Params: binding.Params}
	if _, _, err := d.selector(generic); !errors.Is(err, errLinuxUnit) {
		t.Errorf("OpenClaw unit accepted a generic binding: %v", err)
	}
	delete(d.units, openClawFixtureUnit)
	if _, _, err := d.selector(binding); !errors.Is(err, errLinuxUnit) {
		t.Errorf("unit outside local scope accepted: %v", err)
	}
}

func setupTestRoot(t *testing.T) (*x509.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "setup test root"}, NotBefore: start, NotAfter: start.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, string(pki.EncodeCertificatesPEM(cert))
}

func writeSetup(t *testing.T, raw string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vernimp-setup.json")
	if err := os.WriteFile(path, []byte(raw), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func setupJSON(t *testing.T, fields map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestLinuxReadSetupAcceptsConsoleFile(t *testing.T) {
	t.Parallel()
	cert, rootPEM := setupTestRoot(t)
	path := writeSetup(t, setupJSON(t, map[string]any{"version": 1, "serverUrl": "https://worker.example.test:8444", "rootPem": rootPEM, "rootSha256": pki.Fingerprint(cert)}))
	setup, err := linuxReadSetup(path)
	if err != nil {
		t.Fatal(err)
	}
	if setup.server != "https://worker.example.test:8444" || setup.sha256 != pki.Fingerprint(cert) || string(setup.rootPEM) != rootPEM {
		t.Fatalf("unexpected setup %+v", setup)
	}
}

func TestLinuxReadSetupRejectsInvalidFiles(t *testing.T) {
	t.Parallel()
	cert, rootPEM := setupTestRoot(t)
	other, otherPEM := setupTestRoot(t)
	digest := pki.Fingerprint(cert)
	valid := map[string]any{"version": 1, "serverUrl": "https://worker.example.test:8444", "rootPem": rootPEM, "rootSha256": digest}
	with := func(key string, value any) string {
		m := map[string]any{}
		for k, v := range valid {
			m[k] = v
		}
		if value == nil {
			delete(m, key)
		} else {
			m[key] = value
		}
		return setupJSON(t, m)
	}
	cases := map[string]string{
		"extra field":         with("code", "secret"),
		"missing field":       with("rootSha256", nil),
		"version 2":           with("version", 2),
		"version string":      with("version", "1"),
		"version float":       strings.Replace(setupJSON(t, valid), `"version":1`, `"version":1.0`, 1),
		"repeated field":      strings.Replace(setupJSON(t, valid), `{`, `{"version":1,`, 1),
		"case folded key":     strings.Replace(setupJSON(t, valid), `"serverUrl"`, `"ServerURL"`, 1),
		"trailing data":       setupJSON(t, valid) + "{}",
		"array":               "[" + setupJSON(t, valid) + "]",
		"http server":         with("serverUrl", "http://worker.example.test:8444"),
		"server path":         with("serverUrl", "https://worker.example.test:8444/x"),
		"server slash":        with("serverUrl", "https://worker.example.test:8444/"),
		"server credentials":  with("serverUrl", "https://u:p@worker.example.test:8444"),
		"uppercase digest":    with("rootSha256", strings.ToUpper(digest)),
		"short digest":        with("rootSha256", digest[:63]),
		"other digest":        with("rootSha256", pki.Fingerprint(other)),
		"two certificates":    with("rootPem", rootPEM+otherPEM),
		"key block":           with("rootPem", rootPEM+"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
		"trailing text":       with("rootPem", rootPEM+"junk"),
		"not a certificate":   with("rootPem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
		"server number":       with("serverUrl", 5),
		"oversized":           with("rootPem", rootPEM+strings.Repeat(" ", linuxSetupLimit)),
		"not json":            "version=1",
		"empty":               "",
		"null":                "null",
		"pem not string":      with("rootPem", []string{rootPEM}),
		"empty object":        "{}",
		"digest of other pem": setupJSON(t, map[string]any{"version": 1, "serverUrl": "https://worker.example.test:8444", "rootPem": otherPEM, "rootSha256": digest}),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := linuxReadSetup(writeSetup(t, raw)); err == nil {
				t.Fatal("accepted an invalid setup file")
			}
		})
	}
	nonSelfSigned := func() string {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "child"}, NotBefore: start, NotAfter: start.AddDate(1, 0, 0)}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return setupJSON(t, map[string]any{"version": 1, "serverUrl": "https://worker.example.test:8444", "rootPem": string(pki.EncodeCertificatesPEM(c)), "rootSha256": pki.Fingerprint(c)})
	}()
	if _, err := linuxReadSetup(writeSetup(t, nonSelfSigned)); err == nil {
		t.Fatal("accepted a root that is not self-signed")
	}
}

func TestLinuxReadSetupRejectsSpecialFiles(t *testing.T) {
	t.Parallel()
	cert, rootPEM := setupTestRoot(t)
	target := writeSetup(t, setupJSON(t, map[string]any{"version": 1, "serverUrl": "https://worker.example.test:8444", "rootPem": rootPEM, "rootSha256": pki.Fingerprint(cert)}))
	dir := t.TempDir()
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo.json")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, fifo, dir, filepath.Join(dir, "missing.json")} {
		if _, err := linuxReadSetup(path); err == nil {
			t.Fatalf("accepted %s", path)
		}
	}
}

func TestLinuxDefaultHostname(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{"web01.lab": "web01.lab", "Web01.Example.Test.": "web01.example.test"} {
		got, err := linuxDefaultHostname(func() (string, error) { return raw, nil })
		if err != nil || got != want {
			t.Fatalf("%q: got %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", "web01", "web01.", "localhost_1", "bad host", "-x"} {
		if _, err := linuxDefaultHostname(func() (string, error) { return raw, nil }); err == nil || !strings.Contains(err.Error(), "--hostname") {
			t.Fatalf("%q: accepted or unclear error %v", raw, err)
		}
	}
	if _, err := linuxDefaultHostname(func() (string, error) { return "web01", errors.New("lookup failed") }); err == nil {
		t.Fatal("used a hostname after a lookup error")
	}
}

func TestLinuxSetupReviewChangesNameWithoutWriting(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	cert, pem := setupTestRoot(t)
	o := linuxInstallOptions{setup: writeSetup(t, setupJSON(t, map[string]any{"version": 1, "serverUrl": "https://worker.lab.test:9443", "rootPem": pem, "rootSha256": pki.Fingerprint(cert)}))}
	h := testLinuxHost(t, &systemdLog{})
	h.hostname = func() (string, error) { return "web01", nil }
	checked := false
	h.listener = func(_ context.Context, _ clock.Clock, config linuxConfig, _ linuxSetup, _ io.Writer) error {
		checked = true
		if config.Hostname != "new.lab.test" {
			t.Fatal("did not use corrected name")
		}
		return errors.New("agent port off")
	}
	var out bytes.Buffer
	err := h.install(t.Context(), c, "1.2.3", o, strings.NewReader("short\nold.lab.test\nname\nNEW.lab.test.\n\n"), &out)
	if err == nil || checked || !linuxMissing(h.paths.state) || !strings.Contains(out.String(), "new.lab.test") {
		t.Fatalf("review: %v %s", err, out.String())
	}
	o.hostname = "new.lab.test"
	err = h.install(t.Context(), c, "1.2.3", o, strings.NewReader("yes\n\n"), &out)
	if err == nil || !strings.Contains(out.String(), "Blocked") || !checked || !linuxMissing(h.paths.configDir) {
		t.Fatalf("blocked: %v", err)
	}
}

func TestLinuxSetupInterruptDuringCheck(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	cert, pem := setupTestRoot(t)
	pin := pki.Fingerprint(cert)
	o := linuxInstallOptions{setup: writeSetup(t, setupJSON(t, map[string]any{"version": 1, "serverUrl": "https://worker.lab.test:9443", "rootPem": pem, "rootSha256": pin}))}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h := testLinuxHost(t, &systemdLog{})
	h.listener = func(context.Context, clock.Clock, linuxConfig, linuxSetup, io.Writer) error {
		cancel()
		return errors.New("worker request failed")
	}
	var out bytes.Buffer
	err := h.install(ctx, c, "1.2.3", o, strings.NewReader("yes\n\n"), &out)
	if err == nil || !strings.Contains(err.Error(), "cancelled") || strings.Contains(out.String(), "Can wait") || !linuxMissing(h.paths.state) {
		t.Fatalf("interrupted check: %v %s", err, out.String())
	}
}

func TestLinuxSetupInputInterrupt(t *testing.T) {
	t.Parallel()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (linuxSetupInput{ctx, r}).Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestLinuxCheckListener(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	for _, status := range []int{404, 429, 503} {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.ContentLength != 0 || len(r.TLS.PeerCertificates) > 0 {
				t.Error("expected anonymous read")
			}
			w.Header().Set("Date", c.Now().Add(-6*time.Minute).Format(http.TimeFormat))
			w.WriteHeader(status)
		}))
		setup := linuxSetup{sha256: pki.Fingerprint(s.Certificate()), rootPEM: pki.EncodeCertificatesPEM(s.Certificate())}
		var out strings.Builder
		err := linuxCheckListener(t.Context(), c, linuxConfig{Server: s.URL}, setup, &out)
		s.Close()
		if err != nil || !strings.Contains(out.String(), "Can wait: the computer clock differs from the server by 6m0s") {
			t.Fatalf("HTTP %d, clock warning: %v %s", status, err, out.String())
		}
	}
}

// The same cases are run against the 19676391 installer during compatibility
// checks. A failed enrollment still leaves the program ready for a retry.
func TestLinuxSilentCompatibility(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		skew    time.Duration
		status  int
		offline bool
	}{
		{"clock6min", -6 * time.Minute, 200, false}, {"busy503", 0, 503, false}, {"busy429", 0, 429, false}, {"offline", 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
			var requests atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Date", c.Now().Add(tc.skew).Format(http.TimeFormat))
				if strings.HasSuffix(r.URL.Path, "/enrol") {
					requests.Add(1)
					w.WriteHeader(202)
					return
				}
				w.WriteHeader(tc.status)
			}))
			defer s.Close()
			pin := pki.Fingerprint(s.Certificate())
			o := linuxInstallOptions{silent: true, rootSHA256: pin, setup: writeSetup(t, setupJSON(t, map[string]any{"version": 1, "serverUrl": s.URL, "rootPem": string(pki.EncodeCertificatesPEM(s.Certificate())), "rootSha256": pin}))}
			if tc.offline {
				s.Close()
			}
			h := testLinuxHost(t, &systemdLog{})
			h.listener = linuxCheckListener
			h.machine = func(context.Context, int, io.Writer) error { return errors.New("low space") }
			var out strings.Builder
			err := h.install(t.Context(), c, "1.2.3", o, refuseRead{t}, &out)
			if (err != nil) != tc.offline || linuxMissing(h.paths.serviceImage) || linuxMissing(h.paths.config) {
				t.Fatalf("installation: %v", err)
			}
			prefix := fmt.Sprintf("Agent address:    %s\nHostname:         linux.lab.test\nRoot SHA-256:     %s (matches --root-sha256)\nInstalled the agent, systemd service and update watchdog. Configuration is in %s and protected state is in %s.\n", s.URL, pin, h.paths.config, h.paths.state)
			key, loadErr := linuxLoadIdentityKey(h.paths.state)
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			var expected strings.Builder
			expected.WriteString(prefix)
			if err := linuxPrintFingerprint(&expected, key); err != nil {
				t.Fatal(err)
			}
			if tc.offline {
				if requests.Load() != 0 || !strings.Contains(err.Error(), "resume with vernimp-agent enroll --adopt") {
					t.Fatalf("offline recovery: %v", err)
				}
			} else {
				if requests.Load() != 1 {
					t.Fatal("expected one enrollment")
				}
				expected.WriteString("This computer asked to join. An administrator confirms it under Agents in the console. It only inspects until you allow delivery on its page.\n")
			}
			if out.String() != expected.String() {
				t.Fatalf("silent output changed: got %d bytes, want %d", out.Len(), expected.Len())
			}
		})
	}
}

// What a silent reinstall says when the previous service does not start again,
// or when it is cancelled, is the text of 19676391.
func TestLinuxSilentReinstallFailures(t *testing.T) {
	t.Parallel()
	_, c, h, systemd, o := testLinuxSilentEnrollment(t, true)
	systemd.hook = func(args []string) error {
		if args[0] == "start" {
			return errors.New("start failed")
		}
		return nil
	}
	run := func(ctx context.Context) string {
		t.Helper()
		systemd.calls = nil
		return fmt.Sprint(h.install(ctx, c, "1.2.4", o, refuseRead{t}, io.Discard))
	}
	h.manage = func(ctx context.Context, args ...string) error {
		if args[0] == "start" && ctx.Err() != nil {
			t.Error("the start of the previous service was cancelled")
		}
		return systemd.manage(ctx, args...)
	}
	pending := filepath.Join(h.paths.state, "update-ready")
	if err := os.WriteFile(pending, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, want := run(t.Context()), "an update of this agent is running. Wait a few minutes and run the setup again. Nothing was changed\nstart failed"; got != want {
		t.Fatalf("failed restart: %q", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	systemd.hook = func(args []string) error {
		if args[0] == "stop" {
			cancel()
			return ctx.Err()
		}
		return nil
	}
	// Unlike 19676391, the previous service comes back.
	if got := run(ctx); got != "could not stop the agent. Nothing was changed" || !slices.Equal(systemd.verbs(), []string{"stop", "start"}) {
		t.Fatalf("cancelled: %q %v", got, systemd.verbs())
	}
}

func TestLinuxCheckListenerTenant(t *testing.T) {
	t.Parallel()
	a, c, _, _ := testLinuxWorkerListener(t)
	root, err := a.CA.AgentRoot(store.Tenant{ID: "alpha", Created: c.Now()})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := root.IssueServer([]string{root.Name}, c.Now(), 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(leaf.CertPEM, leaf.Key.Reveal())
	leaf.Key.Zero()
	if err != nil {
		t.Fatal(err)
	}
	handler := a.API.WorkerHandler()
	var calls atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != root.Name || r.TLS.ServerName != root.Name {
			t.Error("wrong tenant routing")
		}
		calls.Add(1)
		handler.ServeHTTP(w, r)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, Time: c.Now, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	defer s.Close()
	setup := linuxSetup{sha256: pki.Fingerprint(root.Certificate()), rootPEM: pki.EncodeCertificatesPEM(root.Certificate())}
	if err := linuxCheckListener(t.Context(), c, linuxConfig{Server: s.URL}, setup, io.Discard); err != nil || calls.Load() != 1 {
		t.Fatalf("tenant probe: %v", err)
	}
}

func TestLinuxInstallProgramSpace(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		disk unix.Statfs_t
		pass bool
	}{
		{"read only", unix.Statfs_t{Flags: unix.ST_RDONLY, Bavail: 8, Bsize: 4096}, false},
		{"low", unix.Statfs_t{Bavail: 2, Frsize: 1024, Bsize: 4096}, false},
		{"enough", unix.Statfs_t{Bavail: 3, Frsize: 1024, Bsize: 512}, true},
		{"fallback", unix.Statfs_t{Bavail: 3, Bsize: 1024}, true},
	} {
		if err := linuxProgramSpace(tc.disk, "/usr/local/lib", 1024, io.Discard); (err == nil) != tc.pass {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestLinuxInstallCommandChecks(t *testing.T) {
	t.Parallel()
	if linuxSystemHost.machine == nil || linuxSystemHost.listener == nil {
		t.Fatal("missing installer checks")
	}
	c := skippingClock{clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))}
	cert, pem := setupTestRoot(t)
	path := writeSetup(t, setupJSON(t, map[string]any{"version": 1, "serverUrl": "https://worker.lab.test:9443", "rootPem": pem, "rootSha256": pki.Fingerprint(cert)}))
	h := testLinuxHost(t, &systemdLog{})
	var checks, probes, active int
	h.machine = func(context.Context, int, io.Writer) error {
		checks++
		if checks > 1 {
			return errors.New("low space")
		}
		return nil
	}
	h.listener = func(context.Context, clock.Clock, linuxConfig, linuxSetup, io.Writer) error {
		probes++
		return errors.New("agent port off")
	}
	h.manage = func(ctx context.Context, args ...string) error {
		if args[0] == "is-active" {
			active++
			if active != 1 {
				return errors.New("restarting")
			}
		}
		return ctx.Err()
	}
	var out strings.Builder
	run := func(input string) error {
		out.Reset()
		return h.installCommand(t.Context(), c, "1.2.3", []string{"--setup", path}, strings.NewReader(input), &out)
	}
	if err := run("yes\noffline\n"); err != nil || checks != 1 || probes != 1 || active != 6 || !strings.Contains(out.String(), "sudo systemctl status "+linuxWatchdogPath) || c.Elapsed() != 5*time.Second {
		t.Fatalf("offline install: %v %s", err, out.String())
	}
	if err := run("yes\n"); err != nil || checks != 2 || probes != 2 || !strings.Contains(out.String(), "low space") || !strings.Contains(out.String(), "Can wait: agent port off") {
		t.Fatalf("repair: %v %s", err, out.String())
	}
	if err := run("name\nother.lab.test\nyes\n"); !errors.Is(err, ErrInstallCancelled) || strings.Contains(out.String(), "name to correct") || strings.Contains(out.String(), "other.lab.test") {
		t.Fatalf("rename: %v %s", err, out.String())
	}
	// Interrupt the new-key question after systemd stopped the old service.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	restarted := false
	h.manage = func(ctx context.Context, args ...string) error {
		if args[0] == "start" {
			_, bounded := ctx.Deadline()
			restarted = bounded && ctx.Err() == nil
		}
		return ctx.Err()
	}
	out.Reset()
	answers := io.MultiReader(strings.NewReader("yes\n"), readerFunc(func([]byte) (int, error) { cancel(); return 0, ctx.Err() }))
	err := h.installCommand(ctx, c, "1.2.3", []string{"--setup", path, "--hostname", "other.lab.test"}, answers, &out)
	if !errors.Is(err, ErrInstallCancelled) || !restarted || !strings.Contains(out.String(), "new key") || strings.Contains(out.String(), "Installing program") {
		t.Fatalf("restart: %v %s", err, out.String())
	}
}

func TestLinuxAskNameEOF(t *testing.T) {
	t.Parallel()
	name, err := linuxAskName(bufio.NewReader(strings.NewReader("host.lab.test")), io.Discard)
	if err != nil || name != "host.lab.test" {
		t.Fatal(name, err)
	}
	if _, err := linuxAskName(bufio.NewReader(strings.NewReader("")), io.Discard); err == nil || !strings.Contains(err.Error(), "--hostname NAME") {
		t.Fatal(err)
	}
}

func TestLinuxSetupReviewLine(t *testing.T) {
	t.Parallel()
	js, err := os.ReadFile("../../web/static/views-hosts.js")
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(js), "const reviewLinux = (origin, line) => \x60")
	line, _, end := strings.Cut(after, "\x60")
	if !ok || !end {
		t.Fatal("missing interactive command")
	}
	line = strings.NewReplacer("${origin}", "https://worker.lab.test:9443", "${line}", "printf verified").Replace(line)
	for _, shell := range []string{"sh", "bash"} {
		for _, answer := range []string{"yes", "no", ""} {
			cmd := exec.CommandContext(t.Context(), shell, "-c", line)
			cmd.Stdin = strings.NewReader(answer + "\n")
			out, err := cmd.CombinedOutput()
			if (err == nil) != (answer == "yes") || bytes.Contains(out, []byte("verified")) != (answer == "yes") || !bytes.Contains(out, []byte("worker.lab.test:9443")) {
				t.Errorf("%s %q: %v %s", shell, answer, err, out)
			}
		}
	}
}
func TestLinuxConfirmSetupRequiresYes(t *testing.T) {
	t.Parallel()
	setup := linuxSetup{server: "https://worker.example.test:8444", sha256: strings.Repeat("ab", 32)}
	for _, input := range []string{"yes\n", "yes", "  yes \r\n"} {
		var out bytes.Buffer
		if err := linuxConfirmSetup(strings.NewReader(input), &out, setup, "web01", true); err != nil {
			t.Fatalf("%q: %v", input, err)
		}
		for _, want := range []string{setup.server, setup.sha256, "web01", "Type yes"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("prompt omits %q: %s", want, out.String())
			}
		}
	}
	for _, input := range []string{"", "\n", "y\n", "YES\n", "yes please\n", "no\n", strings.Repeat("y", 100) + "\n"} {
		if err := linuxConfirmSetup(strings.NewReader(input), &bytes.Buffer{}, setup, "web01", true); err == nil || !strings.Contains(err.Error(), "Nothing was written") {
			t.Fatalf("%q: accepted or unclear error %v", input, err)
		}
	}
}

func TestLinuxInstallRejectsMixedArguments(t *testing.T) {
	t.Parallel()
	// Each case fails during argument parsing, before any file or input is read.
	for _, args := range [][]string{
		{},
		{"--setup", "a.json", "--root", "r.pem"},
		{"--setup", "a.json", "--server", "https://worker.example.test:8444"},
		{"--setup", "a.json", "extra"},
		{"--hostname", "web01"},
		{"--yes", "--setup", "a.json"},
	} {
		if err := linuxInstall(t.Context(), clock.Real(), "0.0.0", args, strings.NewReader("yes\n"), &bytes.Buffer{}); !errors.Is(err, errLinuxInstallUsage) {
			t.Fatalf("%v: %v", args, err)
		}
	}
}

// systemdLog records simulated systemctl invocations. No test reaches systemd.
type systemdLog struct {
	mu    sync.Mutex
	calls [][]string
	hook  func(args []string) error
}

func (s *systemdLog) manage(_ context.Context, args ...string) error {
	s.mu.Lock()
	s.calls = append(s.calls, slices.Clone(args))
	hook := s.hook
	s.mu.Unlock()
	if hook != nil {
		return hook(args)
	}
	return nil
}

func (s *systemdLog) verbs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var verbs []string
	for _, call := range s.calls {
		verbs = append(verbs, call[0])
	}
	return verbs
}

// testLinuxHost lays out a complete installation below a temporary root.
func testLinuxHost(t *testing.T, systemd *systemdLog) linuxHost {
	t.Helper()
	base := t.TempDir()
	for _, dir := range []string{"var/lib", "etc/systemd/system", "usr/local/lib", "usr/local/bin"} {
		if err := os.MkdirAll(filepath.Join(base, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	at := func(path string) string { return filepath.Join(base, path) }
	units := at("etc/systemd/system")
	p := linuxPaths{state: at("var/lib/vernimp-agent"), configDir: at("etc/vernimp-agent"), config: at("etc/vernimp-agent/config.json"),
		root: at("etc/vernimp-agent/installation-root.pem"), unitDir: units, launcher: at("usr/local/lib/vernimp-agent/watchdog"),
		adminImage: at("usr/local/lib/vernimp-agent/vernimp-agent"), serviceImage: at("usr/local/lib/vernimp-agent/service"),
		cli: at("usr/local/bin/vernimp-agent"), scopeDropIn: filepath.Join(units, linuxServiceName+".d", "10-local-scope.conf"),
		roots: at("var/lib/vernimp-agent-roots"), rootsLock: at("roots.lock")}
	// The production check also requires root ownership of every parent.
	directory := func(path string, private, create bool) error {
		if create {
			if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.IsDir() || !linuxOwned(info) || info.Mode().Perm()&0022 != 0 || private && info.Mode().Perm() != 0700 {
			return errors.New("agent directory must be protected")
		}
		return nil
	}
	return linuxHost{paths: p, manage: systemd.manage, directory: directory,
		mounts:   func() ([]byte, error) { return os.ReadFile("/proc/self/mountinfo") },
		image:    func() ([]byte, error) { return []byte("agent image"), nil },
		hostname: func() (string, error) { return "linux.lab.test", nil }}
}

type refuseRead struct{ t *testing.T }

func (r refuseRead) Read([]byte) (int, error) {
	r.t.Error("silent command read standard input")
	return 0, io.EOF
}

func testLinuxCode(t *testing.T) string {
	t.Helper()
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func writeCodeFile(t *testing.T, code string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "enrollment-code")
	if err := os.WriteFile(path, []byte(code+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLinuxParseInstallOptions(t *testing.T) {
	t.Parallel()
	pin := strings.Repeat("ab", 32)
	for _, args := range [][]string{
		{"--setup", "a.json"},
		{"--setup", "a.json", "--root-sha256", pin},
		{"--setup", "a.json", "--silent", "--root-sha256", pin},
		{"--setup", "a.json", "--silent", "--root-sha256", strings.ToUpper(pin), "--hostname", "web01.lab.test", "--code-file", "/root/code"},
		{"--server", "https://worker.lab.test:9443", "--hostname", "web01.lab.test", "--root", "r.pem", "--silent", "--root-sha256", pin},
	} {
		o, err := linuxParseInstall(args)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if o.rootSHA256 != "" && o.rootSHA256 != pin {
			t.Fatalf("%v: digest not normalized", args)
		}
	}
	for _, args := range [][]string{
		{"--setup", "a.json", "--silent"},
		{"--setup", "a.json", "--code-file", "/root/code"},
		{"--setup", "a.json", "--root-sha256", pin, "--code-file", "/root/code"},
		{"--setup", "a.json", "--silent", "--root-sha256", pin[:63]},
		{"--setup", "a.json", "--silent", "--root-sha256", "sha256:" + pin},
		{"--setup", "a.json", "--silent", "--root-sha256", pin, "--code", "x"},
		{"--setup", "a.json", "--silent", "--root-sha256", pin, "extra"},
	} {
		if _, err := linuxParseInstall(args); !errors.Is(err, errLinuxInstallUsage) {
			t.Fatalf("%v: %v", args, err)
		}
	}
}

func TestLinuxParseEnrolOptions(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{}, {"--new-code"}, {"--adopt"}, {"--code-file", "/root/code"}, {"--new-code", "--adopt"}, {"--new-code", "--code-file", "/root/code"}} {
		if _, err := linuxParseEnrol(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	for _, args := range [][]string{{"--adopt", "--code-file", "/root/code"}, {"extra"}, {"--code", "x"}, {"--new-code", "x"}} {
		if _, err := linuxParseEnrol(args); !errors.Is(err, errLinuxEnrolUsage) {
			t.Fatalf("%v: %v", args, err)
		}
	}
}

func TestLinuxReadCodeFile(t *testing.T) {
	t.Parallel()
	code := testLinuxCode(t)
	for _, mode := range []os.FileMode{0600, 0400} {
		got, err := linuxReadCodeFile(writeCodeFile(t, code, mode))
		if err != nil || string(got) != code {
			t.Fatalf("mode %o: %v", mode, err)
		}
	}
	valid := writeCodeFile(t, code, 0600)
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	hard := filepath.Join(dir, "hard")
	fifo := filepath.Join(dir, "fifo")
	for _, err := range []error{os.Symlink(valid, link), os.Link(writeCodeFile(t, code, 0600), hard), syscall.Mkfifo(fifo, 0600)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(content string) string {
		path := filepath.Join(t.TempDir(), "code")
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	refused := map[string]string{
		"group readable": writeCodeFile(t, code, 0640),
		"world readable": writeCodeFile(t, code, 0644),
		"write only":     writeCodeFile(t, code, 0200),
		"symlink":        link,
		"hard link":      hard,
		"fifo":           fifo,
		"directory":      dir,
		"missing":        filepath.Join(dir, "missing"),
		"two codes":      write(code + "\n" + code + "\n"),
		"padded":         write(code + "=\n"),
		"not base64url":  write(strings.Repeat("+", len(code))),
		"oversized":      write(code + strings.Repeat(" ", linuxCodeFileLimit)),
		"empty":          write(""),
	}
	for name, path := range refused {
		got, err := linuxReadCodeFile(path)
		if err == nil || got != nil {
			t.Fatalf("%s: accepted", name)
		}
		if strings.Contains(err.Error(), code) {
			t.Fatalf("%s: error exposed the code", name)
		}
	}
}

func TestLinuxSilentInstallRefusesMismatchedPinBeforeWriting(t *testing.T) {
	t.Parallel()
	cert, rootPEM := setupTestRoot(t)
	setup := writeSetup(t, setupJSON(t, map[string]any{"version": 1, "serverUrl": "https://worker.lab.test:9443", "rootPem": rootPEM, "rootSha256": pki.Fingerprint(cert)}))
	other, _ := setupTestRoot(t)
	cases := map[string][]string{
		"other root":        {"--setup", setup, "--silent", "--root-sha256", pki.Fingerprint(other)},
		"unprotected code":  {"--setup", setup, "--silent", "--root-sha256", pki.Fingerprint(cert), "--code-file", writeCodeFile(t, testLinuxCode(t), 0644)},
		"invalid code":      {"--setup", setup, "--silent", "--root-sha256", pki.Fingerprint(cert), "--code-file", writeCodeFile(t, "not-a-code", 0600)},
		"interactive other": {"--setup", setup, "--root-sha256", pki.Fingerprint(other)},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			var systemd systemdLog
			h := testLinuxHost(t, &systemd)
			o, err := linuxParseInstall(args)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			err = h.install(t.Context(), clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), "1.2.3", o, refuseRead{t}, &out)
			if err == nil {
				t.Fatal("installed despite a failed check")
			}
			if strings.Contains(name, "root") || strings.Contains(name, "other") {
				if !strings.Contains(err.Error(), "--root-sha256") || !strings.Contains(err.Error(), "Nothing was written") {
					t.Fatalf("unclear pin error: %v", err)
				}
			}
			for _, path := range append(h.paths.installed(), h.paths.state, h.paths.configDir) {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("wrote %s before the checks passed", path)
				}
			}
			if len(systemd.calls) != 0 || out.Len() != 0 {
				t.Fatalf("acted before the checks passed: %v %q", systemd.calls, out.String())
			}
		})
	}
}

func TestLinuxSilentInstallEnrollsWithCodeFile(t *testing.T) {
	t.Parallel()
	testLinuxSilentEnrollment(t, false)
}

// Five starts in ten seconds, as from a few "allow" commands in a row, must not
// leave the agent stopped.
func TestLinuxAgentStartsResetTheCountOfSystemd(t *testing.T) {
	for _, verb := range []string{"start", "restart"} {
		if got := linuxResetStarts([]string{verb, linuxWatchdogPath, linuxServiceName}); !slices.Equal(got, []string{"reset-failed", "--", linuxWatchdogPath, linuxServiceName}) {
			t.Fatalf("before %s: %v", verb, got)
		}
	}
	for _, other := range [][]string{{"daemon-reload"}, {"stop", linuxServiceName}, {"enable", linuxServiceName}} {
		if got := linuxResetStarts(other); got != nil {
			t.Fatalf("before %v: %v", other, got)
		}
	}
}

func TestLinuxSilentAdoptionWithWorkerListener(t *testing.T) {
	t.Parallel()
	testLinuxSilentEnrollment(t, true)
}

// testLinuxSilentEnrollment returns the enrolled host, and the arguments of its
// setup.
func testLinuxSilentEnrollment(t *testing.T, adopt bool) (*app.App, *clock.Fake, linuxHost, *systemdLog, linuxInstallOptions) {
	t.Helper()
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	a, c, server, _ := testLinuxWorkerListener(t)
	admin := a.Service.As(lifecycle.Actor{ID: "admin", Role: authz.Admin})
	const hostname = "linux.lab.test"
	enrollArgs := []string{"--adopt"}
	var enrollmentCode string
	if !adopt {
		code, _, err := admin.CreateWorkerEnrolment(ctx, lifecycle.WorkerEnrolmentInput{Hostname: hostname, Address: "127.0.0.1", Environment: "lab"})
		check(err)
		defer code.Zero()
		enrollmentCode = string(code.Reveal())
		enrollArgs = []string{"--code-file", writeCodeFile(t, enrollmentCode, 0600)}
	}
	pin := pki.Fingerprint(a.CA.Certificate())
	setup := writeSetup(t, setupJSON(t, map[string]any{"version": 1, "serverUrl": server, "rootPem": string(a.CA.CertificatePEM()), "rootSha256": pin}))
	var systemd systemdLog
	h := testLinuxHost(t, &systemd)
	args := []string{"--setup", setup, "--silent", "--root-sha256", pin}
	if !adopt {
		args = append(args, enrollArgs...)
	}
	o, err := linuxParseInstall(args)
	check(err)
	var out bytes.Buffer
	check(h.install(ctx, c, "1.2.3", o, refuseRead{t}, &out))
	want := [][]string{{"daemon-reload"}, {"enable", linuxServiceName, linuxWatchdogPath}, {"start", linuxWatchdogPath}, {"start", linuxServiceName}}
	if !reflect.DeepEqual(systemd.calls, want) {
		t.Fatalf("systemd calls %v", systemd.calls)
	}
	hosts, err := admin.ListWorkerHosts(ctx)
	check(err)
	if len(hosts) != 1 || hosts[0].State != "pending" || hosts[0].Hostname != hostname {
		t.Fatal("expected one pending host awaiting console confirmation")
	}
	key, pending, err := linuxLoadIdentity(h.paths.state)
	check(err)
	if !pending.pending() {
		t.Fatal("no pending receipt saved")
	}
	for _, secret := range []string{enrollmentCode, pending.Receipt, "PRIVATE KEY"} {
		if secret != "" && strings.Contains(out.String(), secret) {
			t.Fatal("output exposed protected enrollment data")
		}
	}
	if !strings.Contains(out.String(), hosts[0].Fingerprint) || !strings.Contains(out.String(), pin) {
		t.Fatal("output omits the public root or key fingerprint")
	}
	var config linuxConfig
	check(linuxLoadJSON(h.paths.config, &config))
	if config.Hostname != hostname || config.Server != server || config.InstalledVersion != "1.2.3" || config.InstalledDigest != linuxDigest([]byte("agent image")) {
		t.Fatalf("unexpected configuration %+v", config)
	}
	if target, err := os.Readlink(h.paths.cli); err != nil || target != h.paths.adminImage {
		t.Fatal("command link missing")
	}
	// A repeated enrollment resumes the receipt and consumes no code.
	systemd.calls = nil
	e := linuxEnrolment{state: h.paths.state, rootPath: h.paths.root, manage: systemd.manage}
	check(e.run(ctx, c, config, nil, io.Discard, enrollArgs...))
	if !reflect.DeepEqual(systemd.calls, [][]string{{"restart", linuxServiceName}}) {
		t.Fatalf("resume calls %v", systemd.calls)
	}
	if hosts, err = admin.ListWorkerHosts(ctx); err != nil || len(hosts) != 1 {
		t.Fatal("resume submitted another enrollment")
	}
	if adopt {
		_, err = admin.AdoptWorkerHost(ctx, hosts[0].ID, hosts[0].Fingerprint, "lab")
	} else {
		_, err = admin.ConfirmWorkerHost(ctx, hosts[0].ID, hosts[0].Fingerprint)
	}
	check(err)
	wire, err := openLinuxTransport(ctx, c, config, h.paths.state, a.CA.CertificatePEM(), key, pending)
	check(err)
	defer wire.client.CloseIdleConnections()
	if r, err := wire.receiveIdentity(ctx, "claim"); err != nil || r.Status != http.StatusOK {
		t.Fatalf("claim after confirmation: %d %v", r.Status, err)
	}
	return a, c, h, &systemd, o
}

// The one instruction for a host with an agent: run the current setup. It keeps
// the key, the identity and the local grants, and the usual way goes on.
func TestLinuxSetupKeepsTheAgentOfAHost(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	a, c, h, systemd, o := testLinuxSilentEnrollment(t, true)
	ch := a.Service.Workers
	identity := func() (string, linuxIdentity) {
		t.Helper()
		key, id, err := linuxLoadIdentity(h.paths.state)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		return linuxDigest(der), id
	}
	fp, first := identity()
	config, err := h.config()
	if err != nil {
		t.Fatal(err)
	}
	config.Paths, config.ServicesOff, config.TrustRoots = []string{"/etc/web-tls"}, true, true
	config.Units = map[string]linuxUnit{"web.service": {Profile: linuxbinding.Nginx, Action: "reload"}}
	if err := linuxWriteJSON(h.paths.config, config); err != nil {
		t.Fatal(err)
	}
	host := func() workerchan.Host {
		t.Helper()
		hosts, err := ch.Hosts(ctx)
		if err != nil || len(hosts) != 1 {
			t.Fatalf("%d hosts: %v", len(hosts), err)
		}
		return hosts[0]
	}
	image := "agent image"
	setup := func(version, answers, want string) error {
		t.Helper()
		image = "agent " + version
		h.image = func() ([]byte, error) { return []byte(image), nil }
		// The name of the system changed meanwhile, which is no question here.
		h.hostname = func() (string, error) { return "renamed", nil }
		o, in, out := o, io.Reader(refuseRead{t}), bytes.Buffer{}
		if answers != "" {
			o.silent, in = false, strings.NewReader(answers)
		}
		systemd.calls = nil
		err := h.install(ctx, c, version, o, in, &out)
		if said := out.String() + fmt.Sprint(err); !strings.Contains(said, want) {
			t.Fatalf("setup %s: %s", version, said)
		}
		return err
	}
	serverRenews := func() { // and moves to another address
		leaf, err := a.CA.IssueServer([]string{"127.0.0.1"}, c.Now(), 90*24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		defer leaf.Key.Zero()
		cert, err := tls.X509KeyPair(leaf.CertPEM, leaf.Key.Reveal())
		if err != nil {
			t.Fatal(err)
		}
		listener := httptest.NewUnstartedServer(a.API.WorkerHandler())
		listener.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequestClientCert, Time: c.Now}
		listener.StartTLS()
		t.Cleanup(listener.Close)
		config.Server = listener.URL
		o.setup = writeSetup(t, setupJSON(t, map[string]any{"version": 1, "serverUrl": listener.URL, "rootPem": string(a.CA.CertificatePEM()), "rootSha256": o.rootSHA256}))
	}
	updated := func(version string) {
		t.Helper()
		got, err := h.config()
		if err != nil || got.InstalledVersion != version || got.InstalledDigest != linuxDigest([]byte(image)) || len(got.UpdateDigests) != 0 ||
			!reflect.DeepEqual(got.Paths, config.Paths) || !reflect.DeepEqual(got.Units, config.Units) || !got.ServicesOff || !got.TrustRoots || got.Hostname != config.Hostname || got.Server != config.Server {
			t.Fatalf("configuration %+v: %v", got, err)
		}
		for _, path := range []string{h.paths.serviceImage, h.paths.launcher, h.paths.adminImage} {
			if raw, err := os.ReadFile(path); err != nil || string(raw) != image {
				t.Fatalf("%s: %q %v", path, raw, err)
			}
		}
		if raw, err := os.ReadFile(h.paths.scopeDropIn); err != nil || !strings.Contains(string(raw), "ReadWritePaths=/var/lib/vernimp-agent /etc/web-tls\n") {
			t.Fatalf("local scope: %q %v", raw, err)
		}
		if last := systemd.calls[len(systemd.calls)-1]; !slices.Equal(last, []string{"start", linuxServiceName}) {
			t.Fatalf("systemd calls %v", systemd.calls)
		}
		if got, _ := identity(); got != fp {
			t.Fatal("another key")
		}
		if left, _ := filepath.Glob(h.paths.state + ".before-*"); len(left) != 0 {
			t.Fatal("moved the state")
		}
	}

	// Its identity ended a day ago, and an update before that never reported.
	c.Set(first.Expiry.Add(24 * time.Hour))
	plan := updatePlan{ID: "wau_0123456789abcdef01234567", PreviousVersion: "1.2.2", NextVersion: "1.2.3", OldSHA256: linuxDigest([]byte("old")),
		NewSHA256: config.InstalledDigest, Phase: updateCommitted, PreparedUntil: c.Now(), Deadline: c.Now()}
	if err := (linuxUpdater{state: h.paths.state}).save(plan); err != nil {
		t.Fatal(err)
	}
	// The certificate of the server ended as well. That is no reason to start
	// again: it renews its own.
	if err := setup("1.2.4", "", "did not give a usable answer"); err != nil {
		t.Fatal(err)
	}
	updated("1.2.4")
	serverRenews()
	if err := setup("1.3.0", "", "has an identity until"); err != nil {
		t.Fatal(err)
	}
	updated("1.3.0")
	if poll, err := (linuxUpdater{state: h.paths.state, version: "1.3.0"}).poll(); err != nil || poll.Paused {
		t.Fatalf("the agent waits for the previous update: %+v %v", poll, err)
	}
	if _, id := identity(); !id.Expiry.After(c.Now()) || host().NotAfter.Compare(id.Expiry) != 0 {
		t.Fatal("no new identity")
	}

	// After more than 30 days, an administrator reinstates it first.
	_, id := identity()
	c.Set(id.Expiry.Add(workerchan.IdentityGrace))
	if err := setup("1.4.0", "yes\n", "has to compare and resume this computer"); err != nil {
		t.Fatal(err)
	}
	updated("1.4.0")
	if trouble := ch.Trouble(host()); trouble != "reinstate" {
		t.Fatalf("the console shows %q", trouble)
	}
	if _, err := ch.Reinstate(ctx, "admin", host().ID, fp, func(*sql.Tx, workerchan.Host) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := setup("1.4.0", "", "has an identity until"); err != nil { // again, as a repair
		t.Fatal(err)
	}
	updated("1.4.0")

	// What does not fit changes nothing.
	if err := setup("1.3.9", "", "Download the current one"); err == nil || len(systemd.calls) != 0 {
		t.Fatalf("an older agent replaced a newer one: %v", systemd.calls)
	}
	ready := filepath.Join(h.paths.state, "update-ready")
	if err := linuxAtomic(ready, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := setup("1.5.0", "", "an update of this agent is running"); err == nil || !slices.Equal(systemd.verbs(), []string{"stop", "start"}) {
		t.Fatalf("disturbed an update: %v", systemd.calls)
	}
	if err := linuxRemove(ready); err != nil {
		t.Fatal(err)
	}

	// It stops at any file: the agent that is there then runs, and the next
	// attempt completes it.
	for _, blocked := range []string{h.paths.launcher, h.paths.adminImage, h.paths.units()[1], h.paths.scopeDropIn} {
		if err := os.Rename(blocked, blocked+".test"); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(blocked, "in the way"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := setup("1.5.0", "", ""); err == nil {
			t.Fatalf("wrote over %s", blocked)
		}
		trust, err := h.config()
		if err != nil || trust.InstalledVersion != "1.4.0" {
			t.Fatalf("configuration %+v: %v", trust, err)
		}
		if err := linuxVerifyImage(h.paths.serviceImage, trust); err != nil {
			t.Fatalf("stopped at %s, and the agent does not start: %v", blocked, err)
		}
		if err := errors.Join(os.RemoveAll(blocked), os.Rename(blocked+".test", blocked)); err != nil {
			t.Fatal(err)
		}
	}
	if err := setup("1.5.0", "", "has an identity until"); err != nil {
		t.Fatal(err)
	}
	updated("1.5.0")

	// The setup brings an uninstalled agent back.
	if err := h.uninstall(ctx, c, []string{"--silent"}, refuseRead{t}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := setup("1.5.0", "", "has an identity until"); err != nil {
		t.Fatal(err)
	}
	updated("1.5.0")
	if n := len(host().ID); n == 0 || host().State != "active" {
		t.Fatal("the host is not the same one")
	}
}

// Only an identity that is of no more use makes a new key, and only after a yes.
func TestLinuxSetupStartsAgainAfterAYes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	a, c, h, systemd, o := testLinuxSilentEnrollment(t, true)
	ch := a.Service.Workers
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	snapshot := func() map[string]string {
		t.Helper()
		files := map[string]string{}
		check(filepath.WalkDir(filepath.Dir(filepath.Dir(filepath.Dir(h.paths.state))), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(path, ".lock") || !d.Type().IsRegular() {
				return err
			}
			raw, err := os.ReadFile(path)
			files[path] = string(raw)
			return err
		}))
		return files
	}
	setup := func(answers string) (string, error) {
		o, in, out := o, io.Reader(refuseRead{t}), bytes.Buffer{}
		if answers != "" {
			o.silent, in = false, strings.NewReader(answers)
		}
		systemd.calls = nil
		err := h.install(ctx, c, "1.3.0", o, in, &out)
		return out.String() + fmt.Sprint(err), err
	}
	hosts, err := ch.Hosts(ctx)
	check(err)
	check(ch.Disable(ctx, "admin", hosts[0].ID, false)) // removed there
	for name, damage := range map[string]func(){
		"this computer was removed there. If only its tenant is suspended, stop here": func() {},
		"its name is linux.lab.test, not other.lab.test":                              func() { o.hostname = "other.lab.test" },
		"cannot be read":               func() { check(os.Remove(filepath.Join(h.paths.state, "identity.pem"))) },
		"its configuration is missing": func() { check(os.WriteFile(h.paths.config, []byte("{"), 0600)) },
		"identity.json cannot be read": func() { check(os.WriteFile(filepath.Join(h.paths.state, "identity.json"), []byte("{"), 0600)) },
	} {
		config, err := h.config()
		check(err)
		config.Paths = []string{"/etc/web-tls"}
		check(linuxWriteJSON(h.paths.config, config))
		hostname := o.hostname
		rotation := filepath.Join(h.paths.state, publisherRotationFile)
		check(linuxAtomic(rotation, []byte("accepted before "+name), 0600))
		root := linuxTrustReceipt{Fingerprint: linuxDigest([]byte(name)), Name: "CN=" + name, Mark: "0123456789abcdef", State: linuxTrustRemoving}
		root.Path = linuxTrustStores()[0].dir + "/" + root.name()
		check(h.directory(h.paths.roots, true, true))
		check(h.trust(c, config).keep(root))
		damage()
		before := snapshot()
		for _, answers := range []string{"", "yes\nno\n", "yes\n"} {
			said, err := setup(answers)
			verbs := []string{"stop", "start"}
			if answers == "" && (name == "its configuration is missing" || name == "identity.json cannot be read") {
				verbs = nil // whose agent it is, nobody can tell: the line does not even stop it
			}
			if err == nil || !strings.Contains(said, name) || !strings.Contains(said, "Nothing was changed") || !slices.Equal(systemd.verbs(), verbs) {
				t.Fatalf("%q: %s %v", answers, said, systemd.calls)
			}
			if after := snapshot(); !maps.Equal(before, after) {
				t.Fatalf("%q changed something", answers)
			}
		}
		c.Advance(time.Minute)
		said, err := setup("yes\nyes\n")
		check(err)
		aside := h.paths.state + ".before-" + c.Now().UTC().Format("20060102T150405Z")
		question, _, _ := strings.Cut(said, "Type yes to start again")
		if !strings.Contains(said, name) || !strings.Contains(said, aside) || !strings.Contains(question, fmt.Sprintf("the root certificate %q, SHA-256 %s", root.Name, root.Fingerprint)) {
			t.Fatalf("said %s", said)
		}
		moved := 0
		for path, was := range before {
			if rest, in := strings.CutPrefix(path, h.paths.state+"/"); in {
				moved++
				if raw, err := os.ReadFile(filepath.Join(aside, rest)); err != nil || string(raw) != was {
					t.Fatalf("lost %s: %v", rest, err)
				}
			}
		}
		if moved == 0 {
			t.Fatal("nothing was there to keep")
		}
		// The receipts of the earlier identity go with it. The next agent knows none.
		if raw, err := os.ReadFile(filepath.Join(h.paths.roots+strings.TrimPrefix(aside, h.paths.state), "receipts.json")); err != nil || string(raw) != before[filepath.Join(h.paths.roots, "receipts.json")] || !linuxMissing(h.paths.roots) {
			t.Fatalf("receipts of trusted roots: %s %v", raw, err)
		}
		got, err := h.config()
		check(err)
		if keeps := name != "its configuration is missing"; keeps != slices.Equal(got.Paths, config.Paths) || got.InstalledVersion != "1.3.0" {
			t.Fatalf("configuration %+v", got)
		}
		if info, err := os.Stat(h.paths.state); err != nil || info.Mode().Perm() != 0700 {
			t.Fatal("unprotected state")
		}
		if raw, err := linuxReadPrivate(filepath.Join(h.paths.configDir, publisherRotationFile), updates.SignatureLimit); err != nil || string(raw) != "accepted before "+name {
			t.Fatalf("forgot the newest publisher key: %s, %v", raw, err)
		}
		// It enrolls like a new host from here.
		e := linuxEnrolment{state: h.paths.state, rootPath: h.paths.root, manage: systemd.manage}
		check(e.run(ctx, c, got, nil, io.Discard, "--adopt"))
		_, id, err := linuxLoadIdentity(h.paths.state)
		check(err)
		if !id.pending() {
			t.Fatal("did not enroll")
		}
		// A pending receipt stays as well.
		if said, err := setup("yes\n"); err != nil || !strings.Contains(said, "vernimp-agent enroll") {
			t.Fatalf("pending: %s", said)
		}
		if _, again, err := linuxLoadIdentity(h.paths.state); err != nil || again.Receipt != id.Receipt {
			t.Fatal("lost the receipt")
		}
		o.hostname = hostname
		hosts, err := ch.Hosts(ctx)
		check(err)
		for _, host := range hosts {
			if host.State != "pending" {
				continue
			}
			_, err := a.Service.As(lifecycle.Actor{ID: "admin", Role: authz.Admin}).AdoptWorkerHost(ctx, host.ID, host.Fingerprint, "lab")
			check(err)
			key, pending, err := linuxLoadIdentity(h.paths.state)
			check(err)
			root, err := os.ReadFile(h.paths.root)
			check(err)
			wire, err := openLinuxTransport(ctx, c, got, h.paths.state, root, key, pending)
			check(err)
			if r, err := wire.receiveIdentity(ctx, "claim"); err != nil || r.Status != http.StatusOK {
				t.Fatalf("claim: %d %v", r.Status, err)
			}
			wire.client.CloseIdleConnections()
			check(ch.Disable(ctx, "admin", host.ID, false))
		}
	}
}

// adoptionDouble stands in for a worker listener that accepts adoption.
type adoptionDouble struct {
	mu     sync.Mutex
	status int
	enrols []map[string]any
	claims int
}

func (d *adoptionDouble) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var body map[string]any
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch r.URL.Path {
	case "/worker/v1/enrol":
		d.enrols = append(d.enrols, body)
		w.WriteHeader(d.status)
	case "/worker/v1/claim":
		d.claims++
		w.WriteHeader(http.StatusAccepted)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestLinuxSilentInstallRequestsAdoption(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusAccepted, http.StatusBadRequest, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			ctx := t.Context()
			c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
			double := &adoptionDouble{status: status}
			server := httptest.NewTLSServer(double)
			defer server.Close()
			pin := pki.Fingerprint(server.Certificate())
			setup := writeSetup(t, setupJSON(t, map[string]any{"version": 1, "serverUrl": server.URL,
				"rootPem": string(pki.EncodeCertificatesPEM(server.Certificate())), "rootSha256": pin}))
			var systemd systemdLog
			h := testLinuxHost(t, &systemd)
			o, err := linuxParseInstall([]string{"--setup", setup, "--silent", "--root-sha256", pin, "--hostname", "web01.lab.test"})
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			installErr := h.install(ctx, c, "1.2.3", o, refuseRead{t}, &out)
			if len(double.enrols) != 1 {
				t.Fatalf("sent %d enrollment requests", len(double.enrols))
			}
			body := double.enrols[0]
			keys := make([]string, 0, len(body))
			for key := range body {
				keys = append(keys, key)
			}
			slices.Sort(keys)
			if !slices.Equal(keys, []string{"adoption", "csr", "hostname", "receipt"}) || body["adoption"] != true || body["hostname"] != "web01.lab.test" {
				t.Fatalf("unexpected adoption request fields %v", keys)
			}
			csrDER, err := base64.StdEncoding.DecodeString(body["csr"].(string))
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil || csr.CheckSignature() != nil || !slices.Equal(csr.DNSNames, []string{"web01.lab.test"}) {
				t.Fatal("invalid adoption CSR")
			}
			for _, path := range h.paths.units() {
				if _, statErr := os.Lstat(path); statErr != nil {
					t.Fatal("enrollment outcome removed the installation")
				}
			}
			if strings.Contains(out.String(), body["receipt"].(string)) {
				t.Fatal("output exposed the receipt")
			}
			if status != http.StatusAccepted {
				if installErr == nil || !strings.Contains(installErr.Error(), "installed") || !strings.Contains(installErr.Error(), "request to join was refused") {
					t.Fatalf("unclear refusal: %v", installErr)
				}
				for _, name := range []string{"identity.json", "identity.pem"} {
					if _, statErr := os.Lstat(filepath.Join(h.paths.state, name)); !errors.Is(statErr, os.ErrNotExist) {
						t.Fatalf("refused adoption left %s", name)
					}
				}
				if slices.Contains(systemd.verbs(), "restart") || slices.ContainsFunc(systemd.calls, func(c []string) bool { return slices.Equal(c, []string{"start", linuxServiceName}) }) {
					t.Fatal("started the service without a pending identity")
				}
				return
			}
			if installErr != nil {
				t.Fatal(installErr)
			}
			key, pending, err := linuxLoadIdentity(h.paths.state)
			if err != nil || !pending.pending() || pending.Receipt != body["receipt"] {
				t.Fatal("adoption receipt not saved")
			}
			pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
			if !ok || !pub.Equal(csr.PublicKey) {
				t.Fatal("adoption CSR does not use the saved key")
			}
			der, err := x509.MarshalPKIXPublicKey(key.Public())
			if err != nil || !strings.Contains(out.String(), linuxDigest(der)) || !strings.Contains(out.String(), "asked to join. An administrator confirms it under Agents") {
				t.Fatal("output omits the key fingerprint to compare")
			}
			// The short match code the console shows beside the pending request.
			if code := workerchan.MatchCode(linuxDigest(der)); len(code) != 19 || !strings.Contains(out.String(), "Match code: "+code) {
				t.Fatal("output omits the match code to compare")
			}
			if last := systemd.calls[len(systemd.calls)-1]; !slices.Equal(last, []string{"start", linuxServiceName}) {
				t.Fatalf("service not started to claim: %v", systemd.calls)
			}
			// Resuming checks the receipt and never repeats the request.
			var config linuxConfig
			if err := linuxLoadJSON(h.paths.config, &config); err != nil {
				t.Fatal(err)
			}
			systemd.calls = nil
			e := linuxEnrolment{state: h.paths.state, rootPath: h.paths.root, manage: systemd.manage}
			if err := e.run(ctx, c, config, nil, io.Discard, "--adopt"); err != nil {
				t.Fatal(err)
			}
			if len(double.enrols) != 1 || double.claims != 1 || !reflect.DeepEqual(systemd.calls, [][]string{{"restart", linuxServiceName}}) {
				t.Fatalf("resume repeated the request or skipped the claim: %d %d %v", len(double.enrols), double.claims, systemd.calls)
			}
			if err := e.run(ctx, c, config, nil, io.Discard, "--adopt", "--new-code"); err == nil || !strings.Contains(err.Error(), "still valid") {
				t.Fatalf("replaced a claimable receipt: %v", err)
			}
			if _, unchanged, err := linuxLoadIdentity(h.paths.state); err != nil || unchanged.Receipt != pending.Receipt {
				t.Fatal("refused replacement changed the receipt")
			}
		})
	}
}

// installedHost returns a written installation with retained state and a
// delivered certificate outside it.
func installedHost(t *testing.T, systemd *systemdLog) (linuxHost, map[string][]byte) {
	t.Helper()
	h := testLinuxHost(t, systemd)
	_, rootPEM := setupTestRoot(t)
	config := linuxConfig{Server: "https://worker.lab.test:9443", Hostname: "web01.lab.test", Paths: []string{"/etc/web-tls"}, Units: map[string]linuxUnit{},
		InstalledDigest: linuxDigest([]byte("agent image")), InstalledVersion: "1.2.3"}
	unlock, err := h.lock(t.Context(), clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)))
	if err != nil {
		t.Fatal(err)
	}
	err = h.write(t.Context(), config, []byte(rootPEM), []byte("agent image"))
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(h.paths.scopeDropIn), 0755); err != nil {
		t.Fatal(err)
	}
	if err := linuxAtomic(h.paths.scopeDropIn, []byte("[Service]\nReadWritePaths=/var/lib/vernimp-agent /etc/web-tls\n"), 0644); err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(filepath.Dir(h.paths.state), "..", "..", "etc", "web-tls")
	if err := os.MkdirAll(certDir, 0755); err != nil {
		t.Fatal(err)
	}
	kept := map[string][]byte{
		filepath.Join(h.paths.state, "identity.json"):                                 []byte(`{"id":"w1"}`),
		filepath.Join(h.paths.state, "identity.pem"):                                  []byte("identity key"),
		filepath.Join(h.paths.state, "cache.key"):                                     []byte("cache key"),
		filepath.Join(h.paths.state, "files-"+linuxDigest([]byte("binding"))+".json"): []byte(`{"phase":"applied"}`),
		filepath.Join(h.paths.state, "object-"+linuxDigest([]byte("object"))+".json"): []byte(`{}`),
		filepath.Join(certDir, "fullchain.pem"):                                       []byte("delivered certificate"),
		filepath.Join(certDir, "privkey.pem"):                                         []byte("delivered key"),
	}
	for path, data := range kept {
		if err := linuxAtomic(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{h.paths.config, h.paths.root} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		kept[path] = data
	}
	systemd.calls = nil
	return h, kept
}

func checkKept(t *testing.T, kept map[string][]byte) {
	t.Helper()
	for path, want := range kept {
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("uninstall changed retained %s: %v", path, err)
		}
	}
}

func checkAttached(t *testing.T, h linuxHost) {
	t.Helper()
	for _, path := range h.paths.installed() {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("refused uninstall removed %s", path)
		}
	}
}

func TestLinuxUninstallDetachesOnlyOwnedFiles(t *testing.T) {
	t.Parallel()
	var systemd systemdLog
	h, kept := installedHost(t, &systemd)
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	// A killed service can leave its transient request code behind.
	codePath := linuxRequestCodePath(h.paths.state)
	if err := linuxWriteJSON(codePath, linuxRequestCode{Code: "ABCDEFGHJK", Expires: c.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	systemd.hook = func(args []string) error {
		if args[0] == "daemon-reload" && !linuxMissing(codePath) {
			t.Error("the request code outlives the programs")
		}
		return nil
	}
	var out bytes.Buffer
	if err := h.uninstall(t.Context(), c, []string{"--silent"}, refuseRead{t}, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(codePath); !errors.Is(err, os.ErrNotExist) || strings.Contains(out.String(), "ABCDEFGHJK") {
		t.Fatal("uninstall kept or printed the transient request code")
	}
	want := [][]string{{"stop", linuxWatchdogPath, linuxWatchdogName, linuxServiceName}, {"disable", linuxServiceName, linuxWatchdogPath}, {"daemon-reload"}}
	if !reflect.DeepEqual(systemd.calls, want) {
		t.Fatalf("systemd calls %v", systemd.calls)
	}
	for _, path := range append(h.paths.installed()[2:], filepath.Dir(h.paths.scopeDropIn), filepath.Dir(h.paths.launcher)) {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("left installed %s", path)
		}
	}
	checkKept(t, kept)
	if log, err := os.ReadFile(filepath.Join(h.paths.state, "agent-install.log")); err != nil || !strings.Contains(string(log), "uninstall detached") {
		t.Fatal("uninstall not recorded in the local journal")
	}
	if !strings.Contains(out.String(), "revoke its identity") {
		t.Fatal("output omits the console follow-up")
	}
	// A repeated run finds nothing registered and changes nothing.
	systemd.calls = nil
	if err := h.uninstall(t.Context(), c, []string{"--silent"}, refuseRead{t}, io.Discard); err != nil || len(systemd.calls) != 0 {
		t.Fatalf("repeat uninstall: %v %v", err, systemd.calls)
	}
	checkKept(t, kept)
}

func TestLinuxUninstallPreservesInFlightWork(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	for _, name := range linuxInFlight {
		t.Run("before stop "+name, func(t *testing.T) {
			var systemd systemdLog
			h, kept := installedHost(t, &systemd)
			marker := filepath.Join(h.paths.state, name)
			if err := linuxAtomic(marker, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			kept[marker] = []byte("{}")
			err := h.uninstall(t.Context(), c, []string{"--silent"}, refuseRead{t}, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "Nothing was removed") || len(systemd.calls) != 0 {
				t.Fatalf("uninstall did not refuse unfinished work: %v %v", err, systemd.calls)
			}
			checkAttached(t, h)
			checkKept(t, kept)
		})
	}
	t.Run("transaction left by stop", func(t *testing.T) {
		var systemd systemdLog
		h, kept := installedHost(t, &systemd)
		marker := filepath.Join(h.paths.state, "files-pending.json")
		systemd.hook = func(args []string) error {
			if args[0] == "stop" {
				return linuxAtomic(marker, []byte("{}"), 0600)
			}
			return nil
		}
		err := h.uninstall(t.Context(), c, []string{"--silent"}, refuseRead{t}, io.Discard)
		if err == nil || !slices.Equal(systemd.verbs(), []string{"stop", "start"}) {
			t.Fatalf("uninstall did not restart the agent to settle its transaction: %v %v", err, systemd.calls)
		}
		checkAttached(t, h)
		checkKept(t, kept)
	})
	t.Run("service still running", func(t *testing.T) {
		var systemd systemdLog
		h, kept := installedHost(t, &systemd)
		unlock, err := linuxTryLock(filepath.Join(h.paths.state, "service.lock"))
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		err = h.uninstall(t.Context(), c, []string{"--silent"}, refuseRead{t}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "still running") || !slices.Equal(systemd.verbs(), []string{"stop", "start"}) {
			t.Fatalf("uninstall ignored a running service: %v %v", err, systemd.calls)
		}
		checkAttached(t, h)
		checkKept(t, kept)
	})
	t.Run("systemd unavailable", func(t *testing.T) {
		var systemd systemdLog
		h, kept := installedHost(t, &systemd)
		systemd.hook = func(args []string) error {
			if args[0] == "disable" {
				return errors.New("failed")
			}
			return nil
		}
		err := h.uninstall(t.Context(), c, []string{"--silent"}, refuseRead{t}, io.Discard)
		if err == nil || !slices.Equal(systemd.verbs(), []string{"stop", "disable", "start"}) {
			t.Fatalf("uninstall continued after a failed disable: %v %v", err, systemd.calls)
		}
		checkAttached(t, h)
		checkKept(t, kept)
	})
	t.Run("confirmation", func(t *testing.T) {
		var systemd systemdLog
		h, kept := installedHost(t, &systemd)
		for _, answer := range []string{"", "no\n", "y\n", "YES\n"} {
			if err := h.uninstall(t.Context(), c, nil, strings.NewReader(answer), io.Discard); err == nil || len(systemd.calls) != 0 {
				t.Fatalf("%q: uninstalled without confirmation", answer)
			}
		}
		checkAttached(t, h)
		if err := h.uninstall(t.Context(), c, nil, strings.NewReader("yes\n"), io.Discard); err != nil {
			t.Fatal(err)
		}
		checkKept(t, kept)
	})
	t.Run("foreign command", func(t *testing.T) {
		var systemd systemdLog
		h, kept := installedHost(t, &systemd)
		if err := os.Remove(h.paths.cli); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/usr/bin/other-tool", h.paths.cli); err != nil {
			t.Fatal(err)
		}
		err := h.uninstall(t.Context(), c, []string{"--silent"}, refuseRead{t}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "does not point to the installed agent") {
			t.Fatalf("removed or ignored a foreign command: %v", err)
		}
		if target, err := os.Readlink(h.paths.cli); err != nil || target != "/usr/bin/other-tool" {
			t.Fatal("removed a command install did not create")
		}
		if _, err := os.Lstat(h.paths.serviceImage); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("did not detach the agent's own files")
		}
		checkKept(t, kept)
	})
	t.Run("usage", func(t *testing.T) {
		var systemd systemdLog
		h, _ := installedHost(t, &systemd)
		for _, args := range [][]string{{"--purge"}, {"extra"}} {
			if err := h.uninstall(t.Context(), c, args, refuseRead{t}, io.Discard); !errors.Is(err, errLinuxUninstallUsage) {
				t.Fatalf("%v: %v", args, err)
			}
		}
		h.paths.state = filepath.Join(t.TempDir(), "missing")
		if err := h.uninstall(t.Context(), c, []string{"--silent"}, refuseRead{t}, io.Discard); err == nil || !strings.Contains(err.Error(), "no agent installation") {
			t.Fatalf("missing installation: %v", err)
		}
	})
}

// linuxPublisherFixture is a stage fixture whose local trust allows the
// target, with publisher pins written as the administrator would.
func linuxPublisherFixture(t *testing.T, p testPublisher) (linuxUpdater, updateTarget, *[]string, *[]string) {
	t.Helper()
	u, target := linuxStageFixture(t, "1.2.3", "1.2.4", true)
	if p.pins != nil {
		if err := linuxAtomic(u.pinsPath, p.pins, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var calls, logs []string
	u.log = func(code string) { logs = append(logs, code) }
	u.download = func(context.Context, updateTarget) ([]byte, error) {
		calls = append(calls, "download")
		return []byte("next"), nil
	}
	return u, target, &calls, &logs
}

func linuxStaged(t *testing.T, u linuxUpdater) bool {
	t.Helper()
	p, err := u.load()
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	return p.Phase == updatePrepared
}

func TestLinuxStageVerifiesPublisherProofBeforeDownloading(t *testing.T) {
	t.Parallel()
	p := newTestPublisher(t)
	u, target, calls, logs := linuxPublisherFixture(t, p)
	u.proof = func(_ context.Context, got updateTarget) ([]byte, error) {
		if got != target {
			t.Fatalf("proof requested for %+v", got)
		}
		*calls = append(*calls, "proof")
		return p.proof(t, target.Version, target.SHA256, p.private, nil), nil
	}
	if err := u.stage(target, u.clock.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*calls, []string{"proof", "download"}) || !slices.Contains(*logs, logPublisherVerified) || !linuxStaged(t, u) {
		t.Fatalf("calls %v, logs %v", *calls, *logs)
	}
	if _, err := os.Lstat(u.path(publisherRotationFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("generation zero wrote a rotation record: %v", err)
	}
}

func TestLinuxStageFailsClosedWithPublisherPins(t *testing.T) {
	t.Parallel()
	p := newTestPublisher(t)
	other := newTestPublisher(t)
	for name, c := range map[string]struct {
		proof func(updateTarget) ([]byte, error)
		code  string
	}{
		"no proof route":  {nil, logPublisherUnavailable},
		"server has none": {func(updateTarget) ([]byte, error) { return nil, errors.New("409") }, logPublisherUnavailable},
		"other publisher": {func(t2 updateTarget) ([]byte, error) {
			return other.proof(t, t2.Version, t2.SHA256, other.private, nil), nil
		}, logPublisherRefused},
		"other digest": {func(t2 updateTarget) ([]byte, error) {
			return p.proof(t, t2.Version, testSHA256("other"), p.private, nil), nil
		}, logPublisherMismatch},
		"garbage": {func(updateTarget) ([]byte, error) { return []byte("not json"), nil }, logPublisherInvalid},
		"other release name": {func(updateTarget) ([]byte, error) {
			return p.proof(t, "1.2.5", testSHA256("next"), p.private, nil), nil
		}, logPublisherMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			u, target, calls, logs := linuxPublisherFixture(t, p)
			if c.proof != nil {
				u.proof = func(_ context.Context, got updateTarget) ([]byte, error) { return c.proof(got) }
			}
			if err := u.stage(target, u.clock.Now().Add(time.Minute)); !errors.Is(err, errPublisherProof) {
				t.Fatalf("staged without a valid proof: %v", err)
			}
			if len(*calls) != 0 || !slices.Contains(*logs, c.code) || slices.Contains(*logs, logPublisherUnpinned) {
				t.Fatalf("calls %v, logs %v", *calls, *logs)
			}
			if entries, err := os.ReadDir(u.state); err != nil || len(entries) != 0 {
				t.Fatalf("refused update left files: %v, %v", entries, err)
			}
		})
	}
}

func TestLinuxStageRefusesUnprotectedOrBrokenPins(t *testing.T) {
	t.Parallel()
	p := newTestPublisher(t)
	for name, prepare := range map[string]func(u linuxUpdater) error{
		"readable by others": func(u linuxUpdater) error { return os.Chmod(u.pinsPath, 0644) },
		"broken record":      func(u linuxUpdater) error { return linuxAtomic(u.pinsPath, []byte(`{"schema":1}`), 0600) },
		"broken rotation":    func(u linuxUpdater) error { return linuxAtomic(u.path(publisherRotationFile), []byte(`{}`), 0600) },
		"symlinked pins": func(u linuxUpdater) error {
			if err := os.Rename(u.pinsPath, u.pinsPath+".real"); err != nil {
				return err
			}
			return os.Symlink(u.pinsPath+".real", u.pinsPath)
		},
	} {
		t.Run(name, func(t *testing.T) {
			u, target, calls, logs := linuxPublisherFixture(t, p)
			u.proof = func(context.Context, updateTarget) ([]byte, error) {
				*calls = append(*calls, "proof")
				return p.proof(t, target.Version, target.SHA256, p.private, nil), nil
			}
			if err := prepare(u); err != nil {
				t.Fatal(err)
			}
			if err := u.stage(target, u.clock.Now().Add(time.Minute)); !errors.Is(err, errPublisherTrust) {
				t.Fatalf("staged with unusable pins: %v", err)
			}
			if len(*calls) != 0 || !slices.Equal(*logs, []string{logPublisherTrustInvalid}) || linuxStaged(t, u) {
				t.Fatalf("calls %v, logs %v", *calls, *logs)
			}
		})
	}
}

func TestLinuxStageWithoutPinsKeepsTheUnpinnedMode(t *testing.T) {
	t.Parallel()
	u, target, calls, logs := linuxPublisherFixture(t, testPublisher{})
	u.proof = func(context.Context, updateTarget) ([]byte, error) {
		t.Fatal("unpinned agent requested a proof")
		return nil, nil
	}
	if err := u.stage(target, u.clock.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*calls, []string{"download"}) || !slices.Contains(*logs, logPublisherUnpinned) || !linuxStaged(t, u) {
		t.Fatalf("calls %v, logs %v", *calls, *logs)
	}
}

func TestLinuxStageRecordsRotationBeforeStaging(t *testing.T) {
	t.Parallel()
	p := newTestPublisher(t)
	u, target, _, logs := linuxPublisherFixture(t, p)
	replacementPublic, replacement, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := updates.SignRotation(1, replacementPublic, p.recovery)
	if err != nil {
		t.Fatal(err)
	}
	u.proof = func(context.Context, updateTarget) ([]byte, error) {
		return p.proof(t, target.Version, target.SHA256, replacement, statement), nil
	}
	if err := u.stage(target, u.clock.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	record, err := linuxReadPrivate(u.path(publisherRotationFile), updates.SignatureLimit)
	if err != nil || !slices.Contains(*logs, logPublisherRotationSaved) {
		t.Fatalf("rotation record: %v, logs %v", err, *logs)
	}
	gate, err := newPublisherGate(p.pins, record)
	if err != nil || gate.trust.Generation() != 1 {
		t.Fatalf("recorded rotation does not load: %v", err)
	}
	// The replaced publisher can no longer authorize an update here.
	next := updateTarget{ID: target.ID, Version: "1.2.5", SHA256: target.SHA256}
	if _, code, err := gate.verify(p.proof(t, next.Version, next.SHA256, p.private, nil), next, target.Version); err == nil || code != logPublisherRefused {
		t.Fatalf("revoked publisher accepted after the recorded rotation: %q, %v", code, err)
	}
	// Beside the pins, where a setup that starts again keeps it, the record counts as well.
	kept := filepath.Join(filepath.Dir(u.pinsPath), publisherRotationFile)
	if err := os.Rename(u.path(publisherRotationFile), kept); err != nil {
		t.Fatal(err)
	}
	if gate, err := u.publisher(); err != nil || gate.trust.Generation() != 1 {
		t.Fatalf("the kept rotation does not count: %v", err)
	}
	if err := linuxAtomic(kept, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := u.publisher(); !errors.Is(err, errPublisherTrust) {
		t.Fatalf("a broken kept rotation passed: %v", err)
	}
}

func TestLinuxTransportFetchesProofWithTheLease(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/worker/v1/agent-proof/1.2.4" || r.Header.Get("Vernimp-Agent-Lease") != "lease-secret" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"manifest":"e30=","signature":"e30="}`))
	}))
	defer server.Close()
	wire := linuxTransport{ctx: t.Context(), clock: c, config: linuxConfig{Server: server.URL}, client: server.Client(),
		lease: linuxLease{ID: "wau_test", Lease: "lease-secret"}}
	target := updateTarget{ID: "wau_test", Version: "1.2.4", SHA256: testSHA256("next")}
	raw, err := wire.proof(t.Context(), target)
	if err != nil || string(raw) != `{"manifest":"e30=","signature":"e30="}` {
		t.Fatalf("proof: %q, %v", raw, err)
	}
	if _, err := wire.proof(t.Context(), updateTarget{ID: "wau_other", Version: "1.2.4", SHA256: target.SHA256}); err == nil {
		t.Fatal("fetched a proof for another lease")
	}
	if _, err := wire.proof(t.Context(), updateTarget{ID: "wau_test", Version: "1.2.5", SHA256: target.SHA256}); err == nil {
		t.Fatal("accepted a refused proof request")
	}
}

func TestLinuxPollReadsOnlyAWellFormedRequestCode(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	var status int
	var values []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/worker/v1/poll" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		for _, v := range values {
			w.Header().Add(requestCodeHeader, v)
		}
		w.WriteHeader(status)
	}))
	defer server.Close()
	wire := linuxTransport{ctx: t.Context(), clock: c, config: linuxConfig{Server: server.URL}, client: server.Client()}
	for _, tt := range []struct {
		status int
		values []string
		want   string
	}{
		{http.StatusNoContent, []string{"ABCDEFGHJK"}, "ABCDEFGHJK"},
		{http.StatusNoContent, []string{"23456789ZZ"}, "23456789ZZ"},
		{http.StatusNoContent, nil, ""},                                  // a server from before request codes
		{http.StatusNoContent, []string{"abcdefghjk"}, ""},               // lowercase
		{http.StatusNoContent, []string{"ABCDEFGHJI"}, ""},               // I is outside the alphabet
		{http.StatusNoContent, []string{"ABCDEFGH0K"}, ""},               // 0 is outside the alphabet
		{http.StatusNoContent, []string{"ABCDEFGHJ"}, ""},                // too short
		{http.StatusNoContent, []string{"ABCDEFGHJKL"}, ""},              // too long
		{http.StatusNoContent, []string{"ABCDE FGHJ"}, ""},               // no separators on the wire
		{http.StatusNoContent, []string{"ABCDEFGHJK", "ABCDEFGHJK"}, ""}, // repeated
		{http.StatusServiceUnavailable, []string{"ABCDEFGHJK"}, ""},      // only successful polls count
		{http.StatusForbidden, []string{"ABCDEFGHJK"}, ""},
	} {
		status, values = tt.status, tt.values
		reply, err := wire.exchange(Request{Action: "poll", Version: "1.2.3", BudgetMS: 5000}, 10*time.Second)
		if err != nil || reply.Status != tt.status || reply.RequestCode != tt.want {
			t.Errorf("%d %q: reply %d %q, %v; want %q", tt.status, tt.values, reply.Status, reply.RequestCode, err, tt.want)
		}
	}
}

func TestLinuxRequestCodeFileFollowsTheServer(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	dir := t.TempDir()
	path := linuxRequestCodePath(dir)
	var logs []string
	store := linuxRequestCodeStore{path: path, log: func(s string) { logs = append(logs, s) }}
	read := func() string {
		t.Helper()
		code, _ := linuxReadRequestCode(path, c.Now())
		return code
	}
	store.clear()
	store.observe(Reply{Status: http.StatusNoContent, RequestCode: "ABCDEFGHJK"}, c.Now())
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0600 || read() != "ABCDEFGHJK" {
		t.Fatalf("code file: %v %v %q", info, err, read())
	}
	_, expires := linuxReadRequestCode(path, c.Now())
	c.Advance(5 * time.Minute)
	store.observe(Reply{Status: http.StatusOK, RequestCode: "ABCDEFGHJK"}, c.Now())
	if _, again := linuxReadRequestCode(path, c.Now()); !again.Equal(expires) {
		t.Fatal("a repeated code extended its local lifetime")
	}
	// A failed poll keeps the code only until the server's lifetime ends.
	store.observe(Reply{Failure: "transport"}, c.Now())
	if read() != "ABCDEFGHJK" {
		t.Fatal("a transient failure dropped a valid code")
	}
	c.Advance(5 * time.Minute)
	if read() != "" {
		t.Fatal("the CLI showed an expired code")
	}
	store.observe(Reply{Status: http.StatusServiceUnavailable}, c.Now())
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired code stayed on disk")
	}
	store.observe(Reply{Status: http.StatusNoContent, RequestCode: "23456789ZZ"}, c.Now())
	if read() != "23456789ZZ" {
		t.Fatal("new code was not published")
	}
	for _, status := range []int{401, 403, 409} {
		store.observe(Reply{Status: status, RequestCode: "ABCDEFGHJK"}, c.Now())
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("code stayed on disk after HTTP %d", status)
		}
		store.observe(Reply{Status: http.StatusNoContent, RequestCode: "23456789ZZ"}, c.Now())
	}
	// The server stops offering a code once it was used or turned off.
	store.observe(Reply{Status: http.StatusNoContent}, c.Now())
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("withdrawn code stayed on disk")
	}
	store.observe(Reply{Status: http.StatusNoContent, RequestCode: "23456789ZZ"}, c.Now())
	store.clear()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) || len(logs) != 0 {
		t.Fatalf("service stop left the code on disk: %v %v", err, logs)
	}
	// A state directory that cannot hold the file never stops polling and
	// never logs the code.
	broken := linuxRequestCodeStore{path: filepath.Join(dir, "missing", linuxRequestCodeFile), log: func(s string) { logs = append(logs, s) }}
	for range 3 {
		broken.observe(Reply{Status: http.StatusNoContent, RequestCode: "ABCDEFGHJK"}, c.Now())
	}
	if len(logs) != 1 || logs[0] != "request_code_unavailable" {
		t.Fatalf("unexpected log for a failed code file: %q", logs)
	}
}

func TestLinuxRequestCodeReaderRefusesUnsafeOrStaleFiles(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	path := linuxRequestCodePath(dir)
	for name, held := range map[string]linuxRequestCode{
		"expired":     {Code: "ABCDEFGHJK", Expires: now},
		"future":      {Code: "ABCDEFGHJK", Expires: now.Add(requestCodeLifetime + time.Second)},
		"malformed":   {Code: "abcdefghjk", Expires: now.Add(time.Minute)},
		"unspecified": {Code: "ABCDEFGHJK"},
	} {
		if err := linuxWriteJSON(path, held); err != nil {
			t.Fatal(err)
		}
		if code, _ := linuxReadRequestCode(path, now); code != "" {
			t.Errorf("%s code accepted", name)
		}
	}
	if err := linuxWriteJSON(path, linuxRequestCode{Code: "ABCDEFGHJK", Expires: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if code, _ := linuxReadRequestCode(path, now); code != "" {
		t.Fatal("read a code from a file other users can read")
	}
}

func TestLinuxRequestCommandShowsTheCodeOnlyOnATerminal(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	status := Status{ConsoleURL: "https://console.lab.test", Hostname: "linux.lab.test"}
	link := "https://console.lab.test/#requests?host=linux.lab.test"
	held := func(now time.Time) (string, time.Time) { return "ABCDEFGHJK", now.Add(9*time.Minute + time.Second) }
	none := func(time.Time) (string, time.Time) { return "", time.Time{} }
	noSubmit := func(context.Context, string) (linuxResponse, error) {
		t.Fatal("plain request submitted")
		return linuxResponse{}, nil
	}
	var out bytes.Buffer
	asked := false
	if err := linuxRequest(t.Context(), c, status, nil, &out, linuxRequestDeps{code: func(now time.Time) (string, time.Time) {
		asked = true
		return held(now)
	}, submit: noSubmit}); err != nil || out.String() != link+"\n" || asked {
		t.Fatalf("redirected output changed or read the code: %q %v", out.String(), err)
	}
	out.Reset()
	if err := linuxRequest(t.Context(), c, status, nil, &out, linuxRequestDeps{terminal: true, code: held, submit: noSubmit}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Request a certificate for linux.lab.test", "any computer", link, "Request code: ABCDE FGHJK\n",
		"check that VERNIMP shows linux.lab.test", "It works once, for up to 10 minutes", "run this command again for the current code",
		"it may already be used", "next contact with the server, usually within a minute (an estimate; longer while it runs an operation). Wait that long, then run",
		"signed in to VERNIMP, you don’t need it", "request --submit", requestDecision, requestNoStatus} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("terminal output is missing %q: %q", want, out.String())
		}
	}
	linuxNoPromises(t, out.String())
	out.Reset()
	if err := linuxRequest(t.Context(), c, status, nil, &out, linuxRequestDeps{terminal: true, code: none, submit: noSubmit}); err != nil ||
		!strings.Contains(out.String(), link) || strings.Contains(out.String(), "Request code:") ||
		!strings.Contains(out.String(), "No request code is available right now") || !strings.Contains(out.String(), requestNoStatus) {
		t.Fatalf("server without request codes: %q %v", out.String(), err)
	}
	linuxNoPromises(t, out.String())
	if err := linuxRequest(t.Context(), c, Status{Hostname: "linux.lab.test"}, nil, io.Discard, linuxRequestDeps{terminal: true, code: held, submit: noSubmit}); err == nil ||
		!strings.Contains(err.Error(), "request --submit") {
		t.Fatalf("missing console address did not offer the headless request: %v", err)
	}
	for _, args := range [][]string{{"--destination", "nginx"}, {"extra"}, {"--submit", "extra"}, {"--code", "ABCDEFGHJK"}} {
		if err := linuxRequest(t.Context(), c, status, args, io.Discard, linuxRequestDeps{code: none, submit: noSubmit}); !errors.Is(err, errLinuxRequestUsage) {
			t.Errorf("%q: %v", args, err)
		}
	}
	for _, destination := range []string{"linux.lab.test", "apache", "AUTO", ""} {
		err := linuxRequest(t.Context(), c, status, []string{"--submit", "--destination", destination}, io.Discard, linuxRequestDeps{code: none, submit: noSubmit})
		if err == nil || !strings.Contains(err.Error(), "unknown destination") {
			t.Errorf("destination %q: %v", destination, err)
		}
	}
	if linuxTerminal(&out) {
		t.Fatal("a buffer counted as a terminal")
	}
	f, err := os.Create(filepath.Join(t.TempDir(), "redirected"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if linuxTerminal(f) {
		t.Fatal("a redirected file counted as a terminal")
	}
	// A pseudo-terminal stands for an interactive sudo session.
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0))
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	check(err)
	tty, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	check(err)
	defer tty.Close()
	if !linuxTerminal(tty) {
		t.Fatal("an interactive terminal was not recognised")
	}
}

// Acceptance 0.1.27: the requester never sees the decision. Nothing tells
// them to track it, promises issuance or approval, or to get a fresh code.
func linuxNoPromises(t *testing.T, text string) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, promise := range []string{"track", "will be issued", "will be approved", "will be installed", "try again", "fresh code", "retry", "check requests"} {
		if strings.Contains(lower, promise) {
			t.Errorf("%q promises %q", text, promise)
		}
	}
}

func TestLinuxRequestSubmitNamesAHostOnlyWhenItIsValid(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := linuxSubmitOutcome(&out, linuxResponse{status: http.StatusAccepted}, "", "this host"); err != nil ||
		!strings.HasPrefix(out.String(), "Certificate request sent for this host.") {
		t.Fatalf("%q %v", out.String(), err)
	}
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	out.Reset()
	err := linuxRequest(t.Context(), c, Status{Hostname: "bad host"}, []string{"--submit"}, &out, linuxRequestDeps{
		code: func(time.Time) (string, time.Time) { t.Fatal("submit read the code"); return "", time.Time{} },
		submit: func(context.Context, string) (linuxResponse, error) {
			return linuxResponse{status: http.StatusAccepted}, nil
		}})
	if err != nil || strings.Contains(out.String(), "bad host") || !strings.Contains(out.String(), "sent for this host.") {
		t.Fatalf("%q %v", out.String(), err)
	}
}

func TestLinuxRequestSubmitSendsOnlyTheDestination(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	var reply int
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		if r.Method != http.MethodPost || r.URL.Path != "/worker/v1/certificate-requests" || r.URL.RawQuery != "" ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Vernimp-Worker-Version") != workerchan.Version ||
			r.Header.Get(requestCodeHeader) != "" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		if reply == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "42")
		}
		w.WriteHeader(reply)
	}))
	wire := linuxTransport{ctx: t.Context(), clock: c, config: linuxConfig{Server: server.URL}, client: server.Client()}
	link := "https://console.lab.test/#requests?host=linux.lab.test"
	status := Status{ConsoleURL: "https://console.lab.test", Hostname: "linux.lab.test"}
	submit := func(args []string) (string, error) {
		var out bytes.Buffer
		err := linuxRequest(t.Context(), c, status, append([]string{"--submit"}, args...), &out, linuxRequestDeps{
			code:   func(time.Time) (string, time.Time) { t.Fatal("submit read the code"); return "", time.Time{} },
			submit: wire.submitRequest})
		return out.String(), err
	}
	reply = http.StatusAccepted
	if out, err := submit(nil); err != nil || !strings.Contains(out, "Certificate request sent for linux.lab.test.") ||
		!strings.Contains(out, "already waiting, it was kept") || !strings.Contains(out, requestDecision) || !strings.Contains(out, requestNoStatus) {
		t.Fatalf("submit: %q %v", out, err)
	} else {
		linuxNoPromises(t, out)
	}
	for _, destination := range []string{"nginx", "tomcat", "openclaw", "files", "auto"} {
		if _, err := submit([]string{"--destination", destination}); err != nil {
			t.Fatalf("%s: %v", destination, err)
		}
	}
	want := []string{`{"destination":"auto"}`, `{"destination":"nginx"}`, `{"destination":"tomcat"}`, `{"destination":"openclaw"}`, `{"destination":"files"}`, `{"destination":"auto"}`}
	if !slices.Equal(bodies, want) {
		t.Fatalf("request bodies: %q", bodies)
	}
	for status, want := range map[int]string{
		http.StatusBadRequest:          "--destination",
		http.StatusUnauthorized:        "identity",
		http.StatusForbidden:           "request policy",
		http.StatusNotFound:            "does not accept certificate requests from the agent. Update the server, or request in a browser: " + link,
		http.StatusMethodNotAllowed:    "Update the server",
		http.StatusConflict:            "a request for linux.lab.test with another destination may already be waiting for review, this destination may not be offered for linux.lab.test now, or the host's state does not allow requests right now. Ask a VERNIMP administrator before sending another. Sending again does not replace a waiting request",
		http.StatusTooManyRequests:     "Retry after 42 seconds",
		http.StatusInternalServerError: "does not create a second one",
		http.StatusOK:                  "unexpected answer",
	} {
		reply = status
		if out, err := submit(nil); err == nil || out != "" || !strings.Contains(err.Error(), want) {
			t.Errorf("HTTP %d: %q %v", status, out, err)
		} else if status < 500 && status != http.StatusTooManyRequests {
			// Only transient answers suggest sending the request again.
			linuxNoPromises(t, err.Error())
		}
	}
	server.Close()
	if _, err := submit(nil); !errors.Is(err, errLinuxWorkerUnreachable) {
		t.Fatalf("unreachable server: %v", err)
	}
}

func TestLinuxRequestSubmitUsesTheEnrolledIdentityWithoutChangingState(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	state := t.TempDir()
	rootPath := filepath.Join(t.TempDir(), "installation-root.pem")
	config := linuxConfig{Hostname: "linux.lab.test"}
	if _, err := linuxSubmitEnrolled(t.Context(), c, config, state, rootPath, "auto"); err == nil || !strings.Contains(err.Error(), "not enrolled") {
		t.Fatalf("unenrolled host: %v", err)
	}
	key, err := pki.GenerateKey(pki.ECDSAP256)
	check(err)
	secret, err := pki.MarshalPKCS8(key)
	check(err)
	check(linuxAtomic(filepath.Join(state, "identity.pem"), secret.Reveal(), 0600))
	secret.Zero()
	check(linuxWriteJSON(filepath.Join(state, "identity.json"), linuxIdentity{Receipt: "pending-receipt"}))
	if _, err := linuxSubmitEnrolled(t.Context(), c, config, state, rootPath, "auto"); err == nil || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("pending host: %v", err)
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test installation root"},
		NotBefore: c.Now().Add(-time.Hour), NotAfter: c.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	check(err)
	root, err := x509.ParseCertificate(rootDER)
	check(err)
	issue := func(serial int64, template *x509.Certificate, public crypto.PublicKey) *x509.Certificate {
		template.SerialNumber, template.NotBefore = big.NewInt(serial), c.Now().Add(-time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, template, root, public, rootKey)
		check(err)
		leaf, err := x509.ParseCertificate(der)
		check(err)
		return leaf
	}
	client := issue(2, &x509.Certificate{Subject: pkix.Name{CommonName: "wh_test"}, NotAfter: c.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}, key.Public())
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	serverLeaf := issue(3, &x509.Certificate{Subject: pkix.Name{CommonName: "127.0.0.1"}, NotAfter: c.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}, serverKey.Public())
	check(linuxAtomic(rootPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0600))
	check(linuxWriteJSON(filepath.Join(state, "identity.json"), linuxIdentity{ID: "wh_test", Certificate: client.Raw, Expiry: client.NotAfter}))
	var presented [][]byte
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, cert := range r.TLS.PeerCertificates {
			presented = append(presented, cert.Raw)
		}
		if r.URL.Path != "/worker/v1/certificate-requests" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	// The server's own clock judges validity here, so only presence and
	// identity of the client certificate are checked.
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, Certificates: []tls.Certificate{{Certificate: [][]byte{serverLeaf.Raw}, PrivateKey: serverKey}}}
	server.StartTLS()
	defer server.Close()
	config.Server = server.URL
	before := linuxTreeDigest(t, state)
	r, err := linuxSubmitEnrolled(t.Context(), c, config, state, rootPath, "nginx")
	if err != nil || r.status != http.StatusAccepted || len(presented) != 1 || !bytes.Equal(presented[0], client.Raw) {
		t.Fatalf("mTLS submit: %d %v, presented %d certificates", r.status, err, len(presented))
	}
	if linuxTreeDigest(t, state) != before {
		t.Fatal("headless submit changed agent state")
	}
	c.Advance(25 * time.Hour)
	if _, err := linuxSubmitEnrolled(t.Context(), c, config, state, rootPath, "auto"); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired identity: %v", err)
	}
}

func linuxTreeDigest(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString(entry.Name() + ":" + linuxDigest(raw) + ";")
	}
	return b.String()
}

func linuxDiagnosticFixture(t *testing.T) (linuxDelivery, linuxLease, workerchan.Binding) {
	t.Helper()
	d := testLinuxDelivery(t)
	d.files.state = t.TempDir()
	var kek [vault.KeySize]byte
	defer clear(kek[:])
	if _, err := rand.Read(kek[:]); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.files.state, "cache.key"), kek[:], 0600); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(1, kek[:])
	if err != nil {
		t.Fatal(err)
	}
	d.vault = v
	signer, issuer := testLinuxLeaf(t, d.clock, true, nil, nil)
	key, template := testLinuxLeaf(t, d.clock, false, nil, nil)
	template.DNSNames = []string{"Portal.LAB", "portal.lab", "*.example.test", "alt.lab", "other.lab", "last.lab"}
	template.EmailAddresses = []string{"hidden@example.test"}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	lease, d := testLinuxImport(t, d, key, pki.Bundle{Leaf: leaf})
	if err := d.importPFX(t.Context(), lease); err != nil {
		t.Fatal(err)
	}
	d.units = map[string]linuxUnit{"web.service": {Profile: linuxbinding.Nginx, Action: "reload"}}
	d.files.units = d.units
	d.files.run = func(context.Context, []string) error { return nil }
	b := workerchan.Binding{Kind: linuxbinding.Nginx, Params: map[string]string{
		"unit": "web.service", "fullchain_path": "/certs/chain.pem", "key_path": "/certs/leaf.key",
		"fullchain_uid": strconv.Itoa(os.Getuid()), "fullchain_gid": strconv.Itoa(os.Getgid()),
		"key_uid": strconv.Itoa(os.Getuid()), "key_gid": strconv.Itoa(os.Getgid()),
	}}
	return d, lease, b
}

func readLinuxDiagnostics(t *testing.T, d linuxDelivery) string {
	t.Helper()
	var output strings.Builder
	if err := linuxDiagnostics(t.Context(), d.clock, d.files, &output); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	if len(text) > inventoryLimit || strings.ContainsAny(text, "\x1b\r\u202e") {
		t.Fatal("unsafe or excessive diagnostic output")
	}
	for _, secret := range []string{"PRIVATE KEY", "BEGIN CERTIFICATE", "hidden@example.test", "test-fixture-password", "sec_private", "forbidden", "cache.key"} {
		if strings.Contains(text, secret) {
			t.Fatal("diagnostics exposed protected or untrusted data")
		}
	}
	return text
}

func TestLinuxDiagnosticsFetchInstallAndDrift(t *testing.T) {
	t.Parallel()
	d, lease, binding := linuxDiagnosticFixture(t)
	fp := lease.Operation.Fingerprint
	if err := linuxWriteJSON(filepath.Join(d.files.state, "status.json"), Status{Condition: "disconnected", Server: "forbidden"}); err != nil {
		t.Fatal(err)
	}
	text := readLinuxDiagnostics(t, d)
	for _, want := range []string{"Staged", "No delivery receipts", "fixture.lab", "fixture issuer", "portal.lab, *.example.test, alt.lab, other.lab", "partial list", "2026-01-01T01:00:00Z", fp, "live check", "lost connection"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(text, "Installed locally") || strings.Contains(text, "last.lab") {
		t.Fatal("cache claimed an installation or exceeded the DNS display limit")
	}
	from := ""
	if err := d.bind(t.Context(), workerchan.Operation{Kind: workerchan.Bind, Binding: &binding, Fingerprint: fp, Previous: &from}, nil); err != nil {
		t.Fatal(err)
	}
	before, files := linuxTreeDigest(t, d.files.state), filepath.Join(d.files.scope.root, "certs")
	beforeFiles := linuxTreeDigest(t, files)
	text = readLinuxDiagnostics(t, d)
	for _, want := range []string{"Fetched and installed locally", "Installed locally", "web.service", "/certs/chain.pem", fp} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
	if before != linuxTreeDigest(t, d.files.state) || beforeFiles != linuxTreeDigest(t, files) {
		t.Fatal("diagnostics changed the cache, receipts or delivered files")
	}
	d.clock.(*clock.Fake).Advance(2 * time.Hour)
	if got := readLinuxDiagnostics(t, d); strings.Count(got, "(expired)") != 2 || strings.Contains(got, "Staged") || strings.Contains(got, "Fetched and installed") {
		t.Fatal("expired cache must remain identifiable but unusable")
	}
	if err := os.Remove(d.cachePath(fp)); err != nil {
		t.Fatal(err)
	}
	if got := readLinuxDiagnostics(t, d); !strings.Contains(got, "Installed locally") || !strings.Contains(got, "(expired)") || !strings.Contains(got, fp) {
		t.Fatal("cache cleanup hid the installed expired leaf")
	}
	if err := os.WriteFile(filepath.Join(files, "leaf.key"), []byte("forbidden"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := readLinuxDiagnostics(t, d); strings.Contains(got, "Installed locally") || !strings.Contains(got, "File set changed") {
		t.Fatal("companion drift ignored")
	}
	_, other := testLinuxLeaf(t, d.clock, false, nil, nil)
	path := filepath.Join(files, "chain.pem")
	if err := os.WriteFile(path, pki.EncodeCertificatesPEM(other), 0600); err != nil {
		t.Fatal(err)
	}
	if got := readLinuxDiagnostics(t, d); !strings.Contains(got, pki.Fingerprint(other)) || !strings.Contains(got, "Recorded SHA-256  "+fp) || strings.Contains(got, "Installed locally") {
		t.Fatal("current certificate and recorded certificate confused")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readLinuxDiagnostics(t, d), "No certificate file") {
		t.Fatal("missing certificate file not reported")
	}
	if err := os.Symlink(filepath.Join(d.files.state, "cache.key"), path); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readLinuxDiagnostics(t, d), "File unavailable") {
		t.Fatal("link accepted")
	}
}

func TestLinuxDiagnosticRollbackNeedsAllSelectedFiles(t *testing.T) {
	for _, companion := range []bool{false, true} {
		t.Run("key-required-"+strconv.FormatBool(companion), func(t *testing.T) {
			d, lease, _ := linuxDiagnosticFixture(t)
			_, original := testLinuxLeaf(t, d.clock, false, nil, nil)
			path := filepath.Join(d.files.scope.root, "certs", "leaf.pem")
			if err := os.WriteFile(path, pki.EncodeCertificatesPEM(original), 0600); err != nil {
				t.Fatal(err)
			}
			b := workerchan.Binding{Kind: linuxbinding.PEM, Params: map[string]string{
				"certificate_path": "/certs/leaf.pem", "certificate_uid": strconv.Itoa(os.Getuid()), "certificate_gid": strconv.Itoa(os.Getgid()),
			}}
			if companion {
				b.Params["key_path"] = "/certs/leaf.key"
				b.Params["key_uid"], b.Params["key_gid"] = strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
			}
			change := func(from, to string) {
				t.Helper()
				if err := d.bind(t.Context(), workerchan.Operation{Kind: workerchan.Bind, Binding: &b, Fingerprint: to, Previous: &from}, nil); err != nil {
					t.Fatal(err)
				}
			}
			a, newer := pki.Fingerprint(original), lease.Operation.Fingerprint
			change(a, newer)
			if !strings.Contains(readLinuxDiagnostics(t, d), "Installed locally") {
				t.Fatal("complete installation was not recognized")
			}
			change(newer, a)
			got := readLinuxDiagnostics(t, d)
			if !strings.Contains(got, a) || strings.Contains(got, "Installed locally") == companion ||
				strings.Contains(got, "Incomplete file set") != companion {
				t.Fatal("rollback must show the restored leaf and report missing companion files")
			}
		})
	}
}

func TestLinuxDiagnosticsPendingAndRevokedScope(t *testing.T) {
	t.Parallel()
	d, lease, binding := linuxDiagnosticFixture(t)
	from := ""
	if err := d.bind(t.Context(), workerchan.Operation{Kind: workerchan.Bind, Binding: &binding, Fingerprint: lease.Operation.Fingerprint, Previous: &from}, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := linuxReadTransaction(d.files.receipt(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	defer tx.zero()
	for phase, want := range map[string]string{"writing": "File change unfinished", "activating": "Service activation unconfirmed", "applied": "Waiting for the agent"} {
		tx.Phase = phase
		if err := linuxWriteJSON(d.files.pending(), tx); err != nil {
			t.Fatal(err)
		}
		before := linuxTreeDigest(t, d.files.state)
		got := readLinuxDiagnostics(t, d)
		if !strings.Contains(got, want) || !strings.Contains(got, "Intended SHA-256") || strings.Contains(got, "Installed locally") || before != linuxTreeDigest(t, d.files.state) {
			t.Fatalf("misrepresented or changed pending %s", phase)
		}
	}
	tx.To = "forbidden\x1b[2J"
	if err := linuxWriteJSON(d.files.pending(), tx); err != nil {
		t.Fatal(err)
	}
	if got := readLinuxDiagnostics(t, d); !strings.Contains(got, "Pending change unavailable") || strings.Contains(got, "Installed locally") {
		t.Fatal("invalid pending journal trusted")
	}
	if err := os.Remove(d.files.pending()); err != nil {
		t.Fatal(err)
	}
	for _, revoke := range []func(*linuxFiles){
		func(f *linuxFiles) { f.units = nil },
		func(f *linuxFiles) { f.scope.paths = []string{"/other"} },
		func(f *linuxFiles) {
			f.scope.rules = map[string]linuxPathRule{"/certs": {UIDs: []int{os.Getuid() + 1}}}
		},
	} {
		local := d
		revoke(&local.files)
		got := readLinuxDiagnostics(t, local)
		if strings.Contains(got, "web.service") || strings.Contains(got, "chain.pem") || strings.Contains(got, "Installed locally") || !strings.Contains(got, "Staged") {
			t.Fatal("withdrawn grant exposed a binding or hid the independent cache")
		}
	}
}

func TestLinuxDiagnosticsPKCS12AndUnavailableState(t *testing.T) {
	t.Parallel()
	d, lease, _ := linuxDiagnosticFixture(t)
	b := workerchan.Binding{Kind: linuxbinding.PFX, Params: map[string]string{
		"pkcs12_path": "/certs/site.p12", "password_secret_id": "sec_private",
		"pkcs12_uid": strconv.Itoa(os.Getuid()), "pkcs12_gid": strconv.Itoa(os.Getgid()),
	}}
	from := ""
	if err := d.bind(t.Context(), workerchan.Operation{Kind: workerchan.Bind, Binding: &b, Fingerprint: lease.Operation.Fingerprint, Previous: &from}, map[string]string{"sec_private": lease.Operation.Password}); err != nil {
		t.Fatal(err)
	}
	got := readLinuxDiagnostics(t, d)
	if !strings.Contains(got, "PKCS#12 file matches") || !strings.Contains(got, "Cannot confirm") || strings.Contains(got, "Installed locally") {
		t.Fatal("PKCS#12 receipt mistaken for a leaf read")
	}
	if err := os.WriteFile(d.cachePath(lease.Operation.Fingerprint), []byte("forbidden"), 0600); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readLinuxDiagnostics(t, d), "Cache entry unavailable") {
		t.Fatal("damaged cache accepted")
	}
	if err := os.Remove(filepath.Join(d.files.state, "cache.key")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.files.receipt("bad")+linuxReceiptQuarantineSuffix, []byte("forbidden"), 0600); err != nil {
		t.Fatal(err)
	}
	before := linuxTreeDigest(t, d.files.state)
	if got := readLinuxDiagnostics(t, d); !strings.Contains(got, "Cache unavailable") || !strings.Contains(got, "quarantined") || before != linuxTreeDigest(t, d.files.state) {
		t.Fatal("missing key or quarantined receipt was hidden or rewritten")
	}
}

func TestLinuxInspectionCertificateDetails(t *testing.T) {
	t.Parallel()
	d, lease, binding := linuxDiagnosticFixture(t)
	from := ""
	if err := d.bind(t.Context(), workerchan.Operation{Kind: workerchan.Bind, Binding: &binding, Fingerprint: lease.Operation.Fingerprint, Previous: &from}, nil); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		offer bool
		op    workerchan.Operation
		want  bool
	}{
		{true, workerchan.Operation{Kind: workerchan.Inventory}, true},
		{false, workerchan.Operation{Kind: workerchan.Inventory}, false},
		{true, workerchan.Operation{Kind: workerchan.Inventory, Fingerprint: lease.Operation.Fingerprint}, false},
		{true, workerchan.Operation{Kind: workerchan.Inventory, Bindings: []workerchan.Binding{binding}}, false},
	} {
		request := linuxLease{certificateDetails: tt.offer, extendedDiscovery: true}
		request.Operation.Operation = tt.op
		report := d.execute(t.Context(), modeInspect, request)
		var inv workerchan.InventoryResult
		if report.Status != "ok" || json.Unmarshal(report.Result, &inv) != nil || len(inv.Certificates) != 1 || bytes.Contains(report.Result, []byte("hidden@example.test")) {
			t.Fatal("unexpected inventory contents")
		}
		item := inv.Certificates[0]
		if (item.Details != nil) != tt.want || item.Fingerprint != lease.Operation.Fingerprint {
			t.Fatal("inspection details escaped their lease")
		}
		if tt.want && (item.Details.Name != "fixture.lab" || item.Details.Issuer != "fixture issuer" || !item.Details.MoreDNSNames ||
			!slices.Equal(item.Details.DNSNames, []string{"portal.lab", "*.example.test", "alt.lab", "other.lab"}) ||
			!slices.Equal(item.Paths, []string{"/certs/chain.pem"}) || inv.Discovery == nil) {
			t.Fatal("lost public identity, path or discovery")
		}
	}
}

func TestLinuxDiagnosticBoundsAndUntrustedNames(t *testing.T) {
	t.Parallel()
	d := testLinuxDelivery(t)
	if got := readLinuxDiagnostics(t, d); !strings.Contains(got, "No contact status") || !strings.Contains(got, "No cached certificates") {
		t.Fatal("empty state missing from diagnostics")
	}
	if _, err := os.Lstat(filepath.Join(d.files.state, "cache.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("diagnostics created a cache key")
	}
	status := Status{Condition: "connected", Mode: modeInspect, LastContact: d.clock.Now(), ConsoleURL: "forbidden"}
	if err := linuxWriteJSON(filepath.Join(d.files.state, "status.json"), status); err != nil {
		t.Fatal(err)
	}
	if got := readLinuxDiagnostics(t, d); !strings.Contains(got, "At last contact") || !strings.Contains(got, "Inspect only") || !strings.Contains(got, "2026-01-01T00:00:00Z") {
		t.Fatal("missing last contact and reason for waiting")
	}
	_, cert := testLinuxLeaf(t, d.clock, false, nil, nil)
	cert.Subject.CommonName = "forbidden\x1b[2J"
	cert.Issuer.CommonName = "forbidden\u202e"
	cert.DNSNames = []string{"hidden@example.test", "forbidden\nname", "<forbidden>", "safe.example.test"}
	var b strings.Builder
	linuxDiagnosticLeaf(&b, cert, d.clock.Now())
	if strings.Contains(b.String(), "forbidden") || strings.Contains(b.String(), "hidden") || !strings.Contains(b.String(), "safe.example.test") {
		t.Fatal("unsafe certificate labels reached the terminal")
	}
	for i := range 65 {
		if err := os.WriteFile(d.cachePath(linuxDigest([]byte(strconv.Itoa(i)))), []byte("forbidden"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if got := readLinuxDiagnostics(t, d); !strings.Contains(got, "Partial report") {
		t.Fatal("silent truncation")
	}
	large := strings.Repeat("a", 60)
	dns := strings.Repeat(large+".", 3) + large
	path := "/" + strings.Repeat(large, 4)
	var details []workerchan.CertificateDetails
	inv := workerchan.InventoryResult{Bindings: []workerchan.Selection{}}
	for i := range 64 {
		inv.Certificates = append(inv.Certificates, workerchan.Installed{Fingerprint: linuxDigest([]byte(strconv.Itoa(i))),
			NotAfter: cert.NotAfter, Paths: []string{path + ".pem", path + ".crt", path + ".cer", path + ".cert"}})
		details = append(details, workerchan.CertificateDetails{Name: large, Issuer: large, DNSNames: []string{"a." + dns, "b." + dns, "c." + dns, "d." + dns}})
	}
	linuxAddDetails(inv, details)
	raw, err := json.Marshal(inv)
	if err != nil || len(raw) > workerchan.MaxReport-256 || inv.Certificates[0].Details == nil || inv.Certificates[63].Details != nil {
		t.Fatal("inspection detail budget failed")
	}
	total := 0
	for _, item := range inv.Certificates {
		if item.Details != nil {
			encoded, err := json.Marshal(item.Details)
			if err != nil {
				t.Fatal(err)
			}
			total += len(encoded)
		}
	}
	if total > workerchan.MaxCertificateDetailsBytes {
		t.Fatal("inspection exceeded details limit")
	}
	for i := range inv.Certificates {
		inv.Certificates[i].Details = nil
	}
	inv.Discovery = &workerchan.Discovery{Coverage: map[string]string{"tomcat": "read"}}
	for i := range 64 {
		inv.Discovery.Uses = append(inv.Discovery.Uses, workerchan.CertificateUse{
			Provider: "tomcat", Place: "Tomcat " + strconv.Itoa(i) + strings.Repeat("x", 300), Fingerprint: inv.Certificates[i].Fingerprint,
		})
	}
	linuxAddDetails(inv, details)
	raw, err = json.Marshal(inv)
	if err != nil || len(raw) > workerchan.MaxReport-256 || inv.Certificates[0].Details == nil || inv.Certificates[32].Details != nil {
		t.Fatal("optional names crowded out discovery or paths")
	}
}

// A command that ran and failed is the only proof that systemd refused the
// activation. The test uses a real exit status for it.
func TestLinuxFailedActivationRestoresAndReactivates(t *testing.T) {
	t.Parallel()
	refused := linuxCommand(t.Context(), []string{"/bin/false"})
	for name, tt := range map[string]struct {
		first, second error
		cancel        bool
		want          error
		file          string
		calls         int
		held          bool
	}{
		"previous files run again":     {first: refused, want: errLinuxActivation, file: "old", calls: 2},
		"previous files also fail":     {first: refused, second: refused, want: errLinuxUnknown, file: "old", calls: 2, held: true},
		"systemctl was not started":    {first: os.ErrNotExist, want: errLinuxUnknown, file: "new", calls: 1, held: true},
		"interrupted while activating": {first: refused, cancel: true, want: errLinuxUnknown, file: "new", calls: 1, held: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newLinuxFileTest(t)
			p := filepath.Join(s.state, "certs", "leaf.pem")
			if err := os.WriteFile(p, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var seen []string
			s.run = func(_ context.Context, args []string) error {
				if args[2] != "restart" {
					return nil
				}
				if !slices.Equal(args, []string{linuxSystemctl, "--no-ask-password", "restart", "--", "app.service"}) {
					t.Errorf("unexpected command %q", args)
				}
				live, _ := os.ReadFile(p)
				seen = append(seen, string(live))
				if len(seen) == 1 {
					if tt.cancel {
						cancel()
					}
					return tt.first
				}
				return tt.second
			}
			tx := linuxTransaction{Binding: "test", Changes: []linuxChange{{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}}}
			unit := linuxUnit{Profile: linuxbinding.Generic, Action: "restart", Test: []string{"/usr/bin/true"}}
			if err := s.apply(ctx, tx, "app.service", unit); !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			live, err := os.ReadFile(p)
			if err != nil || string(live) != tt.file || len(seen) != tt.calls || seen[0] != "new" || tt.calls == 2 && seen[1] != "old" {
				t.Fatalf("file %q, activated with %q", live, seen)
			}
			if _, err := os.Stat(s.receipt(tx.Binding)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("a failed activation left a receipt")
			}
			if held := errors.Is(s.reconcile(), errLinuxUnknown); held != tt.held {
				t.Fatalf("held = %t", held)
			}
			if refused, err := s.refused(tx.Binding, tx.To); err != nil || refused != (tt.want == errLinuxActivation) {
				t.Fatalf("recorded failure = %t, %v", refused, err)
			}
		})
	}
	if !workerchan.KnownReason(linuxFailure(errLinuxActivation, "")) {
		t.Fatal("the server has no name for the reason")
	}
}

// The server offers a delivery again when the report of a failed one never
// arrived. Each repetition would restart the service twice.
func TestLinuxUnreportedActivationFailureIsNotRepeated(t *testing.T) {
	t.Parallel()
	refusedStart := linuxCommand(t.Context(), []string{"/bin/false"})
	d := testLinuxDelivery(t)
	prevKey, prev := testLinuxLeaf(t, d.clock, false, nil, nil)
	key, next := testLinuxLeaf(t, d.clock, false, nil, nil)
	imported, d := testLinuxImport(t, d, key, pki.Bundle{Leaf: next})
	if err := d.importPFX(t.Context(), imported); err != nil {
		t.Fatal(err)
	}
	secret, err := pki.MarshalPKCS8(prevKey)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Zero()
	for name, data := range map[string][]byte{"leaf.pem": pki.EncodeCertificatesPEM(prev), "leaf.key": secret.Reveal()} {
		if err := os.WriteFile(filepath.Join(d.files.state, "certs", name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	b := workerchan.Binding{Kind: linuxbinding.Generic, Params: map[string]string{"unit": "app.service", "certificate_path": "/certs/leaf.pem", "key_path": "/certs/leaf.key",
		"certificate_uid": uid, "key_uid": uid, "certificate_gid": gid, "key_gid": gid}}
	d.units = map[string]linuxUnit{"app.service": {Profile: linuxbinding.Generic, Action: "restart", Test: []string{"/usr/bin/true"}}}
	restarts, broken := 0, true
	d.files.run = func(_ context.Context, args []string) error {
		if args[2] != "restart" {
			return nil
		}
		if restarts++; broken && restarts%2 == 1 {
			return refusedStart
		}
		return nil
	}
	from := pki.Fingerprint(prev)
	var lease linuxLease
	lease.Operation.Operation = workerchan.Operation{Kind: workerchan.Bind, Binding: &b, Fingerprint: pki.Fingerprint(next), Previous: &from}
	deliver := func(want int) {
		t.Helper()
		r := d.execute(t.Context(), modeDeliver, lease)
		if r.Status != "failed" || !bytes.Contains(r.Result, []byte(errLinuxActivation.Error())) || restarts != want {
			t.Fatalf("%s %s after %d restarts, want %d", r.Status, r.Result, restarts, want)
		}
	}
	raw, _ := json.Marshal(b)
	status := http.StatusConflict
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer server.Close()
	report := func() {
		t.Helper()
		wire := linuxTransport{ctx: t.Context(), clock: d.clock, config: linuxConfig{Server: server.URL}, client: server.Client(), lease: lease, delivery: d, report: &workerchan.Report{}}
		if reply, err := wire.exchange(Request{Action: "report", BudgetMS: 10000}, 10*time.Second); err != nil || reply.Status != status {
			t.Fatalf("report: %+v, %v", reply, err)
		}
	}

	deliver(2)
	deliver(2) // the report was lost
	report()   // the server refuses it, because the lease ended
	deliver(2)
	if data, err := os.ReadFile(d.files.refusal(string(raw))); err != nil || string(bytes.TrimSpace(data)) != `{"to":"`+pki.Fingerprint(next)+`"}` {
		t.Fatalf("recorded %q, %v", data, err)
	}
	if refused, err := d.files.refused("another binding", pki.Fingerprint(next)); refused || err != nil {
		t.Fatalf("another binding is held: %v", err)
	}
	if refused, err := d.files.refused(string(raw), from); refused || err != nil {
		t.Fatalf("another certificate is held: %v", err)
	}
	status = http.StatusNoContent
	report() // the server knows the outcome, so its next attempt is a decision
	deliver(4)
	report()
	broken = false
	if r := d.execute(t.Context(), modeDeliver, lease); r.Status != "ok" || restarts != 5 {
		t.Fatalf("after the correction: %s %s, %d restarts", r.Status, r.Result, restarts)
	}
	if err := os.WriteFile(d.files.refusal(string(raw)), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.bind(t.Context(), lease.Operation.Operation, nil); !errors.Is(err, errLinuxUnknown) {
		t.Fatalf("an unreadable record was passed over: %v", err)
	}
}

// GitLab is one systemd unit for all of its services. The agent runs the
// command of the catalogue instead and never an action on that unit.
func TestLinuxServiceWithItsOwnActivation(t *testing.T) {
	t.Parallel()
	const name = "gitlab-runsvdir.service"
	row := linuxservices.Lookup("gitlab")
	all := func([]string) bool { return true }
	unit, err := linuxServiceGrant(row, name, "", "", all)
	if err != nil || unit.Service != "gitlab" || !slices.Equal(unit.Test, []string{"/opt/gitlab/embedded/sbin/nginx", "-p", "/var/opt/gitlab/nginx", "-t"}) {
		t.Fatalf("%+v, %v", unit, err)
	}
	for _, bad := range [][2]string{{"", "restart"}, {linuxbinding.PFXUnit, ""}} {
		if got, err := linuxServiceGrant(row, name, bad[0], bad[1], all); err == nil {
			t.Errorf("%v: accepted as %+v", bad, got)
		}
	}
	for _, missing := range []string{"/opt/gitlab/bin/gitlab-ctl", "/opt/gitlab/embedded/sbin/nginx"} {
		if _, err := linuxServiceGrant(row, name, "", "", func(c []string) bool { return c[0] != missing }); err == nil || !strings.Contains(err.Error(), missing) {
			t.Errorf("without %s: %v", missing, err)
		}
	}

	// The stored grant holds the name of the row. No stored text becomes a command.
	config := linuxConfig{Server: "https://vernimp.example.test", Hostname: "host.example.test", Units: map[string]linuxUnit{name: unit}}
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(unit)
	if err != nil || bytes.Contains(raw, []byte("gitlab-ctl")) {
		t.Fatalf("%s, %v", raw, err)
	}
	if got := config.activationArgs(linuxActivationInstance(name)); !slices.Equal(got, []string{"/opt/gitlab/bin/gitlab-ctl", "hup", "nginx"}) {
		t.Fatalf("activation: %q", got)
	}
	if got, err := config.configTestArgs(linuxConfigTestInstance(name)); err != nil || !slices.Equal(got, unit.Test) || config.activationArgs(linuxConfigTestInstance(name)) != nil {
		t.Fatalf("test: %q, %v", got, err)
	}
	if _, err := config.configTestArgs(linuxActivationInstance(name)); err == nil {
		t.Fatal("the activation was taken for a test")
	}
	for label, change := range map[string]func(*linuxUnit, *string){
		"unknown service":   func(u *linuxUnit, _ *string) { u.Service = "other" },
		"no own command":    func(u *linuxUnit, _ *string) { u.Service = "nginx" },
		"action":            func(u *linuxUnit, _ *string) { u.Action = "restart" },
		"profile":           func(u *linuxUnit, _ *string) { u.Profile = linuxbinding.PFXUnit },
		"unit of the grant": func(_ *linuxUnit, n *string) { *n = "nginx.service" },
	} {
		local, unitName := unit, name
		change(&local, &unitName)
		config.Units = map[string]linuxUnit{unitName: local}
		if err := config.validate(); !errors.Is(err, errLinuxUnit) || config.activationArgs(linuxActivationInstance(unitName)) != nil {
			t.Errorf("%s: %v", label, err)
		}
	}
	// A unit without a command of its own has no second instance.
	config.Units = map[string]linuxUnit{"web.service": {Profile: linuxbinding.Generic, Action: "reload", Test: []string{"/bin/true"}}}
	if err := linuxRunConfigTest(t.Context(), config, linuxActivationInstance("web.service"), io.Discard); !errors.Is(err, errLinuxUnit) {
		t.Errorf("activation without a command: %v", err)
	}

	// Test, activate, restore, activate once more.
	refused := linuxCommand(t.Context(), []string{"/bin/false"})
	start := func(instance string) string {
		return linuxSystemctl + " --no-ask-password start -- " + linuxConfigTestPrefix + instance + ".service"
	}
	test, activate := start(linuxConfigTestInstance(name)), start(linuxActivationInstance(name))
	for label, tt := range map[string]struct {
		fail map[int]error
		want error
		file string
		runs []string
	}{
		"loaded":                       {nil, nil, "new", []string{test + " new", activate + " new"}},
		"test fails":                   {map[int]error{1: refused}, errLinuxConfigTest, "old", []string{test + " new"}},
		"activation fails":             {map[int]error{2: refused}, errLinuxActivation, "old", []string{test + " new", activate + " new", activate + " old"}},
		"the way back fails as well":   {map[int]error{2: refused, 3: refused}, errLinuxUnknown, "old", []string{test + " new", activate + " new", activate + " old"}},
		"systemctl could not start it": {map[int]error{2: os.ErrNotExist}, errLinuxUnknown, "new", []string{test + " new", activate + " new"}},
	} {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			s := newLinuxFileTest(t)
			file := filepath.Join(s.state, "certs", "leaf.pem")
			if err := os.WriteFile(file, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			var runs []string
			s.run = func(_ context.Context, args []string) error {
				live, _ := os.ReadFile(file)
				runs = append(runs, strings.Join(args, " ")+" "+string(live))
				return tt.fail[len(runs)]
			}
			tx := linuxTransaction{Binding: "test", Changes: []linuxChange{{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}}}
			if err := s.apply(t.Context(), tx, name, unit); !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if live, err := os.ReadFile(file); err != nil || string(live) != tt.file || !slices.Equal(runs, tt.runs) {
				t.Fatalf("file %q after %q, %v", live, runs, err)
			}
		})
	}
}

// A VPN server shows its certificate to nobody without an account, and its
// restart ends every connection. The administrator accepts both by name.
func TestLinuxServiceWithoutLiveCheckNeedsAnExplicitChoice(t *testing.T) {
	t.Parallel()
	const name = "openvpn-server@tcp.service"
	row := linuxservices.Lookup("openvpn")
	for _, bad := range [][2]string{{"", ""}, {"", "reload"}, {linuxbinding.Generic, "restart"}, {linuxbinding.PFXUnit, "restart"}} {
		if got, err := linuxServiceGrant(row, name, bad[0], bad[1], nil); err == nil {
			t.Errorf("%v: accepted as %+v", bad, got)
		}
	}
	if _, err := linuxServiceGrant(row, name, "", "", nil); err == nil || !strings.Contains(err.Error(), "ends the connections of all users") || !strings.Contains(err.Error(), "--action restart") {
		t.Fatalf("the refusal does not say why: %v", err)
	}
	unit, err := linuxServiceGrant(row, name, "", "restart", func([]string) bool { return true })
	if err != nil || unit.Profile != linuxbinding.Unchecked || unit.Action != "restart" || !slices.Equal(unit.Test, []string{linuxSystemctl, "is-active", "--quiet", "--", name}) {
		t.Fatalf("%+v, %v", unit, err)
	}

	d, _ := linuxServiceHost(t)
	root := d.files.scope.root
	settings := "server 192.0.2.0 255.255.255.0\ncert /certs/app.pem\nkey /certs/app.key\n"
	for file, text := range map[string]string{"tcp": settings, "udp": settings, "old": "server 192.0.2.0 255.255.255.0\npkcs12 /certs/old.p12\n"} {
		file = filepath.Join(root, "/etc/openvpn/server", file+".conf")
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	directoryServer := filepath.Join(root, "/etc/dirsrv/slapd-site")
	if err := os.MkdirAll(directoryServer, 0700); err != nil {
		t.Fatal(err)
	}
	for file, text := range map[string]string{"cert9.db": "database", "dse.ldif": "dn: cn=config\nnsslapd-rootpw: {PBKDF2}invented\nnsslapd-localhost: ldap.example.test\nnsslapd-security: on\n"} {
		if err := os.WriteFile(filepath.Join(directoryServer, file), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "/certs/old.p12"), []byte("\x30\x82\x01\x00store"), 0600); err != nil {
		t.Fatal(err)
	}
	show := d.files.show
	d.files.show = func(ctx context.Context, args []string) ([]byte, error) {
		if args[2] == "list-units" {
			return []byte(name + " loaded active running vpn\nopenvpn-server@udp.service loaded active running vpn\n"), nil
		}
		if args[2] == "show" && slices.Equal(args[5:], []string{name, "openvpn-server@udp.service"}) {
			return []byte("MainPID=0\nId=" + name + "\nActiveState=active\n\nMainPID=0\nId=openvpn-server@udp.service\nActiveState=active\n"), nil
		}
		return show(ctx, args)
	}
	d.units = map[string]linuxUnit{name: unit}
	inv, raw := linuxServiceInventory(t, d, true, workerchan.Operation{Kind: workerchan.Inventory})
	if inv.LinuxServices == nil || !inv.LinuxServices.Valid() {
		t.Fatalf("services: %s", raw)
	}
	i := slices.IndexFunc(inv.LinuxServices.Services, func(s workerchan.LinuxService) bool { return s.ID == "openvpn" })
	if i < 0 {
		t.Fatalf("OpenVPN is missing: %s", raw)
	}
	vpn := inv.LinuxServices.Services[i]
	if vpn.Check != "none" || vpn.ConfigTest || vpn.Port != 0 || vpn.Action != "restart" || len(vpn.Uses) != 3 {
		t.Fatalf("OpenVPN: %+v", vpn)
	}
	for _, u := range vpn.Uses {
		want := map[string][]string{name: {}, "openvpn-server@udp.service": {"unit_not_allowed"}, "openvpn-server@old.service": {linuxservices.BlockCheck}}[u.Unit]
		if want == nil || !slices.Equal(u.Blockers, want) && len(u.Blockers)+len(want) != 0 || (u.Kind == linuxbinding.Unchecked) != (u.Unit != "openvpn-server@old.service") {
			t.Errorf("%s: %q, %q", u.Unit, u.Kind, u.Blockers)
		}
	}
	var text strings.Builder
	directory := slices.IndexFunc(inv.LinuxServices.Services, func(s workerchan.LinuxService) bool { return s.ID == "389ds" })
	if directory < 0 || strings.Contains(string(raw), "invented") {
		t.Fatalf("389 Directory Server: %s", raw)
	}
	if ds := inv.LinuxServices.Services[directory]; ds.Check != "" || len(ds.Uses) != 1 || ds.Uses[0].Unit != "dirsrv@site.service" || ds.Uses[0].Port != 636 ||
		!slices.Equal(ds.Uses[0].Names, []string{"ldap.example.test"}) || !slices.Equal(ds.Uses[0].Blockers, []string{linuxservices.BlockNSS}) || ds.Uses[0].Fingerprint != "" {
		t.Errorf("389 Directory Server: %+v", ds)
	}
	if err := linuxPrintServices(&text, inv.LinuxServices); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"never verified", "Monitor the LDAPS port in VERNIMP", "openvpn-server@udp.service reads the same file and is not restarted", "ends the connections of all users",
		"sudo vernimp-agent allow --service openvpn --unit openvpn-server@udp.service --action restart"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("the list misses %q:\n%s", want, text.String())
		}
	}
	// The grant for the restart does not count for another profile.
	d.units = map[string]linuxUnit{name: {Profile: linuxbinding.Generic, Action: "restart", Test: []string{"/bin/true"}}}
	if inv, _ = linuxServiceInventory(t, d, true, workerchan.Operation{Kind: workerchan.Inventory}); !slices.ContainsFunc(inv.LinuxServices.Services[i].Uses, func(u workerchan.LinuxServiceUse) bool {
		return u.Unit == name && slices.Contains(u.Blockers, "unit_not_allowed")
	}) {
		t.Error("a general grant was enough")
	}

	refused := linuxCommand(t.Context(), []string{"/bin/false"})
	test, restart := linuxSystemctl+" --no-ask-password start -- "+linuxConfigTestPrefix+linuxConfigTestInstance(name)+".service", linuxSystemctl+" --no-ask-password restart -- "+name
	for label, tt := range map[string]struct {
		fail map[int]error
		want error
		file string
		runs []string
	}{
		"restarted":             {nil, nil, "new", []string{test + " new", restart + " new"}},
		"does not run before":   {map[int]error{1: refused}, errLinuxConfigTest, "old", []string{test + " new"}},
		"does not start again":  {map[int]error{2: refused}, errLinuxActivation, "old", []string{test + " new", restart + " new", restart + " old"}},
		"the old files as well": {map[int]error{2: refused, 3: refused}, errLinuxUnknown, "old", []string{test + " new", restart + " new", restart + " old"}},
	} {
		s := newLinuxFileTest(t)
		file := filepath.Join(s.state, "certs", "leaf.pem")
		if err := os.WriteFile(file, []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
		var runs []string
		s.run = func(_ context.Context, args []string) error {
			live, _ := os.ReadFile(file)
			runs = append(runs, strings.Join(args, " ")+" "+string(live))
			return tt.fail[len(runs)]
		}
		s.clock = linuxLockTestClock{clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))}
		s.show = func(context.Context, []string) ([]byte, error) {
			return []byte(linuxTestUnit("notify", "active", "running", 20, 0, "a")), nil
		}
		tx := linuxTransaction{Binding: "test", Changes: []linuxChange{{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}}}
		if err := s.apply(t.Context(), tx, name, unit); !errors.Is(err, tt.want) {
			t.Errorf("%s: got %v, want %v", label, err, tt.want)
		}
		if live, err := os.ReadFile(file); err != nil || string(live) != tt.file || !slices.Equal(runs, tt.runs) {
			t.Errorf("%s: file %q after %q, %v", label, live, runs, err)
		}
	}
}

// linuxTestUnit is what "systemctl show" prints for one unit.
func linuxTestUnit(kind, active, sub string, process, restarts int, invocation string) string {
	return fmt.Sprintf("Type=%s\nMainPID=%d\nNRestarts=%d\nInvocationID=%s\nActiveState=%s\nSubState=%s\n", kind, process, restarts, invocation, active, sub)
}

// OpenVPN tells systemd that it is ready and only then loads the certificate.
// The restart succeeds, and the server ends or starts again every 5 seconds.
func TestLinuxRestartWithoutLiveCheckIsFollowed(t *testing.T) {
	t.Parallel()
	const name = "openvpn-server@site.service"
	unchecked := linuxUnit{Profile: linuxbinding.Unchecked, Action: "restart", Test: []string{"/usr/bin/true"}}
	reload, generic := unchecked, unchecked
	reload.Action, generic.Profile = "reload", linuxbinding.Generic
	up := func(process int, invocation string) string {
		return linuxTestUnit("notify", "active", "running", process, 0, invocation)
	}
	before, started, back := up(10, "a"), up(20, "b"), up(30, "c")
	waiting := linuxTestUnit("notify", "activating", "auto-restart", 0, 0, "b")
	failed := linuxTestUnit("notify", "failed", "failed", 0, 0, "b")
	again, loop := linuxTestUnit("notify", "active", "running", 21, 1, "d"), linuxTestUnit("notify", "activating", "auto-restart", 0, 1, "c")
	anonymous := "Type=forking\nMainPID=0\nActiveState=active\nSubState=running\n"
	old := func(process int) string {
		return fmt.Sprintf("Type=notify\nMainPID=%d\nActiveState=active\nSubState=running\n", process)
	}
	forking := linuxTestUnit("forking", "active", "running", 0, 0, "b")
	refusal := linuxCommand(t.Context(), []string{"/bin/false"})
	for label, tt := range map[string]struct {
		unit     linuxUnit
		answers  []string // of systemd, in order. An empty one is an error.
		fail     map[int]error
		leaseEnd bool // during the first restart
		want     error
		file     string
		restarts int
		waits    int
		resets   int // of the count, before a restart
		hold     bool
	}{
		"keeps running":                       {unit: unchecked, answers: []string{before, started, started}, file: "new", restarts: 1, waits: 1},
		"ends and waits for its next start":   {unit: unchecked, answers: []string{before, started, waiting, waiting, back, back}, want: errLinuxActivation, file: "old", restarts: 2, waits: 2},
		"is ready again in its next start":    {unit: unchecked, answers: []string{before, started, linuxTestUnit("notify", "active", "running", 21, 1, "d"), waiting, back, back}, want: errLinuxActivation, file: "old", restarts: 2, waits: 2},
		"next start with the same process ID": {unit: unchecked, answers: []string{before, started, linuxTestUnit("notify", "active", "running", 20, 1, "b"), waiting, back, back}, want: errLinuxActivation, file: "old", restarts: 2, waits: 2},
		"another main process, same start":    {unit: unchecked, answers: []string{before, started, up(21, "b")}, file: "new", restarts: 1, waits: 1},
		"started again before the first look": {unit: unchecked, answers: []string{before, again, waiting, back, back}, want: errLinuxActivation, file: "old", restarts: 2, waits: 1},
		"count, unknown before":               {unit: unchecked, answers: []string{"", again}, want: errLinuxUnknown, file: "new", restarts: 1, hold: true},
		"refreshes its mounts":                {unit: unchecked, answers: []string{before, started, linuxTestUnit("notify", "refreshing", "mounting", 20, 0, "b")}, file: "new", restarts: 1, waits: 1},
		"a state that proves nothing":         {unit: unchecked, answers: []string{before, started, linuxTestUnit("notify", "maintenance", "cleaning", 0, 0, "b")}, want: errLinuxUnknown, file: "new", restarts: 1, waits: 1, hold: true},
		"such a state at once":                {unit: unchecked, answers: []string{before, linuxTestUnit("notify", "maintenance", "cleaning", 0, 0, "b")}, want: errLinuxUnknown, file: "new", restarts: 1, hold: true},
		"failed without identity":             {unit: unchecked, answers: []string{before, started, "Type=notify\nActiveState=failed\nSubState=failed\n", failed, back, back}, want: errLinuxActivation, file: "old", restarts: 2, waits: 2},
		"previous files, started again":       {unit: unchecked, answers: []string{before, waiting, started, again}, want: errLinuxUnknown, file: "old", restarts: 2, hold: true},
		"count reset before the restart":      {unit: unchecked, answers: []string{loop, started, started}, file: "new", restarts: 1, waits: 1, resets: 1},
		"started again after the reset":       {unit: unchecked, answers: []string{linuxTestUnit("notify", "failed", "failed", 0, 2, "c"), again, waiting, back, back}, want: errLinuxActivation, file: "old", restarts: 2, waits: 1, resets: 1},
		"count not reset":                     {unit: unchecked, answers: []string{loop, again}, want: errLinuxUnknown, file: "new", restarts: 1, resets: 1, hold: true},
		"count higher than before":            {unit: unchecked, answers: []string{loop, linuxTestUnit("notify", "active", "running", 21, 2, "d"), loop, back, back}, want: errLinuxActivation, file: "old", restarts: 2, waits: 1, resets: 2},
		"nothing identifies the start":        {unit: unchecked, answers: []string{before, anonymous}, want: errLinuxUnknown, file: "new", restarts: 1, hold: true},
		"systemd without a count":             {unit: unchecked, answers: []string{before, old(20)}, want: errLinuxUnknown, file: "new", restarts: 1, hold: true},
		"second answer without identity":      {unit: unchecked, answers: []string{before, started, anonymous}, want: errLinuxUnknown, file: "new", restarts: 1, waits: 1, hold: true},
		"is down at once":                     {unit: unchecked, answers: []string{before, waiting, waiting, back, back}, want: errLinuxActivation, file: "old", restarts: 2, waits: 1},
		"ends with the previous files too":    {unit: unchecked, answers: []string{before, started, waiting, waiting, back, failed}, want: errLinuxUnknown, file: "old", restarts: 2, waits: 2, hold: true},
		"state unknown after the restart":     {unit: unchecked, answers: []string{before, ""}, want: errLinuxUnknown, file: "new", restarts: 1, hold: true},
		"state unknown after the wait":        {unit: unchecked, answers: []string{before, started, ""}, want: errLinuxUnknown, file: "new", restarts: 1, waits: 1, hold: true},
		"state unknown after the way back":    {unit: unchecked, answers: []string{before, started, waiting, waiting, back, ""}, want: errLinuxUnknown, file: "old", restarts: 2, waits: 2, hold: true},
		"incomplete answer":                   {unit: unchecked, answers: []string{before, "ActiveState=active\n"}, want: errLinuxUnknown, file: "new", restarts: 1, hold: true},
		"was down and runs now":               {unit: unchecked, answers: []string{failed, started, started}, file: "new", restarts: 1, waits: 1},
		"was down and stays down":             {unit: unchecked, answers: []string{failed, started, waiting, waiting, started, waiting}, want: errLinuxActivation, file: "old", restarts: 2, waits: 2},
		"was down and no restart succeeds":    {unit: unchecked, answers: []string{failed, failed}, fail: map[int]error{1: refusal, 2: refusal}, want: errLinuxActivation, file: "old", restarts: 2},
		"was down and its state is unknown":   {unit: unchecked, answers: []string{failed, started, waiting, waiting, ""}, want: errLinuxUnknown, file: "old", restarts: 2, waits: 1, hold: true},
		"unknown before counts as running":    {unit: unchecked, answers: []string{"", started, waiting, waiting, waiting}, want: errLinuxUnknown, file: "old", restarts: 2, waits: 1, hold: true},
		"several processes, none is the main": {unit: unchecked, answers: []string{forking, forking, forking}, file: "new", restarts: 1, waits: 1},
		"main process known later":            {unit: unchecked, answers: []string{forking, forking, linuxTestUnit("forking", "active", "running", 40, 0, "b")}, file: "new", restarts: 1, waits: 1},
		"all processes ended, still active":   {unit: unchecked, answers: []string{forking, forking, linuxTestUnit("forking", "active", "exited", 0, 0, "b"), failed, forking, forking}, want: errLinuxActivation, file: "old", restarts: 2, waits: 2},
		"oneshot that remains active":         {unit: unchecked, answers: []string{before, linuxTestUnit("oneshot", "active", "exited", 0, 0, "b"), linuxTestUnit("oneshot", "active", "exited", 0, 0, "b")}, file: "new", restarts: 1, waits: 1},
		"oneshot that is done":                {unit: unchecked, answers: []string{before, linuxTestUnit("oneshot", "inactive", "dead", 0, 0, "b"), linuxTestUnit("oneshot", "inactive", "dead", 0, 0, "b")}, file: "new", restarts: 1, waits: 1},
		"lease ends, keeps running":           {unit: unchecked, answers: []string{before, started, started}, leaseEnd: true, file: "new", restarts: 1, waits: 1},
		"lease ends, does not keep running":   {unit: unchecked, answers: []string{before, started, waiting, waiting, back, back}, leaseEnd: true, want: errLinuxActivation, file: "old", restarts: 2, waits: 2},
		"a reload is not followed":            {unit: reload, file: "new", restarts: 1},
		"a live check follows a restart":      {unit: generic, file: "new", restarts: 1},
	} {
		t.Run(label, func(t *testing.T) {
			s := newLinuxFileTest(t)
			file := filepath.Join(s.state, "certs", "leaf.pem")
			if err := os.WriteFile(file, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c := linuxLockTestClock{clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))}
			start, asked, restarts, resets := c.Now(), 0, 0, 0
			s.clock = c
			s.run = func(_ context.Context, args []string) error {
				if args[len(args)-1] != name {
					return nil // the test before the restart
				}
				if slices.Contains(args, "reset-failed") {
					resets++
					return nil
				}
				restarts++
				if tt.leaseEnd {
					cancel()
				}
				return tt.fail[restarts]
			}
			s.show = func(_ context.Context, args []string) ([]byte, error) {
				if args[len(args)-1] != name || asked == len(tt.answers) {
					t.Fatalf("question %d to systemd: %q", asked+1, args)
				}
				asked++
				if tt.answers[asked-1] == "" {
					return nil, errors.New("no answer")
				}
				return []byte(tt.answers[asked-1]), nil
			}
			tx := linuxTransaction{Binding: "test", Changes: []linuxChange{{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}}}
			if err := s.apply(ctx, tx, name, tt.unit); !errors.Is(err, tt.want) {
				t.Errorf("got %v, want %v", err, tt.want)
			}
			live, err := os.ReadFile(file)
			if err != nil || string(live) != tt.file || restarts != tt.restarts || resets != tt.resets || asked != len(tt.answers) || c.Now().Sub(start) != time.Duration(tt.waits)*linuxUnitSettle {
				t.Errorf("file %q, %d restarts, %d questions, waited %s, %v", live, restarts, asked, c.Now().Sub(start), err)
			}
			if held := errors.Is(s.reconcile(), errLinuxUnknown); held != tt.hold {
				t.Errorf("hold %t, want %t", held, tt.hold)
			}
			if known, err := s.refused("test", tx.To); err != nil || known != errors.Is(tt.want, errLinuxActivation) {
				t.Errorf("stored refusal %t, %v", known, err)
			}
		})
	}
}

// The unit of the service belongs to another file. A binding with it would
// restart the wrong VPN server, and nothing would notice.
func TestLinuxReportNamesNoUnitForAFileThatCannotHaveOne(t *testing.T) {
	t.Parallel()
	const running = "openvpn-server@ok.service"
	d, _ := linuxServiceHost(t)
	dir := filepath.Join(d.files.scope.root, "/etc/openvpn/server")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"ok.conf", "my site.conf"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte("--server 192.0.2.0 255.255.255.0\n--cert /certs/app.pem\nkey /certs/app.key\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	d.files.show = func(_ context.Context, args []string) ([]byte, error) {
		if args[2] == "list-units" {
			return []byte(running + " loaded active running vpn\n"), nil
		}
		return []byte("MainPID=0\nId=" + running + "\nActiveState=active\n"), nil
	}
	inv, raw := linuxServiceInventory(t, d, true, workerchan.Operation{Kind: workerchan.Inventory})
	if !inv.LinuxServices.Valid() {
		t.Fatalf("services: %s", raw)
	}
	i := slices.IndexFunc(inv.LinuxServices.Services, func(s workerchan.LinuxService) bool { return s.ID == "openvpn" })
	if i < 0 || len(inv.LinuxServices.Services[i].Uses) != 2 {
		t.Fatalf("services: %s", raw)
	}
	for _, u := range inv.LinuxServices.Services[i].Uses {
		want, blocker := running, "unit_not_allowed"
		if strings.Contains(u.Config, "my site") {
			want, blocker = "", "unit_missing"
		}
		if u.Unit != want || !slices.Equal(u.Blockers, []string{blocker}) || (u.Kind == "") != (want == "") {
			t.Errorf("%s: unit %q, kind %q, %q", u.Config, u.Unit, u.Kind, u.Blockers)
		}
	}
	var text strings.Builder
	if err := linuxPrintServices(&text, inv.LinuxServices); err != nil || strings.Count(text.String(), "vernimp-agent allow --service openvpn") != 1 || !strings.Contains(text.String(), "No delivery: no single systemd unit was found") {
		t.Errorf("%v\n%s", err, text.String())
	}
}

// A server without this package decodes the poll strictly and refuses the
// field, which would take the host offline.
func TestLinuxAgentWorksWithAServerThatDoesNotKnowUncheckedUnits(t *testing.T) {
	t.Parallel()
	const vpn = "openvpn-server@site.service"
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	knows, broken, proxy := false, false, false
	var polled []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Linux struct {
				Units     []string `json:"units"`
				Unchecked []string `json:"unchecked_units"`
			} `json:"linux"`
		}
		if r.URL.Path != "/worker/v1/poll" || json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		w.Header().Set("Date", c.Now().Format(http.TimeFormat))
		polled = body.Linux.Units
		switch {
		case proxy:
			w.WriteHeader(http.StatusBadRequest)
			return
		case knows:
			w.Header().Set("Vernimp-Worker-Features", workerchan.WorkerFeatures)
		default:
			w.Header().Set("Vernimp-Worker-Features", "shared-binding, extended-discovery")
		}
		if broken || len(body.Linux.Unchecked) > 0 && !knows {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if slices.Contains(body.Linux.Units, vpn) != (len(body.Linux.Unchecked) > 0) {
			t.Error("the unit was offered without its profile")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	wire := &linuxTransport{ctx: t.Context(), clock: c, client: server.Client(), config: linuxConfig{Server: server.URL, Units: map[string]linuxUnit{
		"nginx.service": {Profile: linuxbinding.Nginx, Action: "reload"},
		vpn:             {Profile: linuxbinding.Unchecked, Action: "restart", Test: []string{"/usr/bin/true"}},
	}}}
	wire.delivery.files.state = t.TempDir()
	withheld := 0
	wire.withheld = func() { withheld++ }
	loop := NewLoop(c, wire.exchange, "1.2.3", Reply{Expiry: c.Now().Add(90 * 24 * time.Hour)})
	poll := func(condition string, units ...string) {
		t.Helper()
		delay, err := loop.cycle(t.Context())
		if err != nil || loop.Status().Condition != condition || !slices.Equal(polled, units) {
			t.Fatalf("%s after a poll with %q, %v. Want %s, %q", loop.Status().Condition, polled, err, condition, units)
		}
		c.Advance(delay)
	}
	// The refusal of a proxy says nothing about the server.
	proxy = true
	poll("disconnected", "nginx.service", vpn)
	proxy = false
	poll("disconnected", "nginx.service", vpn)
	poll("connected", "nginx.service")
	poll("connected", "nginx.service")
	if withheld != 1 {
		t.Errorf("logged %d times", withheld)
	}
	// The server is updated. The agent offers the unit again by itself.
	knows = true
	poll("connected", "nginx.service")
	poll("connected", "nginx.service", vpn)
	// A server that knows the unit can refuse a poll for another reason. The
	// unit stays in the poll, or the server would end its waiting deliveries.
	broken = true
	poll("disconnected", "nginx.service", vpn)
	poll("disconnected", "nginx.service", vpn)
	broken = false
	poll("connected", "nginx.service", vpn)
	// The server went back to the earlier version.
	knows = false
	poll("disconnected", "nginx.service", vpn)
	poll("connected", "nginx.service")
	if withheld != 2 {
		t.Errorf("logged %d times", withheld)
	}
}

// Any other grant for the unit of GitLab would act on the whole package.
func TestLinuxReportNeedsTheGrantOfTheService(t *testing.T) {
	t.Parallel()
	const name = "gitlab-runsvdir.service"
	row := linuxservices.Lookup("gitlab")
	own, err := linuxServiceGrant(row, name, "", "", func([]string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	d := testLinuxDelivery(t)
	owner := linuxservices.FileInfo{Path: "/certs/a.crt", UID: os.Getuid(), GID: os.Getgid()}
	use := linuxservices.Use{Cert: "/certs/a.crt", Key: "/certs/a.key", Layout: linuxservices.LayoutPEM, State: linuxservices.StateRead, CertFile: owner, KeyFile: &owner}
	for label, tt := range map[string]struct {
		units map[string]linuxUnit
		want  bool
	}{
		"none":    {nil, false},
		"general": {map[string]linuxUnit{name: {Profile: linuxbinding.Generic, Action: "restart", Test: []string{"/bin/true"}}}, false},
		"own":     {map[string]linuxUnit{name: own}, true},
	} {
		d.units = tt.units
		kind, blockers := d.serviceBlockers(linuxservices.Found{Service: row, Unit: name, Running: true}, use)
		if kind != linuxbinding.Generic || slices.Contains(blockers, "unit_not_allowed") == tt.want {
			t.Errorf("%s: %s, %q", label, kind, blockers)
		}
	}
}

func TestLinuxUnrecordedActivationFailureKeepsHold(t *testing.T) {
	t.Parallel()
	refusedStart := linuxCommand(t.Context(), []string{"/bin/false"})
	s := newLinuxFileTest(t)
	restarts := 0
	s.run = func(_ context.Context, args []string) error {
		if args[2] != "restart" {
			return nil
		}
		if restarts++; restarts == 1 {
			return refusedStart
		}
		return nil
	}
	if err := os.WriteFile(filepath.Join(s.state, "certs", "leaf.pem"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	tx := linuxTransaction{Binding: "test", Changes: []linuxChange{{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}}}
	if err := os.Mkdir(s.refusal(tx.Binding), 0700); err != nil {
		t.Fatal(err)
	}
	unit := linuxUnit{Profile: linuxbinding.Generic, Action: "restart", Test: []string{"/usr/bin/true"}}
	if err := s.apply(t.Context(), tx, "app.service", unit); !errors.Is(err, errLinuxUnknown) || !errors.Is(s.reconcile(), errLinuxUnknown) || restarts != 2 {
		t.Fatalf("got %v after %d restarts", err, restarts)
	}
}

// While an activation is not settled, the previous certificate in the files
// says nothing about the service.
func TestLinuxReadDuringActivationIsUnknown(t *testing.T) {
	t.Parallel()
	d := testLinuxDelivery(t)
	_, leaf := testLinuxLeaf(t, d.clock, false, nil, nil)
	for _, name := range []string{"leaf.pem", "other.pem"} {
		if err := os.WriteFile(filepath.Join(d.files.state, "certs", name), pki.EncodeCertificatesPEM(leaf), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) error {
		_, err := d.read(workerchan.Binding{Kind: linuxbinding.PEM, Params: map[string]string{"certificate_path": "/certs/" + name}}, nil)
		return err
	}
	for phase, want := range map[string]error{"writing": errLinuxUnknown, "activating": errLinuxUnknown, "applied": nil} {
		tx := linuxTransaction{Phase: phase, Binding: "test", Unit: "app.service", Changes: []linuxChange{{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}}}
		if err := linuxWriteJSON(d.files.pending(), tx); err != nil {
			t.Fatal(err)
		}
		if err := read("leaf.pem"); !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", phase, err, want)
		}
		if err := read("other.pem"); err != nil {
			t.Errorf("%s: a file outside the change: %v", phase, err)
		}
	}
}

func TestLinuxServiceReaderDoesNotBlockOrFollow(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for name, data := range map[string]string{"/etc/web/tls.conf": "x", "/etc/other/tls.conf": "other", "/etc/nginx/nginx.conf": "include /etc/pipes/*; include /etc/pipe; include /etc/loop/x;"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"/etc/pipe", "/etc/pipes"} {
		if err := unix.Mkfifo(filepath.Join(root, name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range map[string]string{"/etc/swapped": "other", "/etc/web/link.conf": "tls.conf", "/etc/loop": "loop"} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	open := linuxOpenService(root)
	for _, tt := range []struct {
		name string
		dir  bool
		ok   bool
	}{
		{name: "/", dir: true, ok: true}, {name: "/etc/web", dir: true, ok: true}, {name: "/etc/web/tls.conf", ok: true},
		{name: "/etc/swapped/tls.conf"}, {name: "/etc/swapped", dir: true}, {name: "/etc/web/link.conf"},
		{name: "/etc/web/tls.conf", dir: true}, {name: "/etc/pipe", dir: true}, {name: "/etc/web/../other/tls.conf"}, {name: "etc/web/tls.conf"},
	} {
		f, err := open(tt.name, tt.dir)
		if (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
		}
		if err == nil {
			_ = f.Close()
		}
	}
	if _, err := open("/etc/absent/tls.conf", false); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file is reported as %v", err)
	}
	if _, err := linuxOpenService("/proc/"+strconv.Itoa(os.Getpid()))("/status", false); !errors.Is(err, unix.EACCES) {
		t.Errorf("a file of the kernel below another root: %v", err)
	}

	found, complete := linuxservices.Discover(t.Context(), &linuxservices.Reader{Root: root, Open: open}, nil)
	if !complete || len(found) != 1 || !slices.Contains(found[0].Reasons, linuxservices.ReasonUnreadable) {
		t.Fatalf("complete %t, %+v", complete, found)
	}
}

func linuxServiceHost(t *testing.T) (linuxDelivery, *x509.Certificate) {
	t.Helper()
	d := testLinuxDelivery(t)
	key, leaf := testLinuxLeaf(t, d.clock, false, nil, nil)
	secret, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	root := d.files.scope.root
	for name, data := range map[string][]byte{
		"/certs/app.pem": pki.EncodeCertificatesPEM(leaf),
		"/certs/app.key": secret.Reveal(),
		"/etc/postgresql/17/main/postgresql.conf": []byte("ssl = on\nssl_cert_file = '/certs/app.pem'\nssl_key_file = '/certs/app.key'\n"),
		"/etc/nginx/nginx.conf":                   []byte("http { server { ssl_certificate /srv/tls/site.pem; ssl_certificate_key /srv/tls/site.key; } }"),
		"/srv/tls/site.pem":                       pki.EncodeCertificatesPEM(leaf),
		"/srv/tls/site.key":                       secret.Reveal(),
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	d.files.show = func(_ context.Context, args []string) ([]byte, error) {
		switch args[2] {
		case "list-units":
			return []byte("nginx.service loaded active running web\npostgresql.service loaded active exited empty\npostgresql@17-main.service loaded active running db\n" +
				"redis.service not-found inactive dead redis\nother.service loaded active running other\n"), nil
		case "show":
			if !slices.Equal(args[5:], []string{"nginx.service", "postgresql.service", "postgresql@17-main.service"}) {
				t.Errorf("asked for units %q", args)
			}
			return []byte("MainPID=0\nId=nginx.service\nActiveState=active\n\nMainPID=0\nId=postgresql.service\nActiveState=active\n\nMainPID=77\nId=postgresql@17-main.service\nActiveState=active\n"), nil
		}
		return nil, errors.New("unexpected command")
	}
	return d, leaf
}

func linuxServiceInventory(t *testing.T, d linuxDelivery, offered bool, op workerchan.Operation) (workerchan.InventoryResult, []byte) {
	t.Helper()
	lease := linuxLease{linuxServices: offered, certificateDetails: true, extendedDiscovery: true}
	lease.Operation.Operation = op
	report := d.execute(t.Context(), modeInspect, lease)
	var inv workerchan.InventoryResult
	if report.Status != "ok" || json.Unmarshal(report.Result, &inv) != nil {
		t.Fatalf("inventory: %s %s", report.Status, report.Result)
	}
	return inv, report.Result
}

func TestLinuxInspectionFindsServices(t *testing.T) {
	t.Parallel()
	d, leaf := linuxServiceHost(t)
	inspect := workerchan.Operation{Kind: workerchan.Inventory}
	service := func(id string) workerchan.LinuxService {
		t.Helper()
		inv, raw := linuxServiceInventory(t, d, true, inspect)
		if inv.LinuxServices == nil || !inv.LinuxServices.Valid() || bytes.Contains(raw, []byte("PRIVATE")) {
			t.Fatalf("services: %s", raw)
		}
		for _, s := range inv.LinuxServices.Services {
			if s.ID == id {
				return s
			}
		}
		t.Fatalf("%s is missing: %s", id, raw)
		return workerchan.LinuxService{}
	}
	fp := pki.Fingerprint(leaf)
	pg := service("postgresql")
	if pg.Unit != "postgresql@17-main.service" || pg.State != "running" || pg.Check != "postgresql_starttls" || pg.ConfigTest || len(pg.Uses) != 1 ||
		pg.Uses[0].Fingerprint != fp || pg.Uses[0].Kind != linuxbinding.Generic || pg.Uses[0].KeyFile == nil || pg.Uses[0].KeyFile.Mode != "0600" ||
		!slices.Equal(pg.Uses[0].Blockers, []string{"unit_not_allowed"}) {
		t.Fatalf("PostgreSQL: %+v", pg)
	}
	web := service("nginx")
	if web.Check != "tls" || !web.ConfigTest || web.Uses[0].Kind != linuxbinding.Nginx || !slices.Equal(web.Uses[0].Blockers, []string{"path_not_allowed", "unit_not_allowed"}) {
		t.Fatalf("nginx: %+v", web)
	}
	d.units = map[string]linuxUnit{"postgresql@17-main.service": {Profile: linuxbinding.Generic, Action: "reload", Test: []string{"/usr/bin/true"}}}
	if pg = service("postgresql"); len(pg.Uses[0].Blockers) != 0 {
		t.Fatalf("granted service still blocked: %+v", pg.Uses[0])
	}

	// The leaf outside the allowed paths is part of the certificate list too.
	inv, _ := linuxServiceInventory(t, d, true, inspect)
	if len(inv.Certificates) != 1 || !slices.Equal(inv.Certificates[0].Paths, []string{"/certs/app.pem", "/srv/tls/site.pem"}) {
		t.Fatalf("certificates: %+v", inv.Certificates)
	}
	for name, op := range map[string]workerchan.Operation{"not offered": inspect, "read-back": {Kind: workerchan.Inventory, Fingerprint: fp}} {
		if inv, _ := linuxServiceInventory(t, d, name == "read-back", op); inv.LinuxServices != nil {
			t.Errorf("%s: services were reported", name)
		}
	}
	d.servicesOff = true
	if inv, _ := linuxServiceInventory(t, d, true, inspect); inv.LinuxServices == nil || inv.LinuxServices.Status != "off" || !inv.LinuxServices.Valid() || len(inv.LinuxServices.Services) != 0 {
		t.Fatalf("turned off: %+v", inv.LinuxServices)
	}
	d.servicesOff = false
	d.files.show = func(context.Context, []string) ([]byte, error) { return nil, errors.New("no systemd") }
	if pg = service("postgresql"); pg.State != "unknown" || pg.Unit != "" || !slices.Contains(pg.Uses[0].Blockers, "unit_missing") {
		t.Fatalf("without systemd: %+v", pg)
	}
}

func TestLinuxServiceReportStaysInsideTheReport(t *testing.T) {
	t.Parallel()
	d, _ := linuxServiceHost(t)
	var config strings.Builder
	long := strings.Repeat("d", 200)
	for i := range 64 {
		config.WriteString("server { ssl_certificate /srv/" + long + "/" + strconv.Itoa(i) + ".pem; ssl_certificate_key /srv/" + long + "/" + strconv.Itoa(i) + ".key; }\n")
	}
	if err := os.WriteFile(filepath.Join(d.files.scope.root, "/etc/nginx/nginx.conf"), []byte(config.String()), 0600); err != nil {
		t.Fatal(err)
	}
	inv, raw := linuxServiceInventory(t, d, true, workerchan.Operation{Kind: workerchan.Inventory})
	if inv.LinuxServices == nil || !inv.LinuxServices.Valid() || len(raw) > workerchan.MaxReport {
		t.Fatalf("%d bytes: %+v", len(raw), inv.LinuxServices)
	}
	if encoded, _ := json.Marshal(inv.LinuxServices); len(encoded) > workerchan.MaxLinuxServicesBytes {
		t.Fatalf("services take %d bytes", len(encoded))
	}
}

func TestLinuxServiceBlockers(t *testing.T) {
	t.Parallel()
	d, _ := linuxServiceHost(t)
	root := d.files.scope.root
	if err := os.Symlink("app.pem", filepath.Join(root, "certs/link.pem")); err != nil {
		t.Fatal(err)
	}
	d.units = map[string]linuxUnit{"a.service": {Profile: linuxbinding.Generic, Action: "restart", Test: []string{"/usr/bin/true"}}}
	for name, tt := range map[string]struct {
		service, unit, cert, key, layout, container, want string
		keyFirst                                          bool
	}{
		"ready":            {service: "postgresql", cert: "/certs/app.pem", key: "/certs/app.key", layout: "separate"},
		"link":             {service: "postgresql", cert: "/certs/link.pem", key: "/certs/app.key", layout: "separate", want: "symbolic_link"},
		"no key":           {service: "postgresql", cert: "/certs/app.pem", layout: "separate", want: "key_unknown"},
		"shared":           {service: "postgresql", cert: "/etc/ssl/certs/a.pem", key: "/certs/app.key", layout: "separate", want: "shared_directory"},
		"home":             {service: "postgresql", cert: "/home/a/a.pem", key: "/certs/app.key", layout: "separate", want: "shared_directory"},
		"ACME client":      {service: "postgresql", cert: "/etc/letsencrypt/live/a/fullchain.pem", key: "/certs/app.key", layout: "separate", want: "acme_client"},
		"characters":       {service: "postgresql", cert: "/certs/a b.pem", key: "/certs/app.key", layout: "separate", want: "path_characters"},
		"extension":        {service: "postgresql", cert: "/certs/app.cfg", key: "/certs/app.key", layout: "separate", want: "file_extension"},
		"Java keystore":    {service: "tomcat", cert: "/certs/a.jks", layout: "jks", want: "java_keystore"},
		"key order":        {service: "postfix", cert: "/certs/app.pem", layout: "combined", keyFirst: true, want: "key_order"},
		"order is free":    {service: "mongodb", cert: "/certs/app.pem", layout: "combined", keyFirst: true},
		"container":        {service: "containers", cert: "/certs/app.pem", layout: "separate", container: "web", want: "container"},
		"own CA":           {service: "icinga2", cert: "/certs/app.pem", layout: "separate", want: "own_ca"},
		"separate adapter": {service: "proxmox", cert: "/certs/app.pem", layout: "separate", want: "separate_adapter"},
		"between nodes":    {service: "elasticsearch", cert: "/certs/app.pem", key: "/certs/app.key", layout: "separate", want: "no_live_check"},
		"key elsewhere":    {service: "mongodb", cert: "/certs/app.pem", layout: "combined", want: "key_unknown"},
		"other instance":   {service: "haproxy", unit: "haproxy@web.service", cert: "/certs/app.pem", layout: "combined", want: "unit_not_supported"},
		"own test":         {service: "haproxy", cert: "/certs/app.pem", layout: "combined"},
		"no verified test": {service: "cockpit", cert: "/certs/app.pem", key: "/certs/app.key", layout: "separate", want: "unit_not_supported"},
	} {
		use := linuxservices.Use{Cert: tt.cert, Key: tt.key, Layout: tt.layout, Container: tt.container, KeyFirst: tt.keyFirst, CertFile: linuxservices.FileInfo{Linked: name == "link"},
			NoCheck: name == "between nodes", KeyUnknown: name == "key elsewhere"}
		if tt.unit == "" {
			tt.unit = "a.service"
		}
		_, got := d.serviceBlockers(linuxservices.Found{Service: linuxservices.Lookup(tt.service), Unit: tt.unit}, use)
		if tt.want == "" && len(got) != 0 || tt.want != "" && !slices.Equal(got, []string{tt.want}) {
			t.Errorf("%s: %v, want %q", name, got, tt.want)
		}
	}
}

// The console shows the test command of the catalogue to the host
// administrator. It has to be the one the agent runs.
func TestLinuxServiceTestCommandsMatchTheAgent(t *testing.T) {
	t.Parallel()
	for _, row := range linuxservices.Catalogue() {
		if row.Refusal("") != "" || row.Delivery.Container {
			continue
		}
		unit := strings.ReplaceAll(row.DeliveryUnits()[0], "*", "1")
		unit = strings.ReplaceAll(unit, "[0-9]", "1")
		var tests [][]string
		grant := func(installed func([]string) bool) linuxUnit {
			u, err := linuxServiceGrant(&row, unit, "", confirmedAction(row), installed)
			if err != nil {
				t.Fatalf("%s: %v", row.ID, err)
			}
			return u
		}
		if row.Delivery.Kind != linuxbinding.Generic && !row.Delivery.Unchecked() {
			tests = [][]string{grant(nil).testArgs()}
		}
		for _, line := range row.Delivery.Tests {
			tests = append(tests, grant(func(test []string) bool { return slices.Equal(test, line) || slices.Equal(test, row.Delivery.Activate) }).testArgs())
		}
		if want := row.Delivery.Activate; len(want) > 0 {
			local := grant(func([]string) bool { return true })
			if got := local.activateArgs(unit); !slices.Equal(got, want) || local.Service != row.ID || slices.Contains(linuxActivate(local, unit), unit) {
				t.Errorf("%s: the steps show %v, the agent runs %v", row.ID, want, got)
			}
		}
		if got := row.TestCommands(); !slices.EqualFunc(got, tests, slices.Equal[[]string]) {
			t.Errorf("%s: the steps show %v, the agent runs %v", row.ID, got, tests)
		}
	}
}

// confirmedAction is what the administrator has to name for a service whose
// restart ends every connection.
func confirmedAction(row linuxservices.Service) string {
	if row.Delivery != nil && row.Delivery.Confirm != "" {
		return row.Delivery.Action
	}
	return ""
}

func TestLinuxServiceGrantUsesFixedCommands(t *testing.T) {
	t.Parallel()
	none := func([]string) bool { return false }
	grant := func(id, unit, profile string, installed func([]string) bool) (linuxUnit, error) {
		return linuxServiceGrant(linuxservices.Lookup(id), unit, profile, "", installed)
	}
	for _, row := range linuxservices.Catalogue() {
		unit := strings.ReplaceAll(append(row.DeliveryUnits(), "a.service")[0], "*", "a")
		own := row.Delivery != nil && len(row.Delivery.Activate) > 0
		got, err := linuxServiceGrant(&row, unit, "", confirmedAction(row), none)
		if own || row.ID == "freeradius" {
			if err == nil {
				t.Errorf("%s: granted without its command", row.ID)
			}
			got, err = linuxServiceGrant(&row, unit, "", confirmedAction(row), func([]string) bool { return true })
		}
		if (err == nil) != (row.Delivery != nil && (row.Delivery.Port != 0 || row.Delivery.Unchecked()) && !row.Delivery.Container) {
			t.Errorf("%s: %v", row.ID, err)
		}
		if err != nil {
			continue
		}
		if row.Delivery.Local != "" {
			got.Account = mysqlwire.Accounts()[0] // found by asking the server, see grant
			got.UID = 101                         // static service user from linuxUnitAccounts
		}
		config := linuxConfig{Server: "https://vernimp.example.test:8443", Hostname: "host.example.test", Paths: []string{"/certs"}, Units: map[string]linuxUnit{unit: got}}
		if err := config.validate(); err != nil {
			t.Errorf("%s: the grant does not load: %v", row.ID, err)
		}
		if got.Profile == linuxbinding.Generic && !own && !slices.Equal(got.Test, []string{linuxSystemctl, "is-active", "--quiet", "--", unit}) {
			t.Errorf("%s: test %q", row.ID, got.Test)
		}
	}
	if got, err := grant("exim", "exim.service", "", func(test []string) bool { return test[0] == "/usr/sbin/exim" }); err != nil || !slices.Equal(got.Test, []string{"/usr/sbin/exim", "-bV"}) {
		t.Errorf("installed validator: %+v, %v", got, err)
	}
	if got, err := grant("envoy", "envoy.service", "", func(test []string) bool { return test[4] == "/etc/envoy/envoy.json" }); err != nil || got.Test[4] != "/etc/envoy/envoy.json" {
		t.Errorf("test of the other configuration file: %+v, %v", got, err)
	}
	config := filepath.Join(t.TempDir(), "app.conf")
	if linuxInstalled([]string{"/bin/true", "-c", config}) {
		t.Error("a test of a missing configuration file was chosen")
	}
	if err := os.WriteFile(config, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if !linuxInstalled([]string{"/bin/true", "-c", config}) || linuxInstalled([]string{config}) {
		t.Error("an installed test was not recognized")
	}
	// MySQL and MariaDB: the statement of the server, loaded by the agent,
	// with the account that the check on the computer found.
	if got, err := grant("mysql", "mariadb.service", "", none); err != nil || got.Profile != linuxbinding.Unchecked || got.Action != "reload" || got.Service != "mysql" {
		t.Errorf("MySQL: %+v, %v", got, err)
	}
	for user, want := range map[string]string{"": "vernimp", "vernimp": "vernimp", "root": "root", "admin": ""} {
		signed := ""
		options := linuxServiceOptions{id: "mysql", unit: "mysql.service", user: user, account: func(_ context.Context, _, user string) error { signed = user; return nil }}
		_, got, err := options.grant(t.Context(), nil, none)
		if signed != want || (err == nil) != (want != "") || want != "" && (got.Account != want || !got.mysql("mysql.service")) {
			t.Errorf("account %q: signed in as %q, %+v, %v", user, signed, got, err)
		}
	}
	if _, _, err := (linuxServiceOptions{id: "nginx", unit: "nginx.service", user: "root"}).grant(t.Context(), nil, none); err == nil {
		t.Error("a database account for nginx was accepted")
	}
	if _, err := grant("mysql", "mariadb@a.service", "", none); err == nil {
		t.Error("an instance of mysqld@ or mariadb@ was accepted")
	}
	if got, err := grant("strongswan", "strongswan.service", "", none); err != nil || got.Profile != linuxbinding.Unchecked || got.Action != "reload" || !slices.Contains(got.Test, "is-active") {
		t.Errorf("strongSwan: %+v, %v", got, err)
	}
	if got, err := linuxServiceGrant(linuxservices.Lookup("strongswan"), "strongswan.service", "", "restart", none); err == nil || !strings.Contains(err.Error(), "only does a reload") {
		t.Errorf("a restart that ends all tunnels was accepted: %+v, %v", got, err)
	}
	// The same holds for a grant with a test of the administrator.
	for name, fits := range map[string]string{"strongswan.service": "reload", "freeradius.service": "restart", "openvpn-server@a.service": "restart", "other-vpn.service": ""} {
		for _, action := range []string{"reload", "restart"} {
			config := linuxConfig{Server: "https://vernimp.example.test", Hostname: "host.example.test",
				Units: map[string]linuxUnit{name: {Profile: linuxbinding.Unchecked, Action: action, Test: []string{"/usr/bin/true"}}}}
			err := config.validate()
			if want := fits == "" || fits == action; (err == nil) != want || err != nil && !strings.Contains(err.Error(), linuxservices.Lookup("freeradius").Label) && name == "freeradius.service" {
				t.Errorf("%s of %s: %v", action, name, err)
			}
		}
	}
	if got, err := grant("strongswan", "strongswan-starter.service", "", none); err == nil {
		t.Errorf("the ipsec tool was accepted: %+v", got)
	}
	radius := linuxservices.Lookup("freeradius")
	if _, err := linuxServiceGrant(radius, "radiusd.service", "", "", none); err == nil || !strings.Contains(err.Error(), "stops sign-ins to the network for a moment") {
		t.Errorf("FreeRADIUS without the action: %v", err)
	}
	if got, err := linuxServiceGrant(radius, "radiusd.service", "", "restart", func(test []string) bool { return slices.Contains(test, "/usr/sbin/radiusd") }); err != nil ||
		got.Profile != linuxbinding.Unchecked || !slices.Equal(got.Test, []string{"/usr/sbin/runuser", "-u", "radiusd", "--", "/usr/sbin/radiusd", "-C", "-lstdout"}) {
		t.Errorf("FreeRADIUS: %+v, %v", got, err)
	}
	if got, err := grant("tomcat", "tomcat10.service", linuxbinding.PFXUnit, none); err != nil || got.Profile != linuxbinding.PFXUnit {
		t.Errorf("PKCS#12: %+v, %v", got, err)
	}
	for _, bad := range [][3]string{{"unknown", "a.service", ""}, {"redis", "nginx.service", ""}, {"redis", "", ""}, {"redis", "redis.service; id", ""}, {"redis", "redis.service", "nginx"}, {"389ds", "dirsrv@a.service", ""},
		{"haproxy", "haproxy@web.service", ""}, {"caddy", "caddy-api.service", ""}, {"postfix", "postfix@-.service", ""}, {"prometheus", "node_exporter.service", ""}, {"cockpit", "cockpit.service", ""}} {
		if got, err := grant(bad[0], bad[1], bad[2], none); err == nil {
			t.Errorf("%v: accepted as %+v", bad, got)
		}
	}
	d, _ := linuxServiceHost(t)
	mysql := filepath.Join(d.files.scope.root, "/etc/mysql/my.cnf")
	if err := os.MkdirAll(filepath.Dir(mysql), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mysql, []byte("[mysqld]\nssl_cert=/srv/db/a.pem\nssl_key=/srv/db/a.key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if name, err := linuxServiceUnit(t.Context(), linuxservices.Lookup("postgresql"), d.files.show); err != nil || name != "postgresql@17-main.service" {
		t.Errorf("chosen unit: %q, %v", name, err)
	}
	if _, err := linuxServiceUnit(t.Context(), linuxservices.Lookup("redis"), d.files.show); err == nil {
		t.Error("a missing unit was chosen")
	}
	var out strings.Builder
	if err := linuxServicesCommand(t.Context(), d, nil, &out); err != nil || !strings.Contains(out.String(), "sudo vernimp-agent allow --service postgresql --unit postgresql@17-main.service") ||
		!strings.Contains(out.String(), "sudo vernimp-agent allow --path /srv/tls") ||
		!strings.Contains(out.String(), "/srv/db/a.pem") || !strings.Contains(out.String(), "checks on the local socket") {
		t.Errorf("listing: %v\n%s", err, out.String())
	}
}

func TestLinuxPathCommandsNameEveryOwner(t *testing.T) {
	t.Parallel()
	owner := func(uid, gid int) *workerchan.LinuxFileOwner {
		return &workerchan.LinuxFileOwner{UID: uid, GID: gid, Mode: "0640"}
	}
	for _, tt := range []struct {
		cert, key *workerchan.LinuxFileOwner
		want      string
	}{
		{owner(0, 0), owner(0, 0), "vernimp-agent allow --path /srv/tls"},
		{owner(0, 115), owner(112, 118), "vernimp-agent allow --path /srv/tls --uids 0,112 --gids 0,115,118"},
		{owner(1001, 0), owner(112, 0), "vernimp-agent allow --path /srv/tls --uids 0,112,1001 --gids 0"},
	} {
		got := linuxPathCommands(workerchan.LinuxServiceUse{Certificate: "/srv/tls/a.pem", CertFile: tt.cert, Key: "/srv/tls/a.key", KeyFile: tt.key})
		if !slices.Equal(got, []string{tt.want}) {
			t.Errorf("%q, want %q", got, tt.want)
		}
	}
}

// An agent that does not know a grant's command would reload or restart the
// unit itself. This is how the releases before the command read the file.
func TestLinuxOwnGrantsAreUnknownToAnEarlierAgent(t *testing.T) {
	t.Parallel()
	const gitlab, vpn, web = "gitlab-runsvdir.service", "openvpn-server@site.service", "vernimp-container@web.service"
	config := linuxConfig{Server: "https://vernimp.example.test", Hostname: "host.example.test", Paths: []string{"/certs"}, Units: map[string]linuxUnit{
		"nginx.service": {Profile: linuxbinding.Nginx, Action: "reload"},
		gitlab:          {Profile: linuxbinding.Generic, Action: "reload", Test: []string{"/opt/gitlab/embedded/sbin/nginx", "-t"}, Service: "gitlab"},
		vpn:             {Profile: linuxbinding.Unchecked, Action: "restart", Test: []string{linuxSystemctl, "is-active", "--quiet", "--", vpn}},
		web:             {Profile: linuxbinding.Generic, Action: "restart", Container: &linuxContainer{ID: strings.Repeat("a", 64)}},
	}}
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var earlier struct {
		Server string `json:"server"`
		Units  map[string]struct {
			Profile string   `json:"profile"`
			Action  string   `json:"action"`
			Test    []string `json:"test"`
		} `json:"units"`
	}
	if err := json.Unmarshal(raw, &earlier); err != nil || earlier.Server != config.Server || len(earlier.Units) != 1 || earlier.Units["nginx.service"].Action != "reload" {
		t.Fatalf("an earlier agent reads %+v, %v", earlier, err)
	}
	var again linuxConfig
	if err := json.Unmarshal(raw, &again); err != nil || !reflect.DeepEqual(again, config) {
		t.Fatalf("read back %+v, %v", again, err)
	}
	if got := again.advertise("amd64"); !slices.Equal(got.Units, []string{gitlab, "nginx.service", vpn, web}) || !slices.Equal(got.UncheckedUnits, []string{vpn}) {
		t.Fatalf("advertised %+v", got)
	}

	// This agent treats the grant of a later one in the same way.
	id := strings.Repeat("a", 64)
	for label, entry := range map[string]string{
		"later command":       `{"profile":"generic_unit","action":"reload","later":{"name":"x"}}`,
		"later restriction":   `{"profile":"generic_unit","action":"restart","container":{"id":"` + id + `","only_at_night":true}}`,
		"later service":       `{"profile":"generic_unit","action":"reload","service":"later"}`,
		"no command":          `{"profile":"generic_unit","action":"reload","test":["/bin/true"]}`,
		"container by signal": `{"profile":"generic_unit","action":"reload","container":{"id":"` + id + `"}}`,
		"another shape":       `["x"]`,
	} {
		var got linuxConfig
		text := `{"server":"https://vernimp.example.test","hostname":"host.example.test","paths":[],"units":{"nginx.service":{"profile":"nginx","action":"reload"}},"own_units":{"vernimp-container@web.service":` + entry + `}}`
		if err := json.Unmarshal([]byte(text), &got); err != nil || got.validate() != nil || len(got.Units) != 1 || got.Units["nginx.service"].Profile != linuxbinding.Nginx {
			t.Errorf("%s: %+v, %v", label, got.Units, err)
		}
	}
}

// linuxTestEngine stands in for Docker. It restarts what it is told to, as the
// daemon does: a container that does not run is started.
type linuxTestEngine struct {
	t                                   *testing.T
	clock                               *clock.Fake
	id, name, labels, mounts            string
	config                              string // more settings of the container
	running, paused, restarting         bool
	finished                            time.Time
	survive                             func() bool
	seen                                []string
	restarts                            int
	refuse                              bool
	replaceBefore, replaceAfter, silent bool
}

func (e *linuxTestEngine) show(_ context.Context, args []string) ([]byte, error) {
	if len(args) != 7 || !slices.Equal(args[:5], []string{"/usr/bin/docker", "--host", "unix:///run/docker.sock", "container", "inspect"}) || args[5] != "--" {
		e.t.Errorf("unexpected command %q", args)
	}
	if e.silent || args[6] != e.name && !strings.HasPrefix(e.id, args[6]) {
		return nil, errors.New("exit status 1")
	}
	return fmt.Appendf(nil, `[{"Id":%q,"Name":"/%s","State":{"Status":"x","Running":%t,"Paused":%t,"Restarting":%t,"Dead":false,"FinishedAt":%q},`+
		`"Config":{"Image":"example.test/web:1","Env":["PASSWORD=invented"],"Labels":{%s}%s},"Mounts":[%s]}]`,
		e.id, e.name, e.running, e.paused, e.restarting, e.finished.Format(time.RFC3339Nano), e.labels, e.config, e.mounts), nil
}

func (e *linuxTestEngine) run(_ context.Context, args []string) error {
	if len(args) != 7 || !slices.Equal(args[:5], []string{"/usr/bin/docker", "--host", "unix:///run/docker.sock", "container", "restart"}) || args[5] != "--" || args[6] != e.id {
		e.t.Errorf("unexpected command %q", args)
	}
	if e.refuse {
		return errors.New("exit status 1")
	}
	e.restarts++
	e.clock.Advance(time.Second)
	e.finished, e.restarting = e.clock.Now(), false
	e.running = e.survive == nil || e.survive()
	return nil
}

const linuxTestBind = `{"Type":"bind","Source":"/certs","Destination":"/etc/tls"}`

func linuxTestContainer(t *testing.T) (*linuxTestEngine, linuxContainers, linuxFiles) {
	t.Helper()
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	e := &linuxTestEngine{t: t, clock: c, id: strings.Repeat("ab", 32), name: "web", mounts: linuxTestBind, running: true}
	s := newLinuxFileTest(t)
	return e, linuxContainers{clock: linuxLockTestClock{c}, state: s.state, root: s.state, show: e.show, run: e.run}, s
}

// The rule for the container behind a name, at the check and at the restart.
func TestLinuxContainerIsTheOneThatWasAllowed(t *testing.T) {
	t.Parallel()
	const unit = "vernimp-container@web.service"
	compose := func(project, service string) string {
		return `"com.docker.compose.project":"` + project + `","com.docker.compose.service":"` + service + `"`
	}
	other := strings.Repeat("cd", 32)
	for label, tt := range map[string]struct {
		before, after func(*linuxTestEngine)
		cause         string // empty if the container is restarted
	}{
		"unchanged":                 {},
		"recreated by Compose":      {func(e *linuxTestEngine) { e.labels = compose("shop", "web") }, func(e *linuxTestEngine) { e.id = other }, ""},
		"recreated without Compose": {nil, func(e *linuxTestEngine) { e.id = other }, "not the container"},
		"another project":           {func(e *linuxTestEngine) { e.labels = compose("shop", "web") }, func(e *linuxTestEngine) { e.labels = compose("blog", "web") }, "not the container"},
		"another service":           {func(e *linuxTestEngine) { e.labels = compose("shop", "web") }, func(e *linuxTestEngine) { e.labels = compose("shop", "db") }, "not the container"},
		"no longer Compose":         {func(e *linuxTestEngine) { e.labels = compose("shop", "web") }, func(e *linuxTestEngine) { e.labels = "" }, "not the container"},
		"Compose takes the name":    {nil, func(e *linuxTestEngine) { e.id, e.labels = other, compose("shop", "web") }, "not the container"},
		"single run":                {func(e *linuxTestEngine) { e.labels = compose("shop", "web") }, func(e *linuxTestEngine) { e.labels += `,"com.docker.compose.oneoff":"True"` }, "single run"},
		"renamed":                   {nil, func(e *linuxTestEngine) { e.name = "web-old" }, "does not know"},
		"removed":                   {nil, func(e *linuxTestEngine) { e.silent = true }, "does not know"},
		"stopped":                   {nil, func(e *linuxTestEngine) { e.running = false }, "does not run"},
		"paused":                    {nil, func(e *linuxTestEngine) { e.paused = true }, "does not run"},
		"restarts again and again":  {nil, func(e *linuxTestEngine) { e.restarting = true }, ""},
		"now part of Swarm":         {nil, func(e *linuxTestEngine) { e.labels = `"com.docker.swarm.task.id":"x"` }, "Swarm"},
		"slow to stop":              {nil, func(e *linuxTestEngine) { e.config = `,"StopTimeout":120` }, "15 seconds"},
		"named volume":              {nil, func(e *linuxTestEngine) { e.mounts = strings.Replace(linuxTestBind, "bind", "volume", 1) }, "bind mount"},
		"no mount":                  {nil, func(e *linuxTestEngine) { e.mounts = "" }, "bind mount"},
		"file mounted alone":        {nil, func(e *linuxTestEngine) { e.mounts = strings.Replace(linuxTestBind, "/certs", "/certs/leaf.pem", 1) }, ""},
		"other file mounted alone":  {nil, func(e *linuxTestEngine) { e.mounts = strings.Replace(linuxTestBind, "/certs", "/certs/other.pem", 1) }, "bind mount"},
		"covered by a volume": {nil, func(e *linuxTestEngine) {
			e.mounts = linuxTestBind + `,{"Type":"volume","Source":"/v","Destination":"/etc/tls/leaf.pem"}`
		}, "bind mount"},
	} {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			e, containers, s := linuxTestContainer(t)
			if tt.before != nil {
				tt.before(e)
			}
			grant, err := containers.allow(t.Context(), unit, false)
			if err != nil || !grant.containerGrant(unit) {
				t.Fatalf("%+v, %v", grant, err)
			}
			if tt.after != nil {
				tt.after(e)
			}
			tx := linuxTransaction{Binding: "test", From: "a", To: "b", Unit: unit, Changes: []linuxChange{{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}}}
			for _, activate := range []bool{false, true} {
				tx.Phase = map[bool]string{false: "writing", true: "activating"}[activate]
				if err := linuxWriteJSON(s.pending(), tx); err != nil {
					t.Fatal(err)
				}
				var out strings.Builder
				err := containers.step(t.Context(), unit, *grant.Container, activate, &out)
				if tt.cause == "" && err != nil || tt.cause != "" && (err == nil || !strings.Contains(out.String(), tt.cause)) || strings.Contains(out.String(), "invented") {
					t.Fatalf("restart %t: %v, %q", activate, err, out.String())
				}
			}
			if want := map[bool]int{true: 1}[tt.cause == ""]; e.restarts != want {
				t.Fatalf("%d restarts, want %d", e.restarts, want)
			}
		})
	}
}

// Docker takes the start of an ID in place of a name.
func TestLinuxContainerNameIsNotAnID(t *testing.T) {
	t.Parallel()
	_, containers, _ := linuxTestContainer(t)
	if got, err := containers.allow(t.Context(), "vernimp-container@abab.service", false); err == nil || !strings.Contains(err.Error(), "does not know") {
		t.Fatalf("%+v, %v", got, err)
	}
}

// The whole delivery: files, check, restart, and the way back.
func TestLinuxDeliveryRestartsOneContainer(t *testing.T) {
	t.Parallel()
	const unit = "vernimp-container@web.service"
	exit := linuxCommand(t.Context(), []string{"/bin/false"})
	setup := func(t *testing.T) (*linuxTestEngine, linuxFiles, linuxUnit, func(from, to string) error, func() string) {
		e, containers, s := linuxTestContainer(t)
		grant, err := containers.allow(t.Context(), unit, false)
		if err != nil {
			t.Fatal(err)
		}
		config := linuxConfig{Units: map[string]linuxUnit{unit: grant, "db.service": {Profile: linuxbinding.Generic, Action: "restart", Test: []string{"/bin/true"}}}}
		file := filepath.Join(s.state, "certs", "leaf.pem")
		if err := os.WriteFile(file, []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
		live := func() string { data, _ := os.ReadFile(file); return string(data) }
		// The start job of the root service ends with the result of the step.
		s.run = func(ctx context.Context, args []string) error {
			instance, ok := strings.CutPrefix(args[len(args)-1], linuxConfigTestPrefix)
			if !ok || !slices.Equal(args[:4], []string{linuxSystemctl, "--no-ask-password", "start", "--"}) {
				t.Errorf("the agent ran %q", args)
				return exit
			}
			name, activate := config.containerStep(strings.TrimSuffix(instance, ".service"))
			if name != unit {
				t.Errorf("instance of %q", name)
				return exit
			}
			var out strings.Builder
			err := containers.step(ctx, name, *config.Units[name].Container, activate, &out)
			e.seen = append(e.seen, fmt.Sprintf("%t %s %s", activate, live(), strings.TrimSpace(out.String())))
			if err != nil {
				return exit
			}
			return nil
		}
		deliver := func(from, to string) error {
			tx := linuxTransaction{Binding: "test", From: from, To: to, Changes: []linuxChange{{Path: "/certs/leaf.pem", Before: linuxTestSnapshot(from), After: linuxTestSnapshot(to)}}}
			return s.apply(t.Context(), tx, unit, grant)
		}
		return e, s, grant, deliver, live
	}

	t.Run("delivered and taken back", func(t *testing.T) {
		t.Parallel()
		e, _, _, deliver, live := setup(t)
		if err := deliver("old", "new"); err != nil || live() != "new" || e.restarts != 1 {
			t.Fatalf("%v, %q, %d restarts: %q", err, live(), e.restarts, e.seen)
		}
		if err := deliver("new", "old"); err != nil || live() != "old" || e.restarts != 2 {
			t.Fatalf("%v, %q, %d restarts: %q", err, live(), e.restarts, e.seen)
		}
	})
	t.Run("stopped container stays stopped", func(t *testing.T) {
		t.Parallel()
		e, s, _, deliver, live := setup(t)
		e.running, e.finished = false, e.clock.Now()
		if err := deliver("old", "new"); !errors.Is(err, errLinuxContainer) || live() != "old" || e.restarts != 0 || s.reconcile() != nil {
			t.Fatalf("%v, %q, %d restarts: %q", err, live(), e.restarts, e.seen)
		}
		if !workerchan.KnownReason(linuxFailure(errLinuxContainer, "")) {
			t.Fatal("the server has no name for the reason")
		}
	})
	t.Run("container ends with the new file", func(t *testing.T) {
		t.Parallel()
		e, s, _, deliver, live := setup(t)
		e.survive = func() bool { return live() == "old" }
		if err := deliver("old", "new"); !errors.Is(err, errLinuxActivation) || live() != "old" || !e.running || e.restarts != 2 || s.reconcile() != nil {
			t.Fatalf("%v, %q, %d restarts: %q", err, live(), e.restarts, e.seen)
		}
	})
	t.Run("the way back fails too", func(t *testing.T) {
		t.Parallel()
		e, s, _, deliver, live := setup(t)
		e.refuse = true
		if err := deliver("old", "new"); !errors.Is(err, errLinuxUnknown) || live() != "old" || !errors.Is(s.reconcile(), errLinuxUnknown) {
			t.Fatalf("%v, %q: %q", err, live(), e.seen)
		}
	})
	// The restart looked good, the container ended a little later and the live
	// check failed. Only the rollback may start it.
	for label, tt := range map[string]struct {
		after    time.Duration
		from, to string
		want     error
	}{
		"rollback of a container that ended":         {20 * time.Second, "new", "old", nil},
		"rollback after somebody stopped it":         {5 * time.Minute, "new", "old", errLinuxContainer},
		"another delivery to a container that ended": {20 * time.Second, "new", "next", errLinuxContainer},
	} {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			e, _, _, deliver, live := setup(t)
			if err := deliver("old", "new"); err != nil {
				t.Fatal(err)
			}
			e.clock.Advance(tt.after)
			e.running, e.finished = false, e.clock.Now()
			e.clock.Advance(time.Hour)
			if err := deliver(tt.from, tt.to); !errors.Is(err, tt.want) || e.running != (tt.want == nil) || tt.want == nil && live() != tt.to || tt.want != nil && live() != tt.from {
				t.Fatalf("%v, %q, running %t: %q", err, live(), e.running, e.seen)
			}
		})
	}
	t.Run("nothing waits for the step", func(t *testing.T) {
		t.Parallel()
		e, containers, s := linuxTestContainer(t)
		grant, err := containers.allow(t.Context(), unit, false)
		if err != nil {
			t.Fatal(err)
		}
		tx := linuxTransaction{Binding: "test", Phase: "activating", Unit: "db.service", Changes: []linuxChange{{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}}}
		for range 2 {
			if err := containers.step(t.Context(), unit, *grant.Container, true, io.Discard); !errors.Is(err, errLinuxActivation) || e.restarts != 0 {
				t.Fatalf("%v, %d restarts", err, e.restarts)
			}
			if err := linuxWriteJSON(s.pending(), tx); err != nil { // of another unit
				t.Fatal(err)
			}
		}
	})
}

func TestLinuxQuadletIsRestartedThroughItsUnit(t *testing.T) {
	t.Parallel()
	const unit = "web.service"
	show := []string{linuxSystemctl, "--no-ask-password", "show", "--property=LoadState,ActiveState,SubState,SourcePath", "--", unit}
	for label, tt := range map[string]struct {
		definition, source, state string
		after                     string // state after a restart
		denied                    bool   // no grant at all
		want                      error
	}{
		"running":              {state: "active\nSubState=running", after: "active\nSubState=running"},
		"in a restart loop":    {state: "activating\nSubState=auto-restart", after: "active\nSubState=running"},
		"stopped":              {state: "inactive\nSubState=dead", want: errLinuxContainer},
		"failed on its own":    {state: "failed\nSubState=failed", want: errLinuxContainer},
		"fails with new files": {state: "active\nSubState=running", after: "failed\nSubState=failed", want: errLinuxActivation},
		"not a Quadlet":        {source: "/etc/systemd/system/web.service", state: "active\nSubState=running", denied: true},
		"rootless definition":  {source: "/etc/containers/systemd/users/web.container", state: "active\nSubState=running", denied: true},
		"another unit name":    {definition: "[Container]\nServiceName=other\nVolume=/certs:/tls\n", state: "active\nSubState=running", denied: true},
		"files not mounted":    {definition: "[Container]\nVolume=/srv:/tls\n", state: "active\nSubState=running", want: errLinuxContainer},
	} {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			_, containers, s := linuxTestContainer(t)
			if tt.source == "" {
				tt.source = "/etc/containers/systemd/web.container"
			}
			if tt.definition == "" {
				tt.definition = "[Unit]\nDescription=Web\n[Container]\nImage=example.test/web\nVolume=/certs:/tls:ro\n"
			}
			file := filepath.Join(s.state, tt.source)
			if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(tt.definition), 0600); err != nil {
				t.Fatal(err)
			}
			state, restarts := tt.state, 0
			containers.show = func(_ context.Context, args []string) ([]byte, error) {
				if !slices.Equal(args, show) {
					t.Errorf("unexpected command %q", args)
				}
				return []byte("LoadState=loaded\nSourcePath=" + tt.source + "\nActiveState=" + state + "\n"), nil
			}
			containers.run = func(_ context.Context, args []string) error {
				if !slices.Equal(args, []string{linuxSystemctl, "--no-ask-password", "restart", "--", unit}) {
					t.Errorf("unexpected command %q", args)
				}
				restarts++
				state = tt.after
				return nil
			}
			grant, err := containers.allow(t.Context(), unit, true)
			if tt.denied {
				if err == nil {
					t.Fatalf("allowed as %+v", grant.Container)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tx := linuxTransaction{Binding: "test", From: "a", To: "b", Phase: "writing", Unit: unit, Changes: []linuxChange{{Path: "/certs/leaf.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}}}
			step := func(activate bool) error {
				if err := linuxWriteJSON(s.pending(), tx); err != nil {
					t.Fatal(err)
				}
				return containers.step(t.Context(), unit, *grant.Container, activate, io.Discard)
			}
			err = step(false)
			if err == nil {
				tx.Phase = "activating"
				err = step(true)
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if tt.want == errLinuxActivation {
				// The unit failed because of the delivery, so the way back runs.
				tt.after = "active\nSubState=running"
				if err := step(true); err != nil || restarts != 2 {
					t.Fatalf("the way back: %v after %d restarts", err, restarts)
				}
			}
		})
	}
}

func TestLinuxContainerGrantsAreExact(t *testing.T) {
	t.Parallel()
	id := strings.Repeat("a", 64)
	base := func() linuxUnit {
		return linuxUnit{Profile: linuxbinding.Generic, Action: "restart", Container: &linuxContainer{ID: id}}
	}
	for label, change := range map[string]func(*linuxUnit, *string){
		"reload":              func(u *linuxUnit, _ *string) { u.Action = "reload" },
		"profile":             func(u *linuxUnit, _ *string) { u.Profile = linuxbinding.PFXUnit },
		"own test":            func(u *linuxUnit, _ *string) { u.Test = []string{"/bin/true"} },
		"service of the list": func(u *linuxUnit, _ *string) { u.Service = "gitlab" },
		"short ID":            func(u *linuxUnit, _ *string) { u.Container.ID = "aaaa" },
		"no ID":               func(u *linuxUnit, _ *string) { u.Container.ID = "" },
		"half a project":      func(u *linuxUnit, _ *string) { u.Container.Project = "shop" },
		"engine as unit":      func(_ *linuxUnit, n *string) { *n = "docker.service" },
		"no container":        func(u *linuxUnit, _ *string) { u.Container, u.Test = nil, []string{"/bin/true"} },
		"Quadlet with ID": func(u *linuxUnit, n *string) {
			u.Container.Quadlet, *n = "/etc/containers/systemd/web.container", "web.service"
		},
		"Quadlet elsewhere": func(u *linuxUnit, n *string) {
			u.Container, *n = &linuxContainer{Quadlet: "/srv/web.container"}, "web.service"
		},
		"Quadlet template": func(u *linuxUnit, n *string) {
			u.Container, *n = &linuxContainer{Quadlet: "/etc/containers/systemd/web@.container"}, "web@1.service"
		},
	} {
		unit, name := base(), "vernimp-container@web.service"
		config := linuxConfig{Server: "https://vernimp.example.test", Hostname: "host.example.test", Units: map[string]linuxUnit{name: unit}}
		if err := config.validate(); err != nil {
			t.Fatal(err)
		}
		change(&unit, &name)
		config.Units = map[string]linuxUnit{name: unit}
		if err := config.validate(); !errors.Is(err, errLinuxUnit) {
			t.Errorf("%s: %v", label, err)
		}
	}
	// The instance of a container is no configuration test of a unit.
	config := linuxConfig{Units: map[string]linuxUnit{"vernimp-container@web.service": base()}}
	if _, err := config.configTestArgs(linuxConfigTestInstance("vernimp-container@web.service")); !errors.Is(err, errLinuxUnit) {
		t.Fatal("a container was given a test command")
	}
	if name, _ := config.containerStep(linuxConfigTestInstance("vernimp-container@db.service")); name != "" {
		t.Fatalf("found %q", name)
	}
	for _, args := range [][]string{{"--container", "-web"}, {"--container", "a/b"}, {"--container", "web;id"}, {"--container", strings.Repeat("a", 84)}, {"--container", "web", "--action", "reload"},
		{"--container", "web", "--quadlet", "web.service"}, {"--container", "web", "--unit", "web.service"}, {"--container", "web", "/bin/sh"}, {"--quadlet", "web@1.service"}, {"--quadlet", "../web.service"}, {"--container", "web", "--uids", "5"}} {
		if err := linuxSystemHost.allow(t.Context(), clock.Real(), args, io.Discard); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Errorf("%q: %v", args, err)
		}
	}
}

// Harbor copies the files itself, so only the files can be prepared.
func TestLinuxHarborReportsWhatItsFilesNeed(t *testing.T) {
	t.Parallel()
	d, _ := linuxServiceHost(t)
	for cert, want := range map[string][]string{
		"/certs/app.pem":    {"container"},
		"/srv/tls/site.pem": {"container", "path_not_allowed"},
		"/etc/ssl/site.pem": {"container", "shared_directory"},
		"/certs/app.cfg":    {"container", "file_extension"},
	} {
		use := linuxservices.Use{Cert: cert, Key: "/certs/app.key", Layout: linuxservices.LayoutPEM, State: linuxservices.StateRead}
		if kind, got := d.serviceBlockers(linuxservices.Found{Service: linuxservices.Lookup("harbor")}, use); kind != "" || !slices.Equal(got, want) {
			t.Errorf("%s: %q, %q, want %q", cert, kind, got, want)
		}
	}
}

func TestLinuxContainerBlockers(t *testing.T) {
	t.Parallel()
	d, _ := linuxServiceHost(t)
	row := linuxservices.Lookup("containers")
	id := strings.Repeat("a", 64)
	const unit = "vernimp-container@web.service"
	for label, tt := range map[string]struct {
		grant  *linuxContainer
		origin linuxservices.Container
		want   []string
	}{
		"not allowed":        {nil, linuxservices.Container{Unit: unit, ID: id}, []string{"unit_not_allowed"}},
		"allowed":            {&linuxContainer{ID: id}, linuxservices.Container{Unit: unit, ID: id}, nil},
		"another container":  {&linuxContainer{ID: strings.Repeat("b", 64)}, linuxservices.Container{Unit: unit, ID: id}, []string{"container_changed"}},
		"recreated":          {&linuxContainer{ID: strings.Repeat("b", 64), Project: "shop", Service: "web"}, linuxservices.Container{Unit: unit, ID: id, Project: "shop", Service: "web"}, nil},
		"stopped":            {&linuxContainer{ID: id}, linuxservices.Container{Unit: unit, ID: id, Blocker: "container_stopped"}, []string{"container_stopped"}},
		"allowed as Quadlet": {&linuxContainer{Quadlet: "/etc/containers/systemd/web.container"}, linuxservices.Container{Unit: "web.service", Quadlet: "/etc/containers/systemd/web.container"}, nil},
	} {
		d.units = map[string]linuxUnit{}
		if tt.grant != nil {
			d.units[tt.origin.Unit] = linuxUnit{Profile: linuxbinding.Generic, Action: "restart", Container: tt.grant}
		}
		use := linuxservices.Use{Cert: "/certs/app.pem", Key: "/certs/app.key", Layout: linuxservices.LayoutPEM, Container: "web", Origin: &tt.origin}
		// The unit of the row is Docker itself, which a delivery never touches.
		if _, got := d.serviceBlockers(linuxservices.Found{Service: row, Unit: "docker.service", Running: true}, use); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %q, want %q", label, got, tt.want)
		}
	}
	for _, name := range []string{"docker.service", "podman.service"} {
		if got, err := linuxServiceGrant(row, name, "", "", func([]string) bool { return true }); err == nil {
			t.Errorf("%s was allowed as %+v", name, got)
		}
	}
	// The list on the host names the command for the one container.
	config := filepath.Join(d.files.scope.root, "/var/lib/docker/containers/a/config.v2.json")
	if err := os.MkdirAll(filepath.Dir(config), 0700); err != nil {
		t.Fatal(err)
	}
	text := `{"ID":"` + id + `","Name":"/web","State":{"Running":true},"Config":{"Labels":{}},"MountPoints":{"/tls":{"Type":"bind","Source":"/certs"}}}`
	if err := os.WriteFile(config, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	d.units = nil
	var out strings.Builder
	if err := linuxServicesCommand(t.Context(), d, nil, &out); err != nil || !strings.Contains(out.String(), "sudo vernimp-agent allow --container web\n") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	d.units = map[string]linuxUnit{unit: {Profile: linuxbinding.Generic, Action: "restart", Container: &linuxContainer{ID: id}}}
	out.Reset()
	if err := linuxServicesCommand(t.Context(), d, nil, &out); err != nil || !strings.Contains(out.String(), "A delivery restarts this container") || strings.Contains(out.String(), "allow --container") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	report, _ := d.serviceReport(t.Context())
	i := slices.IndexFunc(report.Services, func(s workerchan.LinuxService) bool { return s.ID == "containers" })
	if i < 0 || !report.Valid() || report.Services[i].Uses[0].Unit != unit || report.Services[i].Uses[0].Container != "web" {
		t.Fatalf("report: %+v", report.Services)
	}
}

type testRoot struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestRoot(t *testing.T, name string, now time.Time) testRoot {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testRoot{testCertificate(t, &x509.Certificate{Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, testRoot{key: key}, key), key}
}

// testCertificate signs template with the root, or with itself for a new root.
func testCertificate(t *testing.T, template *x509.Certificate, root testRoot, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = serial
	parent := root.cert
	if parent == nil {
		parent = template
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), root.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// wrongClock is the clock of a host beside that of the server.
type wrongClock struct {
	*clock.Fake
	off time.Duration
}

func (c *wrongClock) Now() time.Time { return c.Fake.Now().Add(c.off) }

// The clock of the host is wrong. What the server issues is then not valid at the
// host's time, and nothing of that ends the service: it keeps what it has, says
// how far off the clock is, and goes on by itself once the time is right.
func TestLinuxAgentWithAWrongClock(t *testing.T) {
	server := clock.NewFake(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	host := &wrongClock{Fake: server}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const name = "a0123456789abcdef0123456789abcdef.agents.vernimp.invalid"
	shared, tenant := newTestRoot(t, "installation", server.Now()), newTestRoot(t, name, server.Now().Add(-24*time.Hour))
	stranger := newTestRoot(t, "another", server.Now().Add(-24*time.Hour))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	issue := func(root testRoot) *x509.Certificate {
		return testCertificate(t, &x509.Certificate{Subject: pkix.Name{CommonName: "wrk_test"}, NotBefore: server.Now().Add(-5 * time.Minute), NotAfter: server.Now().Add(30 * 24 * time.Hour),
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, root, key)
	}
	serve := func(root testRoot, name string, from time.Time) *tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		check(err)
		x := &x509.Certificate{NotBefore: from, NotAfter: from.AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if name == "" {
			x.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		} else {
			x.DNSNames = []string{name}
		}
		return &tls.Certificate{Certificate: [][]byte{testCertificate(t, x, root, k).Raw}, PrivateKey: k}
	}
	var ordinary, own *tls.Certificate
	var issuer testRoot
	var said []string // time and root of each poll
	listener := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", server.Now().Format(http.TimeFormat))
		switch strings.TrimPrefix(r.URL.Path, "/worker/v1/") {
		case "poll":
			if !server.Now().Before(r.TLS.PeerCertificates[0].NotAfter) {
				w.WriteHeader(401)
				return
			}
			at, err := time.Parse(time.RFC3339, r.Header.Get("Vernimp-Agent-Time"))
			if err != nil {
				t.Error(err)
			}
			said = append(said, fmt.Sprintf("%s %v", r.Header.Get("Vernimp-Agent-Root"), at.Sub(server.Now())))
			w.Header().Set("Vernimp-Agent-Root", base64.StdEncoding.EncodeToString(tenant.cert.Raw))
			w.WriteHeader(204)
		case "renew":
			if r.Header.Get("Vernimp-Agent-Time") == "" {
				t.Error("a renewal without the time of the host")
			}
			leaf := issue(issuer)
			_ = json.NewEncoder(w).Encode(workerchan.Certificate{ID: "wrk_test", State: "active", DER: leaf.Raw, NotAfter: leaf.NotAfter})
		}
	}))
	listener.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		cert := ordinary
		if h.ServerName == name {
			cert = own
		}
		return &tls.Config{ClientAuth: tls.RequestClientCert, Time: server.Now, Certificates: []tls.Certificate{*cert}}, nil
	}}
	listener.StartTLS()
	t.Cleanup(listener.Close)

	var state string
	var first *x509.Certificate
	var loop *Loop
	start := func(ended bool, off time.Duration) {
		t.Helper()
		ordinary, own, issuer, said, state = serve(shared, "", server.Now().Add(-24*time.Hour)), serve(tenant, name, server.Now().Add(-24*time.Hour)), shared, nil, t.TempDir()
		first = issue(shared)
		if ended {
			server.Advance(30 * 24 * time.Hour)
		}
		host.off = off
		id := linuxIdentity{ID: "wrk_test", Certificate: first.Raw, Expiry: first.NotAfter}
		check(linuxWriteJSON(filepath.Join(state, "identity.json"), id))
		wire, err := openLinuxTransport(t.Context(), host, linuxConfig{Server: listener.URL}, state, pki.EncodeCertificatesPEM(shared.cert), key, id)
		check(err)
		t.Cleanup(func() { wire.client.CloseIdleConnections() })
		loop = NewLoop(host, wire.exchange, "1.2.3", Reply{Expiry: id.Expiry})
		loop.root = "ready"
	}
	cycle := func() {
		t.Helper()
		delay, err := loop.cycle(t.Context())
		if err != nil || delay > authInterval {
			t.Fatalf("the service ends or waits too long: %v %v", delay, err)
		}
	}
	keeps := func() {
		t.Helper()
		var id linuxIdentity
		check(linuxLoadJSON(filepath.Join(state, "identity.json"), &id))
		if len(id.Root) != 0 || !slices.Equal(id.Certificate, first.Raw) {
			t.Fatal("the old identity was not kept")
		}
	}
	wrong := func(off time.Duration) {
		t.Helper()
		if got := loop.Status(); got.Condition != "clock_wrong" || got.ClockOff() != off {
			t.Fatalf("%s, off by %v, want %v", got.Condition, got.ClockOff(), off)
		}
	}
	right := func() {
		t.Helper()
		var id linuxIdentity
		check(linuxLoadJSON(filepath.Join(state, "identity.json"), &id))
		if got := loop.Status(); got.Condition != "connected" || got.ClockOff() != 0 || slices.Equal(id.Certificate, first.Raw) {
			t.Fatalf("not back: %s %v", got.Condition, got.ClockOff())
		}
	}

	for _, off := range []time.Duration{-2 * time.Hour, 40 * 24 * time.Hour} { // behind, and far enough ahead that the new one has ended
		start(true, off)
		for range 3 {
			cycle()
			keeps()
			wrong(off)
		}
		host.off = 0
		cycle()
		cycle()
		right()
	}

	// The time is so wrong that the server's own certificate is not valid: the
	// answer never comes, and what is known is the least it can be.
	start(true, -40*24*time.Hour)
	cycle()
	keeps()
	wrong(ordinaryStart(t, ordinary).Sub(host.Now()) * -1)

	// The trial of the tenant's root says what it is, and the work goes on.
	start(false, -2*time.Hour)
	issuer = tenant
	own = serve(tenant, name, server.Now())
	cycle()
	keeps()
	host.off += 2 * time.Minute // set right in small steps
	cycle()
	wrong(-2*time.Hour + 2*time.Minute)
	if !slices.Equal(said, []string{"ready -2h0m0s", "clock -1h58m0s"}) {
		t.Fatalf("said %q", said)
	}
	own = serve(tenant, name, server.Now().Add(-24*time.Hour)) // now only the new identity is not valid
	server.Advance(2 * time.Minute)
	host.off += 2 * time.Minute
	cycle()
	cycle()
	if said[len(said)-1] != "clock -1h56m0s" {
		t.Fatalf("said %q", said)
	}

	// Another issuer is no question of time.
	start(true, -2*time.Hour)
	issuer = stranger
	cycle() // refused, the next one asks for a new identity
	if _, err := loop.cycle(t.Context()); err == nil {
		t.Fatal("took an identity of another root")
	}
	start(false, -2*time.Hour)
	own = serve(stranger, name, server.Now())
	cycle()
	cycle()
	if said[len(said)-1] != "certificate -2h0m0s" {
		t.Fatalf("said %q", said)
	}
}

func ordinaryStart(t *testing.T, cert *tls.Certificate) time.Time {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.NotBefore
}

// A person at the host finds out from the command what the service waits for.
func TestLinuxStatusOfAnOutdatedIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.json")
	for _, x := range []struct {
		reply           Reply
		condition, text string
	}{
		{Reply{Status: 409}, "server_hold", "Compare and resume"},
		{Reply{Status: 401}, "authentication_refused", "refused"},
		{Reply{Failure: "clock", ClockOffset: -7200}, "clock_wrong", "2 hours behind"},
		{Reply{Failure: "clock", ClockOffset: 90000}, "clock_wrong", "25 hours ahead"},
		{Reply{Failure: "transport"}, "disconnected", "lost connection"},
		{Reply{Status: 200}, "connecting", ""},
	} {
		status := Status{Condition: "connected"}
		if err := linuxPublishIdentity(path, &status, x.reply, func(string) {}); err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		linuxDiagnosticStatus(&out, filepath.Dir(path))
		if status.Condition != x.condition || !strings.Contains(out.String(), x.text) {
			t.Errorf("%+v: %s %q", x.reply, status.Condition, out.String())
		}
	}
}

// The same after a poll: the next request can be five minutes away.
func TestLinuxStatusAfterARefusedPoll(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "status.json")
	for _, x := range []struct {
		reply           Reply
		condition, text string
	}{
		{Reply{Status: 401, ClockOffset: -7200}, "clock_wrong", "2 hours behind"},
		{Reply{Status: 401, ClockOffset: -600}, "authentication_refused", "refused"},
		{Reply{Status: 401}, "authentication_refused", "refused"},
		{Reply{Status: 403}, "authentication_refused", "refused"},
		{Reply{Status: 409}, "server_hold", "Compare and resume"},
		{Reply{Status: 503}, "disconnected", "lost connection"},
		{Reply{Failure: "clock", ClockOffset: -7200}, "clock_wrong", "2 hours behind"},
	} {
		status := Status{Condition: linuxPollCondition(x.reply, now.Add(time.Hour), now), ClockOffset: x.reply.ClockOffset}
		if err := linuxWriteJSON(path, status); err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		linuxDiagnosticStatus(&out, filepath.Dir(path))
		if status.Condition != x.condition || !strings.Contains(out.String(), x.text) {
			t.Errorf("%+v: %s %q", x.reply, status.Condition, out.String())
		}
	}
}

// The agent against a server with two roots, through every way in which the
// change can be interrupted. After each it is started again from its disk.
func TestLinuxAgentChangesItsRoot(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	const host = "a0123456789abcdef0123456789abcdef.agents.vernimp.invalid"
	shared, tenant := newTestRoot(t, "installation", c.Now()), newTestRoot(t, host, c.Now())
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	issue := func(root testRoot) *x509.Certificate {
		return testCertificate(t, &x509.Certificate{Subject: pkix.Name{CommonName: "wrk_test"}, NotBefore: c.Now().Add(-time.Minute), NotAfter: c.Now().Add(90 * 24 * time.Hour).Truncate(time.Second),
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, root, key)
	}
	serve := func(root testRoot, name string) *tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		check(err)
		x := &x509.Certificate{NotBefore: c.Now().Add(-time.Minute), NotAfter: c.Now().AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if name == "" {
			x.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		} else {
			x.DNSNames = []string{name}
		}
		return &tls.Certificate{Certificate: [][]byte{testCertificate(t, x, root, k).Raw}, PrivateKey: k}
	}
	ordinary, own := serve(shared, ""), serve(tenant, host)
	var says []string // what the agent said in its polls, with the root it used
	var mode string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		root, where := shared, "shared"
		if r.TLS.ServerName == host {
			if root, where = tenant, "own"; r.Host != host {
				w.WriteHeader(421)
				return
			}
		}
		signed := len(r.TLS.PeerCertificates) == 1 && r.TLS.PeerCertificates[0].CheckSignatureFrom(root.cert) == nil
		switch strings.TrimPrefix(r.URL.Path, "/worker/v1/") {
		case "poll":
			if !signed {
				w.WriteHeader(401)
				return
			}
			says = append(says, where+":"+r.Header.Get("Vernimp-Agent-Root"))
			if where == "shared" {
				w.Header().Set("Vernimp-Agent-Root", base64.StdEncoding.EncodeToString(tenant.cert.Raw))
			}
			w.WriteHeader(204)
		case "renew":
			switch mode {
			case "refused":
				w.WriteHeader(401)
				return
			case "lost":
				panic(http.ErrAbortHandler)
			case "wrong root":
				root = shared
			}
			leaf := issue(root)
			_ = json.NewEncoder(w).Encode(workerchan.Certificate{ID: "wrk_test", State: "active", DER: leaf.Raw, NotAfter: leaf.NotAfter})
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{*ordinary}, ClientAuth: tls.RequestClientCert, Time: c.Now, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if h.ServerName == host && mode != "intercepted" {
			return own, nil
		}
		return ordinary, nil
	}}
	server.StartTLS()
	t.Cleanup(server.Close)

	state := t.TempDir()
	first := issue(shared)
	check(linuxWriteJSON(filepath.Join(state, "identity.json"), linuxIdentity{ID: "wrk_test", Certificate: first.Raw, Expiry: first.NotAfter}))
	pinned := pki.EncodeCertificatesPEM(shared.cert)
	load := func() linuxIdentity {
		t.Helper()
		var id linuxIdentity
		check(linuxLoadJSON(filepath.Join(state, "identity.json"), &id))
		return id
	}
	start := func() (*linuxTransport, *Loop) {
		t.Helper()
		id := load()
		wire, err := openLinuxTransport(t.Context(), c, linuxConfig{Server: server.URL}, state, pinned, key, id)
		check(err)
		t.Cleanup(func() { wire.client.CloseIdleConnections() })
		loop := NewLoop(c, wire.exchange, "1.2.3", Reply{Expiry: id.Expiry})
		loop.root = "ready"
		return wire, loop
	}
	for _, x := range []struct{ mode, says string }{{"intercepted", "certificate"}, {"lost", "connection"}, {"refused", "refused"}, {"wrong root", "certificate"}} {
		mode, says = x.mode, nil
		_, loop := start()
		for range 2 {
			_, err := loop.cycle(t.Context())
			check(err)
		}
		if !slices.Equal(says, []string{"shared:ready", "shared:" + x.says}) {
			t.Fatalf("%s: said %q", x.mode, says)
		}
		if id := load(); len(id.Root) != 0 || !slices.Equal(id.Certificate, first.Raw) {
			t.Fatalf("%s: the stored identity changed", x.mode)
		}
	}
	// The answer came and could not be stored: the service ends and starts again
	// with what the disk has.
	mode, says = "", nil
	wire, loop := start()
	wire.state = filepath.Join(state, "missing")
	if _, err := loop.cycle(t.Context()); err == nil {
		t.Fatal("an identity that is not stored was taken over")
	}
	_, loop = start()
	_, err = loop.cycle(t.Context())
	check(err)
	if id := load(); !slices.Equal(id.Root, tenant.cert.Raw) {
		t.Fatal("the root was not stored with the identity")
	}
	_, err = loop.cycle(t.Context())
	check(err)
	_, loop = start()
	_, err = loop.cycle(t.Context())
	check(err)
	if !slices.Equal(says, []string{"shared:ready", "shared:ready", "own:ready", "own:ready"}) {
		t.Fatalf("said %q", says)
	}
	// Off until after the end of its identity: it stays with its tenant's root.
	c.Set(loop.expiry.Add(24 * time.Hour))
	_, loop = start()
	for range 2 {
		_, err = loop.cycle(t.Context())
		check(err)
	}
	if id := load(); says[len(says)-1] != "own:ready" || !slices.Equal(id.Root, tenant.cert.Raw) || !id.Expiry.After(c.Now()) {
		t.Fatal("did not come back over the tenant's root")
	}
	// A setup package that holds only the tenant's root.
	check(linuxWriteJSON(filepath.Join(state, "identity.json"), linuxIdentity{ID: "wrk_test", Certificate: load().Certificate, Expiry: load().Expiry}))
	pinned = pki.EncodeCertificatesPEM(tenant.cert)
	if wire, loop = start(); wire.host != host {
		t.Fatalf("asks for %q", wire.host)
	}
	_, err = loop.cycle(t.Context())
	check(err)
	check(os.WriteFile(filepath.Join(state, "identity.json"), []byte(`{"id":"wrk_test","root":"AAAA"}`), 0600))
	if _, err := openLinuxTransport(t.Context(), c, linuxConfig{Server: server.URL}, state, pinned, key, load()); err == nil {
		t.Fatal("a damaged root was replaced by the pinned one")
	}
}

// The setup of another server or address leaves the agent of a host as it is,
// unless a server there proves to be the one the agent belongs to.
func TestLinuxSetupLeavesTheAgentOfAnotherServer(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"pending", "active"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			a, c, server, _ := testLinuxWorkerListener(t)
			b, _, foreign, _ := testLinuxWorkerListener(t)
			var systemd systemdLog
			h := testLinuxHost(t, &systemd)
			version := "1.2.3"
			setup := func(ca *app.App, address, answers string) (string, error) {
				t.Helper()
				pin := pki.Fingerprint(ca.CA.Certificate())
				o := linuxInstallOptions{silent: answers == "", rootSHA256: pin, setup: writeSetup(t, setupJSON(t, map[string]any{"version": 1, "serverUrl": address,
					"rootPem": string(ca.CA.CertificatePEM()), "rootSha256": pin}))}
				in, out := io.Reader(refuseRead{t}), bytes.Buffer{}
				if answers != "" {
					in = strings.NewReader(answers)
				}
				systemd.calls = nil
				err := h.install(ctx, c, version, o, in, &out)
				return out.String() + fmt.Sprint(err), err
			}
			said, err := setup(a, server, "")
			if err != nil {
				t.Fatal(said)
			}
			admin := a.Service.As(lifecycle.Actor{ID: "admin", Role: authz.Admin})
			// works drives what the service does with the files of this host.
			works := func(action string) {
				t.Helper()
				c.Advance(time.Minute) // of the limit for one address
				config, err := h.config()
				check(err)
				key, id, err := linuxLoadIdentity(h.paths.state)
				check(err)
				root, err := os.ReadFile(h.paths.root)
				check(err)
				wire, err := openLinuxTransport(ctx, c, config, h.paths.state, root, key, id)
				check(err)
				defer wire.client.CloseIdleConnections()
				if action == "claim" && id.pending() {
					check(wire.checkReceipt(ctx, false))
					return
				}
				if r, err := wire.receiveIdentity(ctx, action); err != nil || r.Status != http.StatusOK {
					t.Fatalf("%s: %d %v", action, r.Status, err)
				}
			}
			adopt := func() {
				t.Helper()
				hosts, err := admin.ListWorkerHosts(ctx)
				check(err)
				_, err = admin.AdoptWorkerHost(ctx, hosts[0].ID, hosts[0].Fingerprint, "lab")
				check(err)
				config, err := h.config()
				check(err)
				key, id, err := linuxLoadIdentity(h.paths.state)
				check(err)
				wire, err := openLinuxTransport(ctx, c, config, h.paths.state, a.CA.CertificatePEM(), key, id)
				check(err)
				defer wire.client.CloseIdleConnections()
				if r, err := wire.receiveIdentity(ctx, "claim"); err != nil || r.Status != http.StatusOK {
					t.Fatalf("claim: %d %v", r.Status, err)
				}
			}
			action := "claim"
			if state == "active" {
				adopt()
				action = "renew"
			}
			files := func() map[string]string {
				t.Helper()
				out := map[string]string{}
				for _, dir := range []string{h.paths.state, h.paths.configDir, filepath.Dir(h.paths.launcher), h.paths.unitDir} {
					check(filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
						if err != nil || !d.Type().IsRegular() {
							return err
						}
						info, err := d.Info()
						if err != nil {
							return err
						}
						raw, err := os.ReadFile(path)
						out[path] = info.ModTime().String() + string(raw)
						return err
					}))
				}
				return out
			}
			closed := httptest.NewServer(nil)
			nobody := "https://" + closed.Listener.Addr().String()
			closed.Close()

			// A newer agent, so that anything written shows.
			version = "1.3.0"
			h.image = func() ([]byte, error) { return []byte("agent 1.3.0"), nil }
			before := files()
			differs := []string{linuxOtherRoot + " Nothing was changed.", "The agent:  " + server + ","}
			for _, x := range []struct {
				name    string
				ca      *app.App
				address string
				says    []string
			}{
				{"another customer at the same address", b, server, differs},
				{"another server", b, foreign, differs},
				{"another server that does not answer", b, nobody, differs},
				{"the same root and an address that does not answer", a, nobody, []string{server, "does not answer as the server of this agent", nobody}},
				{"the same root and the address of another server", a, foreign, []string{server, "does not answer as the server of this agent", foreign}},
			} {
				said, err := setup(x.ca, x.address, "")
				if err == nil || len(systemd.calls) != 0 || strings.Contains(said, "rm -rf") || !strings.Contains(said, "Nothing was changed") {
					t.Fatalf("%s: %s %v", x.name, said, systemd.calls)
				}
				for _, want := range x.says {
					if !strings.Contains(said, want) {
						t.Errorf("%s: says no %q in\n%s", x.name, want, said)
					}
				}
				if !maps.Equal(before, files()) {
					t.Fatalf("%s: something changed", x.name)
				}
			}
			works(action)

			// The same server under a second address.
			leaf, err := a.CA.IssueServer([]string{"127.0.0.1"}, c.Now(), 48*time.Hour)
			check(err)
			defer leaf.Key.Zero()
			pair, err := tls.X509KeyPair(leaf.CertPEM, leaf.Key.Reveal())
			check(err)
			second := httptest.NewUnstartedServer(a.API.WorkerHandler())
			second.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequestClientCert, Time: c.Now}
			second.StartTLS()
			t.Cleanup(second.Close)
			key, _, err := linuxLoadIdentity(h.paths.state)
			check(err)
			if said, err = setup(a, second.URL, ""); err != nil {
				t.Fatal(said)
			}
			config, err := h.config()
			check(err)
			same, _, err := linuxLoadIdentity(h.paths.state)
			check(err)
			if config.Server != second.URL || config.InstalledVersion != version || !same.Public().(*ecdsa.PublicKey).Equal(key.Public()) {
				t.Fatalf("did not go on at the new address: %+v", config)
			}
			works(action)

			// By hand it stops as well: a yes does not change the server.
			before = files()
			if said, err = setup(b, foreign, "yes\nyes\n"); err == nil || !strings.Contains(said, linuxOtherRoot+" Nothing was changed.") || !maps.Equal(before, files()) {
				t.Fatal(said)
			}
			works(action)

			// A damaged file is no reason to take the agent of another server, not
			// even after a yes. Without the root, nobody can tell whose agent it is.
			for _, damaged := range []string{h.paths.config, filepath.Join(h.paths.state, "identity.json"), h.paths.root} {
				whole, err := os.ReadFile(damaged)
				check(err)
				check(os.WriteFile(damaged, []byte("{"), 0600))
				before = files()
				says := []string{damaged, "Nothing was changed", "trusts another root certificate than this setup", linuxReleaseStep(false)}
				if damaged == h.paths.root {
					says[2] = "cannot tell which server the agent belongs to"
				}
				said, err = setup(b, foreign, "yes\nyes\n")
				if err == nil || len(systemd.calls) != 0 || !maps.Equal(before, files()) {
					t.Fatalf("%s: %s %v", damaged, said, systemd.calls)
				}
				for _, want := range says {
					if !strings.Contains(said, want) {
						t.Errorf("%s: says no %q in\n%s", damaged, want, said)
					}
				}
				check(os.WriteFile(damaged, whole, 0600))
			}
			works(action)

			// Missing units prove no uninstall.
			for _, unit := range h.paths.units() {
				check(os.Remove(unit))
			}
			if said, err = setup(b, foreign, ""); err == nil || strings.Contains(said, "not installed any more") || !strings.Contains(said, "by itself") {
				t.Fatal(said)
			}
			// An uninstall keeps the identity.
			check(h.uninstall(ctx, c, []string{"--silent"}, refuseRead{t}, io.Discard))
			if said, err = setup(b, foreign, ""); err == nil || !strings.Contains(said, linuxOtherRoot) || !strings.Contains(said, "The program of the agent is not installed any more") || !strings.Contains(said, linuxReleaseStep(true)) {
				t.Fatal(said)
			}
			// The two steps: release, then the setup again.
			check(h.release(ctx, c, []string{"--key", h.keyDigest()}, refuseRead{t}, io.Discard))
			if said, err := setup(b, foreign, ""); err != nil {
				t.Fatal(said)
			}
			joined, _, err := linuxLoadIdentity(h.paths.state)
			check(err)
			if joined.Public().(*ecdsa.PublicKey).Equal(key.Public()) {
				t.Fatal("kept the key of the other server")
			}
			works("claim")
		})
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// What the setup asks about can change while the question is open. The answer
// then stops nothing and writes nothing.
func TestLinuxSetupStopsWhenTheAgentChangesDuringItsQuestion(t *testing.T) {
	t.Parallel()
	identity := func(h linuxHost) string { return filepath.Join(h.paths.state, "identity.json") }
	other := func(h linuxHost) error {
		return errors.Join(h.directory(h.paths.state, true, true), os.WriteFile(identity(h), []byte("{}"), 0600))
	}
	for name, change := range map[string]func(linuxHost) error{
		"another agent":          other,
		"another root":           func(h linuxHost) error { return os.WriteFile(h.paths.root, []byte("other"), 0600) },
		"another configuration":  func(h linuxHost) error { return os.WriteFile(h.paths.config, []byte("{}"), 0600) },
		"a pipe":                 func(h linuxHost) error { return errors.Join(os.Remove(identity(h)), unix.Mkfifo(identity(h), 0600)) },
		"no identity any more":   func(h linuxHost) error { return os.Remove(identity(h)) },
		"an agent on a new host": other,
		"nothing, so it goes on": func(linuxHost) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, c, h, systemd, o := testLinuxSilentEnrollment(t, true)
			if name == "an agent on a new host" {
				h = testLinuxHost(t, systemd)
			}
			o.silent, systemd.calls = false, nil
			asked := false
			answer := readerFunc(func(p []byte) (int, error) {
				if asked {
					return 0, io.EOF
				}
				asked = true
				return copy(p, "yes\n"), change(h)
			})
			var out bytes.Buffer
			err := h.install(t.Context(), c, "1.3.0", o, answer, &out)
			if name == "nothing, so it goes on" {
				if err != nil || len(systemd.calls) == 0 {
					t.Fatalf("%s %v", out.String(), err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "changed while the setup was waiting. Nothing was changed") || len(systemd.calls) != 0 {
				t.Fatalf("%s %v %v", out.String(), err, systemd.calls)
			}
			if stored, err := h.config(); err == nil && stored.InstalledVersion != "1.2.3" {
				t.Fatal("wrote a new configuration")
			}
		})
	}
}

// Several customers share one address, and each has its own root. The setup of
// one never touches the agent of another, whether the listener proves both
// roots or not. It asks nobody. An agent that has not taken the root of its own
// customer yet looks the same, so the setup first says how it goes on by itself.
func TestLinuxSetupLeavesTheAgentOfAnotherTenant(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	const hostA, hostB = "a0123456789abcdef0123456789abcdef.agents.vernimp.invalid", "b0123456789abcdef0123456789abcdef.agents.vernimp.invalid"
	installation, a, b := newTestRoot(t, "installation", c.Now()), newTestRoot(t, hostA, c.Now()), newTestRoot(t, hostB, c.Now())
	leaf := func(root testRoot, name string) *tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		x := &x509.Certificate{NotBefore: c.Now().Add(-time.Minute), NotAfter: c.Now().AddDate(1, 0, 0), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{name},
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		return &tls.Certificate{Certificate: [][]byte{testCertificate(t, x, root, k).Raw}, PrivateKey: k}
	}
	for _, suspended := range []bool{false, true} {
		leaves := map[string]*tls.Certificate{"": leaf(installation, "installation.test"), hostA: leaf(a, hostA)}
		if !suspended {
			leaves[hostB] = leaf(b, hostB)
		}
		var asked atomic.Int32
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked.Add(1); http.NotFound(w, r) }))
		server.TLS = &tls.Config{Time: c.Now, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if leaf := leaves[hello.ServerName]; leaf != nil {
				return leaf, nil
			}
			return leaves[""], nil
		}}
		server.StartTLS()
		t.Cleanup(server.Close)
		for name, x := range map[string]struct {
			pinned, own testRoot // own: the agent changed to it by itself
			id          linuxIdentity
			setup       testRoot
		}{
			"waiting":                               {pinned: a, own: a, id: linuxIdentity{Receipt: "receipt"}, setup: b},
			"active":                                {pinned: a, own: a, id: linuxIdentity{ID: "wrk_test"}, setup: b},
			"active, changed to its root":           {pinned: installation, own: a, id: linuxIdentity{ID: "wrk_test", Root: a.cert.Raw}, setup: b},
			"changed, the root of the installation": {pinned: installation, own: a, id: linuxIdentity{ID: "wrk_test", Root: a.cert.Raw}, setup: installation},
			"never changed":                         {pinned: installation, own: installation, id: linuxIdentity{ID: "wrk_test"}, setup: b},
		} {
			var systemd systemdLog
			h := testLinuxHost(t, &systemd)
			for _, dir := range []string{h.paths.state, h.paths.configDir} {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			config := linuxConfig{Server: server.URL, Hostname: "linux.lab.test", Paths: []string{}, Units: map[string]linuxUnit{}, InstalledVersion: "1.2.3", InstalledDigest: linuxDigest([]byte("agent image"))}
			if err := errors.Join(linuxWriteJSON(h.paths.config, config), linuxWriteJSON(filepath.Join(h.paths.state, "identity.json"), x.id),
				os.WriteFile(h.paths.root, pki.EncodeCertificatesPEM(x.pinned.cert), 0600), os.WriteFile(h.paths.cli, nil, 0700), os.WriteFile(h.paths.units()[0], nil, 0600)); err != nil {
				t.Fatal(err)
			}
			pin := pki.Fingerprint(x.setup.cert)
			o := linuxInstallOptions{silent: true, rootSHA256: pin, setup: writeSetup(t, setupJSON(t, map[string]any{"version": 1, "serverUrl": server.URL,
				"rootPem": string(pki.EncodeCertificatesPEM(x.setup.cert)), "rootSha256": pin}))}
			err := h.install(t.Context(), c, "1.3.0", o, refuseRead{t}, io.Discard)
			said := fmt.Sprint(err)
			for _, want := range []string{linuxOtherRoot + " Nothing was changed.", "The agent:  " + server.URL + ", root SHA-256 " + pki.Fingerprint(x.own.cert), "This setup: " + server.URL + ", root SHA-256 " + pin,
				"it takes the new root by itself while it runs and has contact", "first has to be released from the other server", linuxReleaseStep(true)} {
				if !strings.Contains(said, want) {
					t.Errorf("%s, suspended %v: says no %q in\n%s", name, suspended, want, said)
				}
			}
			for _, never := range []string{"belongs to another", "belongs to the server at", "The agent was uninstalled", "rm -rf", "vernimp-agent uninstall", h.paths.state} {
				if strings.Contains(said, never) {
					t.Errorf("%s, suspended %v: says %q in\n%s", name, suspended, never, said)
				}
			}
			if strings.Index(said, "by itself") > strings.Index(said, "first has to be released") {
				t.Errorf("%s: the release comes first in\n%s", name, said)
			}
			root, _ := os.ReadFile(h.paths.root)
			if stored, err := h.config(); err != nil || stored.InstalledVersion != "1.2.3" || len(systemd.calls) != 0 || !bytes.Equal(root, pki.EncodeCertificatesPEM(x.pinned.cert)) {
				t.Errorf("%s, suspended %v: the agent changed: %v %+v %v", name, suspended, err, stored, systemd.calls)
			}
		}
		if n := asked.Load(); n != 0 {
			t.Errorf("suspended %v: asked the server %d times", suspended, n)
		}
	}
}

const releaseServer = "https://127.0.0.1:1" // where nobody answers

// releaseTest is a host with an agent that has everything an agent can have.
type releaseTest struct {
	h       linuxHost
	systemd *systemdLog
	c       *clock.Fake
	key     string
	rootPEM string
	data    map[string]string // what must never be lost, by its place below etc or var/lib
}

func newReleaseTest(t *testing.T) *releaseTest {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	r := &releaseTest{systemd: &systemdLog{}, c: clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))}
	r.h = testLinuxHost(t, r.systemd)
	p := r.h.paths
	_, r.rootPEM = setupTestRoot(t)
	for _, dir := range []string{p.state, p.configDir, filepath.Dir(p.launcher), filepath.Dir(p.scopeDropIn), r.delivered()} {
		check(os.MkdirAll(dir, 0700))
	}
	signer, err := pki.GenerateKey(pki.ECDSAP256)
	check(err)
	secret, err := pki.MarshalPKCS8(signer)
	check(err)
	defer secret.Zero()
	x := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wrk_test"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<32, 0)}
	leaf, err := x509.CreateCertificate(rand.Reader, x, x, signer.Public(), signer.(crypto.Signer))
	check(err)
	check(linuxWriteJSON(filepath.Join(p.state, "identity.json"), linuxIdentity{ID: "wrk_test", Certificate: leaf, Expiry: x.NotAfter}))
	check(linuxWriteJSON(p.config, linuxConfig{Server: releaseServer, Hostname: "web01.example.test", Paths: []string{"/etc/web-tls"},
		Units: map[string]linuxUnit{}, InstalledDigest: linuxDigest([]byte("agent image")), InstalledVersion: "1.2.3"}))
	files := map[string]string{filepath.Join(p.state, "identity.pem"): string(secret.Reveal()), p.root: r.rootPEM, filepath.Join(r.delivered(), "privkey.pem"): "delivered"}
	for _, name := range []string{"cache.key", "status.json", publisherRotationFile, linuxRequestCodeFile, "files-" + linuxDigest([]byte("x")) + ".json", "notes of somebody.txt"} {
		files[filepath.Join(p.state, name)] = "old " + name
	}
	files[filepath.Join(p.configDir, publisherPinsFile)] = "old pins"
	for _, path := range append([]string{p.launcher, p.adminImage, p.serviceImage, p.scopeDropIn}, p.units()...) {
		files[path] = "program"
	}
	for path, text := range files {
		check(os.WriteFile(path, []byte(text), 0600))
	}
	check(os.Symlink(p.adminImage, p.cli))
	r.key = r.h.keyDigest()
	r.data = r.kept(t)
	r.systemd.hook = r.known
	return r
}

// known refuses a unit that is not there, as systemctl does.
func (r *releaseTest) known(args []string) error {
	for _, unit := range args[1:] {
		if linuxMissing(filepath.Join(r.h.paths.unitDir, unit)) {
			return fmt.Errorf("unit %s not loaded", unit)
		}
	}
	return nil
}

func (r *releaseTest) delivered() string {
	return filepath.Join(filepath.Dir(r.h.paths.configDir), "web-tls")
}

// tree is every file of the host without the locks, which hold nothing.
func (r *releaseTest) tree(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	base := filepath.Dir(filepath.Dir(r.h.paths.configDir))
	if err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(path, ".lock") {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			files[path], err = os.Readlink(path)
			return err
		}
		raw, err := os.ReadFile(path)
		files[path] = string(raw)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

// kept is the data of the agent and what it delivered, wherever a release put it.
func (r *releaseTest) kept(t *testing.T) map[string]string {
	t.Helper()
	p, kept := r.h.paths, map[string]string{}
	for path, text := range r.tree(t) {
		for _, dir := range []string{p.state, p.configDir, r.delivered()} {
			if rest, in := strings.CutPrefix(path, dir); in {
				name := rest[strings.Index(rest, "/")+1:]
				kept[filepath.Base(filepath.Dir(dir))+"/"+name+"\n"+text] = path
			}
		}
	}
	return kept
}

// checkKept finds every byte of the old agent.
func (r *releaseTest) checkKept(t *testing.T) {
	t.Helper()
	now := r.kept(t)
	for what, path := range r.data {
		if _, ok := now[what]; !ok {
			t.Errorf("lost %s", path)
		}
	}
}

func (r *releaseTest) asides(t *testing.T) []string {
	t.Helper()
	config, err := filepath.Glob(r.h.paths.configDir + ".released-*")
	state, err2 := filepath.Glob(r.h.paths.state + ".released-*")
	if err := errors.Join(err, err2); err != nil {
		t.Fatal(err)
	}
	return append(config, state...)
}

func (r *releaseTest) run(input string, args ...string) (string, error) {
	return r.runFrom(strings.NewReader(input), args...)
}

func (r *releaseTest) runFrom(input io.Reader, args ...string) (string, error) {
	r.systemd.calls = nil
	var out bytes.Buffer
	err := r.h.release(context.Background(), r.c, args, input, &out)
	return out.String() + fmt.Sprint(err), err
}

// setup runs the setup of a server that does not answer, by hand or silent.
func (r *releaseTest) setup(t *testing.T, address, rootPEM, answers string) (string, error) {
	t.Helper()
	certs, err := pki.ParseCertificatesPEM([]byte(rootPEM))
	if err != nil {
		t.Fatal(err)
	}
	pin := pki.Fingerprint(certs[0])
	o := linuxInstallOptions{rootSHA256: pin, hostname: "web01.example.test", silent: answers == "",
		setup: writeSetup(t, setupJSON(t, map[string]any{"version": 1, "serverUrl": address, "rootPem": rootPEM, "rootSha256": pin}))}
	r.systemd.calls = nil
	var out bytes.Buffer
	err = r.h.install(t.Context(), r.c, "1.2.3", o, strings.NewReader(answers), &out)
	return out.String() + fmt.Sprint(err), err
}

// checkFresh proves that the agent here has nothing of the old one.
func (r *releaseTest) checkFresh(t *testing.T, address string) {
	t.Helper()
	p := r.h.paths
	config, err := r.h.config()
	if err != nil || config.Server != address || len(config.Paths) != 0 {
		t.Errorf("configuration %+v: %v", config, err)
	}
	for _, path := range []string{filepath.Join(p.configDir, publisherPinsFile), filepath.Join(p.state, publisherRotationFile), filepath.Join(p.state, "cache.key"), p.scopeDropIn} {
		if !linuxMissing(path) {
			t.Errorf("the new agent has %s of the old one", path)
		}
	}
	var id linuxIdentity
	if err := linuxLoadJSON(filepath.Join(p.state, "identity.json"), &id); r.h.keyDigest() == r.key || err == nil && len(id.Certificate) != 0 {
		t.Error("the new agent has the old identity")
	}
}

// Every place where a release can stop, and everything that somebody can run
// then. Nothing of the old agent is ever lost, and no other server gets it.
func TestLinuxReleaseSetsTheAgentAside(t *testing.T) {
	t.Parallel()
	const other = "https://127.0.0.1:2"
	uninstalled := func(t *testing.T, r *releaseTest) {
		if err := r.h.detach(t.Context(), r.c, "", func() error { return nil }, func(err error) error { return err }); err != nil {
			t.Fatal(err)
		}
	}
	for name, x := range map[string]struct {
		reach        func(t *testing.T, r *releaseTest)
		moved        int // directories that are set aside
		again        string
		same, others string // what the setups say, "" if they connect this computer
		uninstall    string
	}{
		"before it begins": {reach: func(*testing.T, *releaseTest) {}, again: "Released", others: linuxOtherRoot},
		"some units are left": {reach: func(t *testing.T, r *releaseTest) {
			for _, unit := range r.h.paths.units()[:2] {
				if err := os.Remove(unit); err != nil {
					t.Fatal(err)
				}
			}
		}, again: "Released", others: linuxOtherRoot},
		"before the settings": {reach: uninstalled, again: "Released", others: linuxOtherRoot},
		"between the two": {reach: func(t *testing.T, r *releaseTest) {
			// Something in the way of the second rename appears after the check.
			block := r.h.paths.state + ".released-20260101T000000Z"
			r.systemd.hook = func(args []string) error {
				if args[0] == "daemon-reload" {
					return os.MkdirAll(filepath.Join(block, "in the way"), 0700)
				}
				return r.known(args)
			}
			said, err := r.run("yes\n")
			if err == nil || !strings.Contains(said, "not released") || !linuxMissing(r.h.paths.configDir) || linuxMissing(r.h.paths.state) {
				t.Fatalf("the settings do not go first: %s", said)
			}
			if err := os.RemoveAll(block); err != nil {
				t.Fatal(err)
			}
			r.systemd.hook = r.known
		}, moved: 1, again: "Released", same: "did not come to its end", others: "did not come to its end", uninstall: "did not come to its end"},
		"after it": {reach: func(t *testing.T, r *releaseTest) {
			if said, err := r.run("yes\n"); err != nil {
				t.Fatal(said)
			}
		}, moved: 2, again: "There is no agent", uninstall: "no agent installation found"},
	} {
		start := func(t *testing.T) *releaseTest {
			r := newReleaseTest(t)
			x.reach(t, r)
			if moved := r.asides(t); len(moved) != x.moved {
				t.Fatalf("set aside %v", moved)
			}
			r.checkKept(t)
			r.c.Advance(time.Minute)
			return r
		}
		t.Run(name+"/release again", func(t *testing.T) {
			t.Parallel()
			r := start(t)
			if said, err := r.run("", "--key", strings.ToUpper(r.key)); err != nil || !strings.Contains(said, x.again) {
				t.Fatal(said)
			}
			p := r.h.paths
			for _, path := range append(p.installed(), p.state, p.configDir, filepath.Dir(p.launcher), filepath.Dir(p.scopeDropIn)) {
				if !linuxMissing(path) {
					t.Errorf("left %s", path)
				}
			}
			for _, dir := range r.asides(t) {
				if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0700 {
					t.Errorf("%s: %v %v", dir, info.Mode(), err)
				}
			}
			r.checkKept(t)
			if said, err := r.setup(t, other, setupOtherRoot(t), "yes\n"); err != nil {
				t.Fatal(said)
			}
			r.checkFresh(t, other)
			r.checkKept(t)
		})
		for setup, says := range map[string]string{"same": x.same, "other": x.others} {
			t.Run(name+"/setup of the "+setup+" server", func(t *testing.T) {
				t.Parallel()
				r := start(t)
				address, rootPEM := releaseServer, r.rootPEM
				if setup == "other" {
					address, rootPEM = other, setupOtherRoot(t)
				}
				before := r.tree(t)
				if says != "" {
					for _, answers := range []string{"", "yes\nyes\n"} {
						said, err := r.setup(t, address, rootPEM, answers)
						if err == nil || !strings.Contains(said, says) || !strings.Contains(said, linuxReleaseStep(answers == "")) || len(r.systemd.calls) != 0 || !maps.Equal(before, r.tree(t)) {
							t.Fatalf("%q: %s %v", answers, said, r.systemd.calls)
						}
					}
					return
				}
				for _, answers := range []string{"", "yes\n"} {
					r := start(t)
					if setup == "same" {
						rootPEM = r.rootPEM
					}
					said, err := r.setup(t, address, rootPEM, answers)
					if fresh := answers == "" && x.moved != 0; fresh && !strings.Contains(said, "the agent is installed, but it has not joined") || !fresh && err != nil {
						t.Fatal(said) // nobody answers here, so a new one cannot join
					}
					if x.moved != 0 {
						r.checkFresh(t, address)
					} else if config, err := r.h.config(); err != nil || len(config.Paths) != 1 || r.h.keyDigest() != r.key || content(filepath.Join(r.h.paths.configDir, publisherPinsFile)) != "old pins" {
						t.Errorf("the agent does not go on: %+v %v", config, err)
					}
					now := r.kept(t) // a setup that goes on writes the settings again
					for what, path := range r.data {
						if _, ok := now[what]; !ok && (x.moved != 0 || filepath.Base(path) != "config.json") {
							t.Errorf("lost %s", path)
						}
					}
				}
			})
		}
		t.Run(name+"/status and uninstall", func(t *testing.T) {
			t.Parallel()
			r := start(t)
			if half := r.h.halfReleased(); (half != nil) != (x.moved == 1) {
				t.Errorf("status takes it for half released: %v", half)
			}
			before := r.tree(t)
			err := r.h.uninstall(t.Context(), r.c, []string{"--silent"}, refuseRead{t}, io.Discard)
			if x.uninstall != "" && (err == nil || !strings.Contains(err.Error(), x.uninstall) || !maps.Equal(before, r.tree(t))) || x.uninstall == "" && err != nil {
				t.Fatal(err)
			}
			for what, path := range r.data {
				if _, ok := r.kept(t)[what]; !ok && filepath.Base(path) != linuxRequestCodeFile {
					t.Errorf("lost %s", path)
				}
			}
		})
	}
}

func setupOtherRoot(t *testing.T) string {
	t.Helper()
	_, rootPEM := setupTestRoot(t)
	return rootPEM
}

func content(path string) string {
	raw, _ := os.ReadFile(path)
	return string(raw)
}

func TestLinuxReleaseRefuses(t *testing.T) {
	t.Parallel()
	at := func(r *releaseTest, name string) string { return filepath.Join(r.h.paths.state, name) }
	delivery := func(phase string) func(r *releaseTest) error {
		return func(r *releaseTest) error { return releaseDelivery(r.h.paths.state, phase) }
	}
	otherKey := func(r *releaseTest) error {
		signer, err := pki.GenerateKey(pki.ECDSAP256)
		if err != nil {
			return err
		}
		secret, err := pki.MarshalPKCS8(signer)
		if err != nil {
			return err
		}
		defer secret.Zero()
		return os.WriteFile(at(r, "identity.pem"), secret.Reveal(), 0600)
	}
	mount := func(path func(p linuxPaths) string) func(r *releaseTest) error {
		return func(r *releaseTest) error {
			r.h.mounts = func() ([]byte, error) {
				return []byte("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n36 22 8:1 /srv " + path(r.h.paths) + " rw,relatime shared:1 - ext4 /dev/sda1 rw\n"), nil
			}
			return nil
		}
	}
	wrong := strings.Repeat("0", 64)
	for name, x := range map[string]struct {
		input, says string
		args        []string
		change      func(r *releaseTest) error
		stopped     func(r *releaseTest) error // a change that comes with the stop
	}{
		"no answer":                       {says: "cancelled"},
		"another answer":                  {input: "y\n", says: "cancelled"},
		"another key":                     {says: "not the one with this key", args: []string{"--key", wrong}},
		"a key that nobody can read":      {says: "not the one with this key", args: []string{"--key", wrong}, change: func(r *releaseTest) error { return os.WriteFile(at(r, "identity.pem"), nil, 0600) }},
		"another key after the stop":      {input: "yes\n", says: "not the one with this key", stopped: otherKey},
		"a delivery that writes":          {input: "yes\n", says: "recover-files", change: delivery("writing")},
		"a delivery that activates":       {input: "yes\n", says: "recover-files", change: delivery("activating")},
		"a delivery that nobody can read": {input: "yes\n", says: "recover-files", change: func(r *releaseTest) error { return os.WriteFile(at(r, "files-pending.json"), []byte("{}"), 0600) }},
		"a delivery that the stop leaves": {input: "yes\n", says: "recover-files", stopped: delivery("activating")},
		"the state is a mount point":      {input: "yes\n", says: "is a mount point", change: mount(func(p linuxPaths) string { return p.state })},
		"the settings are a mount point":  {input: "yes\n", says: "is a mount point", change: mount(func(p linuxPaths) string { return p.configDir })},
		"a mount point below the state":   {input: "yes\n", says: "is a mount point", change: mount(func(p linuxPaths) string { return p.state + "/data" })},
		"no list of mounts": {input: "yes\n", says: "could not read the mounts", change: func(r *releaseTest) error {
			r.h.mounts = func() ([]byte, error) { return nil, errors.New("refused") }
			return nil
		}},
		"a name that exists": {input: "yes\n", says: "exists already", change: func(r *releaseTest) error { return os.Mkdir(r.h.paths.state+".released-20260101T000000Z", 0700) }},
		"a link instead of the state": {input: "yes\n", says: "must be protected", change: func(r *releaseTest) error {
			return errors.Join(os.Rename(r.h.paths.state, r.h.paths.state+".other"), os.Symlink(r.h.paths.state+".other", r.h.paths.state))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newReleaseTest(t)
			if x.change != nil {
				if err := x.change(r); err != nil {
					t.Fatal(err)
				}
			}
			before, verbs := r.tree(t), []string{}
			if x.stopped != nil {
				verbs = []string{"stop", "start"}
				r.systemd.hook = func(args []string) error {
					if args[0] == "stop" {
						err := x.stopped(r)
						before = r.tree(t)
						return err
					}
					return r.known(args)
				}
			}
			said, err := r.run(x.input, x.args...)
			if err == nil || !strings.Contains(said, x.says) || !strings.Contains(said, "Nothing was") {
				t.Fatal(said)
			}
			if !slices.Equal(r.systemd.verbs(), verbs) || !maps.Equal(before, r.tree(t)) {
				t.Fatalf("changed something: %v %s", r.systemd.calls, said)
			}
		})
	}
	t.Run("an agent that still runs", func(t *testing.T) {
		t.Parallel()
		r := newReleaseTest(t)
		unlock, err := linuxTryLock(at(r, "service.lock"))
		if err != nil {
			t.Fatal(err)
		}
		before := r.tree(t)
		if said, err := r.run("", "--key", r.key); err == nil || !strings.Contains(said, "still running") || !slices.Equal(r.systemd.verbs(), []string{"stop", "start"}) || !maps.Equal(before, r.tree(t)) {
			t.Fatal(said)
		}
		unlock()
		if said, err := r.run("", "--key", r.key); err != nil {
			t.Fatal(said)
		}
		r.checkKept(t)
	})
	// The program folder is empty then, but the data waits until the name is free.
	t.Run("a command of somebody else", func(t *testing.T) {
		t.Parallel()
		r := newReleaseTest(t)
		cli := r.h.paths.cli
		if err := errors.Join(os.Remove(cli), os.WriteFile(cli, []byte("mine"), 0755)); err != nil {
			t.Fatal(err)
		}
		if said, err := r.run("yes\n"); err == nil || !strings.Contains(said, "does not point to the installed agent") || len(r.asides(t)) != 0 || content(cli) != "mine" {
			t.Fatal(said)
		}
		if err := os.Rename(cli, cli+".mine"); err != nil {
			t.Fatal(err)
		}
		if said, err := r.run("yes\n"); err != nil || len(r.asides(t)) != 2 {
			t.Fatal(said)
		}
		r.checkKept(t)
	})
	t.Run("usage", func(t *testing.T) {
		t.Parallel()
		r := newReleaseTest(t)
		for _, args := range [][]string{{"--key", ""}, {"--key", "abc"}, {"--force"}, {r.key}} {
			if _, err := r.run("yes\n", args...); !errors.Is(err, errLinuxReleaseUsage) {
				t.Fatalf("%q: %v", args, err)
			}
		}
	})
}

func releaseDelivery(state, phase string) error {
	return linuxWriteJSON(filepath.Join(state, "files-pending.json"), linuxTransaction{Binding: "test", Phase: phase,
		Changes: []linuxChange{{Path: "/etc/web-tls/privkey.pem", Before: linuxTestSnapshot("old"), After: linuxTestSnapshot("new")}}})
}

// Reports that no server will ever take, and files that nobody can read, move
// along. The way back brings the same agent back, with all it was allowed.
func TestLinuxReleaseCanBeUndone(t *testing.T) {
	t.Parallel()
	const other = "https://127.0.0.1:2"
	r := newReleaseTest(t)
	p := r.h.paths
	at := func(name string) string { return filepath.Join(p.state, name) }
	open := map[string]string{"update-ready": "", "update-plan.json": "{}", "update-ack": "wau_1", "update-refusal-id": "?", "refused-" + linuxDigest([]byte("x")) + ".json": "?", "refused-" + linuxDigest([]byte("y")) + ".json": "?"}
	for name, text := range open {
		if err := os.WriteFile(at(name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := releaseDelivery(p.state, "applied"); err != nil {
		t.Fatal(err)
	}
	r.data = r.kept(t)
	late := "refused-" + linuxDigest([]byte("left by the stop")) + ".json"
	r.systemd.hook = func(args []string) error {
		if args[0] == "stop" {
			return os.WriteFile(at(late), nil, 0600)
		}
		return r.known(args)
	}
	said, err := r.run("yes\n")
	if err != nil {
		t.Fatal(said)
	}
	open[late] = ""
	r.systemd.hook = r.known
	for _, want := range append(slices.Collect(maps.Keys(open)), "files-pending.json", "web01.example.test", releaseServer, r.key, p.configDir+".released-20260101T000000Z", p.state+".released-20260101T000000Z", "certificates that it delivered stay") {
		if !strings.Contains(said, want) {
			t.Errorf("says no %q in\n%s", want, said)
		}
	}
	r.checkKept(t)
	first := r.asides(t)

	// The other server, and back.
	if said, err := r.setup(t, other, setupOtherRoot(t), "yes\n"); err != nil {
		t.Fatal(said)
	}
	r.checkFresh(t, other)
	if said, err := r.run("yes\n"); err == nil || !strings.Contains(said, "exists already") { // in the same second
		t.Fatal(said)
	}
	r.c.Advance(time.Second)
	if said, err := r.run("yes\n"); err != nil || !strings.Contains(said, "unknown, it is missing") {
		t.Fatal(said)
	}
	r.checkKept(t)
	// In the order of the guide. Between the two, no setup may go on.
	if err := os.Rename(first[1], p.state); err != nil {
		t.Fatal(err)
	}
	if said, err := r.setup(t, releaseServer, r.rootPEM, "yes\nyes\n"); err == nil || !strings.Contains(said, "did not come to its end") {
		t.Fatal(said)
	}
	if err := os.Rename(first[0], p.configDir); err != nil {
		t.Fatal(err)
	}
	if said, err := r.setup(t, releaseServer, r.rootPEM, ""); err != nil {
		t.Fatal(said)
	}
	config, err := r.h.config()
	if err != nil || config.Server != releaseServer || !slices.Equal(config.Paths, []string{"/etc/web-tls"}) || r.h.keyDigest() != r.key || content(filepath.Join(p.configDir, publisherPinsFile)) != "old pins" {
		t.Fatalf("the agent is not back: %+v %v", config, err)
	}
	if !linuxMissing(at("update-ready")) {
		t.Error("the watchdog would start for an update that nobody runs")
	}
	if tx, err := linuxReadTransaction(at("files-pending.json")); err != nil || tx.Phase != "applied" {
		t.Errorf("lost the delivery: %v", err)
	}
}

// Without a key that can be read, a yes is enough: nothing is lost.
func TestLinuxReleaseWithoutAReadableIdentity(t *testing.T) {
	t.Parallel()
	r := newReleaseTest(t)
	p := r.h.paths
	for _, path := range []string{filepath.Join(p.state, "identity.json"), filepath.Join(p.state, "identity.pem"), p.config} {
		if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r.data = r.kept(t)
	if said, err := r.setup(t, releaseServer, r.rootPEM, ""); err == nil || !strings.Contains(said, linuxReleaseStep(true)) {
		t.Fatal(said)
	}
	if said, err := r.run("yes\n"); err != nil || !strings.Contains(said, "unknown, the settings are missing or cannot be read") || len(r.asides(t)) != 2 {
		t.Fatal(said)
	}
	r.checkKept(t)
}

// The yes was about what the question showed. Nothing else may be released.
func TestLinuxReleaseForgetsAStaleQuestion(t *testing.T) {
	t.Parallel()
	const other = "https://127.0.0.1:2"
	finish := func(t *testing.T, r *releaseTest) {
		r.c.Advance(time.Minute)
		if said, err := r.run("yes\n"); err != nil {
			t.Fatal(said)
		}
	}
	for name, x := range map[string]struct {
		before, during func(t *testing.T, r *releaseTest)
	}{
		"a new agent without a key, after half a release": {
			before: func(t *testing.T, r *releaseTest) {
				if err := os.Rename(r.h.paths.configDir, r.h.paths.configDir+".released-20251231T000000Z"); err != nil {
					t.Fatal(err)
				}
			},
			during: func(t *testing.T, r *releaseTest) {
				finish(t, r)
				if said, err := r.setup(t, other, setupOtherRoot(t), "yes\n"); err != nil {
					t.Fatal(said)
				}
			}},
		"a new agent without a key": {
			during: func(t *testing.T, r *releaseTest) {
				finish(t, r)
				if said, err := r.setup(t, other, setupOtherRoot(t), "yes\n"); err != nil {
					t.Fatal(said)
				}
			}},
		"released by somebody else": {during: finish},
		"an agent in the folders of an interrupted setup": {
			before: func(t *testing.T, r *releaseTest) {
				p := r.h.paths
				for _, path := range append(p.installed(), p.state) {
					if err := os.RemoveAll(path); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Mkdir(p.state, 0700); err != nil {
					t.Fatal(err)
				}
			},
			during: func(t *testing.T, r *releaseTest) {
				if said, err := r.setup(t, other, setupOtherRoot(t), "yes\n"); err != nil {
					t.Fatal(said)
				}
			}},
		"the settings came back": {
			before: func(t *testing.T, r *releaseTest) {
				if err := os.Rename(r.h.paths.configDir, r.h.paths.configDir+".moved"); err != nil {
					t.Fatal(err)
				}
			},
			during: func(t *testing.T, r *releaseTest) {
				if err := os.Rename(r.h.paths.configDir+".moved", r.h.paths.configDir); err != nil {
					t.Fatal(err)
				}
			}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newReleaseTest(t)
			if err := os.WriteFile(filepath.Join(r.h.paths.state, "identity.pem"), nil, 0600); err != nil { // both keys are unknown then
				t.Fatal(err)
			}
			if x.before != nil {
				x.before(t, r)
			}
			var after map[string]string
			said, err := r.runFrom(readerFunc(func(p []byte) (int, error) {
				x.during(t, r)
				after = r.tree(t)
				r.systemd.calls = nil
				return copy(p, "yes\n"), nil
			}))
			if err == nil || !strings.Contains(said, "changed meanwhile") || len(r.systemd.calls) != 0 || !maps.Equal(after, r.tree(t)) {
				t.Fatalf("%v %s", r.systemd.calls, said)
			}
		})
	}
}

// Whatever is left of an agent goes, and only then there is none.
func TestLinuxReleaseTakesWhatIsLeft(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		keep  func(p linuxPaths) []string // what is left, with all below it
		moved int
	}{
		"only pins":         {func(p linuxPaths) []string { return []string{filepath.Join(p.configDir, publisherPinsFile)} }, 1},
		"only the settings": {func(p linuxPaths) []string { return []string{p.configDir} }, 1},
		"only the state":    {func(p linuxPaths) []string { return []string{p.state} }, 1},
		"only programs":     {func(p linuxPaths) []string { return []string{filepath.Dir(p.launcher)} }, 0},
		"only units":        {func(p linuxPaths) []string { return p.units() }, 0},
		"only the command":  {func(p linuxPaths) []string { return []string{p.cli} }, 0},
		"nothing":           {func(p linuxPaths) []string { return nil }, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newReleaseTest(t)
			p, keep := r.h.paths, x.keep(r.h.paths)
			for path := range r.tree(t) {
				if !strings.HasPrefix(path, r.delivered()) && !slices.ContainsFunc(keep, func(k string) bool { return path == k || linuxWithin(path, k) }) {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, dir := range []string{p.state, p.configDir, filepath.Dir(p.launcher), filepath.Dir(p.scopeDropIn)} {
				_ = os.Remove(dir) // only when empty
			}
			r.data = r.kept(t)
			said, err := r.run("yes\n")
			if err != nil || strings.Contains(said, "There is no agent") != (name == "nothing") || len(r.asides(t)) != x.moved {
				t.Fatalf("%v %s", r.asides(t), said)
			}
			r.checkKept(t)
			for _, path := range append(p.installed(), p.state, p.configDir) {
				if !linuxMissing(path) {
					t.Errorf("left %s", path)
				}
			}
			if said, err := r.run("yes\n"); err != nil || !strings.Contains(said, "There is no agent") {
				t.Fatal(said)
			}
		})
	}
}

// A grant that an earlier version accepted stays valid, or the setup would take
// the settings for damaged and forget whose agent this is. A new grant for an
// agent that was set aside is refused.
func TestLinuxGrantBesideTheAgent(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/etc/vernimp-agent.d", "/var/lib/vernimp-agent.before-20260101T000000Z"} {
		for _, answers := range []string{"", "yes\nyes\n"} {
			r := newReleaseTest(t)
			raw := strings.Replace(content(r.h.paths.config), "/etc/web-tls", path, 1)
			if err := os.WriteFile(r.h.paths.config, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			if config, err := r.h.config(); err != nil || !slices.Equal(config.Paths, []string{path}) {
				t.Fatalf("%s: the update invalidates the settings: %v", path, err)
			}
			before := r.tree(t)
			if said, err := r.setup(t, "https://127.0.0.1:2", setupOtherRoot(t), answers); err == nil || !strings.Contains(said, linuxOtherRoot) || len(r.systemd.calls) != 0 || !maps.Equal(before, r.tree(t)) {
				t.Fatalf("%s %q: %s", path, answers, said)
			}
			if said, err := r.setup(t, releaseServer, r.rootPEM, answers); err != nil || r.h.keyDigest() != r.key {
				t.Fatalf("%s %q: %s", path, answers, said)
			}
			if err := r.h.allow(t.Context(), r.c, []string{"--path", path, "--remove"}, io.Discard); err != nil {
				t.Fatal(err)
			}
			if config, err := r.h.config(); err != nil || len(config.Paths) != 0 || strings.Contains(content(r.h.paths.scopeDropIn), path) {
				t.Fatalf("%s is still allowed: %v %v", path, config.Paths, err)
			}
		}
	}
	h := newReleaseTest(t).h
	for path, aside := range map[string]bool{
		"/etc/vernimp-agent.released-20260101T000000Z": true, "/var/lib/vernimp-agent.released-20260101T000000Z": true, "/var/lib/vernimp-agent.before-20260101T000000Z/x": true,
		"/var/lib/vernimp-agent-roots.released-20260101T000000Z": true,
		"/etc/vernimp-agent.d": false, "/etc/vernimp-agent.released-notes": false, "/etc/vernimp-agent.released-20260101T000000Z.d": false, "/srv/etc/vernimp-agent.released-20260101T000000Z": false,
	} {
		if linuxAsideName.MatchString(path) != aside {
			t.Errorf("%s: set aside is not %v", path, aside)
		}
		if !aside {
			continue // this would look at the real path
		}
		if err := h.allow(t.Context(), clock.NewFake(time.Unix(0, 0)), []string{"--path", path}, io.Discard); err == nil || !strings.Contains(err.Error(), "set aside") {
			t.Errorf("allowed %s: %v", path, err)
		}
	}
}

// The command works in a shell. A program that a release removed is not named.
func TestLinuxNamesAProgramThatIsThere(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "admin's $(id) agent")
	if err := os.WriteFile(path, nil, 0700); err != nil {
		t.Fatal(err)
	}
	command, ok := strings.CutPrefix(linuxRunRelease(path), "run\n  sudo ")
	out, err := exec.Command("/bin/sh", "-c", "printf '%s ' "+command).Output()
	if !ok || err != nil || string(out) != path+" release " {
		t.Fatalf("the shell reads %q: %v", out, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if said := linuxRunRelease(path); strings.Contains(said, "$(id)") || !strings.Contains(said, "sudo ./vernimp-agent-linux-"+runtime.GOARCH+" release") {
		t.Fatal(said)
	}
}

// trustHost is a computer with a trust store under a temporary directory. No
// test here touches the trusted roots of the machine that runs it.
type trustHost struct {
	t       *testing.T
	agent   linuxTrust
	service linuxTrust
	store   linuxTrustStore
	host    *linuxHost // see join
	starts  int
	said    bytes.Buffer
	// Hooks of the command of the distribution: before it reads the files, and
	// after it wrote the list. An error is that of the command.
	before, after func() error
	ignore        []string // fingerprints that it leaves out
}

// writeIdentityKey gives the agent the key that its receipts belong to.
func writeIdentityKey(t *testing.T, state string) {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Zero()
	if err := linuxAtomic(filepath.Join(state, "identity.pem"), secret.Reveal(), 0600); err != nil {
		t.Fatal(err)
	}
}

// testSubjectHash stands for OpenSSL's: the same for each root with the same name.
func testSubjectHash(_ context.Context, data []byte) string {
	block, _ := pem.Decode(data)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	return linuxDigest(cert.RawSubject)[:8]
}

// errTestOff is the computer going off at this moment.
var errTestOff = errors.New("the computer went off")

func eachTrustStore(t *testing.T, test func(t *testing.T, h *trustHost, root workerchan.RootTrust)) {
	for _, store := range linuxTrustStores() {
		t.Run(store.systems[0], func(t *testing.T) {
			t.Parallel()
			test(t, newTrustHost(t, store), testTrustRoot(t, nil))
		})
	}
}

func newTrustHost(t *testing.T, store linuxTrustStore) *trustHost {
	h := &trustHost{t: t, store: store}
	h.agent = linuxTrust{clock: clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), allowed: true, state: t.TempDir(), records: t.TempDir(), root: t.TempDir(),
		rename: linuxRenameNew}
	if err := errors.Join(os.Chmod(h.agent.state, 0700), os.Chmod(h.agent.records, 0700)); err != nil {
		t.Fatal(err)
	}
	writeIdentityKey(t, h.agent.state)
	h.write("/etc/os-release", "NAME=\"Example Linux\"\nID=example\nID_LIKE=\"other "+store.systems[0]+"\"\n")
	h.write(store.update[0], "")
	h.write(store.list, "")
	if err := os.MkdirAll(h.at(store.dir), 0755); err != nil {
		t.Fatal(err)
	}
	h.service = h.agent
	h.agent.run = func(ctx context.Context, args []string) error {
		if !slices.Equal(args, []string{linuxSystemctl, "--no-ask-password", "start", "--", linuxConfigTestPrefix + linuxTrustInstance() + ".service"}) {
			t.Errorf("the agent ran %v", args)
		}
		h.starts++
		return h.step(ctx)
	}
	h.service.run = func(_ context.Context, args []string) error {
		if !slices.Equal(args, store.update) {
			t.Errorf("the root step ran %v", args)
		}
		for _, do := range []func() error{h.before, h.update, h.after} {
			if do == nil {
				continue
			}
			if err := do(); errors.Is(err, errTestOff) {
				panic(errTestOff)
			} else if err != nil {
				return err
			}
		}
		return nil
	}
	return h
}

func (h *trustHost) step(ctx context.Context) (err error) {
	defer func() {
		if r := recover(); r == errTestOff {
			err = errTestOff
		} else if r != nil {
			panic(r)
		}
	}()
	h.said.Reset()
	if h.host != nil {
		return h.host.trustStep(ctx, h.agent.clock, &h.said)
	}
	return h.service.step(ctx, &h.said)
}

// join makes this the trust store of an installed agent, whose root step then
// runs with the lock and reads its own configuration.
func (h *trustHost) join(host *linuxHost) {
	h.t.Helper()
	config, err := host.config()
	if err != nil {
		h.t.Fatal(err)
	}
	config.TrustRoots = true
	if err := errors.Join(host.directory(host.paths.roots, true, true), linuxWriteJSON(host.paths.config, config)); err != nil {
		h.t.Fatal(err)
	}
	writeIdentityKey(h.t, host.paths.state)
	host.system, host.run = h.agent.root, h.service.run
	for _, l := range []*linuxTrust{&h.agent, &h.service} {
		l.state, l.records = host.paths.state, host.paths.roots
	}
	h.host = host
}

func (h *trustHost) at(path string) string { return filepath.Join(h.agent.root, path) }

func (h *trustHost) write(path, data string) {
	h.t.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(h.at(path)), 0755), os.WriteFile(h.at(path), []byte(data), 0644)); err != nil {
		h.t.Fatal(err)
	}
}

func (h *trustHost) read(path string) string {
	h.t.Helper()
	data, err := os.ReadFile(h.at(path))
	if err != nil {
		h.t.Fatal(err)
	}
	return string(data)
}

// receipt is the one of a root, which has to be there.
func (h *trustHost) receipt(r workerchan.RootTrust) linuxTrustReceipt {
	h.t.Helper()
	all, err := h.agent.receipts()
	i := slices.IndexFunc(all, func(x linuxTrustReceipt) bool { return x.Fingerprint == r.Fingerprint })
	if err != nil || i < 0 {
		h.t.Fatalf("no receipt: %v %v", all, err)
	}
	return all[i]
}

func (h *trustHost) files() []string {
	entries, err := os.ReadDir(h.at(h.store.dir))
	if err != nil {
		h.t.Fatal(err)
	}
	names := []string{}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// ask leaves a request as the agent would.
func (h *trustHost) ask(r workerchan.RootTrust) error {
	identity, err := linuxKeyDigest(h.agent.state)
	return errors.Join(err, linuxWriteJSON(h.agent.request(), linuxTrustRequest{Identity: identity, RootTrust: r}))
}

// left says that nothing of a change is left: no request, no file and no receipt
// but those that a removal leaves as a proof.
func (h *trustHost) left(files ...string) {
	h.t.Helper()
	all, err := h.agent.receipts()
	if err != nil || slices.ContainsFunc(all, func(r linuxTrustReceipt) bool { return r.State != linuxTrustRemoved }) {
		h.t.Fatalf("receipts %v %v", all, err)
	}
	if !linuxMissing(h.agent.request()) {
		h.t.Fatal("a request stayed behind")
	}
	if !slices.Equal(h.files(), files) && len(h.files())+len(files) != 0 {
		h.t.Fatalf("files %v, want %v", h.files(), files)
	}
}

// update writes the list from the files, as the command of the distribution.
// Debian's also links each file to NAME.pem, and that to HASH.N for OpenSSL. It
// numbers those again only for a new file, and only --fresh clears the old ones.
func (h *trustHost) update() error {
	list, certs, changed := "# A comment between the certificates\n", filepath.Dir(h.at(h.store.list)), false
	clear := func(gone func(name, to string) bool) {
		for _, name := range h.links() {
			if to, _ := os.Readlink(filepath.Join(certs, name)); gone(name, to) {
				if err := os.Remove(filepath.Join(certs, name)); err != nil {
					h.t.Fatal(err)
				}
			}
		}
	}
	if slices.Contains(h.store.update, "--fresh") {
		clear(func(_, to string) bool { return strings.HasPrefix(to, h.store.dir) })
		changed = true
	}
	hashes := map[string]string{}
	for _, path := range h.store.others(h.agent.root) {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		block, _ := pem.Decode(data)
		if block != nil && !slices.Contains(h.ignore, linuxDigest(block.Bytes)) {
			list += string(data)
		}
		if name := strings.TrimSuffix(filepath.Base(path), ".crt") + ".pem"; h.store.staff != "" && block != nil {
			hashes[name] = testSubjectHash(nil, data)
			changed = h.link("/"+strings.TrimPrefix(path, h.agent.root+"/"), name) || changed
		}
	}
	if changed {
		clear(func(_, to string) bool { return strings.HasSuffix(to, ".pem") })
		for _, name := range slices.Sorted(maps.Keys(hashes)) {
			for n := 0; !h.link(name, fmt.Sprintf("%s.%d", hashes[name], n)); n++ {
			}
		}
	}
	h.write(h.store.list, list)
	return nil
}

func (h *trustHost) link(to, name string) bool {
	h.t.Helper()
	err := os.Symlink(to, filepath.Join(filepath.Dir(h.at(h.store.list)), name))
	if err != nil && !errors.Is(err, os.ErrExist) {
		h.t.Fatal(err)
	}
	return err == nil
}

// reaches reports whether OpenSSL finds a root by its hash: it counts from 0 and
// stops at the first number that is missing.
func (h *trustHost) reaches(r workerchan.RootTrust) bool {
	certs := filepath.Dir(h.at(h.store.list))
	for n := 0; ; n++ {
		name, err := os.Readlink(filepath.Join(certs, fmt.Sprintf("%s.%d", testSubjectHash(nil, []byte(testTrustPEM(r))), n)))
		if err != nil {
			return false
		}
		file, _ := os.Readlink(filepath.Join(certs, name))
		if data, _ := os.ReadFile(h.at(file)); linuxTrustHolds(data, r.Fingerprint, false) {
			return true
		}
	}
}

// links are the names of the links beside the list.
func (h *trustHost) links() []string {
	entries, err := os.ReadDir(filepath.Dir(h.at(h.store.list)))
	if err != nil {
		h.t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			names = append(names, e.Name())
		}
	}
	return names
}

// fill adds receipts of removed roots until the record has exactly this size.
func (h *trustHost) fill(size int) {
	h.t.Helper()
	identity, err := linuxKeyDigest(h.agent.state)
	if err != nil {
		h.t.Fatal(err)
	}
	mine, err := h.agent.receipts()
	if err != nil {
		h.t.Fatal(err)
	}
	record := func(padding int, others ...linuxTrustReceipt) []byte {
		others = slices.Clone(others)
		others[len(others)-1].Name += strings.Repeat("x", padding)
		all := append(slices.Clone(mine), others...)
		slices.SortFunc(all, func(a, b linuxTrustReceipt) int { return strings.Compare(a.Fingerprint, b.Fingerprint) })
		raw, err := json.Marshal(linuxTrustRecord{Identity: identity, Roots: all})
		if err != nil {
			h.t.Fatal(err)
		}
		return raw
	}
	var others []linuxTrustReceipt
	for {
		r := linuxTrustReceipt{Fingerprint: linuxDigest(fmt.Appendf(nil, "removed %d", len(others))), Name: "CN=Example Root", Work: strings.Repeat("a", 32), State: linuxTrustRemoved}
		r.Mark = r.Fingerprint[:16]
		r.Path = h.store.dir + "/" + r.name()
		if len(record(0, append(others, r)...)) > size {
			break
		}
		others = append(others, r)
	}
	raw := record(size-len(record(0, others...)), others...)
	if err := os.WriteFile(h.agent.record(), raw, 0600); err != nil || len(raw) != size || len(others) < 200 {
		h.t.Fatal(err, len(raw), len(others))
	}
}

func (h *trustHost) want(r workerchan.RootTrust, trusted, added bool, source string) {
	h.t.Helper()
	got, code := h.agent.change(h.t.Context(), r)
	h.same(got, code, trusted, added, source)
}

func (h *trustHost) same(got any, code string, trusted, added bool, source string) {
	h.t.Helper()
	result, ok := got.(workerchan.RootResult)
	if code != "" || !ok || *result.Trusted != trusted || *result.Added != added || result.Source != source {
		raw, _ := json.Marshal(got)
		h.t.Fatalf("got %s %q, want trusted %t, added %t, source %q. The root step said: %s", raw, code, trusted, added, source, &h.said)
	}
}

func (h *trustHost) refused(r workerchan.RootTrust, want string) {
	h.t.Helper()
	if got, code := h.agent.change(h.t.Context(), r); code != want || got != nil {
		h.t.Fatalf("%s: %+v %q, want %q", r.Action, got, code, want)
	}
}

func testTrustRoot(t *testing.T, change func(*x509.Certificate)) workerchan.RootTrust {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Root"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)}
	if change != nil {
		change(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return workerchan.RootTrust{Action: workerchan.RootInstall, Fingerprint: linuxDigest(der), Certificate: der}
}

func testTrustPEM(r workerchan.RootTrust) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.Certificate}))
}

func removal(r workerchan.RootTrust) workerchan.RootTrust {
	return workerchan.RootTrust{Action: workerchan.RootRemove, Fingerprint: r.Fingerprint}
}

func TestLinuxTrustRoot(t *testing.T) {
	eachTrustStore(t, func(t *testing.T, h *trustHost, root workerchan.RootTrust) {
		h.want(root, true, true, "")
		h.want(root, true, true, "")
		r := h.receipt(root)
		if h.starts != 1 || r.State != linuxTrustAdded || !slices.Equal(h.files(), []string{r.name()}) {
			t.Fatalf("%d starts, %+v, files %v", h.starts, r, h.files())
		}
		data, err := os.ReadFile(h.at(r.Path))
		if err != nil || string(data) != "# Added by VERNIMP "+r.Mark+", SHA-256 "+root.Fingerprint+"\n"+testTrustPEM(root) {
			t.Fatalf("the file does not say whose it is: %s %v", data, err)
		}
		if info, err := os.Stat(h.at(r.Path)); err != nil || info.Mode().Perm() != 0644 {
			t.Fatal("other programs cannot read the root", err)
		}
		h.want(removal(root), false, false, "")
		h.want(removal(root), false, false, "")
		if h.starts != 2 {
			t.Fatalf("%d starts", h.starts)
		}
		h.left()
		// A second time it gets another mark.
		h.want(root, true, true, "")
		if h.receipt(root).Mark == r.Mark {
			t.Fatal("the mark is not random")
		}
	})
}

// A root that the administrator or the distribution brings in is not VERNIMP's to
// remove, also not after VERNIMP was asked to add it. The answer names the file.
func TestLinuxTrustRootLeavesOthers(t *testing.T) {
	root := testTrustRoot(t, nil)
	for i, others := range [][]string{
		{"/usr/local/share/ca-certificates/more/Example Root.crt", "/usr/share/ca-certificates/example/root.crt"},
		{"/etc/pki/ca-trust/source/anchors/example.pem", "/usr/share/pki/ca-trust-source/anchors/example.crt", "/usr/share/pki/ca-trust-source/example.p11-kit"},
	} {
		for _, path := range others {
			h := newTrustHost(t, linuxTrustStores()[i])
			h.write("/etc/ca-certificates.conf", "# chosen\n!example/off.crt\nexample/root.crt\n")
			if i == 0 && path != others[1] {
				h.write(others[1], testTrustPEM(testTrustRoot(t, nil)))
			}
			h.write(path, testTrustPEM(root))
			if err := h.update(); err != nil {
				t.Fatal(err)
			}
			h.want(root, true, false, path)
			h.want(removal(root), true, false, path)
			if h.starts != 0 || linuxMissing(h.at(path)) {
				t.Fatalf("%s: %d starts", path, h.starts)
			}
		}
	}
	// The computer trusts it, and nothing says why. It is still not VERNIMP's, and
	// a removal is not reported as done.
	h := newTrustHost(t, linuxTrustStores()[0])
	h.write(h.store.list, testTrustPEM(root))
	h.want(root, true, false, "")
	h.refused(removal(root), "trust_root_unfinished")
	if !strings.Contains(h.said.String(), "VERNIMP did not add it") {
		t.Fatalf("the root step said %q", &h.said)
	}
	h.left()
}

func TestLinuxTrustHolds(t *testing.T) {
	t.Parallel()
	root, other := testTrustRoot(t, nil), testTrustRoot(t, nil)
	settings := pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: append(bytes.Clone(root.Certificate), 0x30, 0x02, 0x0c, 0x00)})
	for name, data := range map[string][]byte{
		"DER": root.Certificate, "second": []byte(testTrustPEM(other) + "text\n" + testTrustPEM(root)), "with trust settings": settings,
		"p11-kit": []byte("[p11-kit-object-v1]\nlabel: \"Example\"\ntrusted: true\n" + testTrustPEM(root)),
	} {
		if !linuxTrustHolds(data, root.Fingerprint, true) {
			t.Errorf("%s: not found", name)
		}
	}
	for _, data := range []string{"", "text", testTrustPEM(other)} {
		if linuxTrustHolds([]byte(data), root.Fingerprint, true) {
			t.Errorf("found in %.20q", data)
		}
	}
	if linuxTrustHolds(root.Certificate, root.Fingerprint, false) {
		t.Error("update-ca-certificates does not read DER")
	}
}

func TestLinuxTrustRootRefuses(t *testing.T) {
	h, good := newTrustHost(t, linuxTrustStores()[0]), testTrustRoot(t, nil)
	other := good
	other.Fingerprint = strings.Repeat("a", 64)
	broken := good
	broken.Certificate = bytes.Clone(good.Certificate)
	broken.Certificate[len(broken.Certificate)-1] ^= 1
	broken.Fingerprint = linuxDigest(broken.Certificate)
	for name, r := range map[string]workerchan.RootTrust{
		"another fingerprint": other,
		"a broken signature":  broken,
		"not a CA":            testTrustRoot(t, func(c *x509.Certificate) { c.IsCA, c.KeyUsage = false, x509.KeyUsageDigitalSignature }),
		"expired":             testTrustRoot(t, func(c *x509.Certificate) { c.NotAfter = time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC) }),
		"not valid yet":       testTrustRoot(t, func(c *x509.Certificate) { c.NotBefore = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }),
	} {
		h.refused(r, "trust_root_invalid")
		// The root step does not rely on the check of the agent.
		if err := h.ask(r); err != nil {
			t.Fatal(err)
		}
		if h.step(t.Context()) == nil || !strings.Contains(h.said.String(), "not valid") {
			t.Fatalf("%s: the root step said %q", name, &h.said)
		}
	}
	if err := linuxRemove(h.agent.request()); err != nil {
		t.Fatal(err)
	}
	if err := h.step(t.Context()); err != nil || !strings.Contains(h.said.String(), "No other change") {
		t.Fatalf("started by hand: %v %s", err, &h.said)
	}
	h.agent.allowed = false
	h.refused(good, "trust_permission_off")
	if h.agent.report() != workerchan.TrustRootsOff {
		t.Fatal(h.agent.report())
	}
	h.agent.allowed, h.service.allowed = true, false
	h.refused(good, "trust_root_write_failed")
	h.left()
}

// Only the two families count, by their own name for themselves and with their
// command. The same command does something else on other systems.
func TestLinuxTrustRootSystems(t *testing.T) {
	root := testTrustRoot(t, nil)
	for about, want := range map[string]string{
		"ID=debian\n":                                   workerchan.TrustRootsOn,
		"ID=ubuntu\nID_LIKE=debian\n":                   workerchan.TrustRootsOn,
		"ID=\"example\"\nID_LIKE='ubuntu debian'\n":     workerchan.TrustRootsOn,
		"ID=\"opensuse-leap\"\nID_LIKE=\"suse\"\n":      workerchan.TrustRootsUnsupported,
		"ID=alpine\n":                                   workerchan.TrustRootsUnsupported,
		"ID=\"rhel\"\nID_LIKE=\"fedora\"\n":             workerchan.TrustRootsUnsupported, // without its command
		"NAME=\"debian\"\nVERSION_ID=12\nX_ID=debian\n": workerchan.TrustRootsUnsupported,
		"": workerchan.TrustRootsUnsupported,
	} {
		h := newTrustHost(t, linuxTrustStores()[0])
		h.write("/etc/os-release", about)
		if got := h.agent.report(); got != want {
			t.Errorf("%q: %s, want %s", about, got, want)
		}
		if want == workerchan.TrustRootsUnsupported {
			h.refused(root, "trust_unsupported")
			if h.step(t.Context()) == nil {
				t.Errorf("%q: the root step worked", about)
			}
		}
	}
}

// Whatever ends a change halfway, the next start finishes it. Until then the
// agent reports neither success nor who added the root.
func TestLinuxTrustRootInterrupted(t *testing.T) {
	failed := errors.New("failed")
	eachTrustStore(t, func(t *testing.T, _ *trustHost, root workerchan.RootTrust) {
		store := linuxTrustStores()[slices.IndexFunc(linuxTrustStores(), func(s linuxTrustStore) bool { return strings.HasSuffix(t.Name(), "/"+s.systems[0]) })]
		for _, action := range []string{workerchan.RootInstall, workerchan.RootRemove} {
			for _, when := range []string{"before", "after"} {
				for _, how := range []error{failed, errTestOff} {
					name := fmt.Sprintf("%s, %v %s the list", action, how, when)
					h, r := newTrustHost(t, store), root
					if action == workerchan.RootRemove {
						h.want(root, true, true, "")
						r = removal(root)
					}
					stop := func() error { return how }
					if when == "before" {
						h.before = stop
					} else {
						h.after = stop
					}
					if got, code := h.agent.change(t.Context(), r); code != "trust_root_unfinished" || got != nil {
						t.Fatalf("%s: %v %q", name, got, code)
					}
					if got, code := h.agent.look(t.Context(), root.Fingerprint, false); code != "trust_root_unfinished" || got != nil {
						t.Fatalf("%s: read while it is unfinished: %v %q", name, got, code)
					}
					// A request that was left behind must not start anything.
					if err := h.ask(root); err != nil {
						t.Fatal(err)
					}
					h.before, h.after = nil, nil
					if err := h.agent.recover(t.Context()); err != nil {
						t.Fatalf("%s: %v %s", name, err, &h.said)
					}
					h.left()
					got, code := h.agent.look(t.Context(), root.Fingerprint, false)
					h.same(got, code, false, false, "")
					starts := h.starts
					if err := h.agent.recover(t.Context()); err != nil || h.starts != starts {
						t.Fatal("a finished change was started again", err)
					}
					h.want(root, true, true, "")
				}
			}
		}
	})
}

// An unfinished change of one root is finished before the change of another,
// and a delivering agent finishes it when it is asked for the state.
func TestLinuxTrustRootFinishesFirst(t *testing.T) {
	eachTrustStore(t, func(t *testing.T, h *trustHost, first workerchan.RootTrust) {
		second := testTrustRoot(t, nil)
		fail := func() error { return errors.New("failed") }
		h.want(first, true, true, "")
		h.before = fail
		h.refused(removal(first), "trust_root_unfinished")
		h.refused(second, "trust_root_write_failed")
		h.before = nil
		h.want(second, true, true, "")
		got, code := h.agent.look(t.Context(), first.Fingerprint, false)
		h.same(got, code, false, false, "")
		h.after = fail
		h.refused(first, "trust_root_unfinished")
		h.after = nil
		got, code = h.agent.look(t.Context(), first.Fingerprint, true)
		h.same(got, code, false, false, "")
		got, code = h.agent.look(t.Context(), second.Fingerprint, true)
		h.same(got, code, true, true, "")
	})
}

func TestLinuxTrustRootNotUsed(t *testing.T) {
	eachTrustStore(t, func(t *testing.T, h *trustHost, root workerchan.RootTrust) {
		h.ignore = []string{root.Fingerprint}
		h.refused(root, "trust_root_not_used")
		h.left()
		// It cannot be taken back either: that is not reported as done.
		runs := 0
		h.before = func() error {
			if runs++; runs == 2 {
				return errors.New("failed")
			}
			return nil
		}
		h.refused(root, "trust_root_unfinished")
		if err := h.agent.recover(t.Context()); err != nil {
			t.Fatal(err)
		}
		h.left()
		// The file of VERNIMP is there, but the list lost it. Asked again, it goes and comes with another mark.
		h.ignore = nil
		h.want(root, true, true, "")
		old := h.receipt(root)
		h.write(h.store.list, "")
		h.want(root, true, true, "")
		if now := h.receipt(root); now.Mark == old.Mark || !slices.Equal(h.files(), []string{now.name()}) {
			t.Fatalf("%+v then %+v, files %v", old, now, h.files())
		}
	})
}

// First High of the second review. An administrator puts the same certificate
// there while a change is interrupted. It has no mark, so it stays, and the
// answer names it.
func TestLinuxTrustRootKeepsAFileFromSomebodyElseDuringRecovery(t *testing.T) {
	eachTrustStore(t, func(t *testing.T, h *trustHost, root workerchan.RootTrust) {
		for _, installing := range []bool{true, false} {
			r := removal(root)
			if installing {
				r = root
			} else {
				h.want(root, true, true, "")
			}
			h.before = func() error { return errTestOff }
			h.refused(r, "trust_root_unfinished")
			h.before = nil
			// Under the very name of the file, and as a copy with a mark that is not in the receipt.
			receipt := h.receipt(root)
			if installing {
				if err := os.Remove(h.at(receipt.Path)); err != nil { // the computer went off before the file was there
					t.Fatal(err)
				}
			}
			h.write(receipt.Path, testTrustPEM(root))
			h.write(h.store.dir+"/copy.crt", "# Added by VERNIMP 0123456789abcdef, SHA-256 "+root.Fingerprint+"\n"+testTrustPEM(root))
			got, code := h.agent.look(t.Context(), root.Fingerprint, true)
			h.same(got, code, true, false, h.store.dir+"/copy.crt")
			h.left("copy.crt", receipt.name())
			if h.said.Len() == 0 || !strings.Contains(h.said.String(), "still trusted because of "+h.store.dir+"/copy.crt") {
				t.Fatalf("the root step said %q", &h.said)
			}
			h.want(removal(root), true, false, h.store.dir+"/copy.crt")
			for _, name := range h.files() {
				if err := os.Remove(h.at(h.store.dir + "/" + name)); err != nil {
					t.Fatal(err)
				}
			}
			if err := h.update(); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// A file that differs from what VERNIMP wrote is somebody else's.
func TestLinuxTrustRootTouchesOnlyItsOwnFile(t *testing.T) {
	other := testTrustRoot(t, nil)
	for name, put := range map[string]func(h *trustHost, path, own string) error{
		"without the mark": func(h *trustHost, path, own string) error {
			_, plain, _ := strings.Cut(own, "\n")
			return os.WriteFile(path, []byte(plain), 0644)
		},
		"one more certificate": func(h *trustHost, path, own string) error {
			return os.WriteFile(path, []byte(own+testTrustPEM(other)), 0644)
		},
		"a link": func(h *trustHost, path, own string) error {
			return errors.Join(os.WriteFile(filepath.Join(h.agent.state, "target.crt"), []byte(own), 0644), os.Symlink(filepath.Join(h.agent.state, "target.crt"), path))
		},
	} {
		h, root := newTrustHost(t, linuxTrustStores()[0]), testTrustRoot(t, nil)
		h.want(root, true, true, "")
		r := h.receipt(root)
		own, err := os.ReadFile(h.at(r.Path))
		if err = errors.Join(err, os.Remove(h.at(r.Path)), put(h, h.at(r.Path), string(own))); err != nil {
			t.Fatal(name, err)
		}
		got, code := h.agent.look(t.Context(), root.Fingerprint, true)
		h.same(got, code, true, false, r.Path)
		h.want(removal(root), true, false, r.Path)
		h.left(r.name())
	}
}

// First High of the third review. A run of the command that began earlier writes
// its older list after the root step looked, and before the agent does. That is
// no finished removal, also not when the agent is asked later.
func TestLinuxTrustRootOlderListComesBack(t *testing.T) {
	eachTrustStore(t, func(t *testing.T, h *trustHost, root workerchan.RootTrust) {
		h.want(root, true, true, "")
		step := h.agent.run
		h.agent.run = func(ctx context.Context, args []string) error {
			err := step(ctx, args)
			h.write(h.store.list, testTrustPEM(root))
			return err
		}
		h.refused(removal(root), "trust_root_unfinished")
		h.refused(removal(root), "trust_root_unfinished")
		h.agent.run = step
		if got, code := h.agent.look(t.Context(), root.Fingerprint, false); got != nil || code != "trust_root_unfinished" {
			t.Fatalf("read: %v %q", got, code)
		}
		if r := h.receipt(root); r.State != linuxTrustRemoved || len(h.files()) != 0 {
			t.Fatalf("the proof is gone: %+v, files %v", r, h.files())
		}
		// It is taken up again: by the next start of the agent, and by the next look.
		if err := h.agent.recover(t.Context()); err != nil {
			t.Fatal(err, &h.said)
		}
		got, code := h.agent.look(t.Context(), root.Fingerprint, false)
		h.same(got, code, false, false, "")
		h.write(h.store.list, testTrustPEM(root))
		got, code = h.agent.look(t.Context(), root.Fingerprint, true)
		h.same(got, code, false, false, "")
		// A list that keeps it stops no other change.
		h.after = func() error { h.write(h.store.list, h.read(h.store.list)+testTrustPEM(root)); return nil }
		h.write(h.store.list, testTrustPEM(root))
		h.want(testTrustRoot(t, nil), true, true, "")
		h.refused(removal(root), "trust_root_unfinished")
	})
}

// A file whose name nobody can print still counts as named, in a form that a
// person can read and the server takes.
func TestLinuxTrustRootNamesAnyFile(t *testing.T) {
	for name, want := range map[string]string{"a\nb.crt": `a\nb.crt`, "c\x1b[2J.crt": `c\x1b[2J.crt`, "\xff.crt": `\xff.crt`, "d\u202egnp.crt": `d\u202egnp.crt`, "würzel 1.crt": "würzel 1.crt"} {
		eachTrustStore(t, func(t *testing.T, h *trustHost, root workerchan.RootTrust) {
			h.want(root, true, true, "")
			h.write(h.store.dir+"/"+name, testTrustPEM(root))
			h.want(removal(root), true, false, h.store.dir+"/"+want)
			if !workerchan.RootSource(h.store.dir + "/" + want) {
				t.Fatal("the server refuses it")
			}
		})
	}
	if long := linuxTrustShown("/" + strings.Repeat("\n", 4000)); !workerchan.RootSource(long) {
		t.Fatal("a long name is refused")
	}
}

// Second High of the third review. The names that everybody can derive from the
// mark are not VERNIMP's: whatever is there stays and never becomes a root.
func TestLinuxTrustRootNeverTakesWhatIsNotItsOwn(t *testing.T) {
	const foreign = "from an administrator"
	eachTrustStore(t, func(t *testing.T, h *trustHost, root workerchan.RootTrust) {
		h.want(root, true, true, "")
		r := h.receipt(root)
		others := []string{".vernimp-" + r.Mark + ".new", ".vernimp-" + r.Mark + ".old"}
		for _, name := range others {
			h.write(h.store.dir+"/"+name, foreign)
		}
		h.want(removal(root), false, false, "")
		h.left(others...)
		// Also with the file of VERNIMP gone and another certificate there.
		h.want(root, true, true, "")
		r = h.receipt(root)
		old := h.store.dir + "/.vernimp-" + r.Mark + ".old"
		h.write(old, testTrustPEM(testTrustRoot(t, nil)))
		if err := os.Remove(h.at(r.Path)); err != nil {
			t.Fatal(err)
		}
		h.want(removal(root), false, false, "")
		if !linuxMissing(h.at(r.Path)) || linuxMissing(h.at(old)) {
			t.Fatalf("files %v", h.files())
		}
	})
}

// A file that is there is never replaced, and an attempt that fails leaves nothing.
func TestLinuxTrustPublish(t *testing.T) {
	h, root := newTrustHost(t, h0), testTrustRoot(t, nil)
	r := linuxTrustReceipt{Fingerprint: root.Fingerprint, Mark: "0123456789abcdef"}
	r.Path = h.store.dir + "/" + r.name()
	dir, err := h.service.open(h.store, h.store.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	h.write(r.Path, "first")
	if err := linuxTrustPublish(dir.parent, r, root.Certificate); !errors.Is(err, fs.ErrExist) || h.read(r.Path) != "first" || len(h.files()) != 1 {
		t.Fatal("a file was replaced", err, h.files())
	}
	if err := errors.Join(os.Remove(h.at(r.Path)), linuxTrustPublish(dir.parent, r, root.Certificate)); err != nil || len(h.files()) != 1 {
		t.Fatal(err, h.files())
	}
	if present, own, err := linuxTrustOwn(dir.parent, r.name(), r); !present || !own || err != nil {
		t.Fatal("not as it has to be", present, own, err)
	}
}

// The file is swapped at the last moment before it is moved away, and the place
// that it goes to is taken. On a file system without a rename that never
// replaces, it is the same.
func TestLinuxTrustRootSwappedAtTheLastMoment(t *testing.T) {
	const foreign = "from an administrator"
	for name, plain := range map[string]bool{"now": false, "without RENAME_NOREPLACE": true} {
		rename := linuxRenameNew
		if plain {
			rename = func(int, string, string) error { return unix.EINVAL }
		}
		setup := func(hook func(h *trustHost, r linuxTrustReceipt, from, to string)) (*trustHost, workerchan.RootTrust, linuxTrustReceipt) {
			h, root := newTrustHost(t, linuxTrustStores()[1]), testTrustRoot(t, nil)
			h.service.rename = rename
			h.want(root, true, true, "")
			r, moves := h.receipt(root), 0
			h.service.rename = func(dir int, from, to string) error {
				if moves++; hook != nil && (from == r.name() || to == r.name()) {
					hook(h, r, from, to)
				}
				return rename(dir, from, to)
			}
			return h, root, r
		}
		h, root, r := setup(nil)
		h.want(removal(root), false, false, "")
		h.left()
		// Swapped: it gets its name back.
		h, root, r = setup(func(h *trustHost, r linuxTrustReceipt, from, _ string) {
			if from == r.name() {
				h.write(r.Path, foreign)
			}
		})
		h.want(removal(root), false, false, "")
		if h.left(r.name()); h.read(r.Path) != foreign {
			t.Fatalf("%s: %q", name, h.read(r.Path))
		}
		// Its name is taken as well: both stay, and the journal says where.
		h, root, r = setup(func(h *trustHost, r linuxTrustReceipt, from, _ string) {
			if from != r.name() {
				h.write(r.Path, "a third one")
				return
			}
			if err := os.Remove(h.at(r.Path)); err != nil {
				t.Fatal(err)
			}
			h.write(r.Path, foreign)
		})
		h.want(removal(root), false, false, "")
		work := h.receipt(root).working()
		h.left(work, r.name())
		if h.read(r.Path) != "a third one" || h.read(h.store.dir+"/"+work) != foreign || !strings.Contains(h.said.String(), h.store.dir+"/"+work+" is not from VERNIMP") {
			t.Fatalf("%s: files %v, said %q", name, h.files(), &h.said)
		}
		// Something has the working name: it is not replaced.
		h, root, r = setup(func(h *trustHost, r linuxTrustReceipt, from, to string) {
			if from == r.name() {
				h.write(h.store.dir+"/"+to, foreign)
			}
		})
		h.refused(removal(root), "trust_root_unfinished")
		if work := h.receipt(root).working(); h.read(h.store.dir+"/"+work) != foreign || linuxMissing(h.at(r.Path)) {
			t.Fatalf("%s: files %v", name, h.files())
		}
	}
}

// The computer goes off after the file was moved away. Its own file still goes.
func TestLinuxTrustRootInterruptedWhileItMoves(t *testing.T) {
	h, root := newTrustHost(t, h0), testTrustRoot(t, nil)
	h.want(root, true, true, "")
	h.service.rename = func(dir int, from, to string) error {
		if err := linuxRenameNew(dir, from, to); err != nil {
			t.Error(err)
		}
		panic(errTestOff)
	}
	h.refused(removal(root), "trust_root_unfinished")
	if r := h.receipt(root); !slices.Equal(h.files(), []string{r.working()}) || r.State != linuxTrustRemoving {
		t.Fatalf("%+v, files %v", r, h.files())
	}
	h.service.rename = linuxRenameNew
	h.want(removal(root), false, false, "")
	h.left()
}

// skippingClock does not wait. A command that polls for a lock comes to its limit.
type skippingClock struct{ *clock.Fake }

func (c skippingClock) Sleep(_ context.Context, d time.Duration) error {
	c.Advance(d)
	return nil
}

// Third High of the third review. While the root step runs, nobody changes the
// permission or the identity, and nobody sets the agent aside.
func TestLinuxTrustRootLock(t *testing.T) {
	c := skippingClock{clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))}
	systemd := &systemdLog{}
	h, _ := installedHost(t, systemd)
	trust, root := newTrustHost(t, h0), testTrustRoot(t, nil)
	trust.join(&h)
	config, err := h.config()
	if err != nil {
		t.Fatal(err)
	}
	rootPEM, err := os.ReadFile(h.paths.root)
	if err != nil {
		t.Fatal(err)
	}
	commands := map[string]func(out io.Writer) error{
		"allow": func(out io.Writer) error { return h.allow(t.Context(), c, []string{"--trust-roots", "off"}, out) },
		"setup": func(out io.Writer) error {
			_, err := h.replace(t.Context(), c, config, &config, "It needs a new key.", rootPEM, []byte("agent image"), false, bufio.NewReader(strings.NewReader("yes\n")), out)
			return err
		},
		"uninstall": func(out io.Writer) error {
			return h.uninstall(t.Context(), c, []string{"--silent"}, refuseRead{t}, out)
		},
		"release": func(out io.Writer) error {
			return h.release(t.Context(), c, []string{"--key", h.keyDigest()}, refuseRead{t}, out)
		},
	}
	ran := 0
	trust.before = func() error {
		for name, command := range commands {
			var out bytes.Buffer
			systemd.calls = nil
			if err := command(&out); err == nil || !strings.Contains(err.Error(), "still running") || !strings.Contains(err.Error(), "Nothing was") {
				t.Errorf("%s did not wait: %v %s", name, err, &out)
			}
			if verbs := systemd.verbs(); !slices.Equal(verbs, []string{"stop", "start"}) {
				t.Errorf("%s: %v", name, verbs)
			}
			if now, err := h.config(); err != nil || !now.TrustRoots || trust.receipt(root).State != linuxTrustAdding {
				t.Errorf("%s changed something: %+v %v", name, now, err)
			}
			ran++
		}
		return nil
	}
	trust.want(root, true, true, "")
	if ran != len(commands) {
		t.Fatalf("%d commands", ran)
	}
	trust.before = nil
	// The other way round: a command holds the lock when the step begins.
	unlock, err := h.holdRoots(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	trust.refused(removal(root), "trust_root_unfinished")
	if !strings.Contains(trust.said.String(), "an administrator is changing this agent") || trust.receipt(root).State != linuxTrustAdded {
		t.Fatalf("the root step said %q", &trust.said)
	}
	unlock()
	// Permission off: a request that waited is not carried out, with the agent of before.
	if err := commands["allow"](io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := trust.ask(removal(root)); err != nil {
		t.Fatal(err)
	}
	if trust.step(t.Context()) == nil || !strings.Contains(trust.said.String(), "did not allow it") || trust.receipt(root).State != linuxTrustAdded {
		t.Fatalf("the root step said %q", &trust.said)
	}
}

// Nothing of an earlier identity acts for a later one, wherever the change is.
func TestLinuxTrustRootBelongsToAnIdentity(t *testing.T) {
	h, root := newTrustHost(t, h0), testTrustRoot(t, nil)
	if err := h.ask(root); err != nil {
		t.Fatal(err)
	}
	writeIdentityKey(t, h.agent.state)
	if h.step(t.Context()) == nil || !strings.Contains(h.said.String(), "not from the identity") || len(h.files()) != 0 {
		t.Fatalf("the root step said %q", &h.said)
	}
	h.before = func() error { writeIdentityKey(t, h.agent.state); return nil }
	h.refused(root, "trust_record_unclear")
	if file, err := h.agent.load(); err != nil || len(file.Roots) != 1 || file.Roots[0].State != linuxTrustAdding || h.agent.report() != workerchan.TrustRootsUnclear {
		t.Fatalf("%+v %v, reported as %s", file, err, h.agent.report())
	}
	if err := os.Remove(filepath.Join(h.agent.state, "identity.pem")); err != nil {
		t.Fatal(err)
	}
	h.before = nil
	if h.refused(root, "trust_record_unclear"); h.step(t.Context()) == nil {
		t.Fatal("worked without an identity")
	}
}

// Second High of the second review. Whatever is unclear in the record stops
// everything: no file goes, no command runs, and the server gets the reason.
func TestLinuxTrustRootUnclearRecord(t *testing.T) {
	root, next := testTrustRoot(t, nil), testTrustRoot(t, nil)
	h := newTrustHost(t, linuxTrustStores()[0])
	h.want(root, true, true, "")
	record := h.agent.record()
	good, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	text, r := string(good), h.receipt(root)
	swap := func(old, new string) string {
		if !strings.Contains(text, old) {
			t.Fatalf("%s is not in %s", old, text)
		}
		return strings.Replace(text, old, new, 1)
	}
	head, entry, _ := strings.Cut(strings.TrimSuffix(text, `]}`), `[`)
	head += "["
	identity, _ := linuxKeyDigest(h.agent.state)
	starts, files := h.starts, h.files()
	for name, damaged := range map[string]string{
		"null": "null", "empty": "", "no object": "[]", "no roots": "{}", "roots null": `{"identity":"` + identity + `","roots":null}`, "cut off": text[:len(text)-5],
		"state missing": swap(`,"state":"added"`, ""), "state unknown": swap(`"added"`, `"Added"`), "state empty": swap(`"added"`, `""`),
		"mark missing": swap(`"mark":"`+r.Mark+`",`, ""), "mark short": swap(r.Mark, r.Mark[1:]),
		"path elsewhere": swap(h.store.dir, "/etc"), "path of the other family": swap(h.store.dir, linuxTrustStores()[1].dir),
		"path of another mark": swap(`/vernimp-`+r.Mark, `/vernimp-0123456789abcdef`), "path climbs": swap(h.store.dir, h.store.dir+"/../ca-certificates"),
		"fingerprint": swap(r.Fingerprint, strings.ToUpper(r.Fingerprint)), "twice": head + entry + `,` + entry + `]}`,
		"another identity": swap(identity, strings.Repeat("a", 64)), "no identity": swap(identity, ""), "working name missing": swap(`"work":"",`, ""),
		"working name climbs": swap(`"work":""`, `"work":"../`+strings.Repeat("a", 29)+`"`),
		"unknown field":       swap(`{"fingerprint"`, `{"extra":1,"fingerprint"`), "field twice": swap(`"state":"added"`, `"state":"removing","state":"added"`), "more behind it": text + "{}",
	} {
		if err := os.WriteFile(record, []byte(damaged), 0600); err != nil {
			t.Fatal(err)
		}
		if got := h.agent.report(); got != workerchan.TrustRootsUnclear {
			t.Errorf("%s: reported as %s", name, got)
		}
		for _, r := range []workerchan.RootTrust{root, removal(root), next} {
			h.refused(r, "trust_record_unclear")
			// The root step does not rely on the agent here either.
			if err := h.ask(r); err != nil {
				t.Fatal(err)
			}
			if h.step(t.Context()) == nil || !strings.Contains(h.said.String(), record) {
				t.Errorf("%s: the root step said %q", name, &h.said)
			}
		}
		if got, code := h.agent.look(t.Context(), root.Fingerprint, true); got != nil || code != "trust_record_unclear" {
			t.Errorf("%s: read as %v %q", name, got, code)
		}
		if err := h.agent.recover(t.Context()); !errors.Is(err, errLinuxTrustRecord) {
			t.Errorf("%s: at the start: %v", name, err)
		}
		if now, err := os.ReadFile(record); err != nil || string(now) != damaged || h.starts != starts || !slices.Equal(h.files(), files) {
			t.Fatalf("%s: something was changed: %d starts, files %v, %v", name, h.starts, h.files(), err)
		}
	}
	// Whole again, it goes on.
	if err := errors.Join(os.WriteFile(record, good, 0600), linuxRemove(h.agent.request())); err != nil {
		t.Fatal(err)
	}
	h.want(removal(root), false, false, "")
	h.left()
}

// Third High of the second review. Another run of the command read the files
// before the removal and writes its older list last.
func TestLinuxTrustRootStaleList(t *testing.T) {
	eachTrustStore(t, func(t *testing.T, h *trustHost, root workerchan.RootTrust) {
		stale := func() error { h.write(h.store.list, testTrustPEM(root)); return nil }
		h.want(root, true, true, "")
		h.after = stale
		h.refused(removal(root), "trust_root_unfinished")
		if !strings.Contains(h.said.String(), h.store.list+" still holds it") || h.receipt(root).State != linuxTrustRemoving {
			t.Fatalf("the root step said %q, receipt %+v", &h.said, h.receipt(root))
		}
		h.after = nil
		got, code := h.agent.look(t.Context(), root.Fingerprint, true)
		h.same(got, code, false, false, "")
		h.left()
		// The same after an addition that is taken back.
		h.after = func() error { return errors.Join(stale(), errors.New("failed")) }
		h.refused(root, "trust_root_unfinished")
		h.after = stale
		h.refused(removal(root), "trust_root_unfinished")
		h.after = nil
		h.want(removal(root), false, false, "")
		h.left()
	})
}

// Only root decides what is in the directory. Debian's group staff is the one
// exception, in exactly the form that Debian gives it.
func TestLinuxTrustSafeDirectories(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		uid, gid, mode uint32
		staff, want    bool
	}{
		{0, 0, 0755, true, true}, {0, 50, 02755, false, true}, {0, 50, 02775, true, true},
		{0, 50, 02775, false, false}, {0, 1000, 02775, true, false}, {0, 0, 0775, true, false}, {0, 50, 0775, true, false},
		{0, 50, 02777, true, false}, {0, 0, 0777, true, false}, {0, 0, 01777, true, false}, {1000, 0, 0755, true, false},
	} {
		if got := linuxTrustSafe(unix.Stat_t{Uid: c.uid, Gid: c.gid, Mode: unix.S_IFDIR | c.mode}, 0, c.staff); got != c.want {
			t.Errorf("%d:%d %o, staff %t: %t", c.uid, c.gid, c.mode, c.staff, got)
		}
	}
}

// The file of VERNIMP is only that as it left it: mode 0644 and one name.
func TestLinuxTrustRootFileAsItWasLeft(t *testing.T) {
	for name, spoil := range map[string]func(h *trustHost, path string) error{
		"open to everybody": func(_ *trustHost, path string) error { return os.Chmod(path, 0666) },
		"open to a group":   func(_ *trustHost, path string) error { return os.Chmod(path, 0664) },
		"a second name":     func(h *trustHost, path string) error { return os.Link(path, h.at("/second")) },
	} {
		h, root := newTrustHost(t, h0), testTrustRoot(t, nil)
		h.want(root, true, true, "")
		r := h.receipt(root)
		if err := spoil(h, h.at(r.Path)); err != nil {
			t.Fatal(name, err)
		}
		h.want(removal(root), true, false, r.Path)
		h.left(r.name())
	}
}

// Its file is gone, but the list still holds the root: it can be removed or added
// again, and what the receipts say is named when the agent goes.
func TestLinuxTrustRootWithoutItsFile(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	h, _ := installedHost(t, &systemdLog{})
	trust, root, again := newTrustHost(t, h0), testTrustRoot(t, nil), testTrustRoot(t, nil)
	trust.join(&h)
	trust.want(root, true, true, "")
	trust.want(again, true, true, "")
	for _, r := range []workerchan.RootTrust{root, again} {
		if err := os.Remove(trust.at(trust.receipt(r).Path)); err != nil {
			t.Fatal(err)
		}
	}
	got, code := trust.agent.look(t.Context(), root.Fingerprint, false)
	trust.same(got, code, true, false, "") // the file is what added means
	trust.want(again, true, true, "")
	if linuxMissing(trust.at(trust.receipt(again).Path)) {
		t.Fatal("trusted only until the next run of the command")
	}
	trust.want(removal(root), false, false, "")
	// Only what the receipts say is compared: a list that changes stops nothing,
	// a root that the agent adds while the question waits does.
	next := testTrustRoot(t, nil)
	answer := func(change func()) io.Reader {
		return readerFunc(func(p []byte) (int, error) { change(); return copy(p, "yes\n"), io.EOF })
	}
	add := func() { trust.want(next, true, true, "") }
	if err := h.uninstall(t.Context(), c, nil, answer(add), io.Discard); err == nil || !strings.Contains(err.Error(), "changed meanwhile") {
		t.Fatal(err)
	}
	next = testTrustRoot(t, nil)
	if err := h.release(t.Context(), c, nil, answer(add), io.Discard); err == nil || !strings.Contains(err.Error(), "changed meanwhile") || linuxMissing(h.paths.serviceImage) {
		t.Fatal(err)
	}
	if err := h.uninstall(t.Context(), c, nil, answer(func() { trust.write(h0.list, "") }), io.Discard); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxTrustRootNeedsAProtectedDirectory(t *testing.T) {
	for name, spoil := range map[string]func(h *trustHost, dir string) error{
		"open to everybody":     func(_ *trustHost, dir string) error { return os.Chmod(dir, 0777) },
		"open to a group":       func(_ *trustHost, dir string) error { return os.Chmod(dir, 0775) },
		"open to a group, 2775": func(_ *trustHost, dir string) error { return os.Chmod(dir, 0775|os.ModeSetgid) },
		"a link": func(h *trustHost, dir string) error {
			return errors.Join(os.Rename(dir, filepath.Join(h.agent.state, "moved")), os.Symlink(filepath.Join(h.agent.state, "moved"), dir))
		},
	} {
		for _, dir := range []string{h0.dir, filepath.Dir(h0.dir)} {
			h, root := newTrustHost(t, h0), testTrustRoot(t, nil)
			if err := spoil(h, h.at(dir)); err != nil {
				t.Fatal(name, err)
			}
			h.refused(root, "trust_root_write_failed")
			if all, err := h.agent.receipts(); err != nil || len(all) != 0 || !strings.Contains(h.said.String(), h0.dir) {
				t.Fatalf("%s: %v %v %s", name, all, err, &h.said)
			}
		}
	}
}

var h0 = linuxTrustStores()[0]

func TestLinuxTrustRootOperation(t *testing.T) {
	h, root := newTrustHost(t, h0), testTrustRoot(t, nil)
	d := linuxDelivery{clock: h.agent.clock, trust: h.agent}
	run := func(mode, kind string, r workerchan.RootTrust) workerchan.Report {
		// As the lease arrives on the wire.
		raw, err := json.Marshal(map[string]any{"id": "wop_1", "lease": "lease", "operation": workerchan.Operation{Kind: kind, Root: &r}})
		if err != nil {
			t.Fatal(err)
		}
		var lease linuxLease
		if err := json.Unmarshal(raw, &lease); err != nil {
			t.Fatal(err)
		}
		return d.execute(t.Context(), mode, lease)
	}
	if r := run(modeInspect, workerchan.TrustRoot, root); r.Status != "failed" || !strings.Contains(string(r.Result), "worker_read_only") || h.starts != 0 {
		t.Fatalf("inspection only: %s %s", r.Status, r.Result)
	}
	if r := run(modeDeliver, workerchan.TrustRoot, root); r.Status != "ok" || string(r.Result) != `{"trusted":true,"added":true}` {
		t.Fatalf("deliver: %s %s", r.Status, r.Result)
	}
	if r := run(modeInspect, workerchan.ReadRoot, workerchan.RootTrust{Fingerprint: root.Fingerprint}); r.Status != "ok" || string(r.Result) != `{"trusted":true,"added":true}` {
		t.Fatalf("read: %s %s", r.Status, r.Result)
	}
}

// The first poll already says it, whatever the server knows: no later answer
// changes what is sent, and the header is not the one that a server which knows
// only Windows reads.
func TestLinuxTrustRootsReport(t *testing.T) {
	h := newTrustHost(t, h0)
	var got http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	for _, c := range []struct {
		allowed bool
		want    string
	}{{false, "off"}, {true, "on"}} {
		wire := &linuxTransport{ctx: t.Context(), clock: h.agent.clock, client: server.Client(), config: linuxConfig{Server: server.URL}}
		wire.delivery.trust = h.agent
		wire.delivery.trust.allowed = c.allowed
		wire.delivery.files.state = t.TempDir()
		if _, err := wire.poll(t.Context(), Request{Version: "1.2.3"}); err != nil || got.Get(workerchan.LinuxTrustRootsHeader) != c.want || got.Get(workerchan.TrustRootsHeader) != "" {
			t.Fatalf("sent %v, want %q: %v", got, c.want, err)
		}
	}
}

func TestLinuxTrustRootPermission(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	h, _ := installedHost(t, &systemdLog{})
	h.system = newTrustHost(t, h0).agent.root
	for _, value := range []string{"on", "off", "on"} {
		var out bytes.Buffer
		if err := h.allow(t.Context(), c, []string{"--trust-roots", value}, &out); err != nil {
			t.Fatal(err)
		}
		config, err := h.config()
		if err != nil || config.TrustRoots != (value == "on") || h.trust(c, config).allowed != config.TrustRoots || !strings.Contains(out.String(), "trusted roots of this computer") {
			t.Fatalf("%s: %+v %v %s", value, config, err, &out)
		}
	}
	for _, args := range [][]string{{"--trust-roots", "yes"}, {"--trust-roots", "on", "--remove"}, {"--trust-roots", "on", "--path", "/etc/web-tls"}} {
		if h.allow(t.Context(), c, args, io.Discard) == nil {
			t.Fatalf("%v was accepted", args)
		}
	}
	h.system = t.TempDir()
	if err := h.allow(t.Context(), c, []string{"--trust-roots", "on"}, io.Discard); err == nil || !strings.Contains(err.Error(), "only on Debian, Ubuntu, Red Hat") {
		t.Fatal(err)
	}
	if err := h.allow(t.Context(), c, []string{"--trust-roots", "off"}, io.Discard); err != nil {
		t.Fatal("it cannot be taken back", err)
	}
}

// An uninstall and a release leave the roots, and say so for each receipt: also
// for one whose file is gone, and one whose change is not finished.
func TestLinuxTrustRootsStayAndAreNamed(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	for _, command := range []string{"uninstall", "release"} {
		h, _ := installedHost(t, &systemdLog{})
		trust, roots := newTrustHost(t, h0), []workerchan.RootTrust{}
		trust.join(&h)
		for _, name := range []string{"Example Root", "Example Root 2", "Example\nRoot"} {
			roots = append(roots, testTrustRoot(t, func(c *x509.Certificate) { c.Subject.CommonName = name }))
		}
		trust.want(roots[0], true, true, "")
		trust.want(roots[1], true, true, "")
		trust.before = func() error { return errTestOff }
		trust.refused(roots[2], "trust_root_unfinished")
		kept := trust.receipt(roots[0]).Path
		if err := os.Remove(trust.at(trust.receipt(roots[1]).Path)); err != nil {
			t.Fatal(err)
		}
		want := h.trustedRoots()
		for i, name := range []string{`"CN=Example Root"`, `"CN=Example Root 2"`, `"CN=Example\nRoot"`} {
			line := "VERNIMP does not remove the root certificate " + name + ", SHA-256 " + roots[i].Fingerprint + ", from this computer now. To look for its file: ls -l " + trust.receipt(roots[i]).Path + "\n"
			if !strings.Contains(want, line) {
				t.Errorf("%q is not in %q", line, want)
			}
		}
		if strings.Count(want, "\n") != len(roots) {
			t.Errorf("not one line for each: %q", want)
		}
		var out bytes.Buffer
		run := h.uninstall
		if command == "release" {
			run = h.release
		}
		if err := run(t.Context(), c, nil, strings.NewReader("yes\n"), &out); err != nil {
			t.Fatalf("%s: %v %s", command, err, &out)
		}
		if question, _, _ := strings.Cut(out.String(), "Type yes"); !strings.Contains(question, want) {
			t.Errorf("%s does not say it before the question:\n%s", command, &out)
		}
		if linuxMissing(trust.at(kept)) {
			t.Errorf("%s removed a root", command)
		}
		if aside := h.paths.roots + ".released-20260101T000000Z"; linuxMissing(aside) != (command == "uninstall") || linuxMissing(h.paths.roots) != (command == "release") {
			t.Errorf("%s: the receipts are not where they belong", command)
		}
	}
	h, _ := installedHost(t, &systemdLog{})
	if err := errors.Join(h.directory(h.paths.roots, true, true), linuxAtomic(h.trust(c, linuxConfig{}).record(), []byte("null"), 0600)); err != nil {
		t.Fatal(err)
	}
	if said := h.trustedRoots(); !strings.Contains(said, h.paths.roots+"/receipts.json cannot be read") {
		t.Fatal(said)
	}
}

// First High of the last review. The administrator takes the file over just
// before it is moved away, and the computer goes off just after. The recovery
// has no rules of its own: what is not to the last bit VERNIMP's gets its name
// back, or stays where it is if the name is taken, and the journal says where.
func TestLinuxTrustRootRecoveryKeepsWhatSomebodyTookOver(t *testing.T) {
	for name, takeOver := range map[string]func(path string, own []byte) error{
		"other rights": func(path string, _ []byte) error { return os.Chmod(path, 0664) },
		"a copy": func(path string, own []byte) error {
			return errors.Join(os.Remove(path), os.WriteFile(path, own, 0600), os.Chmod(path, 0664))
		},
		"a second name": func(path string, _ []byte) error { return os.Link(path, path+".backup") },
	} {
		for _, taken := range []bool{false, true} {
			h, root := newTrustHost(t, h0), testTrustRoot(t, nil)
			h.want(root, true, true, "")
			r := h.receipt(root)
			own := h.read(r.Path)
			h.service.rename = func(dir int, from, to string) error {
				if err := errors.Join(takeOver(h.at(r.Path), []byte(own)), linuxRenameNew(dir, from, to)); err != nil {
					t.Error(name, err)
				}
				panic(errTestOff)
			}
			h.refused(removal(root), "trust_root_unfinished")
			h.service.rename = linuxRenameNew
			if !linuxMissing(h.at(r.Path)) {
				t.Fatal(name, "the file was not moved")
			}
			if taken {
				h.write(r.Path, testTrustPEM(root))
			}
			if err := h.agent.recover(t.Context()); err != nil {
				t.Fatal(name, err, &h.said)
			}
			got, code := h.agent.look(t.Context(), root.Fingerprint, false)
			h.same(got, code, true, false, r.Path)
			work := h.store.dir + "/" + h.receipt(root).working()
			if !taken {
				if !linuxMissing(h.at(work)) || h.read(r.Path) != own {
					t.Fatalf("%s: files %v", name, h.files())
				}
			} else if h.read(work) != own || h.read(r.Path) != testTrustPEM(root) || !strings.Contains(h.said.String(), work) {
				t.Fatalf("%s: files %v, the root step said %q", name, h.files(), &h.said)
			}
		}
	}
}

// Second High of the last review. Three roots with the same name go one by one,
// also with a power failure in each removal. Those that are left stay within the
// reach of OpenSSL each time.
func TestLinuxTrustRootsWithTheSameName(t *testing.T) {
	for _, off := range []bool{false, true} {
		h := newTrustHost(t, h0)
		roots := []workerchan.RootTrust{testTrustRoot(t, nil), testTrustRoot(t, nil), testTrustRoot(t, nil)}
		for _, r := range roots {
			h.want(r, true, true, "")
		}
		// In the order of their numbers, the first one first.
		slices.SortFunc(roots, func(a, b workerchan.RootTrust) int { return strings.Compare(h.receipt(a).Mark, h.receipt(b).Mark) })
		for i, r := range roots {
			if off {
				h.before = func() error { return errTestOff }
				h.refused(removal(r), "trust_root_unfinished")
				h.before = nil
				if err := h.agent.recover(t.Context()); err != nil {
					t.Fatal(err, &h.said)
				}
			}
			h.want(removal(r), false, false, "")
			for _, left := range roots[i+1:] {
				if !h.reaches(left) {
					t.Fatalf("off %t: after %d removals a root is hidden, links %v", off, i+1, h.links())
				}
			}
		}
		if len(h.links()) != 0 {
			t.Fatalf("links %v", h.links())
		}
	}
}

// Third finding of the last review: whatever fails after the stop, the agent runs again.
func TestLinuxAllowStartsWhatItStopped(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	for name, spoil := range map[string]func(h linuxHost) error{
		"the directory is open": func(h linuxHost) error { return os.Mkdir(h.paths.roots, 0755) },
		"the directory is a link": func(h linuxHost) error {
			return errors.Join(os.Mkdir(h.paths.roots+".other", 0700), os.Symlink(h.paths.roots+".other", h.paths.roots))
		},
		"the unit cannot be written": func(h linuxHost) error {
			return errors.Join(linuxRemove(h.paths.scopeDropIn), os.MkdirAll(filepath.Join(h.paths.scopeDropIn, "full"), 0755))
		},
	} {
		systemd := &systemdLog{}
		h, _ := installedHost(t, systemd)
		h.system = newTrustHost(t, h0).agent.root
		if err := spoil(h); err != nil {
			t.Fatal(name, err)
		}
		systemd.calls = nil
		err := h.allow(t.Context(), c, []string{"--trust-roots", "on"}, io.Discard)
		if verbs := systemd.verbs(); err == nil || !slices.Equal(verbs, []string{"stop", "start"}) {
			t.Errorf("%s: %v, %v", name, err, verbs)
		}
		if config, err := h.config(); err != nil || config.TrustRoots {
			t.Errorf("%s: allowed %t, %v", name, config.TrustRoots, err)
		}
	}
}

// Seventh finding of the last review: a root step that systemd started before the
// stop, and that comes to the lock only after the end, finds nothing to do.
func TestLinuxTrustRootStepAfterTheEnd(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	for _, command := range []string{"uninstall", "release"} {
		h, _ := installedHost(t, &systemdLog{})
		trust, root, open := newTrustHost(t, h0), testTrustRoot(t, nil), testTrustRoot(t, nil)
		trust.join(&h)
		trust.want(root, true, true, "")
		trust.after = func() error { return errTestOff }
		trust.refused(open, "trust_root_unfinished")
		trust.after = func() error { t.Errorf("%s: the late step ran the command", command); return nil }
		receipt, files, list := trust.receipt(open), trust.files(), trust.read(h0.list)
		if receipt.State != linuxTrustAdding || len(files) != 2 {
			t.Fatalf("%+v, files %v", receipt, files)
		}
		if err := trust.ask(removal(root)); err != nil {
			t.Fatal(err)
		}
		run, args, state := h.uninstall, []string{"--silent"}, h.paths.state
		if command == "release" {
			run, args, state = h.release, []string{"--key", h.keyDigest()}, h.paths.state+".released-20260101T000000Z"
		}
		if err := run(t.Context(), c, args, refuseRead{t}, io.Discard); err != nil {
			t.Fatal(command, err)
		}
		if linuxMissing(state) || !linuxMissing(filepath.Join(state, "trust-root.json")) {
			t.Errorf("%s: the request is still there", command)
		}
		record := strings.TrimSuffix(h.paths.roots+strings.TrimPrefix(state, h.paths.state), "/") + "/receipts.json"
		before, err := os.ReadFile(record)
		if err != nil {
			t.Fatal(err)
		}
		err = trust.step(t.Context())
		after, readErr := os.ReadFile(record)
		if err == nil || !strings.Contains(trust.said.String(), "not installed any more") {
			t.Errorf("%s: %v %s", command, err, &trust.said)
		}
		if readErr != nil || !bytes.Equal(before, after) || !slices.Equal(trust.files(), files) || trust.read(h0.list) != list {
			t.Errorf("%s: the late step changed something: files %v, %v", command, trust.files(), readErr)
		}
	}
}

// The limit of the record counts once, before a root is added. A step that goes
// back, removes or finishes never fails because of it, also after a restart.
func TestLinuxTrustRootWithAFullRecord(t *testing.T) {
	fail, off := func() error { return errors.New("failed") }, func() error { return errTestOff }
	eachTrustStore(t, func(t *testing.T, h *trustHost, root workerchan.RootTrust) {
		sample := linuxTrustReceipt{Fingerprint: root.Fingerprint, Name: "CN=Example Root", Mark: strings.Repeat("a", 16), State: linuxTrustAdding}
		sample.Path = h.store.dir + "/" + sample.name()
		one, err := json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		last := linuxJSONLimit - len(one) - 1 // and a comma: exactly one more fits
		for name, how := range map[string]func() error{"the update fails": fail, "the computer goes off": off} {
			// An addition that has to be taken back.
			h := newTrustHost(t, h.store)
			h.fill(last)
			h.after = how
			h.refused(root, "trust_root_unfinished")
			h.after = nil
			if err := h.agent.recover(t.Context()); err != nil {
				t.Fatalf("%s: %v %s", name, err, &h.said)
			}
			h.left()
			got, code := h.agent.look(t.Context(), root.Fingerprint, false)
			h.same(got, code, false, false, "")
			// The removal of a root that is there.
			h = newTrustHost(t, h.store)
			h.want(root, true, true, "")
			h.fill(linuxJSONLimit)
			h.before = how
			h.refused(removal(root), "trust_root_unfinished")
			h.before = nil
			if err := h.agent.recover(t.Context()); err != nil {
				t.Fatalf("%s: %v %s", name, err, &h.said)
			}
			h.left()
			h.want(removal(root), false, false, "")
		}
		// Without any fault.
		h.fill(last)
		h.want(root, true, true, "")
		h.want(removal(root), false, false, "")
		h.left()
		// One byte too much: nothing is written, nothing is run, and the journal says why.
		for _, lost := range []bool{false, true} {
			h := newTrustHost(t, h.store)
			if lost { // the list lost a root of VERNIMP, so that its file would first go
				h.want(root, true, true, "")
				h.write(h.store.list, "")
				h.fill(linuxJSONLimit + 2) // its new receipt is one byte longer: adding, not added
			} else {
				h.fill(last + 1)
			}
			h.before = func() error { t.Error("the command ran"); return nil }
			record, files := readString(t, h.agent.record()), h.files()
			h.refused(root, "trust_root_write_failed")
			if readString(t, h.agent.record()) != record || !slices.Equal(h.files(), files) || !strings.Contains(h.said.String(), h.agent.record()+" is full") {
				t.Fatalf("lost %t: files %v, the root step said %q", lost, h.files(), &h.said)
			}
		}
	})
}

// Within the limit for adding, a record is of the most and shortest receipts at
// worst. Each of them then grows to its longest. Reading has to take that.
func TestLinuxTrustRecordCanBeRead(t *testing.T) {
	size := func(file linuxTrustRecord) int {
		raw, err := json.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		return len(raw)
	}
	eachTrustStore(t, func(t *testing.T, h *trustHost, _ workerchan.RootTrust) {
		identity, err := linuxKeyDigest(h.agent.state)
		if err != nil {
			t.Fatal(err)
		}
		file := linuxTrustRecord{Identity: identity, Roots: []linuxTrustReceipt{}}
		one := linuxTrustReceipt{Fingerprint: strings.Repeat("a", 64), Mark: strings.Repeat("a", 16), State: linuxTrustAdded}
		one.Path = h.store.dir + "/" + one.name()
		for n := (linuxJSONLimit - size(file) + 1) / (size(linuxTrustRecord{Identity: identity, Roots: []linuxTrustReceipt{one, one}}) - size(linuxTrustRecord{Identity: identity, Roots: []linuxTrustReceipt{one}})); n > 0; n-- {
			r := one
			r.Fingerprint = linuxDigest(fmt.Appendf(nil, "%d", n))
			r.Mark = r.Fingerprint[:16]
			r.Path = h.store.dir + "/" + r.name()
			file.Roots = append(file.Roots, r)
		}
		slices.SortFunc(file.Roots, func(a, b linuxTrustReceipt) int { return strings.Compare(a.Fingerprint, b.Fingerprint) })
		short := size(file)
		for i := range file.Roots {
			file.Roots[i].Work = strings.Repeat("a", 32)
			for _, state := range []string{linuxTrustAdding, linuxTrustAdded, linuxTrustRemoving, linuxTrustRemoved} {
				if len(state) > len(file.Roots[i].State) {
					file.Roots[i].State = state
				}
			}
		}
		long := size(file)
		t.Logf("%d receipts: %d bytes, at most %d, limits %d and %d", len(file.Roots), short, long, linuxJSONLimit, linuxTrustRecordLimit)
		if short > linuxJSONLimit || linuxJSONLimit-short > 300 || long <= linuxJSONLimit || long > linuxTrustRecordLimit {
			t.Fatalf("%d receipts: %d bytes, at most %d", len(file.Roots), short, long)
		}
		raw, err := json.Marshal(file)
		if err = errors.Join(err, os.WriteFile(h.agent.record(), raw, 0600)); err != nil {
			t.Fatal(err)
		}
		if got, err := h.agent.load(); err != nil || len(got.Roots) != len(file.Roots) || h.agent.report() != workerchan.TrustRootsOn {
			t.Fatal(len(got.Roots), err)
		}
	})
}

func readString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func testLinuxKeyRequest(t *testing.T, d linuxDelivery, job string, policy pki.KeyPolicy) ([]byte, workerchan.Report) {
	t.Helper()
	want, err := pki.NewLocalRequest(nil, []string{"web01.example.test"}, policy)
	if err != nil {
		t.Fatal(err)
	}
	var lease linuxLease
	lease.Operation.Operation = workerchan.Operation{Kind: workerchan.CreateRequest, Request: &workerchan.KeyRequest{Job: job, LocalRequest: want}}
	report := d.execute(t.Context(), "deliver", lease)
	var answer workerchan.RequestResult
	if err := json.Unmarshal(report.Result, &answer); report.Status != "ok" || err != nil {
		t.Fatalf("no request: %s %v", report.Result, err)
	}
	if _, err := want.Check(answer.CSR); err != nil {
		t.Fatal(err)
	}
	return answer.CSR, report
}

// testLinuxSigned is the artifact of an import without a key.
func testLinuxSigned(t *testing.T, c clock.Clock, request []byte, serial int64) (pki.Bundle, linuxLease) {
	t.Helper()
	csr, err := x509.ParseCertificateRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	signer, issuer := testLinuxLeaf(t, c, true, nil, nil)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: csr.Subject, DNSNames: csr.DNSNames,
		NotBefore: c.Now().Add(-time.Minute), NotAfter: c.Now().Add(24 * time.Hour)}, issuer, csr.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	var lease linuxLease
	lease.Operation.Operation = workerchan.Operation{Kind: workerchan.ImportPFX, Fingerprint: pki.Fingerprint(leaf), LocalKey: true}
	return pki.Bundle{Leaf: leaf}, lease
}

func TestLinuxLocalKeyIsMadeOnceAndInstalled(t *testing.T) {
	t.Parallel()
	for _, policy := range []pki.KeyPolicy{pki.ECDSAP256, pki.RSA3072} {
		t.Run(string(policy), func(t *testing.T) {
			d := testLinuxDelivery(t)
			request, report := testLinuxKeyRequest(t, d, "job_first", policy)
			if again, _ := testLinuxKeyRequest(t, d, "job_first", policy); !bytes.Equal(request, again) {
				t.Fatal("the same order got a second key")
			}
			if other, _ := testLinuxKeyRequest(t, d, "job_second", policy); bytes.Equal(request, other) {
				t.Fatal("two orders share a key")
			}
			key, _, err := d.localKey("job_first")
			if err != nil {
				t.Fatal(err)
			}
			secret, err := pki.MarshalPKCS8(key)
			if err != nil {
				t.Fatal(err)
			}
			defer secret.Zero()
			stored, err := os.ReadFile(d.localKeyPath("job_first"))
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(d.localKeyPath("job_first"))
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("the waiting key: %v %v", info.Mode(), err)
			}
			for _, text := range [][]byte{stored, report.Result} {
				if bytes.Contains(text, []byte("PRIVATE KEY")) || bytes.Contains(text, secret.Reveal()) {
					t.Fatal("the key can be read")
				}
			}

			bundle, lease := testLinuxSigned(t, d.clock, request, 7)
			d.fetch = func(context.Context, linuxLease) ([]byte, error) { return bundle.PEM(), nil }
			for range 2 { // the answer to the first one was lost
				if r := d.execute(t.Context(), "deliver", lease); r.Status != "ok" {
					t.Fatalf("import: %s", r.Result)
				}
			}
			if _, err := os.Stat(d.localKeyPath("job_second")); err != nil {
				t.Fatalf("the key of another order is gone: %v", err)
			}
			// The server asks again after a restored backup. The order keeps its
			// key, also for another certificate.
			if again, _ := testLinuxKeyRequest(t, d, "job_first", policy); !bytes.Equal(request, again) {
				t.Fatal("the order got a second key after the import")
			}
			second, next := testLinuxSigned(t, clock.NewFake(d.clock.Now().Add(-12*time.Hour)), request, 8)
			d.fetch = func(context.Context, linuxLease) ([]byte, error) { return second.PEM(), nil }
			if r := d.execute(t.Context(), "deliver", next); r.Status != "ok" {
				t.Fatalf("another certificate for the same key: %s", r.Result)
			}
			// The later certificate ends first. The other pair still has the key.
			later := d
			later.clock = clock.NewFake(d.clock.Now().Add(13 * time.Hour))
			if _, err := later.pruneExpiredObjects(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(d.cachePath(next.Operation.Fingerprint)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the pair that has ended: %v", err)
			}
			if again, _ := testLinuxKeyRequest(t, later, "job_first", policy); !bytes.Equal(request, again) {
				t.Fatal("the order got a second key after one of its pairs ended")
			}
			if r := later.execute(t.Context(), "deliver", lease); r.Status != "ok" {
				t.Fatalf("the first import again: %s", r.Result)
			}
			if again, _ := testLinuxKeyRequest(t, later, "job_first", policy); !bytes.Equal(request, again) {
				t.Fatal("the order got a second key after its import was repeated")
			}
			uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
			b := workerchan.Binding{Kind: linuxbinding.PEM, Params: map[string]string{"certificate_path": "/certs/leaf.pem", "key_path": "/certs/leaf.key",
				"certificate_uid": uid, "key_uid": uid, "certificate_gid": gid, "key_gid": gid}}
			if err := d.bind(t.Context(), workerchan.Operation{Kind: workerchan.Bind, Binding: &b, Fingerprint: lease.Operation.Fingerprint, Previous: new(string)}, nil); err != nil {
				t.Fatal(err)
			}
			installed, err := os.ReadFile(filepath.Join(d.files.state, "certs", "leaf.key"))
			if err != nil || !bytes.Equal(bytes.TrimSpace(installed), bytes.TrimSpace(secret.Reveal())) {
				t.Fatalf("the service got another key: %v", err)
			}
		})
	}
}

func TestLinuxLocalKeyThatIsGone(t *testing.T) {
	t.Parallel()
	d := testLinuxDelivery(t)
	request, _ := testLinuxKeyRequest(t, d, "job_first", pki.ECDSAP256)
	testLinuxKeyRequest(t, d, "job_other", pki.ECDSAP256)
	path := d.localKeyPath("job_first")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	write := func(path string, content []byte) {
		t.Helper()
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	bundle, lease := testLinuxSigned(t, d.clock, request, 7)
	d.fetch = func(context.Context, linuxLease) ([]byte, error) { return bundle.PEM(), nil }
	fails := func(when, code string) {
		t.Helper()
		if r := d.execute(t.Context(), "deliver", lease); r.Status != "failed" || !bytes.Contains(r.Result, []byte(code)) {
			t.Fatalf("%s: %s %s, want %s", when, r.Status, r.Result, code)
		}
	}
	// A key that is there and cannot be read is not lost.
	write(path, []byte("{}"))
	fails("a key that cannot be read", errLinuxKeyUnreadable.Error())
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	fails("a key that is gone", cause.LocalKeyMissing)
	// Another one that cannot be read does not hide the right one.
	write(d.localKeyPath("job_broken"), []byte("{}"))
	write(path, good)
	if r := d.execute(t.Context(), "deliver", lease); r.Status != "ok" {
		t.Fatalf("the repaired key: %s", r.Result)
	}
}

// Only an order that certainly has no key gets one. Its file answers for as long
// as a pair of the order is stored, and stops no other order if it is broken.
func TestLinuxLocalKeyIsNotMadeAgainInDoubt(t *testing.T) {
	t.Parallel()
	d := testLinuxDelivery(t)
	want, err := pki.NewLocalRequest(nil, []string{"web01.example.test"}, pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(when string, d linuxDelivery) {
		t.Helper()
		var lease linuxLease
		lease.Operation.Operation = workerchan.Operation{Kind: workerchan.CreateRequest, Request: &workerchan.KeyRequest{Job: "job_first", LocalRequest: want}}
		if r := d.execute(t.Context(), "deliver", lease); r.Status != "failed" || !bytes.Contains(r.Result, []byte("local_key_unreadable")) {
			t.Errorf("%s: %s %s", when, r.Status, r.Result)
		}
	}
	record := d.localKeyPath("job_first")
	replace := func(path string, content []byte) []byte {
		t.Helper()
		old, err := os.ReadFile(path)
		if err == nil {
			err = os.WriteFile(path, content, 0600)
		}
		if err != nil {
			t.Fatal(err)
		}
		return old
	}
	request, _ := testLinuxKeyRequest(t, d, "job_first", pki.ECDSAP256)
	same := func(when string) {
		t.Helper()
		if again, _ := testLinuxKeyRequest(t, d, "job_first", pki.ECDSAP256); !bytes.Equal(request, again) {
			t.Fatalf("%s: the order got a second key", when)
		}
	}
	waiting := replace(record, []byte("{}"))
	refused("the waiting key", d)
	replace(record, waiting)

	bundle, lease := testLinuxSigned(t, d.clock, request, 7)
	d.fetch = func(context.Context, linuxLease) ([]byte, error) { return bundle.PEM(), nil }
	install := func() {
		t.Helper()
		if r := d.execute(t.Context(), "deliver", lease); r.Status != "ok" {
			t.Fatalf("import: %s", r.Result)
		}
	}
	install()
	object := d.cachePath(lease.Operation.Fingerprint)
	good := replace(object, []byte("{}"))
	same("with a stored pair that cannot be read")
	testLinuxKeyRequest(t, d, "job_other", pki.ECDSAP256)
	replace(object, good)
	replace(record, []byte("{}"))
	refused("the key of a stored pair", d)
	testLinuxKeyRequest(t, d, "job_next", pki.ECDSAP256)
	replace(record, waiting)
	same("after the repair")

	broken := d
	broken.files.state = filepath.Join(d.files.state, "no-directory")
	if err := os.WriteFile(broken.files.state, nil, 0600); err != nil {
		t.Fatal(err)
	}
	refused("the directory", broken)

	// The agent can stop right after it stored the pair. The key has no other
	// index, so it stays past its time while a pair is or can be from its order.
	aged := func(content []byte) {
		t.Helper()
		if err := os.WriteFile(record, content, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(record, time.Time{}, d.clock.Now().Add(-linuxLocalKeyLife)); err != nil {
			t.Fatal(err)
		}
		if _, err := d.pruneExpiredObjects(); err != nil {
			t.Fatal(err)
		}
	}
	stays := func(when string, want bool) {
		t.Helper()
		if _, err := os.Stat(record); err != nil && !errors.Is(err, os.ErrNotExist) || (err == nil) != want {
			t.Fatalf("%s, the key of the order: %v", when, err)
		}
	}
	aged(waiting)
	same("after its time")
	stays("beside its pair", true)
	aged([]byte("{}"))
	stays("when it cannot be read", true)
	replace(object, []byte("{}"))
	aged(waiting)
	stays("beside a pair that cannot be read", true)
	if err := os.Remove(object); err != nil {
		t.Fatal(err)
	}
	aged(waiting)
	stays("without a pair", false)
}

// linuxStepClock runs a step when the time is read first, in the middle of the
// work that reads it.
type linuxStepClock struct {
	clock.Clock
	step func()
}

func (c linuxStepClock) Now() time.Time {
	c.step()
	return c.Clock.Now()
}

// A key whose time has ended can still be asked for or get its certificate in the
// moment of the cleanup. Either comes first as a whole.
func TestLinuxLocalKeyIsUsedDuringTheCleanup(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"cleanup, then import", "cleanup, then request", "import, then cleanup"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := testLinuxDelivery(t)
			request, _ := testLinuxKeyRequest(t, d, "job_first", pki.ECDSAP256)
			if err := os.Chtimes(d.localKeyPath("job_first"), time.Time{}, d.clock.Now().Add(-linuxLocalKeyLife)); err != nil {
				t.Fatal(err)
			}
			bundle, lease := testLinuxSigned(t, d.clock, request, 7)
			d.fetch = func(context.Context, linuxLease) ([]byte, error) { return bundle.PEM(), nil }
			want, err := pki.NewLocalRequest(nil, []string{"web01.example.test"}, pki.ECDSAP256)
			if err != nil {
				t.Fatal(err)
			}
			var ask linuxLease
			ask.Operation.Operation = workerchan.Operation{Kind: workerchan.CreateRequest, Request: &workerchan.KeyRequest{Job: "job_first", LocalRequest: want}}
			var report workerchan.Report
			install := func(d linuxDelivery) { report = d.execute(context.Background(), "deliver", lease) }
			create := func(d linuxDelivery) { report = d.execute(context.Background(), "deliver", ask) }
			clean := func(d linuxDelivery) {
				if _, err := d.pruneExpiredObjects(); err != nil {
					t.Error(err)
				}
			}
			first, second := clean, install
			switch name {
			case "cleanup, then request":
				second = create
			case "import, then cleanup":
				first, second = install, clean
			}
			done := make(chan struct{})
			stopped := d
			stopped.clock = linuxStepClock{d.clock, sync.OnceFunc(func() {
				free := d.cacheMu.TryLock()
				if free {
					d.cacheMu.Unlock()
				}
				go func() {
					defer close(done)
					second(d)
				}()
				if free { // nothing holds the second one back, so it ends in between
					<-done
				}
			})}
			first(stopped)
			<-done
			if name == "cleanup, then import" && report.Status != "ok" {
				if !bytes.Contains(report.Result, []byte(cause.LocalKeyMissing)) {
					t.Fatalf("import: %s", report.Result)
				}
				if _, err := os.Stat(d.cachePath(lease.Operation.Fingerprint)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("a refused import stored a pair: %v", err)
				}
				return
			}
			if report.Status != "ok" {
				t.Fatalf("%s: %s", name, report.Result)
			}
			if name == "cleanup, then request" {
				var result workerchan.RequestResult
				if err := json.Unmarshal(report.Result, &result); err != nil {
					t.Fatal(err)
				}
				request = result.CSR
			}
			if again, _ := testLinuxKeyRequest(t, d, "job_first", pki.ECDSAP256); !bytes.Equal(request, again) {
				t.Fatal("the order got a second key")
			}
		})
	}
}

func TestLinuxLocalKeyEndsAfterItsTime(t *testing.T) {
	t.Parallel()
	d := testLinuxDelivery(t)
	c := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	d.clock = c
	testLinuxKeyRequest(t, d, "job_old", pki.ECDSAP256)
	path := d.localKeyPath("job_old")
	if err := os.Chtimes(path, c.Now(), c.Now()); err != nil {
		t.Fatal(err)
	}
	c.Advance(linuxLocalKeyLife - time.Hour)
	if _, err := d.pruneExpiredObjects(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a key was removed before its time: %v", err)
	}
	c.Advance(time.Hour)
	if _, err := d.pruneExpiredObjects(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an old key stays: %v", err)
	}
}

// Without the right to deliver, no key is made.
func TestLinuxLocalKeyNeedsDelivery(t *testing.T) {
	t.Parallel()
	d := testLinuxDelivery(t)
	want, err := pki.NewLocalRequest(nil, []string{"web01.example.test"}, pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	var lease linuxLease
	lease.Operation.Operation = workerchan.Operation{Kind: workerchan.CreateRequest, Request: &workerchan.KeyRequest{Job: "job_first", LocalRequest: want}}
	if r := d.execute(t.Context(), "inspect", lease); r.Status != "failed" {
		t.Fatalf("inspect only: %s", r.Status)
	}
	if _, err := os.Stat(d.localKeyPath("job_first")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a key was made: %v", err)
	}
}

const testStorePassword = "test-fixture-password"

// testOwnCertificate is a certificate as "openssl req -x509" makes it: signed
// by itself, marked as a CA and without a key usage.
func testOwnCertificate(t *testing.T, d linuxDelivery, use x509.KeyUsage, policy pki.KeyPolicy) (crypto.Signer, *x509.Certificate) {
	t.Helper()
	key, err := pki.GenerateKey(policy)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "own.example.test"}, SubjectKeyId: []byte{1, 2, 3, 4},
		NotBefore: d.clock.Now().Add(-time.Hour), NotAfter: d.clock.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: use}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func testKeyPEM(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	secret, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	return secret.Reveal()
}

type ownPlace struct {
	binding workerchan.Binding
	unit    linuxUnit
	files   map[string][]byte
}

// testOwnPlaces are the layouts in which a service can have its certificate.
func testOwnPlaces(t *testing.T, key crypto.Signer, cert *x509.Certificate) map[string]ownPlace {
	t.Helper()
	password := vault.SecretString(testStorePassword)
	defer password.Zero()
	store, err := pki.EncodePFX(key, pki.Bundle{Leaf: cert}, password)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := pki.EncodeCertificatesPEM(cert), testKeyPEM(t, key)
	pair := func(role string) (map[string]string, map[string][]byte) {
		return map[string]string{role + "_path": "/certs/own.pem", "key_path": "/certs/own.key"}, map[string][]byte{"own.pem": certPEM, "own.key": keyPEM}
	}
	out := map[string]ownPlace{}
	add := func(name, kind string, unit linuxUnit, params map[string]string, files map[string][]byte) {
		unit.Profile = kind
		if !linuxbinding.FileOnly(kind) {
			params["unit"] = "web.service"
		}
		for field := range params {
			if role, ok := strings.CutSuffix(field, "_path"); ok {
				params[role+"_uid"], params[role+"_gid"] = strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
			}
		}
		out[name] = ownPlace{workerchan.Binding{Kind: kind, Params: params}, unit, files}
	}
	params, files := pair("fullchain")
	add("nginx", linuxbinding.Nginx, linuxUnit{Action: "reload"}, params, files)
	params, files = pair("certificate")
	params["chain_path"] = "/certs/chain.pem"
	add("apache with a new chain file", linuxbinding.Apache, linuxUnit{Action: "reload"}, params, files)
	params, files = pair("fullchain")
	add("openclaw", linuxbinding.OpenClaw, linuxUnit{Action: "restart", UID: os.Getuid(), GID: os.Getgid()}, params, files)
	add("haproxy", linuxbinding.HAProxy, linuxUnit{Action: "reload", HAProxyConfig: "/etc/haproxy/haproxy.cfg"}, map[string]string{"combined_path": "/certs/own.pem"},
		map[string][]byte{"own.pem": slices.Concat(certPEM, keyPEM)})
	add("haproxy with the key first", linuxbinding.HAProxy, linuxUnit{Action: "reload", HAProxyConfig: "/etc/haproxy/haproxy.cfg"}, map[string]string{"combined_path": "/certs/own.pem"},
		map[string][]byte{"own.pem": slices.Concat(keyPEM, certPEM)})
	add("pkcs12", linuxbinding.PFXUnit, linuxUnit{Action: "restart", Test: []string{"/usr/bin/true"}},
		map[string]string{"pkcs12_path": "/certs/own.p12", "password_secret_id": "sec_private"}, map[string][]byte{"own.p12": store})
	return out
}

func (p ownPlace) put(t *testing.T, d *linuxDelivery) {
	t.Helper()
	for name, data := range p.files {
		path := filepath.Join(d.files.state, "certs", name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		// Not the mode of a delivery, so that a rollback has to restore it.
		if err := os.Chmod(path, 0640); err != nil {
			t.Fatal(err)
		}
	}
	d.units = map[string]linuxUnit{"web.service": p.unit}
	d.files.units = d.units
}

// same proves that the files are the first ones: bytes, modes and owners, and
// nothing beside them.
func (p ownPlace) same(t *testing.T, d linuxDelivery) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(d.files.state, "certs"))
	if err != nil || len(entries) != len(p.files) {
		t.Fatalf("files at the place: %v, %v", entries, err)
	}
	for name, data := range p.files {
		got, err := d.files.snapshot("/certs/" + name)
		if err != nil || !bytes.Equal(got.Data, data) || got.Mode != 0640 || got.UID != os.Getuid() || got.GID != os.Getgid() {
			t.Fatalf("%s is not the first file: mode %o, owner %d:%d, %v", name, got.Mode, got.UID, got.GID, err)
		}
	}
}

func TestLinuxDeliversOverTheOwnCertificateOfAService(t *testing.T) {
	t.Parallel()
	source := testLinuxDelivery(t)
	ownKey, own := testOwnCertificate(t, source, 0, pki.RSA2048) // the default of openssl
	passwords := map[string]string{"sec_private": testStorePassword}
	for name, place := range testOwnPlaces(t, ownKey, own) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := testLinuxDelivery(t)
			place.put(t, &d)
			var fail error
			d.files.run = func(context.Context, []string) error { return fail }
			issue := func() string {
				key, leaf := testLinuxLeaf(t, d.clock, false, nil, nil)
				lease, with := testLinuxImport(t, d, key, pki.Bundle{Leaf: leaf})
				if err := with.importPFX(t.Context(), lease); err != nil {
					t.Fatal(err)
				}
				return lease.Operation.Fingerprint
			}
			bind := func(from, to string) error {
				return d.bind(t.Context(), workerchan.Operation{Kind: workerchan.Bind, Binding: &place.binding, Fingerprint: to, Previous: &from}, passwords)
			}
			// Every reader of the place names the same certificate.
			named := func(fp string) {
				t.Helper()
				cert, err := d.read(place.binding, passwords)
				if err != nil || linuxFingerprint(cert) != fp {
					t.Fatalf("read %q instead of %q: %v", linuxFingerprint(cert), fp, err)
				}
				var lease linuxLease
				lease.Operation.Operation = workerchan.Operation{Kind: workerchan.Inventory, Fingerprint: strings.Repeat("0", 64), Bindings: []workerchan.Binding{place.binding}}
				lease.Operation.BindingPasswords = passwords
				inv, err := d.inventory(t.Context(), lease)
				if err != nil || len(inv.Bindings) != 1 || inv.Bindings[0].Fingerprint != fp || len(inv.Certificates) != 1 || inv.Certificates[0].Fingerprint != fp {
					t.Fatalf("inventory: %+v, %v", inv, err)
				}
			}
			first, a, b := pki.Fingerprint(own), issue(), issue()
			named(first)

			// A delivery that the service refuses leaves the first files.
			fail = errors.New("simulated failure")
			if err := bind(first, a); err == nil {
				t.Fatal("a failed activation counted as a delivery")
			}
			if place.binding.Kind == linuxbinding.OpenClaw {
				// There is no test before its restart, so the outcome is unknown
				// and an administrator restores the files.
				tx, err := linuxReadTransaction(d.files.pending())
				if err != nil {
					t.Fatal(err)
				}
				if err := d.files.restore(tx); err != nil {
					t.Fatal(err)
				}
			}
			place.same(t, d)
			fail = nil

			if err := bind(first, a); err != nil {
				t.Fatalf("first delivery: %v", err)
			}
			named(a)
			if err := bind(a, first); err != nil {
				t.Fatalf("rollback to the first files: %v", err)
			}
			place.same(t, d)
			named(first)
			raw, err := json.Marshal(place.binding)
			if err != nil {
				t.Fatal(err)
			}
			if err := d.files.pruneReceipts([]string{linuxDigest(raw)}); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(d.files.receipt(string(raw))); err != nil {
				t.Fatalf("the receipt of the files in use is gone: %v", err)
			}
			want := []string{"Installed locally", first}
			switch {
			case linuxbinding.PKCS12(place.binding.Kind):
				want = []string{"PKCS#12 file matches the receipt"}
			case place.binding.Params["chain_path"] != "":
				want = []string{"Incomplete file set in the receipt", first}
			}
			got := readLinuxDiagnostics(t, d)
			for _, text := range want {
				if !strings.Contains(got, text) {
					t.Errorf("diagnostics miss %q:\n%s", text, got)
				}
			}

			if key, ok := place.files["own.key"]; ok && place.binding.Params["chain_path"] == "" {
				other, _ := testLinuxLeaf(t, d.clock, false, nil, nil)
				path := filepath.Join(d.files.state, "certs", "own.key")
				for _, step := range []struct {
					key  []byte
					want string
				}{{testKeyPEM(t, other), "The first certificate in the file is a CA"}, {key, "Installed locally"}} {
					if err := os.WriteFile(path, step.key, 0640); err != nil {
						t.Fatal(err)
					}
					if got := readLinuxDiagnostics(t, d); !strings.Contains(got, step.want) {
						t.Errorf("diagnostics miss %q:\n%s", step.want, got)
					}
				}
			}

			if err := bind(first, b); err != nil {
				t.Fatalf("delivery after the rollback: %v", err)
			}
			if err := bind(b, a); err != nil {
				t.Fatalf("second delivery: %v", err)
			}
			named(a)
		})
	}
}

// A rollback of the gateway restores the first pair, also with a key that only
// can be read. A pair that it could not restore is refused before any change.
func TestLinuxOpenClawKeepsAWayBackToTheFirstPair(t *testing.T) {
	t.Parallel()
	source := testLinuxDelivery(t)
	ownKey, own := testOwnCertificate(t, source, 0, pki.RSA2048)
	plainKey, plain := testLinuxLeaf(t, source.clock, false, nil, nil)
	const refused = "linux_previous_files_not_restorable"
	for name, tt := range map[string]struct {
		mode os.FileMode // of the key, 0 for no key
		want string
	}{"0400": {0400, ""}, "0440": {0440, ""}, "0600": {0600, ""}, "0444": {0444, refused}, "0644": {0644, refused}, "no key": {0, refused}} {
		for kind, pair := range map[string]struct {
			key  crypto.Signer
			cert *x509.Certificate
		}{"self-signed": {ownKey, own}, "ordinary": {plainKey, plain}} {
			if tt.mode == 0 && kind == "self-signed" {
				continue // refused as a CA without its key
			}
			t.Run(kind+" "+name, func(t *testing.T) {
				t.Parallel()
				d := testLinuxDelivery(t)
				place := testOwnPlaces(t, pair.key, pair.cert)["openclaw"]
				place.unit.Action = "watch"
				place.put(t, &d)
				certs := filepath.Join(d.files.state, "certs")
				keyPath := filepath.Join(certs, "own.key")
				if tt.mode == 0 {
					if err := os.Remove(keyPath); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Chmod(keyPath, tt.mode); err != nil {
					t.Fatal(err)
				}
				key, leaf := testLinuxLeaf(t, d.clock, false, nil, nil)
				lease, d := testLinuxImport(t, d, key, pki.Bundle{Leaf: leaf})
				if err := d.importPFX(t.Context(), lease); err != nil {
					t.Fatal(err)
				}
				bind := func(from, to string) string {
					var lease linuxLease
					lease.Operation.Operation = workerchan.Operation{Kind: workerchan.Bind, Binding: &place.binding, Fingerprint: to, Previous: &from}
					var failure workerchan.FailureReason
					if err := json.Unmarshal(d.execute(t.Context(), "deliver", lease).Result, &failure); err != nil {
						t.Fatal(err)
					}
					return failure.Reason
				}
				before := linuxTreeDigest(t, certs)
				first, next := pki.Fingerprint(pair.cert), lease.Operation.Fingerprint
				if got := bind(first, next); got != tt.want {
					t.Fatalf("first delivery: %q, want %q", got, tt.want)
				}
				if tt.want != "" {
					if _, err := os.Stat(d.files.pending()); before != linuxTreeDigest(t, certs) || !errors.Is(err, os.ErrNotExist) {
						t.Fatal("a refused delivery changed something")
					}
					return
				}
				if got := bind(next, first); got != "" {
					t.Fatalf("rollback: %q", got)
				}
				for file, mode := range map[string]os.FileMode{"own.pem": 0640, "own.key": tt.mode} {
					got, err := d.files.snapshot("/certs/" + file)
					if err != nil || !bytes.Equal(got.Data, place.files[file]) || got.Mode != uint32(mode) || got.UID != os.Getuid() || got.GID != os.Getgid() {
						t.Errorf("%s is not the first file: mode %o, %v", file, got.Mode, err)
					}
				}
			})
		}
	}
}

// The agent ended after it had written the first file.
func TestLinuxRestoresTheOwnCertificateAfterAnInterruption(t *testing.T) {
	t.Parallel()
	d := testLinuxDelivery(t)
	ownKey, own := testOwnCertificate(t, d, 0, pki.RSA2048)
	place := testOwnPlaces(t, ownKey, own)["nginx"]
	place.put(t, &d)
	d.files.run = func(context.Context, []string) error { return nil }
	key, leaf := testLinuxLeaf(t, d.clock, false, nil, nil)
	lease, d := testLinuxImport(t, d, key, pki.Bundle{Leaf: leaf})
	if err := d.importPFX(t.Context(), lease); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(place.binding)
	if err != nil {
		t.Fatal(err)
	}
	from, to := pki.Fingerprint(own), pki.Fingerprint(leaf)
	tx := linuxTransaction{Binding: string(raw), From: from, To: to, Phase: "writing", Unit: "web.service"}
	for _, file := range []struct {
		path string
		data []byte
	}{{"/certs/own.pem", pki.EncodeCertificatesPEM(leaf)}, {"/certs/own.key", testKeyPEM(t, key)}} {
		before, err := d.files.snapshot(file.path)
		if err != nil {
			t.Fatal(err)
		}
		tx.Changes = append(tx.Changes, linuxChange{Path: file.path, Before: before, After: linuxTestSnapshot(string(file.data))})
	}
	if err := linuxWriteJSON(d.files.pending(), tx); err != nil {
		t.Fatal(err)
	}
	if err := d.files.change(tx.Changes[0], false); err != nil {
		t.Fatal(err)
	}
	if err := d.files.reconcile(); err != nil {
		t.Fatal(err)
	}
	place.same(t, d)
	if err := d.bind(t.Context(), workerchan.Operation{Kind: workerchan.Bind, Binding: &place.binding, Fingerprint: to, Previous: &from}, nil); err != nil {
		t.Fatalf("delivery after the restore: %v", err)
	}
}

func TestLinuxRefusesACAAtThePlace(t *testing.T) {
	t.Parallel()
	source := testLinuxDelivery(t)
	ownKey, own := testOwnCertificate(t, source, 0, pki.ECDSAP256)
	signsKey, signs := testOwnCertificate(t, source, x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign, pki.ECDSAP256)
	listsKey, lists := testOwnCertificate(t, source, x509.KeyUsageCRLSign, pki.ECDSAP256)
	servesKey, serves := testOwnCertificate(t, source, x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment, pki.ECDSAP256)
	commitsKey, commits := testOwnCertificate(t, source, x509.KeyUsageContentCommitment, pki.ECDSAP256)
	rootKey, root := testLinuxLeaf(t, source.clock, true, nil, nil)
	issuedKey, issued := testLinuxLeaf(t, source.clock, true, rootKey, root)
	otherKey, leaf := testLinuxLeaf(t, source.clock, false, ownKey, own)
	pem, key := pki.EncodeCertificatesPEM, func(k crypto.Signer) []byte { return testKeyPEM(t, k) }
	store := func(k crypto.Signer, b pki.Bundle) []byte {
		password := vault.SecretString(testStorePassword)
		defer password.Zero()
		data, err := pki.EncodePFX(k, b, password)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	const refused = "linux_first_certificate_is_ca"
	for name, tt := range map[string]struct {
		role      string
		cert, key []byte
		want      string
	}{
		"own certificate":                    {"fullchain", pem(own), key(ownKey), ""},
		"own certificate with a server use":  {"fullchain", pem(serves), key(servesKey), ""},
		"a CA that signs certificates":       {"fullchain", pem(signs), key(signsKey), refused},
		"a CA that signs revocation lists":   {"fullchain", pem(lists), key(listsKey), refused},
		"a CA that only commits":             {"fullchain", pem(commits), key(commitsKey), refused},
		"PKCS#12 with a CA that commits":     {"pkcs12", store(commitsKey, pki.Bundle{Leaf: commits}), nil, refused},
		"a CA that another one issued":       {"fullchain", pem(issued), key(issuedKey), refused},
		"a CA before its chain":              {"fullchain", pem(issued, root), key(issuedKey), refused},
		"a CA before a certificate of it":    {"fullchain", pem(own, leaf), key(ownKey), refused},
		"the same certificate twice":         {"fullchain", pem(own, own), key(ownKey), refused},
		"a foreign key":                      {"fullchain", pem(own), key(otherKey), refused},
		"no key at the place":                {"fullchain", pem(own), nil, refused},
		"combined":                           {"combined", slices.Concat(pem(own), key(ownKey)), nil, ""},
		"combined with a foreign key":        {"combined", slices.Concat(pem(own), key(otherKey)), nil, refused},
		"combined without a key":             {"combined", pem(own), nil, refused},
		"combined with a chain":              {"combined", slices.Concat(pem(own, root), key(ownKey)), nil, refused},
		"PKCS#12":                            {"pkcs12", store(ownKey, pki.Bundle{Leaf: own}), nil, ""},
		"PKCS#12 with a CA that signs":       {"pkcs12", store(signsKey, pki.Bundle{Leaf: signs}), nil, refused},
		"PKCS#12 with a CA before its chain": {"pkcs12", store(issuedKey, pki.Bundle{Leaf: issued, Chain: []*x509.Certificate{root}}), nil, refused},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := testLinuxDelivery(t)
			nextKey, next := testLinuxLeaf(t, d.clock, false, nil, nil)
			lease, d := testLinuxImport(t, d, nextKey, pki.Bundle{Leaf: next})
			if err := d.importPFX(t.Context(), lease); err != nil {
				t.Fatal(err)
			}
			b := workerchan.Binding{Kind: linuxbinding.PEM, Params: map[string]string{tt.role + "_path": "/certs/own.pem"}}
			switch tt.role {
			case "pkcs12":
				b = workerchan.Binding{Kind: linuxbinding.PFX, Params: map[string]string{"pkcs12_path": "/certs/own.p12", "password_secret_id": "sec_private"}}
			case "fullchain":
				b.Params["key_path"], b.Params["key_uid"], b.Params["key_gid"] = "/certs/own.key", strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
			}
			b.Params[tt.role+"_uid"], b.Params[tt.role+"_gid"] = strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
			certs := filepath.Join(d.files.state, "certs")
			if err := os.WriteFile(filepath.Join(d.files.state, b.Params[tt.role+"_path"]), tt.cert, 0600); err != nil {
				t.Fatal(err)
			}
			if tt.key != nil {
				if err := os.WriteFile(filepath.Join(certs, "own.key"), tt.key, 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := linuxTreeDigest(t, certs)
			from := pki.Fingerprint(next)
			for _, o := range []workerchan.Operation{
				{Kind: workerchan.ReadBinding, Binding: &b},
				{Kind: workerchan.Inventory, Bindings: []workerchan.Binding{b}},
				{Kind: workerchan.Bind, Binding: &b, Fingerprint: lease.Operation.Fingerprint, Previous: &from},
			} {
				if tt.want == "" && o.Kind == workerchan.Bind {
					continue // the delivery has a test of its own
				}
				var lease linuxLease
				lease.Operation.Operation = o
				lease.Operation.BindingPasswords = map[string]string{"sec_private": testStorePassword}
				r := d.execute(t.Context(), "deliver", lease)
				var failure workerchan.FailureReason
				if err := json.Unmarshal(r.Result, &failure); err != nil {
					t.Fatal(err)
				}
				if failure.Reason != tt.want || (r.Status == "ok") != (tt.want == "") {
					t.Errorf("%s: %s, %s", o.Kind, r.Status, r.Result)
				}
			}
			if before != linuxTreeDigest(t, certs) {
				t.Error("a refusal changed the files")
			}
		})
	}
}

// The page of the computer names the certificate before any place is allowed.
func TestLinuxInspectionNamesTheOwnCertificateOfAService(t *testing.T) {
	t.Parallel()
	d, _ := linuxServiceHost(t)
	key, own := testOwnCertificate(t, d, 0, pki.RSA2048)
	put := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(d.files.scope.root, "srv", "tls", name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	nginx := func() (workerchan.InventoryResult, workerchan.LinuxServiceUse) {
		t.Helper()
		inv, _ := linuxServiceInventory(t, d, true, workerchan.Operation{Kind: workerchan.Inventory})
		i := slices.IndexFunc(inv.LinuxServices.Services, func(s workerchan.LinuxService) bool { return s.ID == "nginx" })
		if i < 0 || len(inv.LinuxServices.Services[i].Uses) != 1 {
			t.Fatalf("services: %+v", inv.LinuxServices)
		}
		return inv, inv.LinuxServices.Services[i].Uses[0]
	}
	put("site.pem", pki.EncodeCertificatesPEM(own))
	put("site.key", testKeyPEM(t, key))
	fp := pki.Fingerprint(own)
	inv, use := nginx()
	if use.State != "read" || use.Fingerprint != fp || !slices.ContainsFunc(inv.Certificates, func(c workerchan.Installed) bool {
		return c.Fingerprint == fp && c.Details != nil && c.Details.Name == "own.example.test"
	}) {
		t.Fatalf("own certificate: %+v, %+v", use, inv.Certificates)
	}
	put("site.pem", pki.EncodeCertificatesPEM(own, own))
	if inv, use = nginx(); use.State != "issuer_first" || use.Fingerprint != "" || slices.ContainsFunc(inv.Certificates, func(c workerchan.Installed) bool { return c.Fingerprint == fp }) {
		t.Fatalf("a CA before its chain: %+v, %+v", use, inv.Certificates)
	}
}

// TestLinuxAllowProtectsExistingEntries exercises the real linuxHost.allow
// entry point for --path, --unit, --service, --container and --quadlet:
// first grant, same again, narrower, wider, replaced on purpose, removed,
// recursive-ancestor shadowing, container identity renewal and Quadlet collision.
func TestLinuxAllowProtectsExistingEntries(t *testing.T) {
	t.Parallel()

	newAllowHost := func(t *testing.T) (*releaseTest, func(string), *string, *string, *string) {
		t.Helper()
		r := newReleaseTest(t)
		root := t.TempDir()
		r.h.system = root
		r.h.uid = uint32(os.Geteuid())
		r.h.installed = func([]string) bool { return true }
		cfg, err := r.h.config()
		if err != nil {
			t.Fatal(err)
		}
		cfg.Paths = []string{}
		cfg.PathRules = nil
		cfg.Units = map[string]linuxUnit{}
		if err := linuxWriteJSON(r.h.paths.config, cfg); err != nil {
			t.Fatal(err)
		}
		mkdir := func(rel string) {
			t.Helper()
			if err := os.MkdirAll(filepath.Join(root, rel), 0755); err != nil {
				t.Fatal(err)
			}
		}
		dockerID := strings.Repeat("a", 64)
		dockerProject := ""
		quadletPath := linuxservices.QuadletDir + "/proxy.container"
		mkdir(linuxservices.QuadletDir)
		writeQuadlet := func(p, serviceName string) {
			body := "[Unit]\nDescription=Proxy\n[Container]\nImage=example.test/proxy:1\nVolume=/srv/tls:/certs:ro\n"
			if serviceName != "" {
				body += "ServiceName=" + serviceName + "\n"
			}
			if err := os.WriteFile(filepath.Join(root, p), []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
		}
		writeQuadlet(quadletPath, "")
		writeQuadlet(linuxservices.QuadletDir+"/proxy-v2.container", "proxy")

		r.h.show = func(_ context.Context, args []string) ([]byte, error) {
			if len(args) > 0 && args[0] == linuxDocker {
				name := args[len(args)-1]
				if name != "web" {
					return nil, errors.New("not found")
				}
				labels := map[string]string{}
				if dockerProject != "" {
					labels["com.docker.compose.project"] = dockerProject
					labels["com.docker.compose.service"] = "web"
				}
				raw, _ := json.Marshal([]map[string]any{{
					"Id":    dockerID,
					"Name":  "/web",
					"State": map[string]any{"Running": true},
					"Config": map[string]any{
						"Labels": labels,
					},
					"Mounts": []map[string]any{{"Type": "bind", "Source": "/srv/tls", "Destination": "/certs"}},
				}})
				return raw, nil
			}
			unit := args[len(args)-1]
			if slices.Contains(args, "--property=LoadState,ActiveState,SubState,SourcePath") {
				return []byte("LoadState=loaded\nActiveState=active\nSubState=running\nSourcePath=" + quadletPath + "\n"), nil
			}
			if slices.Contains(args, "--property=LoadState,User,Group,DynamicUser") {
				if unit == "missing.service" {
					return []byte("LoadState=not-found\n"), nil
				}
				return []byte("LoadState=loaded\nUser=root\nGroup=root\nDynamicUser=no\n"), nil
			}
			if slices.Contains(args, "list-units") {
				return []byte("nginx.service loaded active running nginx\n"), nil
			}
			if slices.Contains(args, "--property=Id,MainPID,ActiveState") {
				return []byte("Id=nginx.service\nMainPID=42\nActiveState=active\n"), nil
			}
			return nil, errors.New("unexpected show: " + strings.Join(args, " "))
		}
		return r, mkdir, &dockerID, &dockerProject, &quadletPath
	}

	mustAllow := func(t *testing.T, r *releaseTest, args ...string) linuxAdvertisement {
		t.Helper()
		var out bytes.Buffer
		if err := r.h.allow(t.Context(), r.c, args, &out); err != nil {
			t.Fatalf("allow %v failed: %v", args, err)
		}
		var adv linuxAdvertisement
		if err := json.Unmarshal(out.Bytes(), &adv); err != nil {
			t.Fatalf("allow %v output not JSON: %v (%s)", args, err, out.String())
		}
		return adv
	}

	mustRefuse := func(t *testing.T, r *releaseTest, wantSubstr []string, args ...string) {
		t.Helper()
		beforeCfg, err := os.ReadFile(r.h.paths.config)
		if err != nil {
			t.Fatal(err)
		}
		beforeCalls := len(r.systemd.calls)
		err = r.h.allow(t.Context(), r.c, args, io.Discard)
		if err == nil {
			t.Fatalf("allow %v succeeded, expected refusal", args)
		}
		for _, want := range wantSubstr {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("allow %v error %q missing %q", args, err.Error(), want)
			}
		}
		afterCfg, err := os.ReadFile(r.h.paths.config)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(beforeCfg, afterCfg) {
			t.Fatalf("allow %v mutated config on refusal", args)
		}
		if len(r.systemd.calls) != beforeCalls {
			t.Fatalf("allow %v called systemd on refusal: %v", args, r.systemd.calls[beforeCalls:])
		}
	}

	t.Run("path", func(t *testing.T) {
		t.Parallel()
		r, mkdir, _, _, _ := newAllowHost(t)
		mkdir("/srv/tls/sub")
		mkdir("/srv/direct/child")

		// First grant.
		mustAllow(t, r, "--path", "/srv/tls", "--recursive", "--uids", "0,33", "--gids", "0,33,115")
		// Same again is harmless.
		mustAllow(t, r, "--path", "/srv/tls", "--recursive", "--uids", "33,0", "--gids", "115,0,33")

		// Narrower: missing --recursive and owners.
		mustRefuse(t, r, []string{
			"/srv/tls is already allowed",
			"this directory and its subdirectories",
			"UID 0, 33",
			"GID 0, 33, 115",
			"access to subdirectories (--recursive)",
			"Nothing was changed",
			"--replace",
		}, "--path", "/srv/tls")

		// Narrower: dropping one UID and one GID while keeping --recursive.
		mustRefuse(t, r, []string{"UID 33", "GID 115", "--replace"},
			"--path", "/srv/tls", "--recursive", "--uids", "0", "--gids", "0,33")

		// Wider: adding UID 112 and GID 118 requires --replace too.
		mustRefuse(t, r, []string{"widen", "add UID 112", "add GID 118", "--replace"},
			"--path", "/srv/tls", "--recursive", "--uids", "0,33,112", "--gids", "0,33,115,118")

		// Recursive ancestor shadowing: /srv/tls/sub is already covered by recursive /srv/tls.
		mustRefuse(t, r, []string{"/srv/tls/sub is already covered by /srv/tls", "access to subdirectories (--recursive)", "--replace"},
			"--path", "/srv/tls/sub")

		// Overriding under recursive ancestor with --replace works on purpose.
		mustAllow(t, r, "--path", "/srv/tls/sub", "--replace")
		cfg, err := r.h.config()
		if err != nil || !slices.Contains(cfg.Paths, "/srv/tls/sub") || cfg.PathRules["/srv/tls/sub"].Recursive {
			t.Fatalf("unexpected sub rule after --replace: %+v %v", cfg.PathRules, err)
		}

		// Direct-only parent does NOT block a child grant.
		mustAllow(t, r, "--path", "/srv/direct")
		mustAllow(t, r, "--path", "/srv/direct/child")

		// Widening direct-only -> recursive is refused without --replace, works with --replace.
		mustRefuse(t, r, []string{"this directory only", "widen", "--recursive", "--replace"},
			"--path", "/srv/direct", "--recursive")
		mustAllow(t, r, "--path", "/srv/direct", "--recursive", "--replace")
		cfg, err = r.h.config()
		if err != nil || !cfg.PathRules["/srv/direct"].Recursive {
			t.Fatalf("expected /srv/direct to be recursive after --replace: %+v %v", cfg.PathRules, err)
		}

		// Default owners -> explicit owners can drop the unit's service account, so refused without --replace.
		mustRefuse(t, r, []string{"default service UID access", "default service GID access", "--replace"},
			"--path", "/srv/direct/child", "--uids", "0,33", "--gids", "0,33")

		// Replaced on purpose with --replace updates the rule.
		mustAllow(t, r, "--path", "/srv/tls", "--uids", "0,44", "--gids", "0,44", "--replace")
		cfg, err = r.h.config()
		if err != nil || cfg.PathRules["/srv/tls"].Recursive || !slices.Equal(cfg.PathRules["/srv/tls"].UIDs, []int{0, 44}) {
			t.Fatalf("unexpected rule after --replace: %+v %v", cfg.PathRules["/srv/tls"], err)
		}

		// Removed stays as before; --replace with --remove is refused.
		mustRefuse(t, r, []string{"--replace"}, "--path", "/srv/tls", "--remove", "--replace")
		mustAllow(t, r, "--path", "/srv/tls", "--remove")
		cfg, err = r.h.config()
		if err != nil || slices.Contains(cfg.Paths, "/srv/tls") {
			t.Fatalf("/srv/tls not removed: %+v %v", cfg.Paths, err)
		}
	})

	t.Run("owners written twice by hand", func(t *testing.T) {
		t.Parallel()
		r, mkdir, _, _, _ := newAllowHost(t)
		mkdir("/srv/tls")
		mustAllow(t, r, "--path", "/srv/tls", "--uids", "0,33", "--gids", "0,33")
		cfg, err := r.h.config()
		if err != nil {
			t.Fatal(err)
		}
		cfg.PathRules["/srv/tls"] = linuxPathRule{UIDs: []int{0, 33, 33}, GIDs: []int{0, 0, 33}}
		if err := linuxWriteJSON(r.h.paths.config, cfg); err != nil {
			t.Fatal(err)
		}
		mustAllow(t, r, "--path", "/srv/tls", "--uids", "33,0", "--gids", "33,0")
		mustRefuse(t, r, []string{"widen", "add UID 44"}, "--path", "/srv/tls", "--uids", "0,33,44", "--gids", "0,33")
	})

	t.Run("unit", func(t *testing.T) {
		t.Parallel()
		r, _, _, _, _ := newAllowHost(t)

		// First grant.
		mustAllow(t, r, "--unit", "app.service", "--profile", "generic_unit", "--action", "reload", "--uids", "33", "--gids", "33", "--", "/usr/bin/app-check", "-t")
		// Same again is harmless.
		mustAllow(t, r, "--unit", "app.service", "--profile", "generic_unit", "--action", "reload", "--uids", "33", "--gids", "33", "--", "/usr/bin/app-check", "-t")

		// Narrower / different: profile, action, test, account.
		mustRefuse(t, r, []string{"app.service is already allowed", "profile generic_unit", "action reload (would become restart)", "--replace"},
			"--unit", "app.service", "--profile", "generic_unit", "--action", "restart", "--uids", "33", "--gids", "33", "--", "/usr/bin/app-check", "-t")
		mustRefuse(t, r, []string{"test command \"/usr/bin/app-check -t\"", "--replace"},
			"--unit", "app.service", "--profile", "generic_unit", "--action", "reload", "--uids", "33", "--gids", "33", "--", "/usr/bin/other-check")
		mustRefuse(t, r, []string{"account 33:33 (would become 0:0)", "--replace"},
			"--unit", "app.service", "--profile", "generic_unit", "--action", "reload", "--", "/usr/bin/app-check", "-t")
		mustRefuse(t, r, []string{"profile generic_unit (would become pkcs12_unit)", "--replace"},
			"--unit", "app.service", "--profile", "pkcs12_unit", "--action", "reload", "--uids", "33", "--gids", "33", "--", "/usr/bin/app-check", "-t")

		// Replaced on purpose.
		mustAllow(t, r, "--unit", "app.service", "--profile", "pkcs12_unit", "--action", "restart", "--replace", "--", "/usr/bin/app-check", "-p12")
		cfg, err := r.h.config()
		if err != nil || cfg.Units["app.service"].Profile != linuxbinding.PFXUnit || cfg.Units["app.service"].Action != "restart" {
			t.Fatalf("unexpected unit after --replace: %+v %v", cfg.Units["app.service"], err)
		}

		// Removed.
		mustAllow(t, r, "--unit", "app.service", "--remove")
		cfg, err = r.h.config()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := cfg.Units["app.service"]; ok {
			t.Fatal("app.service not removed")
		}
	})

	t.Run("service", func(t *testing.T) {
		t.Parallel()
		r, _, _, _, _ := newAllowHost(t)

		// First grant via --service.
		mustAllow(t, r, "--service", "nginx", "--unit", "nginx.service")
		// Same again is harmless.
		mustAllow(t, r, "--service", "nginx", "--unit", "nginx.service")

		// Different action or profile is refused without --replace.
		mustRefuse(t, r, []string{"nginx.service is already allowed", "action reload (would become restart)", "--replace"},
			"--service", "nginx", "--unit", "nginx.service", "--action", "restart")
		mustRefuse(t, r, []string{"profile nginx (would become pkcs12_unit)", "--replace"},
			"--service", "nginx", "--unit", "nginx.service", "--profile", "pkcs12_unit")

		// Replaced on purpose.
		mustAllow(t, r, "--service", "nginx", "--unit", "nginx.service", "--action", "restart", "--replace")
		cfg, err := r.h.config()
		if err != nil || cfg.Units["nginx.service"].Action != "restart" {
			t.Fatalf("unexpected service unit after --replace: %+v %v", cfg.Units["nginx.service"], err)
		}

		// Removed via --unit --remove.
		mustAllow(t, r, "--unit", "nginx.service", "--remove")
		cfg, err = r.h.config()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := cfg.Units["nginx.service"]; ok {
			t.Fatal("nginx.service not removed")
		}
	})

	t.Run("container", func(t *testing.T) {
		t.Parallel()
		r, _, dockerID, dockerProject, _ := newAllowHost(t)

		// First grant.
		mustAllow(t, r, "--container", "web")
		// Same again is harmless.
		mustAllow(t, r, "--container", "web")

		// Container identity changed (new ID): renewing works directly without --replace.
		*dockerID = strings.Repeat("b", 64)
		mustAllow(t, r, "--container", "web")
		cfg, err := r.h.config()
		if err != nil || cfg.Units["vernimp-container@web.service"].Container == nil || cfg.Units["vernimp-container@web.service"].Container.ID != *dockerID {
			t.Fatalf("container identity renewal did not update ID: %+v %v", cfg.Units["vernimp-container@web.service"], err)
		}

		// Container switched to Compose project: renewing also works directly.
		*dockerProject = "shop"
		mustAllow(t, r, "--container", "web")
		cfg, err = r.h.config()
		if err != nil || cfg.Units["vernimp-container@web.service"].Container.Project != "shop" {
			t.Fatalf("compose container renewal failed: %+v %v", cfg.Units["vernimp-container@web.service"], err)
		}

		// Replaced on purpose with --replace also works.
		*dockerID = strings.Repeat("c", 64)
		mustAllow(t, r, "--container", "web", "--replace")

		// Removed.
		mustAllow(t, r, "--container", "web", "--remove")
		cfg, err = r.h.config()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := cfg.Units["vernimp-container@web.service"]; ok {
			t.Fatal("container grant not removed")
		}
	})

	t.Run("quadlet", func(t *testing.T) {
		t.Parallel()
		r, _, _, _, quadletPath := newAllowHost(t)

		// Existing PKCS#12 unit grant under proxy.service: --quadlet proxy.service MUST refuse without --replace!
		mustAllow(t, r, "--unit", "proxy.service", "--profile", "pkcs12_unit", "--action", "restart", "--", "/usr/bin/true")
		mustRefuse(t, r, []string{"proxy.service is already allowed", "pkcs12_unit", "Nothing was changed", "--replace"},
			"--quadlet", "proxy.service")

		// Replacing PKCS#12 unit with Quadlet on purpose via --replace works.
		mustAllow(t, r, "--quadlet", "proxy.service", "--replace")
		cfg, err := r.h.config()
		if err != nil || cfg.Units["proxy.service"].Container == nil || cfg.Units["proxy.service"].Container.Quadlet != *quadletPath {
			t.Fatalf("quadlet grant missing after --replace: %+v %v", cfg.Units["proxy.service"], err)
		}

		// Same Quadlet again is harmless.
		mustAllow(t, r, "--quadlet", "proxy.service")

		// Renewing Quadlet whose .container SourcePath changed works directly without --replace.
		*quadletPath = linuxservices.QuadletDir + "/proxy-v2.container"
		mustAllow(t, r, "--quadlet", "proxy.service")
		cfg, err = r.h.config()
		if err != nil || cfg.Units["proxy.service"].Container.Quadlet != *quadletPath {
			t.Fatalf("quadlet renewal did not update path: %+v %v", cfg.Units["proxy.service"], err)
		}

		// Replacing Quadlet with a regular systemd unit grant is refused without --replace.
		mustRefuse(t, r, []string{"proxy.service is already allowed", "Podman Quadlet container", "container restart grant", "--replace"},
			"--unit", "proxy.service", "--profile", "pkcs12_unit", "--action", "restart", "--", "/usr/bin/true")

		// Removed.
		mustAllow(t, r, "--quadlet", "proxy.service", "--remove")
		cfg, err = r.h.config()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := cfg.Units["proxy.service"]; ok {
			t.Fatal("quadlet grant not removed")
		}
	})
}

// TestLinuxServicesSkipsExistingGrants verifies that vernimp-agent services
// never prints allow commands for directories or units already granted locally.
func TestLinuxServicesSkipsExistingGrants(t *testing.T) {
	t.Parallel()
	scope := linuxScope{
		paths: []string{"/srv/tls"},
		rules: map[string]linuxPathRule{"/srv/tls": {Recursive: true, UIDs: []int{0, 33}, GIDs: []int{0, 33}}},
	}
	units := map[string]linuxUnit{
		"proxy.service": {Profile: linuxbinding.PFXUnit, Action: "restart", Test: []string{"/usr/bin/true"}},
	}
	report := &workerchan.LinuxServices{Status: "read", Services: []workerchan.LinuxService{
		{
			ID: "nginx", Label: "nginx", Unit: "nginx.service", State: "running",
			Uses: []workerchan.LinuxServiceUse{{
				Certificate: "/srv/tls/sub/site.pem", Key: "/srv/new/site.key",
				CertFile: &workerchan.LinuxFileOwner{UID: 0, GID: 0, Mode: "0644"},
				KeyFile:  &workerchan.LinuxFileOwner{UID: 0, GID: 0, Mode: "0600"},
				Kind:     linuxbinding.Nginx, Blockers: []string{"path_not_allowed"},
			}},
		},
		{
			ID: "containers", Label: "Containers", Unit: "docker.service", State: "running",
			Uses: []workerchan.LinuxServiceUse{{
				Certificate: "/srv/tls/p.pem", Key: "/srv/tls/p.key",
				Container: "proxy", Unit: "proxy.service", Kind: linuxbinding.Generic,
				Blockers: []string{"unit_not_allowed"},
			}},
		},
	}}
	var out bytes.Buffer
	if err := linuxPrintServicesWithScope(&out, report, scope, units); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if strings.Contains(text, "allow --path /srv/tls") {
		t.Errorf("printed allow for already-allowed recursive directory:\n%s", text)
	}
	if !strings.Contains(text, "sudo vernimp-agent allow --path /srv/new") {
		t.Errorf("missing allow for uncovered directory /srv/new:\n%s", text)
	}
	if strings.Contains(text, "allow --quadlet proxy.service") {
		t.Errorf("printed allow --quadlet for already-granted proxy.service:\n%s", text)
	}
	if !strings.Contains(text, "proxy.service is already allowed for another use") || !strings.Contains(text, "--replace") {
		t.Errorf("missing existing-unit guidance for proxy.service:\n%s", text)
	}
}
