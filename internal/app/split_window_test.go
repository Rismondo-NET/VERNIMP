package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// slowClock is the clock of a server on which everything takes long.
type slowClock struct {
	*clock.Fake
	step time.Duration
}

func (c slowClock) Now() time.Time {
	c.Advance(c.step)
	return c.Fake.Now()
}

// An approval that expires after the admission leaves the service stopped
// until somebody inspects it. A server that is too slow must be refused before
// that, while the installation is untouched and can simply start again.
func TestConversionTooSlowIsNotAdmitted(t *testing.T) {
	t.Parallel()
	s, password := usedLocalSite(t)
	paths := splitPreparationPaths{coldTestDir(t), coldTestDir(t), coldTestDir(t)}
	inst, admin, token, err := PrepareTenantSource(t.Context(), s.cfg, s.clk, paths.cold, "admin", vault.SecretString(password))
	splitCheck(t, err)
	defer token.Zero()
	for _, path := range []string{filepath.Join(paths.attempt, "backup"), filepath.Join(paths.state, "reserved"), filepath.Join(paths.state, "restart")} {
		splitCheck(t, os.Mkdir(path, 0700))
	}
	before, err := os.ReadFile(s.cfg.Database)
	splitCheck(t, err)
	attempt := func(step time.Duration) error {
		clk := slowClock{clock.NewFake(s.clk.Now()), step}
		r := splitLocalReview{database: s.cfg.Database, keyFile: s.cfg.KEKFile, installation: inst, version: "0.1.37", admin: admin, name: "Default", clock: clk}
		return r.prepareLocal(t.Context(), string(token.Reveal()), splitLoginSource, clk.Now().Add(consoleOrderLifetime), paths,
			func(splitrecovery.Plan) (vault.Secret, error) { return vault.SecretString(password), nil }, nil,
			func(splitPreparedObservation, *splitAnchorPin) error { return nil })
	}
	if err := attempt(1500 * time.Millisecond); !errors.Is(err, ErrNotAdmitted) || errors.Is(err, errAdmissionUnknown) {
		t.Fatalf("a conversion that can't finish in time was admitted: %v", err)
	}
	after, err := os.ReadFile(s.cfg.Database)
	splitCheck(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("the refusal changed the installation")
	}
	splitCheck(t, attempt(time.Millisecond))
}

// The console says so before anybody signs colleagues out or stops the service.
func TestConsoleCheckNamesSlowServer(t *testing.T) {
	t.Parallel()
	s, password := usedLocalSite(t)
	a := s.open()
	defer func() { splitCheck(t, a.Close()) }()
	secret := vault.SecretString(password)
	defer secret.Zero()
	session, err := a.Auth.Login(t.Context(), "admin", secret, splitLoginSource)
	splitCheck(t, err)
	check := func(step time.Duration) string {
		a.Platform.Keys.Clock = slowClock{clock.NewFake(s.clk.Now()), step}
		defer func() { a.Platform.Keys.Clock = s.clk }()
		return a.checkConsoleOrder(t.Context(), s.cfg, session.Token, &consoleOrder{Admin: session.User.ID}, vault.Secret{}).Reason
	}
	if slow, fast := check(5*time.Second), check(time.Millisecond); slow != "conversion_too_slow" || fast != "ready" {
		t.Fatalf("slow server %q, fast server %q", slow, fast)
	}
}

// Seconds measured from the end of the review to the last check of the
// approval. What took longer than an approval lasts must be refused, and a
// small database on a very slow server must not be.
func TestSplitWindowFitsMeasurements(t *testing.T) {
	t.Parallel()
	for _, m := range []struct {
		mib            int64
		review, needed float64
		fits           bool
	}{
		{1, 0.09, 5.6, true},
		{1, 1.96, 81.5, true}, // race detector, one processor
		{64, 0.18, 13.6, true},
		{64, 1.87, 73.4, true}, // race detector
		{257, 0.46, 42.8, true},
		{515, 0.58, 58.9, true},
		{515, 0.80, 91.6, false},
		{515, 1.21, 73.4, false},
		{515, 2.60, 134.6, false},
		{1030, 1.31, 138.3, false},
	} {
		review, needed := time.Duration(m.review*float64(time.Second)), time.Duration(m.needed*float64(time.Second))
		if got := splitWindowFits(review, m.mib<<20, 112*time.Second); got != m.fits {
			t.Errorf("%d MiB, review %s: fits %t", m.mib, review, got)
		}
		if needed > 10*time.Second && splitWindowFits(review, m.mib<<20, needed) {
			t.Errorf("%d MiB, review %s: %s estimated as enough", m.mib, review, needed)
		}
	}
}
