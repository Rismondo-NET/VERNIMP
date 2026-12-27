package e2e_test

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/flytimp"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/flytimpdouble"
)

type flytimpWorld struct {
	*world
	styrimp bool // the console is a STYRIMP
	d       *flytimpdouble.Double
}

func (w flytimpWorld) install() {
	registry := w.app.Service.Adapters.With(flytimp.New(), flytimp.NewSTYRIMP())
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
}

func newFLYTIMP(t *testing.T) flytimpWorld {
	t.Helper()
	return newConsole(t, false)
}

func newConsole(t *testing.T, styrimp bool) flytimpWorld {
	t.Helper()
	w := flytimpWorld{world: newWorld(t), styrimp: styrimp}
	w.configure(options{noBinding: true})
	w.setPolicy(true)
	w.issue()
	w.drive()
	return w.pair()
}

// pair connects a new console and binds the world's certificate to it.
func (w flytimpWorld) pair() flytimpWorld {
	w.t.Helper()
	kind, start := flytimp.Type, flytimpdouble.Start
	if w.styrimp {
		kind, start = flytimp.TypeSTYRIMP, flytimpdouble.StartSTYRIMP
	}
	w.d = start(w.t, w.clk, "packages.lab.example.test")
	w.install()
	c := w.admin()
	w.connID = id(w.world, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "Console double", "adapter": kind, "environment": store.EnvLab, "host": w.d.Host, "port": w.d.Port,
		"pins": []string{w.d.CurrentPin()}, "token": w.d.Credential, "allowLoopback": true,
	}))
	w.consumerID = id(w.world, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "Package console", "adapter": kind, "connectionProfileId": w.connID, "environment": store.EnvLab,
	}))
	w.bindingID = w.bindKind(flytimp.KindConsole, nil, nil)
	return w
}

func (w flytimpWorld) deliver() {
	w.t.Helper()
	c := w.admin()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w.world, c, w.versionCount()))
}

func (w flytimpWorld) verified(installs, ids int) store.Deployment {
	w.t.Helper()
	dep := w.deploymentFor(w.consumerID)
	if dep.Stage != "verified" || dep.State != deploy.StateSucceeded || w.d.CurrentFingerprint() != w.fingerprint() {
		w.t.Fatalf("delivery ended %s/%s %s\n%s", dep.Stage, dep.State, dep.FailureCode, w.jobs())
	}
	if n := w.d.Counts(); n.Installs != installs || len(w.d.IDs()) != ids {
		w.t.Fatalf("want %d installations under %d IDs, got %+v, %d IDs\n%s", installs, ids, n, len(w.d.IDs()), w.jobs())
	}
	rotationProbe(w.world, dep, "deploy", w.fingerprint(), w.fingerprint(), w.d.Port)
	w.pinned()
	return dep
}

// pinned checks that the connection accepts the served certificate and no other.
func (w flytimpWorld) pinned() {
	w.t.Helper()
	if pins := w.connection().Pins; !slices.Equal(pins, []string{w.d.CurrentPin()}) {
		w.t.Fatalf("the connection does not follow the served certificate: %d pins\n%s", len(pins), w.jobs())
	}
}

// ended checks a delivery that did not install its certificate.
func (w flytimpWorld) ended(state, code, served string) store.Deployment {
	w.t.Helper()
	dep := w.deploymentFor(w.consumerID)
	if dep.State != state || dep.FailureCode != code || w.d.CurrentFingerprint() != served {
		w.t.Fatalf("delivery ended %s/%s %s, want %s %s\n%s", dep.Stage, dep.State, dep.FailureCode, state, code, w.jobs())
	}
	return dep
}

// noSecrets looks for what the console received in everything VERNIMP wrote:
// answers, logs and every file of the installation, the database included.
func (w flytimpWorld) noSecrets() {
	w.t.Helper()
	secrets := append(w.d.Sensitive(), w.d.Credential)
	if len(secrets) < 4 {
		w.t.Fatal("the console received no key")
	}
	check := func(where string, data []byte) {
		for _, s := range secrets {
			if bytes.Contains(data, []byte(s)) {
				w.t.Fatalf("%s holds a secret of the delivery", where)
			}
		}
	}
	check("API answers", []byte(w.answers.String()))
	check("log", []byte(w.logs.String()))
	files := 0
	if err := filepath.WalkDir(w.dir, func(path string, e fs.DirEntry, err error) error {
		// The lock file is empty, and Windows refuses to read it while it is held.
		if err != nil || !e.Type().IsRegular() || strings.HasSuffix(path, ".lock") {
			return err
		}
		data, err := os.ReadFile(path)
		files++
		check(filepath.Base(path), data)
		return err
	}); err != nil || files == 0 {
		w.t.Fatalf("read the installation: %d files, %v", files, err)
	}
}

func TestFLYTIMPDeliveryRenewalAndRollback(t *testing.T) { deliveryRenewalAndRollback(newFLYTIMP(t)) }

func TestSTYRIMPDeliveryRenewalAndRollback(t *testing.T) {
	deliveryRenewalAndRollback(newConsole(t, true))
}

func deliveryRenewalAndRollback(w flytimpWorld) {
	t := w.t
	t.Helper()
	c := w.admin()
	base := "/api/v1/consumers/" + w.consumerID
	preview := c.must(200, "POST", base+"/preview", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	if !strings.Contains(store.JSONString(preview), "VERNIMP cannot restore the certificate this console uses now") || preview["lossyRollbackAcknowledgements"] == nil {
		t.Fatalf("the preview does not say that the present certificate cannot be restored: %v", preview)
	}
	read := c.must(200, "POST", "/api/v1/connection-profiles/"+w.connID+"/inventory", nil)
	inventory, _ := read["inventory"].(map[string]any)
	if at, err := time.Parse(time.RFC3339, fmt.Sprint(inventory["credential_expires_at"])); err != nil || at.Before(w.clk.Now()) {
		t.Fatalf("the connection does not show when its credential expires: %v", inventory)
	}
	w.deliver()
	w.drive()
	w.verified(1, 1)
	first := rotationVersion(w.world, 1, store.Version{})

	// The same version again changes nothing.
	w.deliver()
	w.drive()
	w.verified(1, 1)

	renewForRotation(w.world)
	w.drive()
	second := rotationVersion(w.world, 2, first)
	w.verified(2, 2)
	preview = c.must(200, "POST", base+"/preview", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	if preview["lossyRollbackAcknowledgements"] != nil {
		t.Fatal("a certificate VERNIMP manages needs no acknowledgement")
	}

	// The answer of the rollback is lost after the change.
	w.d.SetFaults(flytimpdouble.Faults{LostAnswer: 1})
	c.must(202, "POST", base+"/rollback", map[string]any{"bindingId": w.bindingID})
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	if dep.VersionID != second.ID || dep.State != deploy.StateRolledBack || w.d.CurrentFingerprint() != first.Fingerprint || w.d.Counts().Installs != 3 || len(w.d.IDs()) != 3 {
		t.Fatalf("rollback ended %s with %+v\n%s", dep.State, w.d.Counts(), w.jobs())
	}
	rotationProbe(w.world, dep, "rollback", first.Fingerprint, first.Fingerprint, w.d.Port)
	w.pinned()
	w.noSecrets()
}

// A root of the internal CA signs its leaves directly. FLYTIMP takes such a
// certificate only together with the root.
func TestFLYTIMPCertificateSignedByARoot(t *testing.T) {
	w := flytimpWorld{world: newWorld(t)}
	c := w.admin()
	caID := id(w.world, c.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Test root", "environment": "lab", "caValidityDays": 365, "leafValidityDays": 30, "expiryNoticeDays": 35,
	}))
	w.certID = id(w.world, c.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Package console", "caProfileId": caID, "names": []string{"packages.lab.example.test"}, "keyPolicy": "ecdsa-p256",
	}))
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	w = w.pair()
	w.deliver()
	w.drive()
	if dep := w.deploymentFor(w.consumerID); dep.Stage != "verified" || w.d.CurrentFingerprint() != w.fingerprint() || w.d.Counts().Installs != 1 {
		t.Fatalf("delivery ended %s/%s %s\n%s", dep.Stage, dep.State, dep.FailureCode, w.jobs())
	}
	w.pinned()
}

func TestFLYTIMPLostAnswers(t *testing.T) {
	for name, f := range map[string]flytimpdouble.Faults{
		"before the change": {LostRequest: 2},
		"after the change":  {LostAnswer: 1},
		"still installing":  {Accepted: 1, Polls: 3},
	} {
		t.Run(name, func(t *testing.T) {
			w := newFLYTIMP(t)
			w.d.SetFaults(f)
			w.deliver()
			w.drive()
			w.verified(1, 1)
			if n := w.d.Counts(); n.Outcomes == 0 || n.Deliveries != 1+f.LostRequest {
				t.Fatalf("the outcome was not asked for by its ID: %+v", n)
			}
			w.noSecrets()
		})
	}
}

func TestFLYTIMPRestartDuringDelivery(t *testing.T) {
	for _, at := range []engine.CrashPoint{engine.AfterIntent, engine.BeforeOutcome} {
		t.Run(string(at), func(t *testing.T) {
			w := newFLYTIMP(t)
			w.d.SetFaults(flytimpdouble.Faults{LostAnswer: 1})
			w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
				return kind == "deploy" && step == "bind" && point == at
			}
			w.deliver()
			if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
				t.Fatalf("want a crash, got %v", err)
			}
			w.restart()
			w.install()
			w.drive()
			w.verified(1, 1)
		})
	}
}

func TestFLYTIMPRestoredCertificate(t *testing.T) {
	for name, f := range map[string]flytimpdouble.Faults{
		"answered": {State: "restored", Code: "LISTENER_CHECK_FAILED"},
		"asked":    {State: "restored", Code: "INTERRUPTED", Accepted: 1, Polls: 1},
		"lost":     {State: "restored", Code: "WRITE_FAILED", LostAnswer: 1},
		// The first attempt accepted the new key, the second one gets the answer.
		"repeated": {State: "restored", Code: "WRITE_FAILED", LostRequest: 1},
	} {
		t.Run(name, func(t *testing.T) {
			w := newFLYTIMP(t)
			w.d.SetFaults(f)
			w.deliver()
			w.drive()
			state := deploy.StateNeedsAttention
			if name == "answered" || name == "repeated" {
				state = deploy.StateFailed
			}
			dep := w.ended(state, cause.FLYTIMPCertificateRestored, w.d.FactoryFingerprint())
			if n := w.d.Counts(); n.Deliveries != 1+f.LostRequest || n.Installs != 0 || dep.RollbackJobID != "" || rotationPlace(w.world, dep).State != store.BindPlanned {
				t.Fatalf("a restored delivery was repeated or rolled back: %+v\n%s", n, w.jobs())
			}
			w.pinned()
			// A person repeats it: a new deployment with a new ID.
			w.retry(dep.JobID)
			w.drive()
			w.verified(1, 2)
		})
	}
}

func TestFLYTIMPUncertainCertificateWaitsForAPerson(t *testing.T) {
	w := newFLYTIMP(t)
	w.d.SetFaults(flytimpdouble.Faults{State: "failed", Code: "RESTORE_FAILED"})
	w.deliver()
	w.drive()
	dep := w.ended(deploy.StateNeedsAttention, cause.FLYTIMPCertificateUncertain, w.d.FactoryFingerprint())
	if n := w.d.Counts(); n.Deliveries != 1 || dep.RollbackJobID != "" {
		t.Fatalf("VERNIMP wrote again without a person: %+v\n%s", n, w.jobs())
	}
	w.retry(dep.JobID)
	w.drive()
	w.verified(1, 2)
}

func TestFLYTIMPBusyWaits(t *testing.T) {
	w := newFLYTIMP(t)
	w.d.SetFaults(flytimpdouble.Faults{Busy: 3, Running: 2})
	started := w.clk.Now()
	w.deliver()
	w.drive()
	w.verified(1, 1)
	if n := w.d.Counts(); n.Deliveries != 6 || w.clk.Now().Sub(started) < w.app.Engine.Policy.BaseDelay*5 {
		t.Fatalf("no increasing wait between refusals: %+v after %s", n, w.clk.Now().Sub(started))
	}

	// The wait is bounded, and its end names the reason.
	w = newFLYTIMP(t)
	w.d.SetFaults(flytimpdouble.Faults{Busy: 1000})
	w.deliver()
	w.drive()
	w.ended(deploy.StateNeedsAttention, cause.FLYTIMPBusy, w.d.FactoryFingerprint())
	if n := w.d.Counts(); n.Deliveries != w.app.Engine.Policy.MaxAttempts {
		t.Fatalf("%+v", n)
	}
	w.pinned()
}

func TestFLYTIMPRefusalsChangeNothing(t *testing.T) {
	for name, c := range map[string]struct {
		set   func(flytimpWorld)
		state string
		code  string
		sent  int
	}{
		"changed after planning": {func(w flytimpWorld) { w.d.BeforeWrite(func() { w.d.Replace(w.t) }) }, deploy.StateFailed, cause.FLYTIMPCertificateChanged, 1},
		"no write action":        {func(w flytimpWorld) { w.d.SetActions(flytimpdouble.ActionRead) }, deploy.StateNeedsAttention, cause.FLYTIMPActionMissing, 0},
		"another console":        {func(w flytimpWorld) { w.d.SetInstance(flytimpdouble.UUID(w.t)) }, deploy.StateFailed, cause.DeviceIdentityChanged, 0},
		"host name changed":      {func(w flytimpWorld) { w.d.SetHostname("other.example.test") }, deploy.StateFailed, cause.FLYTIMPHostnameMismatch, 0},
		"wrong pin": {func(w flytimpWorld) {
			if err := store.SetConnectionPins(w.ctx, w.app.DB.SQL(), w.connID, []string{w.d.ProxyPin()}); err != nil {
				w.t.Fatal(err)
			}
		}, deploy.StateNeedsAttention, cause.DeviceUnreachable, 0},
	} {
		t.Run(name, func(t *testing.T) {
			w := newFLYTIMP(t)
			w.deliver()
			c.set(w)
			w.drive()
			dep := w.deploymentFor(w.consumerID)
			if dep.State != c.state || dep.FailureCode != c.code || w.d.Counts().Installs != 0 || w.d.Counts().Deliveries != c.sent {
				t.Fatalf("delivery ended %s %s, want %s %s: %+v\n%s", dep.State, dep.FailureCode, c.state, c.code, w.d.Counts(), w.jobs())
			}
			if name != "wrong pin" {
				w.pinned()
			}
		})
	}
}

func TestFLYTIMPUndoneRollbackKeepsTheDeliveredCertificate(t *testing.T) {
	for name, f := range map[string]flytimpdouble.Faults{
		"lost answer":      {State: "restored", Code: "WRITE_FAILED", LostAnswer: 1},
		"repeated request": {State: "restored", Code: "WRITE_FAILED", LostRequest: 1},
	} {
		t.Run(name, func(t *testing.T) {
			w := newFLYTIMP(t)
			w.deliver()
			w.drive()
			renewForRotation(w.world)
			w.drive()
			w.verified(2, 2)
			served := w.d.CurrentFingerprint()
			w.d.SetFaults(f)
			c := w.admin()
			rollback := "/api/v1/consumers/" + w.consumerID + "/rollback"
			c.must(202, "POST", rollback, map[string]any{"bindingId": w.bindingID})
			w.drive()
			dep := w.ended(deploy.StateNeedsAttention, cause.RollbackFailed, served)
			if place := rotationPlace(w.world, dep); place.State != store.BindBound || dep.FailureEvidence["rollbackCode"] != cause.FLYTIMPCertificateRestored {
				t.Fatalf("place %s, %v\n%s", place.State, dep.FailureEvidence, w.jobs())
			}
			w.pinned()
			w.retry(dep.RollbackJobID)
			w.drive()
			if dep := w.deploymentFor(w.consumerID); dep.State != deploy.StateRolledBack || w.d.CurrentFingerprint() == served || len(w.d.IDs()) != 4 {
				t.Fatalf("rollback did not finish: %s\n%s", dep.State, w.jobs())
			}
			w.pinned()
		})
	}
}

// The operator learns of a missing permission before anything is delivered,
// in the words of the cause and not of the error behind it.
func TestFLYTIMPPreviewNamesTheMissingAction(t *testing.T) {
	w := newFLYTIMP(t)
	w.d.SetActions(flytimpdouble.ActionRead)
	refused := w.admin().must(502, "POST", "/api/v1/consumers/"+w.consumerID+"/preview", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	why, _ := refused["cause"].(map[string]any)
	if why["code"] != cause.FLYTIMPActionMissing || !strings.Contains(fmt.Sprint(why["summary"]), "does not allow the action "+flytimpdouble.ActionWrite) {
		t.Fatalf("the preview does not name the missing action: %v", refused)
	}
	if message := fmt.Sprint(refused["error"]); strings.Contains(message, "unauthorized") || message == "" {
		t.Fatalf("the preview shows the class of the error: %q", message)
	}
	if n := w.d.Counts(); n.Deliveries != 0 {
		t.Fatalf("the preview wrote: %+v", n)
	}
}
