package e2e_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/kubernetes"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/kubernetesdouble"
)

const (
	k8sNamespace = "shop"
	k8sSecret    = "shop-tls"
	k8sHost      = "shop.lab.example.test"
)

type kubernetesWorld struct {
	*world
	d       *kubernetesdouble.Double
	ingress int
	first   string // what the secret holds before VERNIMP writes
}

func (w kubernetesWorld) install() {
	registry := w.app.Service.Adapters.With(kubernetes.New())
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
}

func kubernetesConnection(d *kubernetesdouble.Double) map[string]any {
	return map[string]any{"name": "Kubernetes double", "adapter": kubernetes.Type, "environment": store.EnvLab, "host": d.Host, "port": d.Port,
		"trustedRootsPem": d.CAPEM, "token": d.Token, "allowLoopback": true}
}

// newKubernetes binds an issued certificate to a secret. With create it does
// not exist yet; with probe an ingress serves what the secret holds.
func newKubernetes(t *testing.T, create, probe bool) kubernetesWorld {
	t.Helper()
	w := kubernetesWorld{world: newWorld(t)}
	w.configure(options{noBinding: true})
	w.setPolicy(true)
	w.issue()
	w.drive()
	w.d = kubernetesdouble.Start(t, w.clk)
	w.d.AllowSecret(k8sNamespace, k8sSecret, create)
	w.install()
	c := w.admin()
	w.connID = id(w.world, c.must(201, "POST", "/api/v1/connection-profiles", kubernetesConnection(w.d)))
	w.consumerID = id(w.world, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "Kubernetes cluster", "adapter": kubernetes.Type, "connectionProfileId": w.connID, "environment": store.EnvLab,
	}))
	params, endpoints := map[string]string{kubernetes.ParamNamespace: k8sNamespace, kubernetes.ParamSecret: k8sSecret}, []map[string]any{}
	if create {
		params[kubernetes.OptionMissing] = "create"
	} else {
		w.first = w.d.PutCertificate(k8sNamespace, k8sSecret, func(_, metadata, data map[string]any) {
			metadata["labels"], data["ca.crt"] = map[string]any{"app": "shop"}, "Y2E="
		})
	}
	if probe {
		w.ingress = w.d.Ingress(k8sNamespace, k8sSecret)
		endpoints = append(endpoints, map[string]any{"host": w.d.Host, "port": w.ingress, "sni": k8sHost})
	}
	w.approvePair(c, w.certID, w.consumerID, kubernetes.KindTLSSecret, params)
	w.bindingID = id(w.world, c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{
		"certificateId": w.certID, "kind": kubernetes.KindTLSSecret, "params": params, "endpoints": endpoints}))
	return w
}

func (w kubernetesWorld) deliver() {
	w.t.Helper()
	c := w.admin()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w.world, c, w.versionCount()))
}

func (w kubernetesWorld) held() string { return w.d.Fingerprint(k8sNamespace, k8sSecret) }

// ended checks how a delivery ended, what the secret holds and how often it
// was written.
func (w kubernetesWorld) ended(state, stage, code, held string, writes int) store.Deployment {
	w.t.Helper()
	dep := w.deploymentFor(w.consumerID)
	if dep.State != state || dep.Stage != stage || dep.FailureCode != code || w.held() != held || w.d.Counts().Writes != writes {
		w.t.Fatalf("delivery ended %s/%s %q with %+v, want %s/%s %q and %d writes\n%s",
			dep.State, dep.Stage, dep.FailureCode, w.d.Counts(), state, stage, code, writes, w.jobs())
	}
	return dep
}

func (w kubernetesWorld) verified(writes int) {
	w.t.Helper()
	dep := w.ended(deploy.StateSucceeded, "verified", "", w.fingerprint(), writes)
	rotationProbe(w.world, dep, "deploy", w.fingerprint(), w.fingerprint(), w.ingress)
}

// noSecrets looks for the token and every private key in all VERNIMP wrote.
func (w kubernetesWorld) noSecrets() {
	w.t.Helper()
	secrets := append(w.d.Sensitive(), w.d.Token)
	if len(secrets) < 3 {
		w.t.Fatal("the cluster received no key")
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

func TestKubernetesDeliveryRenewalAndRollback(t *testing.T) {
	w := newKubernetes(t, false, true)
	c := w.admin()
	base := "/api/v1/consumers/" + w.consumerID
	preview := c.must(200, "POST", base+"/preview", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	if text := store.JSONString(preview); !strings.Contains(text, "does not hold that certificate with its chain and private key") || !strings.Contains(text, "also holds ca.crt") ||
		preview["lossyRollbackAcknowledgements"] == nil || w.d.Counts().Attempts != 0 {
		t.Fatalf("the preview is incomplete: %v", preview)
	}
	w.deliver()
	w.drive()
	w.verified(1)
	first := rotationVersion(w.world, 1, store.Version{})
	// The same version again writes nothing.
	w.deliver()
	w.drive()
	w.verified(1)

	// The cluster renews its own certificate and key in between.
	w.d.RenewServer()
	renewForRotation(w.world)
	w.drive()
	second := rotationVersion(w.world, 2, first)
	w.verified(2)

	// The answer of the rollback is lost after the write.
	w.d.SetFaults(kubernetesdouble.Faults{LostAnswer: 1})
	c.must(202, "POST", base+"/rollback", map[string]any{"bindingId": w.bindingID})
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	if dep.VersionID != second.ID || dep.State != deploy.StateRolledBack || w.held() != first.Fingerprint || w.d.Counts().Writes != 3 {
		t.Fatalf("rollback ended %s with %+v\n%s", dep.State, w.d.Counts(), w.jobs())
	}
	rotationProbe(w.world, dep, "rollback", first.Fingerprint, first.Fingerprint, w.ingress)
	metadata := w.d.Object(k8sNamespace, k8sSecret)["metadata"].(map[string]any)
	if fmt.Sprint(metadata["labels"]) != "map[app:shop]" || string(w.d.Data(k8sNamespace, k8sSecret, "ca.crt")) != "ca" {
		t.Fatalf("something else in the secret changed: %v", metadata)
	}
	w.noSecrets()
}

// Without an address nothing was seen on the wire, so nothing is verified.
func TestKubernetesCreatesAMissingSecretOnlyByChoice(t *testing.T) {
	w := newKubernetes(t, true, false)
	w.deliver()
	w.drive()
	dep := w.ended(deploy.StateSucceeded, "bound", "", w.fingerprint(), 1)
	if !dep.Verified.IsZero() {
		t.Fatal("called a delivery verified that nobody looked at")
	}
	w.noSecrets()
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingID})
	w.drive()
	jobs := w.jobsOfKind("rollback")
	if why, _ := jobs[0]["cause"].(map[string]any); why["code"] != cause.KubernetesSecretCreated || w.held() != w.fingerprint() || w.d.Counts().Writes != 1 {
		t.Fatalf("the rollback of a created secret says something else: %v", jobs)
	}

	w = newKubernetes(t, false, false)
	w.d.Delete(k8sNamespace, k8sSecret)
	refused := w.admin().must(502, "POST", "/api/v1/consumers/"+w.consumerID+"/preview", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	if why, _ := refused["cause"].(map[string]any); why["code"] != cause.KubernetesSecretMissing || w.d.Counts().Attempts != 0 {
		t.Fatalf("%v", refused)
	}
}

func TestKubernetesLostAnswersAndRetries(t *testing.T) {
	for name, f := range map[string]kubernetesdouble.Faults{
		"before the write": {LostRequest: 2},
		"after the write":  {LostAnswer: 1},
		"rate limit":       {RateLimited: 2},
		"server error":     {Failing: 2},
	} {
		t.Run(name, func(t *testing.T) {
			w := newKubernetes(t, false, true)
			w.deliver()
			w.d.SetFaults(f)
			w.drive()
			w.verified(1)
			w.noSecrets()
		})
	}
	t.Run("changed meanwhile", func(t *testing.T) {
		w := newKubernetes(t, false, true)
		w.deliver()
		held := w.d.Object(k8sNamespace, k8sSecret)
		w.d.BeforeWrite(func() {
			w.d.Put(k8sNamespace, k8sSecret, func(o, metadata, _ map[string]any) {
				o["data"], metadata["labels"] = held["data"], map[string]any{"added": "meanwhile"}
			})
		})
		w.drive()
		w.verified(1)
		if m := w.d.Object(k8sNamespace, k8sSecret)["metadata"].(map[string]any); fmt.Sprint(m["labels"]) != "map[added:meanwhile]" || w.d.Counts().Attempts != 2 {
			t.Fatalf("overwrote a concurrent change: %v, %+v", m, w.d.Counts())
		}
	})
}

// put changes the secret as someone else would. With again it is deleted and
// created first, which makes it another object with the same name.
func (w kubernetesWorld) put(again bool, change func(data map[string]any)) {
	held, _ := w.d.Object(k8sNamespace, k8sSecret)["data"].(map[string]any)
	if again {
		w.d.Delete(k8sNamespace, k8sSecret)
	}
	w.d.Put(k8sNamespace, k8sSecret, func(o, _, _ map[string]any) {
		if change != nil {
			change(held)
		}
		o["data"] = held
	})
}

func setCertificate(pem []byte) func(map[string]any) {
	return func(data map[string]any) { data["tls.crt"] = base64.StdEncoding.EncodeToString(pem) }
}

// A rollback writes only to the object the delivery wrote, while it holds what
// was delivered.
func TestKubernetesRollbackLeavesAnotherSecretAlone(t *testing.T) {
	newline := func(w kubernetesWorld) func(map[string]any) {
		return setCertificate(append(w.d.Data(k8sNamespace, k8sSecret, "tls.crt"), '\n'))
	}
	for name, c := range map[string]struct {
		change func(kubernetesWorld)
		code   string
		say    string
	}{
		"replaced, same certificate": {func(w kubernetesWorld) { w.put(true, newline(w)) }, "kubernetes_secret_replaced", "was deleted and created again after the delivery"},
		"replaced, other content": {func(w kubernetesWorld) {
			w.d.Delete(k8sNamespace, k8sSecret)
			w.d.PutCertificate(k8sNamespace, k8sSecret, nil)
		}, "kubernetes_secret_replaced", "was deleted and created again after the delivery"},
		"deleted":          {func(w kubernetesWorld) { w.d.Delete(k8sNamespace, k8sSecret) }, "kubernetes_secret_deleted", "was deleted after the delivery"},
		"changed in place": {func(w kubernetesWorld) { w.put(false, newline(w)) }, "kubernetes_certificate_changed", "no longer holds what VERNIMP delivered"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newKubernetes(t, false, false)
			w.deliver()
			w.drive()
			renewForRotation(w.world)
			w.drive()
			w.ended(deploy.StateSucceeded, "bound", "", w.fingerprint(), 2)
			c.change(w)
			held := store.JSONString(w.d.Object(k8sNamespace, k8sSecret))
			w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingID})
			w.drive()
			if now := store.JSONString(w.d.Object(k8sNamespace, k8sSecret)); now != held || w.d.Counts().Writes != 2 {
				t.Fatalf("the rollback wrote to a secret that was not delivered to: %+v\n%s", w.d.Counts(), w.jobs())
			}
			dep := w.deploymentFor(w.consumerID)
			if dep.State != deploy.StateNeedsAttention || dep.FailureCode != cause.RollbackFailed || dep.FailureEvidence["rollbackCode"] != c.code {
				t.Fatalf("rollback ended %s %s %v\n%s", dep.State, dep.FailureCode, dep.FailureEvidence, w.jobs())
			}
			jobs := w.jobsOfKind("rollback")
			if why, _ := jobs[0]["cause"].(map[string]any); len(jobs) != 1 || why["code"] != c.code || !strings.Contains(fmt.Sprint(why["summary"]), c.say) {
				t.Fatalf("the administrator does not learn what happened: %v", jobs)
			}
			w.noSecrets()
		})
	}
}

// The plan found no secret. One that appears before the write is not taken
// over, even without a certificate; a new plan covers it.
func TestKubernetesPlannedCreateNeverUpdates(t *testing.T) {
	for name, blank := range map[string]bool{"empty secret": true, "another certificate": false} {
		t.Run(name, func(t *testing.T) {
			w := newKubernetes(t, true, false)
			w.deliver()
			// Planned, but not written yet.
			w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
				return kind == "deploy" && step == "bind" && point == engine.AfterIntent
			}
			if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
				t.Fatalf("want a crash, got %v", err)
			}
			if blank {
				w.d.Put(k8sNamespace, k8sSecret, func(_, _, data map[string]any) { data["tls.crt"], data["tls.key"] = "", "" })
			} else {
				w.d.PutCertificate(k8sNamespace, k8sSecret, nil)
			}
			theirs := w.held()
			w.restart()
			w.install()
			w.drive()
			dep := w.ended(deploy.StateFailed, "issued", "kubernetes_secret_appeared", theirs, 0)
			if why := cause.Sentence(cause.Cause{Code: dep.FailureCode, Evidence: dep.FailureEvidence}, false); !strings.Contains(why, "did not exist when this delivery was planned") {
				t.Fatal(why)
			}
			w.deliver()
			w.drive()
			w.ended(deploy.StateSucceeded, "bound", "", w.fingerprint(), 1)
		})
	}
}

// The right certificate with another chain is not delivered: the preview says
// so and the same version repairs it.
func TestKubernetesRepairsTheChain(t *testing.T) {
	w := newKubernetes(t, false, false)
	w.deliver()
	w.drive()
	w.ended(deploy.StateSucceeded, "bound", "", w.fingerprint(), 1)
	delivered := w.d.Data(k8sNamespace, k8sSecret, "tls.crt")
	bundle, err := pki.ParseBundle(delivered)
	if err != nil || len(bundle.Chain) == 0 {
		t.Fatalf("the test needs a chain: %d, %v", len(bundle.Chain), err)
	}
	extra, _ := kubernetesdouble.Issue(t, w.clk, "Example other CA", nil, nil)
	writes := 1
	for name, pem := range map[string][]byte{
		"missing": pki.EncodeCertificatesPEM(bundle.Leaf),
		"extra":   append(append([]byte{}, delivered...), pki.EncodeCertificatesPEM(extra)...),
		"order":   append(pki.EncodeCertificatesPEM(bundle.Leaf, extra), pki.EncodeCertificatesPEM(bundle.Chain...)...),
	} {
		w.put(false, setCertificate(pem))
		preview := w.admin().must(200, "POST", "/api/v1/consumers/"+w.consumerID+"/preview", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
		if preview["objectExists"] == true || !strings.Contains(fmt.Sprint(preview["notes"]), "This delivery repairs it") {
			t.Fatalf("%s: the preview does not report the chain: %v", name, preview)
		}
		w.deliver()
		w.drive()
		writes++
		w.ended(deploy.StateSucceeded, "bound", "", w.fingerprint(), writes)
		if !bytes.Equal(w.d.Data(k8sNamespace, k8sSecret, "tls.crt"), delivered) {
			t.Fatalf("%s: the chain was not repaired", name)
		}
	}
	w.noSecrets()
}

func TestKubernetesSecretReplacedDuringARenewal(t *testing.T) {
	for name, c := range map[string]struct {
		change func(kubernetesWorld)
		code   string
	}{
		"replaced": {func(w kubernetesWorld) { w.put(true, nil) }, "kubernetes_secret_replaced"},
		"deleted":  {func(w kubernetesWorld) { w.d.Delete(k8sNamespace, k8sSecret) }, "kubernetes_secret_deleted"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newKubernetes(t, false, false)
			w.deliver()
			w.drive()
			first := w.fingerprint()
			held := ""
			w.d.BeforeWrite(func() { c.change(w); held = w.held() })
			renewForRotation(w.world)
			w.drive()
			dep := w.deploymentFor(w.consumerID)
			if w.fingerprint() == first || dep.State != deploy.StateFailed || dep.FailureCode != c.code || w.held() != held || w.d.Counts().Writes != 1 {
				t.Fatalf("renewal ended %s %s, %+v\n%s", dep.State, dep.FailureCode, w.d.Counts(), w.jobs())
			}
		})
	}
}

// Renewal failed until the certificate had expired. The new one is delivered
// without a person, although the expired one cannot be restored.
func TestKubernetesLateRenewalNeedsNobody(t *testing.T) {
	w := newKubernetes(t, false, false)
	w.deliver()
	w.drive()
	w.ended(deploy.StateSucceeded, "bound", "", w.fingerprint(), 1)
	if _, err := w.app.DB.SQL().Exec("UPDATE versions SET not_after_ms=? WHERE certificate_id=?", store.Ms(w.clk.Now().Add(-time.Hour)), w.certID); err != nil {
		t.Fatal(err)
	}
	renewForRotation(w.world)
	w.drive()
	w.ended(deploy.StateSucceeded, "bound", "", w.fingerprint(), 2)
}

func TestKubernetesLostAnswerAfterCreate(t *testing.T) {
	w := newKubernetes(t, true, false)
	w.d.SetFaults(kubernetesdouble.Faults{LostAnswer: 1})
	w.deliver()
	w.drive()
	w.ended(deploy.StateSucceeded, "bound", "", w.fingerprint(), 1)
}

func TestKubernetesRestartDuringDelivery(t *testing.T) {
	for _, at := range []engine.CrashPoint{engine.AfterIntent, engine.BeforeOutcome} {
		t.Run(string(at), func(t *testing.T) {
			w := newKubernetes(t, false, true)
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
			w.verified(1)
		})
	}
}

func TestKubernetesRefusalsChangeNothing(t *testing.T) {
	annotate := func(key string) func(kubernetesWorld) {
		return func(w kubernetesWorld) {
			held := w.d.Object(k8sNamespace, k8sSecret)
			w.d.Put(k8sNamespace, k8sSecret, func(o, metadata, _ map[string]any) {
				o["data"], metadata["annotations"] = held["data"], map[string]any{key: "shop"}
			})
		}
	}
	for name, c := range map[string]struct {
		set   func(kubernetesWorld)
		state string
		code  string
		// rejected: the token itself is refused, which stops the connection.
		rejected bool
	}{
		"foreign owner": {annotate("cert-manager.io/certificate-name"), deploy.StateFailed, cause.KubernetesSecretOwned, false},
		"immutable": {func(w kubernetesWorld) {
			held := w.d.Object(k8sNamespace, k8sSecret)
			w.d.Put(k8sNamespace, k8sSecret, func(o, _, _ map[string]any) { o["data"], o["immutable"] = held["data"], true })
		}, deploy.StateFailed, cause.KubernetesSecretImmutable, false},
		"missing right": {func(w kubernetesWorld) {
			w.d.Allow(kubernetesdouble.Rule{Namespace: k8sNamespace, Verbs: []string{"get"}, Names: []string{k8sSecret}})
		}, deploy.StateFailed, cause.KubernetesAccessMissing, false},
		"another account": {func(w kubernetesWorld) {
			w.d.SetFaults(kubernetesdouble.Faults{User: "system:serviceaccount:vernimp:other"})
		}, deploy.StateFailed, cause.DeviceIdentityChanged, false},
		"token refused": {func(w kubernetesWorld) { w.d.SetFaults(kubernetesdouble.Faults{Expired: true}) },
			deploy.StateNeedsAttention, cause.CredentialRejected, true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newKubernetes(t, false, true)
			w.deliver()
			c.set(w)
			w.drive()
			dep := w.deploymentFor(w.consumerID)
			if dep.State != c.state || dep.FailureCode != c.code || w.d.Counts().Attempts != 0 || w.held() != w.first {
				t.Fatalf("delivery ended %s %s, want %s %s: %+v\n%s", dep.State, dep.FailureCode, c.state, c.code, w.d.Counts(), w.jobs())
			}
			if (w.connection().Status != store.StatusOK) != c.rejected {
				t.Fatalf("connection is %s", w.connection().Status)
			}
			w.noSecrets()
		})
	}
}

func TestKubernetesConnection(t *testing.T) {
	w := newKubernetes(t, false, false)
	c := w.admin()
	inventory := func() map[string]any {
		return c.must(200, "POST", "/api/v1/connection-profiles/"+w.connID+"/inventory", nil)["inventory"].(map[string]any)
	}
	if n, _ := inventory()["notice"].(map[string]any); n["code"] != cause.KubernetesListNotAllowed || !strings.Contains(fmt.Sprint(n["summary"]), "Enter the namespace") {
		t.Fatalf("the refused list has no explanation: %v", inventory())
	}
	w.d.Allow(kubernetesdouble.Rule{Verbs: []string{"list"}})
	if places := objects(inventory()["places"]); len(places) != 1 || places[0]["name"] != "shop/shop-tls" {
		t.Fatalf("%v", places)
	}

	// Verification by the CA certificate is the only choice.
	other := kubernetesdouble.Start(t, w.clk)
	for _, change := range []func(map[string]any){
		func(m map[string]any) { delete(m, "trustedRootsPem") },
		func(m map[string]any) { m["pins"] = []string{strings.Repeat("ab", 32)} },
		func(m map[string]any) { delete(m, "trustedRootsPem"); m["pins"] = []string{strings.Repeat("ab", 32)} },
	} {
		body := kubernetesConnection(other)
		body["name"] = "second cluster"
		change(body)
		if out := c.must(400, "POST", "/api/v1/connection-profiles", body); !strings.Contains(fmt.Sprint(out["error"]), "CA certificate") {
			t.Fatalf("%v", out)
		}
	}
	// A server with another CA never sees the token.
	wrong := kubernetesConnection(other)
	wrong["name"], wrong["trustedRootsPem"] = "wrong CA", w.d.CAPEM
	conn := id(w.world, c.must(201, "POST", "/api/v1/connection-profiles", wrong))
	out := c.must(502, "POST", "/api/v1/connection-profiles/"+conn+"/inventory", nil)
	if why, _ := out["cause"].(map[string]any); why["code"] != cause.KubernetesUntrusted || len(other.Requests()) != 0 {
		t.Fatalf("%v, %v", out, other.Requests())
	}

	// The operator learns in time that the token ends.
	token := w.d.NewToken(w.clk.Now().Add(24 * time.Hour))
	c.must(204, "PUT", "/api/v1/connection-profiles/"+w.connID+"/credential", map[string]any{"token": token})
	if at := fmt.Sprint(inventory()["credential_expires_at"]); !strings.HasPrefix(at, w.clk.Now().Add(24*time.Hour).UTC().Format(time.DateOnly)) {
		t.Fatalf("expiry %s", at)
	}
}

func TestKubernetesInTenants(t *testing.T) {
	s := newNetworkSite(t)
	s.opt.Adapters = s.opt.Adapters.With(kubernetes.New())
	s.restart()
	d := kubernetesdouble.Start(t, s.clk)
	d.Allow(kubernetesdouble.Rule{Verbs: []string{"list"}})
	d.PutCertificate(k8sNamespace, k8sSecret, nil)
	alpha := s.enter("alpha")
	conn := alpha.must(t, 201, "POST", "/api/v1/connection-profiles", kubernetesConnection(d))["id"].(string)
	if code, out := alpha.status(t, "POST", "/api/v1/connection-profiles/"+conn+"/test-connection", nil); code != 204 {
		t.Fatalf("test of the connection: %d %s", code, out)
	}
	places := objects(alpha.must(t, 200, "POST", "/api/v1/connection-profiles/"+conn+"/inventory", nil)["inventory"].(map[string]any)["places"])
	if len(places) != 1 {
		t.Fatalf("%v", places)
	}
	// Its own administrators replace the CA certificate of the cluster.
	path := "/api/v1/connection-profiles/" + conn + "/trusted-roots"
	next := map[string]any{"trustedRootsPem": d.ReplaceCA()}
	if code, _ := s.enter("beta").status(t, "PUT", path, next); code != 404 {
		t.Fatalf("another tenant replaced the CA certificate: %d", code)
	}
	alpha.must(t, 200, "PUT", path, next)
	if code, out := alpha.status(t, "POST", "/api/v1/connection-profiles/"+conn+"/test-connection", nil); code != 204 {
		t.Fatalf("test over the new CA certificate: %d %s", code, out)
	}
	// Another tenant sees neither the connection nor a network of its own.
	beta := s.enter("beta")
	if code, _ := beta.status(t, "POST", "/api/v1/connection-profiles/"+conn+"/inventory", nil); code != 404 {
		t.Fatalf("another tenant read the connection: %d", code)
	}
	body := kubernetesConnection(d)
	body["host"] = "192.0.2.9"
	delete(body, "allowLoopback")
	if code, out := beta.status(t, "POST", "/api/v1/connection-profiles", body); code != 403 {
		t.Fatalf("connection outside the networks of the tenant: %d %s", code, out)
	}
}
