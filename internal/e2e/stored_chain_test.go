package e2e_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/awsacm"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/packetfence"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/proxmox"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/packetfencedouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/proxmoxdouble"
)

// otherIntermediate returns the PEM of an intermediate no target holds.
func otherIntermediate(t *testing.T, now time.Time) string {
	t.Helper()
	make := func(name string, serial int64, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		backupOK(t, err)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour),
			NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		if parent == nil {
			parent, signer = tpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, key.Public(), signer)
		backupOK(t, err)
		cert, err := x509.ParseCertificate(der)
		backupOK(t, err)
		return cert, key
	}
	root, key := make("Test root", 1, nil, nil)
	intermediate, _ := make("Test intermediate", 2, root, key)
	return string(pki.EncodeCertificatesPEM(intermediate))
}

// What the history can say about a rewritten chain.
const (
	chainComplete   = "complete"
	chainIncomplete = "incomplete"
	chainUnreported = "not reported"
)

// chainRewrites lists what the history says about rewritten chains.
func (w *world) chainRewrites(deployment string) (out []string) {
	w.t.Helper()
	rows, err := w.app.DB.SQL().Query(`SELECT json_extract(detail,'$.reported'), json_extract(detail,'$.complete') FROM audit_log WHERE action='deployment.chain_rewritten' AND object_id=? ORDER BY seq`, deployment)
	backupOK(w.t, err)
	defer rows.Close()
	for rows.Next() {
		var reported bool
		var complete *bool
		backupOK(w.t, rows.Scan(&reported, &complete))
		switch {
		case reported != (complete != nil):
			w.t.Fatalf("reported %t, but the chain is said to be complete: %v", reported, complete)
		case !reported:
			out = append(out, chainUnreported)
		case *complete:
			out = append(out, chainComplete)
		default:
			out = append(out, chainIncomplete)
		}
	}
	return out
}

func countPrefix(writes []string, prefix string) (n int) {
	for _, w := range writes {
		if strings.HasPrefix(w, prefix) {
			n++
		}
	}
	return n
}

// A selected leaf without its intermediate used to pass as delivered, and a
// redeploy wrote nothing.
func TestStoredChainIsRepairedByOneWrite(t *testing.T) {
	const note = "does not have its intermediate certificate"
	for _, tt := range []struct {
		name            string
		faults          packetfencedouble.Faults
		crash           bool // the server stops before it records the outcome of the write
		afterCrash      packetfencedouble.Faults
		preview         bool
		uploads, chain  int
		state           string
		recorded        []string
		code            string
		retryAfterwards bool
		retryReads      bool // the retry finds the chain and writes nothing
	}{
		{name: "repaired", preview: true, uploads: 1, chain: 2, state: "succeeded", recorded: []string{chainComplete}},
		{name: "answer lost", faults: packetfencedouble.Faults{LoseUpload: true}, preview: true, uploads: 1, chain: 2, state: "succeeded", recorded: []string{chainComplete}},
		// Selected before and after: only a second upload can end these two well.
		{name: "upload lost", faults: packetfencedouble.Faults{ResetUploads: 1}, preview: true, uploads: 2, chain: 2, state: "succeeded", recorded: []string{chainComplete}},
		{name: "crash before the upload", faults: packetfencedouble.Faults{ResetUploads: 1}, crash: true, preview: true, uploads: 2, chain: 2, state: "succeeded", recorded: []string{chainComplete}},
		{name: "crash after the upload", crash: true, preview: true, uploads: 1, chain: 2, state: "succeeded", recorded: []string{chainComplete}},
		{name: "crash, then dropped by the target", faults: packetfencedouble.Faults{DropChain: true}, crash: true, preview: true, uploads: 1, chain: 1, state: "succeeded", recorded: []string{chainIncomplete}},
		{name: "crash, then refused", faults: packetfencedouble.Faults{ResetUploads: 1}, crash: true, afterCrash: packetfencedouble.Faults{RefuseUpload: true},
			preview: true, uploads: 2, chain: 1, state: "failed", retryAfterwards: true},
		{name: "every upload lost", faults: packetfencedouble.Faults{ResetUploads: 9}, preview: true, uploads: 2, chain: 1, state: "needs_attention",
			code: "binding_chain_unconfirmed", retryAfterwards: true},
		{name: "answer lost and not reported afterwards", faults: packetfencedouble.Faults{LoseUpload: true, HideChainAfter: true}, preview: true, uploads: 1, chain: 2,
			state: "needs_attention", code: "binding_chain_unconfirmed", retryReads: true},
		{name: "read-back fails at first", faults: packetfencedouble.Faults{FailReads: 2}, preview: true, uploads: 1, chain: 2, state: "succeeded", recorded: []string{chainComplete}},
		{name: "read-back fails at first, then shows it dropped", faults: packetfencedouble.Faults{FailReads: 2, DropChain: true}, preview: true, uploads: 1, chain: 1,
			state: "succeeded", recorded: []string{chainIncomplete}},
		{name: "not reported after the upload", faults: packetfencedouble.Faults{HideChainAfter: true}, preview: true, uploads: 1, chain: 2, state: "succeeded", recorded: []string{chainUnreported}},
		// A target that drops the chain by itself ends in neither a loop nor a failure.
		{name: "dropped by the target", faults: packetfencedouble.Faults{DropChain: true}, preview: true, uploads: 1, chain: 1, state: "succeeded", recorded: []string{chainIncomplete}},
		{name: "not reported", faults: packetfencedouble.Faults{HideChain: true}, uploads: 0, chain: 1, state: "succeeded"},
		{name: "refused", faults: packetfencedouble.Faults{RefuseUpload: true}, preview: true, uploads: 1, chain: 1, state: "failed", retryAfterwards: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w, c, d := packetFenceFixture(t, "lab")
			binding := w.bindKind(packetfence.KindRADIUS, nil, nil)
			submitPacketFence(w, c, binding, 1)
			w.drive()
			w.expect(w.deployment(), "state", "succeeded")
			const put = "PUT /api/v1/config/certificate/radius"
			if d.ChainLength(packetfence.KindRADIUS) != 2 || countPrefix(d.Writes(), put) != 1 {
				t.Fatalf("the first delivery did not store the chain: %v", d.Writes())
			}
			d.ForgetChain(packetfence.KindRADIUS)
			d.SetFaults(tt.faults)

			base := "/api/v1/consumers/" + w.consumerID
			body := map[string]any{"bindingId": binding, "versionNumber": 1}
			if got := strings.Contains(store.JSONString(c.must(200, "POST", base+"/preview", body)["notes"]), note); got != tt.preview {
				t.Fatalf("preview names the missing intermediate: %t", got)
			}
			c.must(202, "POST", base+"/redeploy", body)
			if tt.crash {
				w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
					return kind == "deploy" && step == "bind" && at == engine.BeforeOutcome
				}
				if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
					t.Fatalf("the write was not interrupted: %v", err)
				}
				if tt.afterCrash != (packetfencedouble.Faults{}) {
					d.SetFaults(tt.afterCrash)
				}
				registry := w.app.Deployer.Adapters
				w.restart()
				w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
			}
			w.drive()
			dep := w.deployment()
			w.expect(dep, "state", tt.state)
			if tt.code != "" {
				failure, _ := dep["failure"].(map[string]any)
				w.expect(failure, "code", tt.code)
			}
			id := dep["id"].(string)
			if n := countPrefix(d.Writes(), put) - 1; n != tt.uploads || d.ChainLength(packetfence.KindRADIUS) != tt.chain {
				t.Fatalf("%d uploads, %d stored certificates\n%s", n, d.ChainLength(packetfence.KindRADIUS), w.jobs())
			}
			if got := w.chainRewrites(id); store.JSONString(got) != store.JSONString(tt.recorded) {
				t.Fatalf("history says %v, want %v", got, tt.recorded)
			}
			c = w.admin()
			if tt.retryReads {
				c.must(202, "POST", "/api/v1/deployments/"+id+"/retry", nil)
				w.drive()
				w.expect(w.deployment(), "state", tt.state)
				d.SetFaults(packetfencedouble.Faults{})
				c = w.admin()
				c.must(202, "POST", "/api/v1/deployments/"+id+"/retry", nil)
				w.drive()
				w.expect(w.deployment(), "state", "succeeded")
				if n := countPrefix(d.Writes(), put) - 1; n != tt.uploads {
					t.Fatalf("%d uploads after the retries, want %d", n, tt.uploads)
				}
				if got := w.chainRewrites(id); len(got) != 1 || got[0] != chainComplete {
					t.Fatalf("history after the retries: %v", got)
				}
			}
			d.SetFaults(packetfencedouble.Faults{})
			if tt.retryAfterwards {
				c.must(202, "POST", "/api/v1/deployments/"+id+"/retry", nil)
				w.drive()
				w.expect(w.deployment(), "state", "succeeded")
				if n := countPrefix(d.Writes(), put) - 1; n != tt.uploads+1 || d.ChainLength(packetfence.KindRADIUS) != 2 {
					t.Fatalf("the retry did not write the chain: %d uploads", n)
				}
				if got := w.chainRewrites(id); len(got) != 1 || got[0] != chainComplete {
					t.Fatalf("history after the retry: %v", got)
				}
			}
			if d.ChainLength(packetfence.KindRADIUS) != 2 {
				return
			}
			before := countPrefix(d.Writes(), put)
			c.must(202, "POST", base+"/redeploy", body)
			w.drive()
			w.expect(w.deployment(), "state", "succeeded")
			if countPrefix(d.Writes(), put) != before {
				t.Fatal("a complete chain was written again")
			}
		})
	}
}

func TestProxmoxStoredChain(t *testing.T) {
	for _, tt := range []struct {
		p       proxmoxdouble.Product
		a       adapters.Adapter
		uploads int
	}{
		{proxmoxdouble.Backup, proxmox.NewBackup(), 2},
		// VE and Mail Gateway report only the leaf. The TLS check still says
		// that the chain is incomplete, but nothing is written on a guess.
		{proxmoxdouble.VE, proxmox.NewVE(), 1},
		{proxmoxdouble.Mail, proxmox.NewMail(), 1},
	} {
		t.Run(string(tt.p), func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			w.issue()
			w.drive()
			d := proxmoxdouble.Start(t, w.clk, tt.p)
			pairProxmox(w, d, tt.a, store.EnvLab)
			deliver := func() {
				c := w.admin()
				c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w, c, 1))
				w.drive()
				w.expect(w.deployment(), "state", "succeeded")
			}
			deliver()
			d.ForgetChain()
			w.expect(w.probeBinding(w.bindingID), "verified", true)
			w.alertFor("chain_problem")
			deliver()
			if n := d.Counts().Uploads; n != tt.uploads {
				t.Fatalf("%d uploads, want %d\n%s", n, tt.uploads, w.jobs())
			}
			if tt.uploads == 1 {
				w.alertFor("chain_problem")
				return
			}
			if wire := w.probe(d.Port); wire.PresentedCerts != 2 {
				t.Fatalf("the listener still sends %d certificates", wire.PresentedCerts)
			}
			for _, condition := range w.openAlerts() {
				if strings.HasPrefix(condition, "chain_problem") {
					t.Fatal("the alert about the chain stayed open")
				}
			}
			deliver()
			if n := d.Counts().Uploads; n != tt.uploads {
				t.Fatalf("a complete chain was written again: %d uploads", n)
			}
		})
	}
}

// Backup Server ends the place with the read-back, so the history has to come
// first, also when only a later attempt can read.
func TestProxmoxDroppedChainIsRecordedAfterAFailedReadBack(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	d := proxmoxdouble.Start(t, w.clk, proxmoxdouble.Backup)
	pairProxmox(w, d, proxmox.NewBackup(), store.EnvLab)
	deliver := func() string {
		c := w.admin()
		c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w, c, 1))
		w.drive()
		w.expect(w.deployment(), "state", "succeeded")
		return w.deployment()["id"].(string)
	}
	deliver()
	d.ForgetChain()
	d.SetFaults(proxmoxdouble.Faults{DropChain: true, Outage: time.Minute})
	id := deliver()
	if counts := d.Counts(); counts.Uploads != 2 || counts.Outages == 0 {
		t.Fatalf("%d uploads, %d failed reads\n%s", counts.Uploads, counts.Outages, w.jobs())
	}
	if got := w.chainRewrites(id); len(got) != 1 || got[0] != chainIncomplete {
		t.Fatalf("history says %v", got)
	}
}

// ACM shows an import late. That is neither a lost upload nor a dropped chain.
func TestACMStoredChainIsImportedAgain(t *testing.T) {
	for _, tt := range []struct {
		name     string
		options  acmdouble.Options
		recorded string
	}{
		{"at once", acmdouble.Options{}, chainComplete},
		{"shown later", acmdouble.Options{VisibilityDelay: 20 * time.Minute}, chainComplete},
		{"shown later without an answer", acmdouble.Options{VisibilityDelay: 20 * time.Minute, LoseAnswer: true}, chainComplete},
		{"dropped, and the read-back fails at first", acmdouble.Options{DropChain: true, FailReads: 1}, chainIncomplete},
	} {
		t.Run(tt.name, func(t *testing.T) { acmStoredChain(t, tt.options, tt.recorded) })
	}
}

func acmStoredChain(t *testing.T, options acmdouble.Options, recorded string) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn, slots := configureACM(w, c, acmdouble.Options{}, false)
	consumer := cloudPair(w, c, awsacm.Type, conn, awsacm.Kind, map[string]string{awsacm.ParamSlot: "wildcard"}, nil)
	base := "/api/v1/consumers/" + consumer
	w.standing(c, 180, "deliver", "retry")
	deliver := func(want int) {
		t.Helper()
		c := w.admin()
		input := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
		if want == 1 {
			acmAcknowledgement(w, c, base, input)
		}
		c.must(202, "POST", base+"/redeploy", input)
		driveEntraJobs(w)
		assertCloudReadBack(w, w.deploymentFor(consumer))
		if n, _, _, _ := d.Counts(); n != want {
			t.Fatalf("%d imports, want %d", n, want)
		}
	}
	deliver(1)
	_, arn, _, err := slots.ACMSlot(w.ctx, conn, "wildcard")
	backupOK(t, err)
	d.ForgetChain(arn)
	d.Configure(options)
	deliver(2)
	if got := w.chainRewrites(w.deploymentFor(consumer).ID); len(got) != 1 || got[0] != recorded {
		t.Fatalf("history says %v, want one %s", got, recorded)
	}
	if recorded == chainComplete {
		deliver(2)
	}
}

// Neither upload is answered or ever seen: the delivery stops, and only a read
// that shows the chain ends it. The automatic read-back uploads nothing.
func TestACMUnconfirmedChainIsSettledByReadingBack(t *testing.T) {
	for _, shown := range []bool{true, false} {
		t.Run(map[bool]string{true: "automatically", false: "by a retry"}[shown], func(t *testing.T) {
			w := cloudWorld(t)
			c := w.admin()
			d, conn, slots := configureACM(w, c, acmdouble.Options{}, false)
			consumer := cloudPair(w, c, awsacm.Type, conn, awsacm.Kind, map[string]string{awsacm.ParamSlot: "wildcard"}, nil)
			base := "/api/v1/consumers/" + consumer
			w.standing(c, 180, "deliver", "retry")
			input := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
			acmAcknowledgement(w, c, base, input)
			c.must(202, "POST", base+"/redeploy", input)
			driveEntraJobs(w)
			_, arn, _, err := slots.ACMSlot(w.ctx, conn, "wildcard")
			backupOK(t, err)
			d.ForgetChain(arn)
			d.Configure(acmdouble.Options{LoseAnswer: true, NeverVisible: true})
			delete(input, "lossyRollbackAcknowledgements")
			c = w.admin()
			c.must(202, "POST", base+"/redeploy", input)
			driveEntraJobs(w)
			dep := w.deploymentFor(consumer)
			imports := func() int { n, _, _, _ := d.Counts(); return n }
			if dep.State != "needs_attention" || dep.FailureCode != "binding_chain_unconfirmed" || imports() != 3 || len(w.chainRewrites(dep.ID)) != 0 {
				t.Fatalf("%s %s after %d imports, history %v\n%s", dep.State, dep.FailureCode, imports(), w.chainRewrites(dep.ID), w.jobs())
			}
			if shown {
				d.Reveal()
			}
			c = w.admin()
			c.must(409, "POST", base+"/redeploy", input) // held, and starts the read-back
			driveEntraJobs(w)
			if !shown {
				if got := w.chainRewrites(dep.ID); len(got) != 0 {
					t.Fatalf("a read without the chain was recorded as an outcome: %v", got)
				}
				d.Reveal()
				w.admin().must(202, "POST", "/api/v1/deployments/"+dep.ID+"/retry", nil)
				driveEntraJobs(w)
			}
			settled, err := store.GetDeployment(w.ctx, w.app.DB.SQL(), dep.ID)
			backupOK(t, err)
			assertCloudReadBack(w, settled)
			if got := w.chainRewrites(dep.ID); len(got) != 1 || got[0] != chainComplete || imports() != 3 {
				t.Fatalf("history %v after %d imports", got, imports())
			}
		})
	}
}
