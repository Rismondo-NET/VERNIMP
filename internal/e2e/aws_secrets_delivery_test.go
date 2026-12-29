package e2e_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/awssecrets"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func renewedSecret(t *testing.T, a adapters.Adapter) (*world, *acmdouble.Secrets, string, string, string) {
	w := cloudWorld(t)
	c := w.admin()
	d := acmdouble.StartSecrets(t, w.clk)
	conn := cloudConnection(w, c, a, &deploy.FixedTestNetwork{Origins: d.Origins, Roots: d.Roots}, map[string]string{"region": acmdouble.Region, "account_id": acmdouble.Account}, acmdouble.Token(false))
	consumer := cloudPair(w, c, awssecrets.Type, conn, awssecrets.Kind, map[string]string{awssecrets.ParamARN: acmdouble.SecretARN}, nil)
	base := "/api/v1/consumers/" + consumer
	w.standing(c, 180, "deliver", "retry")
	input := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
	preview := c.must(200, "POST", base+"/preview", input)
	input["lossyRollbackAcknowledgements"] = preview["lossyRollbackAcknowledgements"]
	d.Fault("before")
	c.must(202, "POST", base+"/redeploy", input)
	driveEntraJobs(w)
	assertCloudReadBack(w, w.deploymentFor(consumer))
	first, _, n, puts, _ := d.State()
	if first == "" || n != 1 || puts != 2 {
		t.Fatalf("lost first request left %d versions after %d attempts", n, puts)
	}
	c = w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	driveEntraJobs(w)
	d.Fault("after")
	c.must(202, "POST", base+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 2})
	driveEntraJobs(w)
	assertCloudReadBack(w, w.deploymentFor(consumer))
	second, prev, n, puts, moves := d.State()
	if second == first || prev != first || n != 2 || puts != 3 || moves != 1 {
		t.Fatalf("renewal lost its staged version: %d versions, %d puts, %d moves", n, puts, moves)
	}
	return w, d, consumer, first, second
}

func TestAWSSecretsDeliveryRenewsAndRestoresRecordedVersion(t *testing.T) {
	w, d, consumer, first, second := renewedSecret(t, awssecrets.New())
	d.Fault("lostMove")
	cloudRollback(w, w.admin(), consumer)
	driveEntraJobs(w)
	if dep := w.deploymentFor(consumer); dep.State != deploy.StateRolledBack {
		t.Fatalf("rollback: %s %s\n%s", dep.State, dep.FailureCode, w.jobs())
	}
	now, prev, n, puts, moves := d.State()
	if now != first || prev != second || n != 2 || puts != 3 || moves != 2 {
		t.Fatal("rollback did not restore the recorded version exactly once")
	}
	checkCloudSecrets(w, acmdouble.InitialKey, "synthetic-acm-source-session")
}

func TestAWSSecretsRollbackRejectsSubstitution(t *testing.T) {
	for _, side := range []string{"source", "destination"} {
		t.Run(side, func(t *testing.T) {
			w, d, consumer, _, _ := renewedSecret(t, awssecrets.New())
			id := d.Substitute(side == "source")
			cloudRollback(w, w.admin(), consumer)
			driveEntraJobs(w)
			dep := w.deploymentFor(consumer)
			now, _, _, _, moves := d.State()
			if now != id || moves != 1 || dep.State != deploy.StateNeedsAttention {
				t.Fatalf("accepted substituted %s: %s, %d moves", side, dep.State, moves)
			}
		})
	}
}

// Somebody stored the current certificate without its chain. Delivering it again
// adds the chain in a new version. AWS then keeps only their version as the
// previous one, so a rollback to the certificate before has to be refused.
func TestAWSSecretsChainRepair(t *testing.T) {
	w, d, consumer, _, _ := renewedSecret(t, awssecrets.New())
	id := d.DropChain()
	w.admin().must(202, "POST", "/api/v1/consumers/"+consumer+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 2})
	driveEntraJobs(w)
	assertCloudReadBack(w, w.deploymentFor(consumer))
	now, prev, n, puts, moves := d.State()
	if now == id || prev != id || n != 4 || puts != 4 || moves != 2 {
		t.Fatalf("the chain was not added in one new version: %d versions, %d puts, %d moves", n, puts, moves)
	}
	var params string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT params FROM jobs WHERE id=?`, w.deploymentFor(consumer).JobID).Scan(&params); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(params, "chain_repair.") || !strings.Contains(params, now) {
		t.Fatalf("the job does not name the repaired version: %s", params)
	}
	cloudRollback(w, w.admin(), consumer)
	driveEntraJobs(w)
	if after, _, n, puts, moves := d.State(); after != now || n != 4 || puts != 4 || moves != 2 {
		t.Fatalf("the refused rollback changed the secret: %d versions, %d puts, %d moves", n, puts, moves)
	}
	if !strings.Contains(w.jobs(), "rollback failed conflict") {
		t.Fatalf("the rollback was not refused:\n%s", w.jobs())
	}
}

type observedSecrets struct {
	*awssecrets.Adapter
	key, restoredKey vault.Secret
	stale, confirmed bool
	before           adapters.State
}

func (a *observedSecrets) Upload(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change, r adapters.Request) error {
	if c.Restoring {
		a.restoredKey = r.Key
	} else {
		a.key = r.Key
	}
	return a.Adapter.Upload(ctx, t, b, c, r)
}

func (a *observedSecrets) UploadOutcome(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change) (adapters.UploadOutcome, error) {
	o, err := a.Adapter.UploadOutcome(ctx, t, b, c)
	if c.Restoring && o.Ended {
		a.confirmed = true
	}
	return o, err
}

func (a *observedSecrets) ReadBack(ctx context.Context, t adapters.Target, obj string, b []adapters.Binding) (adapters.State, error) {
	if a.confirmed && !a.stale {
		a.stale = true
		return a.before, nil
	}
	st, err := a.Adapter.ReadBack(ctx, t, obj, b)
	if !a.confirmed {
		a.before = st
	}
	return st, err
}

func TestAWSSecretsRollbackStaleRead(t *testing.T) {
	a := &observedSecrets{Adapter: awssecrets.New()}
	w, d, consumer, first, _ := renewedSecret(t, a)
	d.Fault("lostMove")
	cloudRollback(w, w.admin(), consumer)
	driveEntraJobs(w)
	now, _, _, _, moves := d.State()
	if dep := w.deploymentFor(consumer); !a.stale || now != first || moves != 2 || dep.State != deploy.StateRolledBack {
		t.Errorf("confirmed move lost after stale read: %s, %d moves, stale=%t", dep.State, moves, a.stale)
	}
	if !a.key.IsZero() || !a.restoredKey.IsZero() {
		t.Errorf("upload key retained: forward=%t restore=%t", !a.key.IsZero(), !a.restoredKey.IsZero())
	}
}
