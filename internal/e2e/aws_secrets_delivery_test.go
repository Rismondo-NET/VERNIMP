package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/awssecrets"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmdouble"
)

func TestAWSSecretsDeliveryRenewsAndRestoresRecordedVersion(t *testing.T) {
	w := cloudWorld(t)
	c := w.admin()
	d := acmdouble.StartSecrets(t, w.clk)
	conn := cloudConnection(w, c, awssecrets.New(), &deploy.FixedTestNetwork{Origins: d.Origins, Roots: d.Roots}, map[string]string{"region": acmdouble.Region, "account_id": acmdouble.Account}, acmdouble.Token(false))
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
