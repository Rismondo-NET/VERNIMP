package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/azurekeyvault"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/keyvaultdouble"
)

func TestKeyVaultDeliveryDirectRetryDoesNotReplayUpload(t *testing.T) {
	testKeyVaultNoReplay(t, false, false)
}

func TestKeyVaultDeliveryReconcileStaleReadStopsThatAttempt(t *testing.T) {
	testKeyVaultNoReplay(t, false, true)
}

func TestKeyVaultRollbackDirectRetryDoesNotReplayUpload(t *testing.T) {
	testKeyVaultNoReplay(t, true, false)
}

func TestKeyVaultRollbackReconcileStaleReadStopsThatAttempt(t *testing.T) {
	testKeyVaultNoReplay(t, true, true)
}

func testKeyVaultNoReplay(t *testing.T, rollback, reconcile bool) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn := configureKeyVault(w, c, keyvaultdouble.Options{}, false)
	consumer := cloudPair(w, c, azurekeyvault.Type, conn, azurekeyvault.Kind, map[string]string{azurekeyvault.ParamName: "wildcard"}, nil)
	path := "/api/v1/consumers/" + consumer + "/redeploy"
	input := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
	w.standing(c, 180, "deliver")
	wantImports, pending := 1, store.BindWriting
	if rollback {
		c.must(202, "POST", path, input)
		driveEntraJobs(w)
		c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
		driveEntraJobs(w)
		input["versionNumber"] = 2
		c.must(202, "POST", path, input)
		driveEntraJobs(w)
		assertCloudReadBack(w, w.deploymentFor(consumer))
		wantImports, pending = 3, store.BindRestoring
	}

	// The upload succeeds. Its first read-back fails transiently, which
	// schedules the step directly. The next read is stale. In the reconcile
	// cases the second stale read must end the attempt even though the next
	// read would see the new selection.
	d.Configure(keyvaultdouble.Options{FailReadAfterImport: true, StaleReads: 2})
	if rollback {
		cloudRollback(w, c, consumer)
	} else {
		c.must(202, "POST", path, input)
	}
	checkIntent := func() {
		t.Helper()
		if attempts, imports, _ := d.Counts(); attempts != wantImports || imports != wantImports {
			t.Fatalf("the stale read caused a second write: %d attempts, %d versions, want %d", attempts, imports, wantImports)
		}
		dep := w.deploymentFor(consumer)
		places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
		if err != nil || len(places) != 1 || places[0].State != pending {
			t.Fatalf("the attempt did not stop with the intent pending (%s): %+v, %v", pending, places, err)
		}
	}
	runNext := func() {
		t.Helper()
		next, ok, err := w.app.Engine.NextDue(w.ctx)
		if err != nil || !ok || !next.After(w.clk.Now()) {
			t.Fatalf("expected a bounded read-back retry: %v\n%s", err, w.jobs())
		}
		w.clk.Set(next)
		backupOK(t, w.app.Engine.RunDue(w.ctx))
	}
	backupOK(t, w.app.Engine.RunDue(w.ctx))
	checkIntent()
	runNext()
	checkIntent()
	if reconcile {
		runNext()
		checkIntent()
	}
	driveEntraJobs(w)
	if attempts, imports, _ := d.Counts(); attempts != wantImports || imports != wantImports {
		t.Fatalf("read-back retries caused extra writes: %d attempts, %d versions, want %d", attempts, imports, wantImports)
	}
	dep := w.deploymentFor(consumer)
	if rollback {
		if dep.State != deploy.StateRolledBack {
			t.Fatalf("the restore never settled after read-back: %s\n%s", dep.State, w.jobs())
		}
	} else {
		assertCloudReadBack(w, dep)
	}
}
