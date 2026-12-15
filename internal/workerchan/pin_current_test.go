package workerchan

import (
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func TestPinCurrentNeedsEligibleLocalEvidence(t *testing.T) {
	t.Parallel()
	a := newAcc(t)
	for name, change := range map[string]func(*PreflightResult){
		"no consent":            func(p *PreflightResult) { p.Consent = false },
		"missing key":           func(p *PreflightResult) { p.Served.HasKey, p.Served.KeyUsable = false, false },
		"unusable key":          func(p *PreflightResult) { p.Served.KeyUsable = false },
		"outside machine store": func(p *PreflightResult) { p.Served = absent(accX) },
		"wrong controller":      func(p *PreflightResult) { p.Served.NamesDC = false },
		"wrong usage":           func(p *PreflightResult) { p.Served.Usage = UsageAny },
		"expired":               func(p *PreflightResult) { p.Served.ValidNow = false },
		"unreadable store":      func(p *PreflightResult) { p.NTDS.State = StoreUnavailable },
		"already selected":      func(p *PreflightResult) { *p = uniqueNTDS(accY) },
		"target unusable":       func(p *PreflightResult) { p.Target = leaf(accY, false) },
		"pending": func(p *PreflightResult) {
			p.Pending = &PendingInitialization{Mode: InitializeAdoptServed, Fingerprint: accX, Phase: PendingIntent}
		},
	} {
		p := servedX(accY)
		change(&p)
		obs := a.preflight(accY, p)
		e, err := a.c.Preflight(a.ctx, a.c.DB.SQL(), obs)
		if err != nil || e.Mode != "" {
			t.Errorf("%s became approval evidence: %+v %v", name, e, err)
		}
		init := approval.BindingInitialization{Observation: obs, Mode: approval.InitializePinCurrent, Baseline: accX, Target: accY}
		if _, err := a.give(accScope("ver_y", init)); err == nil {
			t.Fatalf("%s allowed an approval", name)
		}
	}
}

func (a *acc) pinCurrentJob() string {
	a.t.Helper()
	a.exec(`UPDATE worker_hosts SET hostname='dc.lab.example' WHERE id='wrk_test'`)
	obs := a.preflight(accY, servedX(accY))
	init := approval.BindingInitialization{Observation: obs, Mode: approval.InitializePinCurrent, Baseline: accX, Target: accY}
	if !init.Selects(accX, accX) || init.Selects(accY, accX) || init.Selects(accX, "") {
		a.t.Fatal("preparation permits a selection other than X over X")
	}
	for _, invalid := range []approval.BindingInitialization{
		{Observation: obs, Mode: approval.InitializePinCurrent, Baseline: accZ, Target: accY},
		{Observation: obs, Mode: approval.InitializePinCurrent, Baseline: accY, Target: accY},
		{Observation: obs, Mode: approval.InitializePinCurrent, Baseline: accX, Target: accZ},
		{Observation: obs, Mode: approval.InitializeAdoptServed, Baseline: accX, Target: accY},
	} {
		if _, err := a.give(accScope("ver_y", invalid)); err == nil {
			a.t.Fatalf("wrong intent approved: %+v", invalid)
		}
	}
	sc := accScope("ver_y", init)
	apv, err := a.give(sc)
	if err != nil {
		a.t.Fatal(err)
	}
	job := "job_pin"
	params, _ := json.Marshal(map[string]string{"action": approval.ActionInitializeBinding, InitializationParam: init.Ref().ID,
		InitializationBindingParam: "bnd_ldaps", "certificate": sc.Certificate, "version": sc.Version, "consumer": sc.Consumer, "worker_host": sc.WorkerHost})
	err = a.c.DB.Tx(a.ctx, func(tx *sql.Tx) error {
		used, err := a.svc.Admit(a.ctx, tx, sc, "admin", job)
		if err != nil {
			return err
		}
		if used != apv.ID {
			return errors.New("wrong approval spent")
		}
		_, err = tx.ExecContext(a.ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms,approval_id)
			VALUES(?,'initialize_binding',?,'binding','bnd_ldaps','running',?,0,0,0,?)`, job, job, string(params), used)
		return err
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return job
}

func (a *acc) pinRead(job string, p PreflightResult) {
	a.t.Helper()
	if err := a.offer(job, Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: accY}, "initialize", 1); err != nil {
		a.t.Fatal(err)
	}
	read := a.lease()
	if read.Operation.Kind != PreflightBinding || read.LDAPSServedNames {
		a.t.Fatal("expected an internal read without display names")
	}
	a.report(read, p)
	if _, err := a.c.Preflight(a.ctx, a.c.DB.SQL(), read.ID); !errors.Is(err, approval.ErrNoPreflight) {
		a.t.Fatalf("internal preflight could authorize another job: %v", err)
	}
}

func TestPinCurrentOnlyLeasesAdoptionOfTheServedLeaf(t *testing.T) {
	t.Parallel()
	a := newAcc(t)
	job := a.pinCurrentJob()
	pin := initOp(InitializeAdoptServed, accX, accX)
	if err := a.offer(job, pin, "initialize", 2); err == nil {
		t.Fatal("offered a pin before reading the place")
	}
	a.pinRead(job, servedX(accY))
	wrong := initOp(InitializeAdoptServed, accX, accX)
	wrong.Binding.Params["dc_fqdn"] = "another.lab.example"
	for _, op := range []Operation{wrong, initOp(InitializeAdoptServed, accY, accY), initOp(InitializeFirstActivation, accY, ""),
		bindOp(accX, accX), bindOp(accY, accX), {Kind: ImportPFX, Fingerprint: accY}, {Kind: ImportPFX, Fingerprint: accX},
		{Kind: Inventory, Fingerprint: accY}, {Kind: PreflightBinding, Binding: ldaps(), Fingerprint: accZ}} {
		if err := a.offer(job, op, "initialize", 2); err == nil || remote.KindOf(err) != remote.Terminal {
			t.Fatalf("unexpected operation under preparation: %+v (%v)", op, err)
		}
	}
	if err := a.offer(job, pin, "initialize", 2); err != nil {
		t.Fatal(err)
	}
	l := a.lease()
	if l.Operation.Kind != InitializeBinding || l.Operation.Initialize != InitializeAdoptServed || l.Operation.Fingerprint != accX ||
		l.Operation.Previous == nil || *l.Operation.Previous != accX || len(l.Password.Reveal()) != 0 || len(l.ArtifactToken.Reveal()) != 0 {
		t.Fatal("expected only a local adoption of X with no artifact")
	}
	a.report(l, map[string]any{})
}

func TestPinCurrentRechecksTheLease(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*acc){
		"stale read":      func(a *acc) { a.clk.Advance(ImportCheckValidity + time.Second) },
		"paused":          func(a *acc) { a.exec("UPDATE consumers SET paused=1") },
		"inspect mode":    func(a *acc) { a.exec("UPDATE worker_hosts SET mode='inspect'") },
		"changed version": func(a *acc) { a.exec(`UPDATE jobs SET params=json_set(params,'$.version','ver_z') WHERE id='job_pin'`) },
		"other host":      func(a *acc) { a.exec("UPDATE worker_hosts SET hostname='another.lab.example'") },
	} {
		t.Run(name, func(t *testing.T) {
			a := newAcc(t)
			job := a.pinCurrentJob()
			a.pinRead(job, servedX(accY))
			if err := a.offer(job, initOp(InitializeAdoptServed, accX, accX), "initialize", 2); err != nil {
				t.Fatal(err)
			}
			change(a)
			if l := a.lease(); l.ID != "" {
				t.Fatalf("leased after %s", name)
			}
		})
	}
}
