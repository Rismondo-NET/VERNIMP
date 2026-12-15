package store

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestSupersedeRequiresLaterTerminalEvidenceForTheSamePlace(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		change func(*Deployment, *Deployment, *DeploymentBinding)
		active bool
		want   bool
	}{
		{name: "verified at the same creation millisecond", want: true},
		{name: "bound API read-back", change: func(_, _ *Deployment, p *DeploymentBinding) { p.State = BindBound }, want: true},
		{name: "restored", change: func(_, later *Deployment, p *DeploymentBinding) { later.State, p.State = "rolled_back", BindRestored }, want: true},
		{name: "planned empty selection read before rollback", change: func(_, later *Deployment, p *DeploymentBinding) {
			later.State, p.State, p.Previous = "rolled_back", BindPlanned, []string{""}
		}, want: true},
		{name: "planned without evidence", change: func(_, later *Deployment, p *DeploymentBinding) { later.State, p.State = "rolled_back", BindPlanned }},
		{name: "write outcome unknown", change: func(_, later *Deployment, p *DeploymentBinding) {
			later.State, p.State = "needs_attention", BindWriting
		}},
		{name: "conflicted rollback", change: func(_, later *Deployment, p *DeploymentBinding) { later.State, p.State = "rolled_back", BindRestoring }},
		{name: "later job parked after read-back", change: func(_, later *Deployment, _ *DeploymentBinding) { later.State = "needs_attention" }},
		{name: "source only imported", change: func(_, later *Deployment, _ *DeploymentBinding) { later.Mode = "import" }},
		{name: "source on another consumer", change: func(_, later *Deployment, _ *DeploymentBinding) { later.ConsumerID = "another" }},
		{name: "different pairing", change: func(_, _ *Deployment, p *DeploymentBinding) { p.BindingID = "other" }},
		{name: "different canonical place", change: func(_, _ *Deployment, p *DeploymentBinding) { p.Key = "other" }},
		{name: "source place already superseded", change: func(_, _ *Deployment, p *DeploymentBinding) { p.SupersededBy = "third" }},
		{name: "another delivery was created first", change: func(older, later *Deployment, _ *DeploymentBinding) {
			later.Created = older.Created.Add(-time.Millisecond)
		}},
		{name: "older write finished last", change: func(older, later *Deployment, _ *DeploymentBinding) {
			older.Updated = later.Updated.Add(time.Millisecond)
		}},
		{name: "earlier job is still active", active: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			db := open(t)
			ctx, q := context.Background(), db.SQL()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			cert, at := seedCert(t, db)
			must(CreateVersion(ctx, q, Version{ID: "version", CertificateID: cert.ID, Fingerprint: "fp", Created: at, NotBefore: at, NotAfter: at.Add(time.Hour)}))
			must(CreateConnectionProfile(ctx, q, ConnectionProfile{ID: "connection", Name: "device", Adapter: "test", Host: "lab.test", Port: 443, Environment: EnvLab, Created: at}))
			for _, id := range []string{"consumer", "another"} {
				must(CreateConsumer(ctx, q, Consumer{ID: id, Name: id, Adapter: "test", ConnectionProfileID: "connection", Environment: EnvLab, Created: at}))
			}
			older := Deployment{ID: "old", VersionID: "version", ConsumerID: "consumer", CertificateID: cert.ID,
				JobID: "old-job", Mode: "deploy", State: "needs_attention", Created: at, Updated: at.Add(time.Second)}
			later := older
			later.ID, later.JobID, later.State, later.Updated = "new", "", "succeeded", at.Add(2*time.Second)
			prior := DeploymentBinding{DeploymentID: older.ID, Key: "place", BindingID: "binding", Kind: "test", State: BindWriting}
			observed := DeploymentBinding{DeploymentID: later.ID, Key: prior.Key, BindingID: prior.BindingID, Kind: prior.Kind, State: BindVerified}
			if tt.change != nil {
				tt.change(&older, &later, &observed)
			}
			must(CreateDeployment(ctx, q, older))
			must(CreateDeployment(ctx, q, later))
			must(CreateDeploymentBinding(ctx, q, prior))
			must(CreateDeploymentBinding(ctx, q, observed))
			if tt.active {
				_, err := q.Exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,created_ms,updated_ms,next_run_ms)
					VALUES('old-job','deploy','old','deployment','old','device','queued','{}',0,0,0)`)
				must(err)
			}
			got, err := DeliveryTakeovers(ctx, q, "")
			must(err)
			var want []PlaceTakeover
			if tt.want {
				want = []PlaceTakeover{{Older: "old", Later: "new", Key: "place"}}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("takeovers = %+v, want %+v", got, want)
			}
		})
	}
}
