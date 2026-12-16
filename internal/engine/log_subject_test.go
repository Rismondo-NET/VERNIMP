package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// logged runs one job whose only step fails once, and returns its two lines:
// the retry and the end.
func logged(t *testing.T, subjectType, subjectID string, slow bool) (retry, finished map[string]any) {
	t.Helper()
	failed := false
	h := &script{steps: []Step{{Name: "send", Do: func(context.Context, Job) error {
		if !failed {
			failed = true
			return &remote.Error{Kind: remote.Retryable, Host: "gw.example.test", Msg: "busy"}
		}
		return nil
	}}}}
	var handler Handler = h
	if slow {
		handler = recoveryScript{h}
	}
	e, clk := setup(t, handler)
	var out bytes.Buffer
	e.Log = logging.New(&out, slog.LevelInfo)
	ctx, q, at := t.Context(), e.DB.SQL(), clk.Now()
	for _, err := range []error{
		store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "ca", Environment: store.EnvLab, Created: at}),
		store.CreateCertificate(ctx, q, store.Certificate{ID: "cert_1", Name: "Gateway", CAProfileID: "ca", Names: []string{"gw.example.test"}, KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, Created: at}),
		store.CreateConnectionProfile(ctx, q, store.ConnectionProfile{ID: "conn", Name: "conn", Adapter: "test", Host: "gw.example.test", Port: 443, Environment: store.EnvLab, Created: at}),
		store.CreateConsumer(ctx, q, store.Consumer{ID: "cns_1", Name: "Edge 01", Adapter: "test", ConnectionProfileID: "conn", Environment: store.EnvLab, Created: at}),
		store.CreateVersion(ctx, q, store.Version{ID: "ver", CertificateID: "cert_1", OrderID: "order", Fingerprint: "f", Created: at, NotBefore: at, NotAfter: at}),
		store.CreateDeployment(ctx, q, store.Deployment{ID: "dep_1", CertificateID: "cert_1", ConsumerID: "cns_1", VersionID: "ver", State: "pending", Created: at, Updated: at}),
		store.CreateBinding(ctx, q, store.Binding{ID: "bind_1", ConsumerID: "cns_1", ConnectionProfileID: "conn", CertificateID: "cert_1", Kind: "service", Created: at}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	j, _, err := e.Submit(ctx, JobSpec{Kind: "k", IdempotencyKey: "one", SubjectType: subjectType, SubjectID: subjectID})
	if err != nil {
		t.Fatal(err)
	}
	run(t, e)
	clk.Set(state(t, e, j.ID).NextRun)
	run(t, e)
	if got := state(t, e, j.ID).State; got != JobSucceeded {
		t.Fatalf("job state %s", got)
	}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("%v: %s", err, line)
		}
		if record["job"] != j.ID || record["kind"] != "k" {
			t.Fatalf("the job is missing: %v", record)
		}
		switch record["msg"] {
		case "step will be retried":
			retry = record
		case "job finished":
			finished = record
		}
	}
	if retry == nil || finished == nil {
		t.Fatalf("missing log lines:\n%s", out.String())
	}
	if retry["step"] != "send" || retry["attempt"] != 1.0 || finished["state"] != JobSucceeded {
		t.Fatalf("existing attributes changed: %v %v", retry, finished)
	}
	return retry, finished
}

// An operator filters the log by certificate or consumer. Each line names
// both where the job has them, and only what the job has.
func TestJobLogLinesNameCertificateAndConsumer(t *testing.T) {
	t.Parallel()
	names := []string{"certificate_id", "certificate_name", "consumer_id", "consumer_name"}
	certificate := map[string]any{"certificate_id": "cert_1", "certificate_name": "Gateway"}
	both := map[string]any{"certificate_id": "cert_1", "certificate_name": "Gateway", "consumer_id": "cns_1", "consumer_name": "Edge 01"}
	for _, tt := range []struct {
		name, subject, id string
		want              map[string]any
	}{
		{"delivery", "deployment", "dep_1", both},
		{"binding", "binding", "bind_1", both},
		{"issuance has no consumer", "certificate", "cert_1", certificate},
		{"another subject", "host", "host_1", nil},
		{"a subject that is gone", "deployment", "dep_gone", nil},
		{"no subject", "", "", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// Jobs with slow recovery log their retries at another place.
			for _, slow := range []bool{false, true} {
				retry, finished := logged(t, tt.subject, tt.id, slow)
				if _, present := retry["phase"]; present != slow {
					t.Errorf("slow recovery %v logged %v", slow, retry)
				}
				for _, record := range []map[string]any{retry, finished} {
					for _, name := range names {
						if record[name] != tt.want[name] {
							t.Errorf("%s: %s is %v, want %v", record["msg"], name, record[name], tt.want[name])
						}
					}
					if _, present := record["subject_id"]; present != (tt.id != "") || present && (record["subject_id"] != tt.id || record["subject_type"] != tt.subject) {
						t.Errorf("%s: subject %v %v", record["msg"], record["subject_type"], record["subject_id"])
					}
				}
			}
		})
	}
}
