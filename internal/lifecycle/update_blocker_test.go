package lifecycle

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func TestUpdateStatusKeepsCancellationButWithholdsInstallationIfCheckFails(t *testing.T) {
	o := newOrphan(t)
	o.exec("UPDATE worker_operations SET expires_ms='invalid' WHERE id='wop_never'")
	v := updates.View{Actions: []string{"install", "cancel"}}
	o.s.reviewInstallAction(t.Context(), &v)
	if !slices.Equal(v.Actions, []string{"cancel"}) || v.InstallBlocked == nil ||
		!strings.Contains(v.InstallBlocked.Reason, "Could not check") || v.InstallBlocked.JobID != "" {
		t.Fatal("incomplete check must hide install and offer a retry without exposing database errors")
	}
	if err := o.s.CanInstallUpdate(t.Context()); err == nil {
		t.Fatal("an incomplete check must not allow installation")
	}
}

func TestPlatformUpdateIgnoresOnlyUnclaimedStoppedPlanReads(t *testing.T) {
	test := func(t *testing.T, o *orphan, want string) {
		t.Helper()
		ctx := t.Context()
		before := o.snapshot()
		block, err := o.s.installBlocker(ctx)
		o.must(err)
		previous := o.s.UpdateHold
		o.s.UpdateHold = func() (bool, error) { return true, nil }
		drained, err := o.s.UpdateDrained(ctx)
		o.s.UpdateHold = previous
		o.must(err)
		err = o.s.CanInstallUpdate(ctx)
		if want == "" {
			if err != nil || block != nil || !drained {
				t.Fatalf("unclaimed plan read still holds update: %v, %v, drained=%t", err, block, drained)
			}
		} else {
			if !errors.Is(err, updates.ErrDelivery) || block == nil || drained ||
				!strings.Contains(block.Reason, want) || block.Reason != err.Error() {
				t.Fatalf("want %q: %v, %v, drained=%t", want, err, block, drained)
			}
			if strings.Contains(want, "host operation") && block.JobID != o.job {
				t.Fatal("the blocker does not name its job")
			}
		}
		if before != o.snapshot() {
			t.Fatal("checking the update changed worker or delivery history")
		}
	}
	t.Run("legacy inventory before and after retirement", func(t *testing.T) {
		o := newOrphan(t)
		test(t, o, "")
		_, err := o.admin().RetireDelivery(t.Context(), orphanDelivery)
		o.must(err)
		test(t, o, "")
	})
	for name, change := range map[string]string{
		"leased then expired":    "lease='once',expires_ms=10",
		"deadline without lease": "expires_ms=10",
		"write":                  "operation='{\"kind\":\"bind\"}'",
		"malformed":              "operation='bad'",
		"other step":             "call_key=replace(call_key,'/plan/','/bind/')",
		"other job":              "call_key='other/'||call_key",
		"invalid digest":         "call_key=call_key||'x'",
		"invalid attempt":        "call_key=replace(call_key,'/1/plan/', '/4294967296/plan/')",
		"artifact":               "artifact_digest='test'",
		"not a delivery":         "delivery_id=NULL",
	} {
		t.Run(name, func(t *testing.T) {
			o := newOrphan(t)
			o.exec("UPDATE worker_operations SET " + change + " WHERE id='wop_never'")
			test(t, o, "host operation has an unknown outcome")
		})
	}
	t.Run("running job", func(t *testing.T) {
		o := newOrphan(t)
		o.exec("UPDATE jobs SET state='running' WHERE id=?", o.job)
		test(t, o, "host operation has an unknown outcome")
	})
	t.Run("another live lease", func(t *testing.T) {
		o := newOrphan(t)
		o.op("live", o.key("plan", 6), o.job, "leased", "inventory", "lease", 1)
		test(t, o, "host operation is still in progress")
	})
	t.Run("agent update", func(t *testing.T) {
		o := newOrphan(t)
		o.exec(`INSERT INTO worker_agent_updates(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms)
			VALUES('upgrade',?,'release','2','test','1',0,'leased',0,0)`, orphanHost)
		test(t, o, "agent update")
		o.exec("UPDATE worker_agent_updates SET state='downloaded'")
		test(t, o, "agent update")
	})
	t.Run("notification", func(t *testing.T) {
		o := newOrphan(t)
		o.exec("INSERT INTO notification_channels(id,name,kind,settings) VALUES('ch','test','webhook','{}')")
		o.exec(`INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms)
			VALUES('msg','ch','test','test','event','{}','system','sending',0,0)`)
		test(t, o, "notification")
		o.exec("UPDATE notification_outbox SET state='sent'")
		test(t, o, "")
	})
}
