package lifecycle

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
)

func TestStepRecoveryScope(t *testing.T) {
	t.Parallel()
	s, _, j := recoveryRenewal(t)
	if !s.issuers().SlowRecovery(j) {
		t.Fatal("scheduled renewal without recovery")
	}
	for _, action := range []string{approval.ActionIssue, approval.ActionForceRenew, ""} {
		if s.issuers().SlowRecovery(engine.Job{Kind: acme.Kind, Params: map[string]string{"action": action}}) {
			t.Errorf("unexpected recovery for %q", action)
		}
	}
	d := &deploy.Deployer{}
	for _, tc := range []struct {
		kind, action, mode string
		want               bool
	}{
		{deploy.Kind, approval.ActionDeliver, "", true},
		{deploy.Kind, approval.ActionImportOnly, deploy.ModeImport, false},
		{deploy.Kind, approval.ActionDeliver, deploy.ModeImport, false},
		{deploy.KindRollback, approval.ActionRollback, "", false},
		{deploy.KindInitialize, approval.ActionDeliver, "", false},
	} {
		if d.SlowRecovery(engine.Job{Kind: tc.kind, Params: map[string]string{"action": tc.action, deploy.ParamMode: tc.mode}}) != tc.want {
			t.Errorf("unexpected recovery policy for %+v", tc)
		}
	}
}
