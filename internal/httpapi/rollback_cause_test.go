package httpapi

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A rollback by an administrator says that the previous selection is back only
// after a probe confirmed it.
func TestAdministratorRollbackClaimsOnlyWhatIsConfirmed(t *testing.T) {
	proved := []store.DeploymentBinding{{State: store.BindRestored, ReplacesFingerprint: "aa", Endpoints: []store.Endpoint{{Host: "listener.invalid", Port: 443}}}}
	for _, c := range []struct {
		state    string
		places   []store.DeploymentBinding
		back     bool
		severity string
	}{
		{deploy.StateRollingBack, proved, false, "info"},
		{deploy.StateRolledBack, proved, true, "info"},
		{deploy.StateRolledBack, []store.DeploymentBinding{{State: store.BindRestored}}, false, "error"},
	} {
		got := deliveryCause(store.Deployment{State: c.state, FailureCode: cause.RolledBackByAdmin}, c.places)
		if back := !strings.Contains(got.Summary, "not confirmed"); back != c.back || got.Severity != c.severity {
			t.Errorf("%s: %s %q", c.state, got.Severity, got.Summary)
		}
	}
}
