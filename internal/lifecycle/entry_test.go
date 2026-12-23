package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
)

// Each area declares the role of its own Acting methods. Reflection checks
// that the declarations cover all methods and that each method enforces its role.
var actingRequires = map[string]authz.Action{}

func registerActionRoles(rows map[string]authz.Action) {
	for name, action := range rows {
		if _, exists := actingRequires[name]; exists {
			panic(fmt.Sprintf("duplicate role row for Acting.%s", name))
		}
		actingRequires[name] = action
	}
}

// The role of these depends on the object: a retry, or an earlier next attempt,
// is the action that started the job. It is checked against the job, see
// TestOperatorCannotRetryWhatOnlyAnAdministratorCouldStart and
// TestWaitingJobIsBroughtForward and TestRepairContinuesWhatWasShown in the e2e tests and authz.RetryAction.
var retried = map[string]bool{"Retry": true, "RunJobNow": true, "ContinueRepair": true, "ReviewOrderClosure": true, "CloseOrder": true}

func TestEveryActionChecksTheRoleItNames(t *testing.T) {
	t.Parallel()
	typ := reflect.TypeOf(Acting{})
	for i := range typ.NumMethod() {
		m := typ.Method(i)
		if retried[m.Name] {
			continue
		}
		action, ok := actingRequires[m.Name]
		if !ok {
			t.Errorf("Acting.%s is not in actingRequires: say which role it is for", m.Name)
			continue
		}
		for _, role := range []authz.Role{authz.Viewer, authz.Operator, authz.Admin} {
			if authz.Allow(role, action) {
				continue
			}
			// The service behind the actor is empty: a refusal has to come before
			// anything is looked at, or the call panics.
			args := []reflect.Value{reflect.ValueOf(Acting{s: &Service{}, who: Actor{ID: "u", Role: role}})}
			for j := 1; j < m.Type.NumIn(); j++ {
				if in := m.Type.In(j); in.String() == "context.Context" {
					args = append(args, reflect.ValueOf(context.Background()))
				} else {
					args = append(args, reflect.Zero(in))
				}
			}
			out := m.Func.Call(args)
			err, _ := out[len(out)-1].Interface().(error)
			if !errors.Is(err, authz.ErrRole) {
				t.Errorf("Acting.%s as %s (needs %s): %v, want a refusal for the role", m.Name, role, action, err)
			}
		}
	}
	for name := range actingRequires {
		if _, ok := typ.MethodByName(name); !ok {
			t.Errorf("actingRequires names %s, which Acting does not have", name)
		}
	}
	for name := range retried {
		if _, ok := typ.MethodByName(name); !ok {
			t.Errorf("Acting has no %s", name)
		}
	}
}
