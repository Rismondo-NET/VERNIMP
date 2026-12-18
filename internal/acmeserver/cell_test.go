package acmeserver

import (
	"context"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func TestRestrictedCellDisablesEvenConfiguredValidation(t *testing.T) {
	ca, eng := testAuthority(t, clock.Real())
	ca.Environments = ca.Environments.ForTenant(false, nil)
	s := New(ca, eng, Options{Origin: "https://enroll.example.test", ValidationConfigured: func() bool { return true },
		Validate: func(context.Context, Profile, Proof) error {
			t.Fatal("restricted validation transport ran")
			return nil
		}})
	if s.opts.Validate != nil || s.opts.ValidationConfigured() {
		t.Fatal("restricted cell retained a proof transport")
	}
}
