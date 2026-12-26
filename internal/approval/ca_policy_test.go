package approval

import (
	"context"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
)

// Only a person in the console approves what a CA may issue, and only as one
// exact change. A program does not, whatever its role.
func TestCAPolicyChangeIsApprovedByAPersonOnly(t *testing.T) {
	ref := CAPolicyChangeOf(3, `{"ekuTemplate":"tls_both"}`).ref()
	if got, err := policyChangeRef(context.Background(), ActionCAPolicyChange, ref); err != nil || got != ref {
		t.Fatalf("%v, %v", got, err)
	}
	if _, err := policyChangeRef(WithMCPToken(context.Background(), "token", string(authz.Admin)), ActionCAPolicyChange, ref); err == nil {
		t.Fatal("a program approved the change of a CA")
	}
	if _, err := policyChangeRef(context.Background(), "issue", ref); err == nil {
		t.Fatal("the change stands for another action")
	}
	for _, id := range []string{"", "{}", `{"revision":3}`, `{"revision":0,"sha256":"` + CAPolicyChangeOf(1, "").SHA256 + `"}`, `{"revision":3,"sha256":"00"}`} {
		if _, err := policyChangeRef(context.Background(), ActionCAPolicyChange, Ref{Type: CAPolicyType, ID: id}); err == nil {
			t.Fatalf("approved %q", id)
		}
	}
}
