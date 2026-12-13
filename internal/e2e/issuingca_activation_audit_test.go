package e2e_test

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestIssuingRolledBackActivationLeavesAuditChainVerifiable(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	body := func(name, environment string) map[string]any {
		return map[string]any{"name": name, "environment": environment,
			"issuerUrl": "http://pki.example.test/shared.crt", "crlUrl": "http://pki.example.test/shared.crl"}
	}
	draftID := id(w, c.must(201, "POST", issuingCAsPath, body("Production draft CA", "production")))
	input, approval := approveRootActivation(w, c, draftID, map[string]any{})
	c.must(201, "POST", issuingCAsPath, body("Existing lab CA", "lab"))
	c.must(409, "POST", issuingCAsPath+"/"+draftID+"/activate", input)
	if _, err := store.ActiveIssuingCAGeneration(w.ctx, w.app.DB.SQL(), draftID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rolled-back activation installed a generation: %v", err)
	}
	var state string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT state FROM approvals WHERE id=?`, approval["id"]).Scan(&state); err != nil || state != "active" {
		t.Fatalf("rolled-back activation changed the approval: %s (%v)", state, err)
	}
	// Write again to prove the next audit entry extends the committed head.
	c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Second lab CA", "environment": "lab"})
	w.expect(c.must(200, "GET", "/api/v1/audit/verify", nil), "ok", true)
}
