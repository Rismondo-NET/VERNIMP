package e2e_test

import (
	"crypto"
	"fmt"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func TestIssuingKeysAreGeneratedOutsideDatabaseTransactions(t *testing.T) {
	w := newWorld(t)
	w.app.Service.IssuingCA.GenerateKey = func(policy pki.KeyPolicy) (crypto.Signer, error) {
		if w.app.DB.SQL().Stats().InUse != 0 {
			return nil, fmt.Errorf("key generation holds a database connection")
		}
		return pki.GenerateCAKey(policy)
	}
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Root key transaction test", "environment": "lab"}))
	issueFromCA(w, caID, "Leaf key transaction test")
	path := issuingCAsPath + "/" + caID
	w.expect(c.must(200, "POST", path+"/renewal", map[string]any{"expectedGeneration": 1}), "activeGeneration", float64(2))
	createSubordinate(w, c, "lab")
	draftID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Draft key transaction test", "environment": "production"}))
	input, _ := approveRootActivation(w, c, draftID, map[string]any{})
	c.must(200, "POST", issuingCAsPath+"/"+draftID+"/activate", input)
}
