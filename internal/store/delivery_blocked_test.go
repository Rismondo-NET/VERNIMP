package store

import (
	"fmt"
	"testing"
)

// A revocation holds back every version with the same certificate, whether or
// not the list that names it is published.
func TestARevocationBlocksTheCertificate(t *testing.T) {
	db := open(t)
	db.SQL().SetMaxOpenConns(1)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.SQL().ExecContext(t.Context(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`PRAGMA foreign_keys=OFF`) // only what the question reads
	for i, fingerprint := range []string{"same", "same", "other", "listed", "public"} {
		exec(`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
			VALUES(?1,'c',?1,'-','-','-',?2,1,2,?1,1)`, fmt.Sprintf("v%d", i), fingerprint)
	}
	exec(`INSERT INTO issuing_ca_revocations(version_id,reason_code,revoked_ms,published_ms,crl_number) VALUES('v0',0,1,NULL,NULL),('v3',0,1,2,1)`)
	exec(`INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms) VALUES('v4','public',0,'rejected',1)`)
	for i, want := range []bool{true, true, false, true, true} {
		if got, err := VersionDeliveryBlocked(t.Context(), db.SQL(), fmt.Sprintf("v%d", i)); err != nil || got != want {
			t.Errorf("version %d: blocked %t, %v", i, got, err)
		}
	}
}
