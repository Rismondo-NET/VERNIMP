package e2e_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// Review of M3, finding 2. The answer kept for an Idempotency-Key repeat is
// recognised by a digest of the request. A plain hash of a body that carries a
// token or a password lets whoever holds the database test guesses of it at
// hash speed; the digest is keyed with a key that is not in the database.
func TestKeptAnswersHoldNothingToGuessASecretFrom(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	c := w.admin()
	body := map[string]any{"name": "second fw", "adapter": "fortios", "connectionProfileId": w.connID, "environment": "lab"}
	if status, out := c.do("POST", "/api/v1/consumers", body, map[string]string{"Idempotency-Key": "digest-1"}); status != 201 {
		t.Fatalf("create: %d %v", status, out)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	plain := sha256.Sum256(append([]byte("/api/v1/consumers\n"), raw...))
	var kept string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT request_hash FROM idempotent_answers WHERE key='digest-1'`).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if len(kept) != 64 || kept == hex.EncodeToString(plain[:]) {
		t.Fatalf("the kept digest %q is the plain hash of the request, or not a digest", kept)
	}
	// The repeat is still recognised.
	if status, out := c.do("POST", "/api/v1/consumers", body, map[string]string{"Idempotency-Key": "digest-1"}); status != 201 {
		t.Fatalf("the repeat: %d %v", status, out)
	}
}

// Giving an approval is never replayed: its body carries the administrator's
// password, and an approval is one decision. The same key twice is two
// approvals asked for twice, and nothing of the request is kept.
func TestAnApprovalIsNeverAnsweredFromAKeptAnswer(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	c := w.admin()
	body := map[string]any{"password": adminPassword, "kind": "single_use", "action": "issue",
		"objects": []map[string]string{{"type": "certificate", "id": w.certID}}}
	key := map[string]string{"Idempotency-Key": "approve-1"}
	status, first := c.do("POST", "/api/v1/approvals", body, key)
	if status != 201 {
		t.Fatalf("first approval: %d %v", status, first)
	}
	status, second := c.do("POST", "/api/v1/approvals", body, key)
	if status != 201 || second["id"] == first["id"] {
		t.Fatalf("the repeat was answered from a kept answer: %d %v (first %v)", status, second, first)
	}
	var rows int
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM idempotent_answers WHERE route LIKE '%approvals%'`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("%d answers kept for approvals (%v)", rows, err)
	}
}

// Review of M3, finding 9. What a device says it is goes into a unique column,
// the audit log and alerts. Text that is not a serial number is refused before
// anything is recorded or written.
func TestADeviceThatReportsSomethingThatIsNoSerialIsNotWrittenTo(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.dev.SetSerial("FGT 60F\"><b>" + strings.Repeat("A", 200))
	w.issue()
	w.drive()
	if got := w.dev.Writes(); len(got) != 0 {
		t.Fatalf("the device was written to: %v", got)
	}
	if got := w.profile(w.connID).DeviceIdentity; got != "" {
		t.Fatalf("recorded as the identity of the device: %q", got)
	}
	w.expect(w.deployment(), "state", "failed")
}
