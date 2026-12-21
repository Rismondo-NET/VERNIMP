package splitrecovery

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func testPreview(t *testing.T, v *vault.Vault, p Plan) vault.Secret {
	t.Helper()
	proof, err := NewPreview(v, p, p.AdminID, time.UnixMilli(p.PreviewMS))
	t.Cleanup(proof.Zero)
	if err != nil || proof.Len() != sha256.Size {
		t.Fatal("valid preview not created")
	}
	return proof
}

func refusePreview(t *testing.T, v *vault.Vault, p Plan, actor string, now time.Time, proof vault.Secret) {
	t.Helper()
	got, err := NewPreview(v, p, actor, now)
	defer got.Zero()
	if err != errPreview || !got.IsZero() || CheckPreview(v, p, actor, now, proof) != errPreview {
		t.Fatal("invalid preview inputs not rejected consistently")
	}
}

func TestPreviewContract(t *testing.T) {
	p, _ := testPlan(t)
	v := intentVault(t, 7)
	proof := testPreview(t, v, p)
	now := time.UnixMilli(p.DeadlineMS).Add(-time.Nanosecond)
	if CheckPreview(v, p, p.AdminID, now, proof) != nil || CheckPreview(v, p, p.AdminID, now, proof) != nil {
		t.Fatal("checking a current preview failed or consumed the proof")
	}
	if raw, err := json.Marshal(proof); err == nil || len(raw) != 0 || proof.String() != "[redacted]" {
		t.Fatal("preview must not be printable or serializable")
	}
	d, err := p.Digest()
	if err != nil {
		t.Fatal("missing plan digest")
	}
	body := []byte(`{"KeyVersion":7,"ActorID":"` + p.AdminID + `","PlanSHA256":"` + d + `"}`)
	want, err := v.MAC("offline combined to split plan preview v1", body)
	defer clear(want)
	if err != nil || !hmac.Equal(want, proof.Reveal()) {
		t.Fatal("unexpected preview MAC contract")
	}
	for _, purpose := range []string{intentPurpose, preparedPurpose} {
		tag, err := v.MAC(purpose, body)
		if err != nil {
			t.Fatal("could not build independent evidence")
		}
		other := vault.NewSecret(tag)
		clear(tag)
		defer other.Zero()
		if CheckPreview(v, p, p.AdminID, now, other) != errPreview {
			t.Fatal("evidence for a different purpose accepted")
		}
	}
}

func TestPreviewRequiresActorWindowAndPlan(t *testing.T) {
	p, _ := testPlan(t)
	v := intentVault(t, 1)
	proof := testPreview(t, v, p)
	start, end := time.UnixMilli(p.PreviewMS), time.UnixMilli(p.DeadlineMS)
	for _, now := range []time.Time{{}, start.Add(-time.Nanosecond), end, end.Add(time.Nanosecond)} {
		refusePreview(t, v, p, p.AdminID, now, proof)
	}
	for _, actor := range []string{"", "usr_" + strings.Repeat("1", 24), p.AdminID + " "} {
		refusePreview(t, v, p, actor, start, proof)
	}
	bad := p
	bad.SchemaVersion--
	refusePreview(t, v, bad, bad.AdminID, start, proof)
	bad = p
	bad.AdminID = ""
	refusePreview(t, v, bad, "", start, proof)
	if CheckPreview(v, p, p.AdminID, start, proof) != nil {
		t.Fatal("valid proof at inclusive preview boundary rejected")
	}
}

func TestPreviewRequiresIndependentPlan(t *testing.T) {
	p, _ := testPlan(t)
	v := intentVault(t, 1)
	proof := testPreview(t, v, p)
	now := time.UnixMilli(p.PreviewMS + 2)
	for name, change := range map[string]func(*Plan){
		"attempt":         func(q *Plan) { q.AttemptID = "split_" + strings.Repeat("8", 24) },
		"approval":        func(q *Plan) { q.ApprovalID = "apv_" + strings.Repeat("8", 24) },
		"installation":    func(q *Plan) { q.InstallationID = foreign },
		"cell":            func(q *Plan) { q.CellInstanceID = foreign },
		"tenant":          func(q *Plan) { q.TenantID = otherID },
		"name":            func(q *Plan) { q.TenantName += " 2" },
		"admin and actor": func(q *Plan) { q.AdminID = "usr_" + strings.Repeat("8", 24) },
		"version":         func(q *Plan) { q.ServerVersion = "0.1.37" },
		"source":          func(q *Plan) { q.H0.Hash = strings.Repeat("1", 64) },
		"projection":      func(q *Plan) { q.ProjectionSHA256 = strings.Repeat("1", 64) },
		"preview":         func(q *Plan) { q.PreviewMS++ },
		"deadline":        func(q *Plan) { q.DeadlineMS++ },
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			change(&q)
			other := testPreview(t, v, q)
			if CheckPreview(v, q, q.AdminID, now, other) != nil ||
				CheckPreview(v, q, q.AdminID, now, proof) != errPreview ||
				CheckPreview(v, p, p.AdminID, now, other) != errPreview {
				t.Fatal("preview did not distinguish independent valid plans")
			}
		})
	}
}

func TestPreviewRejectsAlteredProof(t *testing.T) {
	p, _ := testPlan(t)
	v := intentVault(t, 1)
	proof := testPreview(t, v, p)
	now := time.UnixMilli(p.PreviewMS)
	raw := make([]byte, sha256.Size+1)
	defer clear(raw)
	copy(raw, proof.Reveal())
	for _, b := range [][]byte{nil, raw[:sha256.Size-1], raw} {
		bad := vault.NewSecret(b)
		defer bad.Zero()
		if CheckPreview(v, p, p.AdminID, now, bad) != errPreview {
			t.Fatal("wrong length accepted")
		}
	}
	raw[sha256.Size-1] ^= 1
	bad := vault.NewSecret(raw[:sha256.Size])
	defer bad.Zero()
	if CheckPreview(v, p, p.AdminID, now, bad) != errPreview {
		t.Fatal("modified proof accepted")
	}
	proof.Zero()
	if CheckPreview(v, p, p.AdminID, now, proof) != errPreview {
		t.Fatal("cleared proof accepted")
	}
}

func TestPreviewVaultBinding(t *testing.T) {
	p, _ := testPlan(t)
	now := time.UnixMilli(p.PreviewMS)
	key := make([]byte, vault.KeySize)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		t.Fatal("test key generation failed")
	}
	withVersion := func(version uint32) *vault.Vault {
		v, err := vault.New(version, key)
		if err != nil {
			t.Fatal("test vault creation failed")
		}
		t.Cleanup(v.Zero)
		return v
	}
	v := withVersion(1)
	proof := testPreview(t, v, p)
	if CheckPreview(withVersion(1), p, p.AdminID, now, proof) != nil ||
		CheckPreview(withVersion(2), p, p.AdminID, now, proof) != errPreview ||
		CheckPreview(intentVault(t, 1), p, p.AdminID, now, proof) != errPreview {
		t.Fatal("vault key or current version binding incorrect")
	}
	v.Zero()
	for _, unavailable := range []*vault.Vault{nil, withVersion(0), v} {
		refusePreview(t, unavailable, p, p.AdminID, now, proof)
	}
}
