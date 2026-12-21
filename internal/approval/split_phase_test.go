package approval

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"math"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func phaseTag(t *testing.T, v *vault.Vault, o SplitOrder, p SplitPhase) vault.Secret {
	t.Helper()
	tag, err := SealSplitPhase(v, o, p)
	t.Cleanup(tag.Zero)
	if err != nil || tag.Len() != sha256.Size || CheckSplitPhase(v, o, p, tag) != nil {
		t.Fatal("valid phase did not round trip")
	}
	return tag
}

func refusePhase(t *testing.T, v *vault.Vault, o SplitOrder, p SplitPhase, tag vault.Secret) {
	t.Helper()
	got, err := SealSplitPhase(v, o, p)
	defer got.Zero()
	if err != ErrInvalid || !got.IsZero() || CheckSplitPhase(v, o, p, tag) != ErrInvalid {
		t.Fatal("invalid inputs produced or accepted phase evidence")
	}
}

func TestSplitPhaseContract(t *testing.T) {
	v := orderVault(t, 7, nil)
	o, _ := orderFixture(t)
	p := SplitPhase{Phase: "backup_started", Revision: 2, AdmittedMS: 2200, ChangedMS: 2300}
	tag := phaseTag(t, v, o, p)
	// Derive the expected v1 MAC from the actual immutable order bytes, not
	// the phase implementation's reconstruction of the order envelope.
	body, orderTag := sealOrder(t, v, o)
	i := o.Intent
	data := []byte(`{"Format":"offline-split-phase-v1","KeyVersion":7,"AttemptID":"` + i.AttemptID +
		`","InstallationID":"` + i.InstallationID + `","ApprovalID":"` + i.ApprovalID +
		`","OrderSHA256":` + store.JSONString(sha256.Sum256(body)) +
		`,"Phase":"backup_started","Revision":2,"AdmittedMS":2200,"ChangedMS":2300}`)
	want := orderTestTag(t, v, "offline combined to split register phase v1", data)
	second := phaseTag(t, v, o, p)
	if !hmac.Equal(want.Reveal(), tag.Reveal()) || !hmac.Equal(second.Reveal(), tag.Reveal()) {
		t.Fatal("unexpected or nondeterministic phase MAC")
	}
	second.Zero()
	if CheckSplitPhase(v, o, p, tag) != nil || !hmac.Equal(want.Reveal(), tag.Reveal()) {
		t.Fatal("phase tag was not independent or borrowed tag changed")
	}
	invalid := p
	invalid.Revision = 3
	badData := []byte(strings.Replace(string(data), `"Revision":2`, `"Revision":3`, 1))
	badTag := orderTestTag(t, v, splitPhasePurpose, badData)
	if hmac.Equal(tag.Reveal(), badTag.Reveal()) || CheckSplitPhase(v, o, invalid, badTag) != ErrInvalid {
		t.Fatal("authentic bytes must not legitimize an impossible revision")
	}
	if CheckSplitPhase(v, o, p, orderTag) != ErrInvalid {
		t.Fatal("order tag accepted as phase tag")
	}
	for _, purpose := range []string{splitOrderPurpose, splitHandoffPurpose, "offline combined to split register phase v2"} {
		if CheckSplitPhase(v, o, p, orderTestTag(t, v, purpose, data)) != ErrInvalid {
			t.Fatal("accepted another MAC domain")
		}
	}
}

func TestSplitPhaseRevisions(t *testing.T) {
	v := orderVault(t, 1, nil)
	o, _ := orderFixture(t)
	at := o.Spent.UsedMS
	initial := SplitPhase{Phase: "admitted", AdmittedMS: at, ChangedMS: at}
	tag := phaseTag(t, v, o, initial)
	// Distinct steps may share one millisecond. The revision, not a clock
	// tick, distinguishes them. Only the listed revision pairs are valid.
	for name, bounds := range map[string][2]int64{
		"admitted": {0, 0}, "publishing_intent": {1, 1}, "backup_started": {2, 2},
		"staging_started": {3, 3}, "completed": {4, 4}, "aborted": {1, 4},
	} {
		t.Run(name, func(t *testing.T) {
			for _, rev := range []int64{math.MinInt64, -1, 0, 1, 2, 3, 4, 5, math.MaxInt64} {
				p := SplitPhase{Phase: name, Revision: rev, AdmittedMS: at, ChangedMS: at}
				if rev >= bounds[0] && rev <= bounds[1] {
					phaseTag(t, v, o, p)
				} else {
					refusePhase(t, v, o, p, tag)
				}
			}
		})
	}
	for _, name := range []string{"", "Admitted", "admitted ", "admitted\x00", "publishing_platform", "flipped", "restored", "blocked"} {
		p := initial
		p.Phase = name
		refusePhase(t, v, o, p, tag)
	}
	// No memory of later tags: detecting replay belongs to the coordinator.
	if CheckSplitPhase(v, o, initial, tag) != nil {
		t.Fatal("unexpected stateful phase check")
	}
}

func TestSplitPhaseTimes(t *testing.T) {
	v := orderVault(t, 1, nil)
	o, _ := orderFixture(t)
	used, deadline := o.Spent.UsedMS, o.Spent.Plan.DeadlineMS
	p := SplitPhase{Phase: "admitted", AdmittedMS: deadline - 1, ChangedMS: deadline - 1}
	tag := phaseTag(t, v, o, p)
	for _, at := range []int64{math.MinInt64, 0, o.AuthenticatedMS, o.Spent.CreatedMS, used - 1, deadline, math.MaxInt64} {
		refusePhase(t, v, o, SplitPhase{"admitted", 0, at, at}, tag)
		refusePhase(t, v, o, SplitPhase{"completed", 4, at, math.MaxInt64}, tag)
	}
	refusePhase(t, v, o, SplitPhase{"admitted", 0, used, used + 1}, tag)
	refusePhase(t, v, o, SplitPhase{"backup_started", 2, used + 1, used}, tag)
	refusePhase(t, v, o, SplitPhase{"aborted", 3, used, math.MinInt64}, tag)
	phaseTag(t, v, o, SplitPhase{"completed", 4, used, deadline})
	phaseTag(t, v, o, SplitPhase{"aborted", 1, used, deadline + 1})
}

func TestSplitPhaseBindsSnapshot(t *testing.T) {
	v := orderVault(t, 1, nil)
	o, _ := orderFixture(t)
	p := SplitPhase{"aborted", 2, 2200, 2300}
	tag := phaseTag(t, v, o, p)
	for _, changed := range []SplitPhase{
		{"backup_started", 2, 2200, 2300}, {"aborted", 3, 2200, 2300},
		{"aborted", 2, 2201, 2300}, {"aborted", 2, 2200, 2301},
	} {
		other := phaseTag(t, v, o, changed)
		if CheckSplitPhase(v, o, changed, tag) != ErrInvalid || CheckSplitPhase(v, o, p, other) != ErrInvalid {
			t.Fatal("phase tag survived field substitution")
		}
	}
}

func TestSplitPhaseBindsOrder(t *testing.T) {
	v := orderVault(t, 1, nil)
	o, _ := orderFixture(t)
	p := SplitPhase{"staging_started", 3, 2200, 2300}
	tag := phaseTag(t, v, o, p)
	// Each alternative is a valid order in its own right. Some even share
	// all three IDs, D and H; only the complete envelope binds their times.
	other, _ := orderFixture(t)
	for name, change := range map[string]func(*SplitOrder){
		"other order":  func(x *SplitOrder) { *x = other },
		"confirmation": func(x *SplitOrder) { x.AuthenticatedMS-- },
		"grant":        func(x *SplitOrder) { x.Spent.CreatedMS++; x.Spent.ExpiresMS++ },
		"use":          func(x *SplitOrder) { x.Spent.UsedMS++ },
		"head":         func(x *SplitOrder) { x.Intent.ChainHead.Hash = strings.Repeat("d", 64) },
		"projection":   func(x *SplitOrder) { x.Spent.Plan.ProjectionSHA256 = strings.Repeat("e", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			x := o
			change(&x)
			d, err := x.Spent.Plan.Digest()
			if err != nil {
				t.Fatal("invalid test plan")
			}
			x.Spent.Digest = d
			alt := phaseTag(t, v, x, p)
			if CheckSplitPhase(v, x, p, tag) != ErrInvalid || CheckSplitPhase(v, o, p, alt) != ErrInvalid {
				t.Fatal("phase tag survived order substitution")
			}
		})
	}
	bad := o
	bad.Intent.ApprovalID = store.NewID("apv")
	refusePhase(t, v, bad, p, tag)
	bad = o
	bad.AuthenticatedMS = bad.Spent.CreatedMS + 1
	refusePhase(t, v, bad, p, tag)
}

func TestSplitPhaseKeyAndTag(t *testing.T) {
	key := make([]byte, vault.KeySize)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		t.Fatal("test key generation failed")
	}
	v := orderVault(t, 7, key)
	o, _ := orderFixture(t)
	p := SplitPhase{"publishing_intent", 1, 2200, 2201}
	tag := phaseTag(t, v, o, p)
	if CheckSplitPhase(orderVault(t, 7, key), o, p, tag) != nil ||
		CheckSplitPhase(orderVault(t, 8, key), o, p, tag) != ErrInvalid ||
		CheckSplitPhase(orderVault(t, 7, nil), o, p, tag) != ErrInvalid {
		t.Fatal("incorrect installation key or version binding")
	}
	for _, n := range []int{0, 31, 32, 33} {
		raw := make([]byte, n)
		copy(raw, tag.Reveal())
		if n == 32 {
			raw[0] ^= 1
		}
		bad := vault.NewSecret(raw)
		clear(raw)
		defer bad.Zero()
		if CheckSplitPhase(v, o, p, bad) != ErrInvalid {
			t.Fatal("accepted invalid phase tag")
		}
	}
	v.Zero()
	for _, invalid := range []*vault.Vault{nil, {}, orderVault(t, 0, key), v} {
		refusePhase(t, invalid, o, p, tag)
	}
}
