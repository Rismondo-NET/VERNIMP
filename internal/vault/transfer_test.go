package vault

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func transferBytes(t *testing.T, size int) []byte {
	t.Helper()
	b := make([]byte, size)
	t.Cleanup(func() { clear(b) })
	if _, err := rand.Read(b); err != nil {
		t.Fatal("cannot generate test material")
	}
	return b
}

func transferVault(t *testing.T, version uint32, key []byte) *Vault {
	t.Helper()
	if key == nil {
		key = transferBytes(t, KeySize)
	}
	v, err := New(version, key)
	if err != nil {
		t.Fatal("cannot create test ring")
	}
	t.Cleanup(v.Zero)
	return v
}

func transferSample(t *testing.T, v *Vault) (Sealed, Secret) {
	t.Helper()
	value := NewSecret(transferBytes(t, 47))
	t.Cleanup(value.Zero)
	sl, err := v.Seal("object", "purpose", value)
	if err != nil {
		t.Fatal("cannot seal test value")
	}
	return sl, value
}

func transferDEK(t *testing.T, v *Vault, sl Sealed) []byte {
	t.Helper()
	dek, err := gcmOpen(v.keys[sl.KeyVersion].Reveal(), sl.WrappedDEK, aad("object", "purpose", sl.KeyVersion))
	t.Cleanup(func() { clear(dek) })
	if err != nil || len(dek) != KeySize {
		t.Fatal("invalid data key")
	}
	return dek
}

func refuseTransfer(t *testing.T, source, target *Vault, object, purpose string, sl Sealed) {
	t.Helper()
	wrapped, ciphertext := bytes.Clone(sl.WrappedDEK), bytes.Clone(sl.Ciphertext)
	got, err := source.RewrapTo(target, object, purpose, sl)
	if err != ErrOpen || got.KeyVersion != 0 || got.WrappedDEK != nil || got.Ciphertext != nil {
		t.Fatal("expected a generic refusal and no output")
	}
	if !bytes.Equal(sl.WrappedDEK, wrapped) || !bytes.Equal(sl.Ciphertext, ciphertext) {
		t.Fatal("refused transfer changed the input")
	}
	got, err = source.ResealTo(target, object, purpose, sl)
	if err != ErrOpen || got.KeyVersion != 0 || got.WrappedDEK != nil || got.Ciphertext != nil ||
		!bytes.Equal(sl.WrappedDEK, wrapped) || !bytes.Equal(sl.Ciphertext, ciphertext) {
		t.Fatal("invalid reseal was accepted or changed input")
	}
}

func TestResealToFreshDataKey(t *testing.T) {
	for _, version := range []uint32{1, 2} {
		source, target := transferVault(t, 1, nil), transferVault(t, version, nil)
		before, want := transferSample(t, source)
		previous := transferDEK(t, source, before)
		for range 2 {
			after, err := source.ResealTo(target, "object", "purpose", before)
			if err != nil || after.KeyVersion != version {
				t.Fatal("transfer failed")
			}
			current := transferDEK(t, target, after)
			if bytes.Equal(previous, current) || bytes.Equal(transferDEK(t, source, before), current) {
				t.Fatal("data key reused")
			}
			previous = current
			got, err := target.Open("object", "purpose", after)
			defer got.Zero()
			if err != nil || !bytes.Equal(got.Reveal(), want.Reveal()) {
				t.Fatal("value changed")
			}
		}
	}
}

func TestRewrapToIndependentRings(t *testing.T) {
	for _, tc := range []struct {
		name     string
		from, to uint32
	}{
		{"same-version", 1, 1},
		{"lower-version", 7, 1},
		{"higher-version", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := transferVault(t, tc.from, nil)
			target := transferVault(t, tc.to, nil)
			before, want := transferSample(t, source)
			wrapped, ciphertext := bytes.Clone(before.WrappedDEK), bytes.Clone(before.Ciphertext)
			oldDEK := transferDEK(t, source, before)
			after, err := source.RewrapTo(target, "object", "purpose", before)
			if err != nil || after.KeyVersion != tc.to || !bytes.Equal(oldDEK, transferDEK(t, target, after)) {
				t.Fatal("transfer failed or replaced the data key")
			}
			if !bytes.Equal(before.WrappedDEK, wrapped) || !bytes.Equal(before.Ciphertext, ciphertext) ||
				len(source.keys) != 1 || len(target.keys) != 1 || source.CurrentVersion() != tc.from || target.CurrentVersion() != tc.to {
				t.Fatal("transfer changed an input")
			}
			if bytes.Equal(wrapped[:12], after.WrappedDEK[:12]) || bytes.Equal(ciphertext[:12], after.Ciphertext[:12]) {
				t.Fatal("transfer reused a nonce")
			}
			for _, pair := range []struct {
				owner, other *Vault
				sl           Sealed
			}{{source, target, before}, {target, source, after}} {
				got, err := pair.owner.Open("object", "purpose", pair.sl)
				defer got.Zero()
				if err != nil || !bytes.Equal(got.Reveal(), want.Reveal()) {
					t.Fatal("value changed")
				}
				foreign, err := pair.other.Open("object", "purpose", pair.sl)
				defer foreign.Zero()
				if err != ErrOpen || !foreign.IsZero() {
					t.Fatal("foreign ring could open the envelope")
				}
			}
			refuseTransfer(t, source, target, "object", "purpose", after)
		})
	}
}

func TestRewrapToRetainedSource(t *testing.T) {
	key := transferBytes(t, KeySize)
	old := transferVault(t, 1, key)
	before, want := transferSample(t, old)
	source := transferVault(t, 3, nil)
	target := transferVault(t, 2, nil)
	if source.AddKey(1, key) != nil || target.AddKey(1, transferBytes(t, KeySize)) != nil {
		t.Fatal("cannot prepare retained versions")
	}
	after, err := source.RewrapTo(target, "object", "purpose", before)
	if err != nil || after.KeyVersion != 2 || !bytes.Equal(transferDEK(t, old, before), transferDEK(t, target, after)) {
		t.Fatal("did not use the recorded source and active target versions")
	}
	fresh, err := source.ResealTo(target, "object", "purpose", before)
	if err != nil || fresh.KeyVersion != 2 || bytes.Equal(transferDEK(t, old, before), transferDEK(t, target, fresh)) {
		t.Fatal("reseal did not replace the retained data key")
	}
	source.Zero()
	if source.AddKey(1, key) != nil {
		t.Fatal("cannot restore retained version")
	}
	// Having the recorded key alone must not revive a cleared ring.
	refuseTransfer(t, source, target, "object", "purpose", before)
	source.Zero()
	got, err := target.Open("object", "purpose", after)
	defer got.Zero()
	if err != nil || !bytes.Equal(got.Reveal(), want.Reveal()) {
		t.Fatal("target depends on source ring")
	}
	resealed, err := target.Open("object", "purpose", fresh)
	defer resealed.Zero()
	if err != nil || !bytes.Equal(resealed.Reveal(), want.Reveal()) {
		t.Fatal("resealed value depends on source ring")
	}
}

func TestRewrapToSharedKeys(t *testing.T) {
	key := transferBytes(t, KeySize)
	source := transferVault(t, 1, key)
	before, _ := transferSample(t, source)
	refuseTransfer(t, source, source, "object", "purpose", before)
	for _, version := range []uint32{1, 7} {
		refuseTransfer(t, source, transferVault(t, version, key), "object", "purpose", before)
	}
	retained := transferBytes(t, KeySize)
	if source.AddKey(2, retained) != nil {
		t.Fatal("cannot prepare retained source key")
	}
	refuseTransfer(t, source, transferVault(t, 1, retained), "object", "purpose", before)
	target := transferVault(t, 4, nil)
	if target.AddKey(3, key) != nil {
		t.Fatal("cannot prepare retained target key")
	}
	refuseTransfer(t, source, target, "object", "purpose", before)
	// The only overlap is between two retained keys at different versions.
	other := transferVault(t, 5, nil)
	if other.AddKey(3, retained) != nil {
		t.Fatal("cannot prepare shared retained key")
	}
	refuseTransfer(t, source, other, "object", "purpose", before)
	// Ordinary rotation still permits rewrapping in place at the same version.
	after, err := source.Rewrap("object", "purpose", before)
	if err != nil || after.KeyVersion != 1 || !bytes.Equal(transferDEK(t, source, before), transferDEK(t, source, after)) {
		t.Fatal("normal rewrap changed")
	}
}

func TestRewrapToUnavailableRings(t *testing.T) {
	source, target := transferVault(t, 1, nil), transferVault(t, 1, nil)
	before, _ := transferSample(t, source)
	cleared := transferVault(t, 1, nil)
	cleared.Zero()
	for _, bad := range []*Vault{nil, {}, cleared, transferVault(t, 0, nil)} {
		refuseTransfer(t, source, bad, "object", "purpose", before)
		refuseTransfer(t, bad, target, "object", "purpose", before)
	}
	zero := transferVault(t, 0, nil)
	invalid, _ := transferSample(t, zero)
	if source.AddKey(0, zero.keys[0].Reveal()) != nil {
		t.Fatal("cannot prepare version-zero input")
	}
	refuseTransfer(t, source, target, "object", "purpose", invalid)
	refuseTransfer(t, transferVault(t, 1, nil), target, "object", "purpose", before)
	refuseTransfer(t, transferVault(t, 2, nil), target, "object", "purpose", before)
}

func TestRewrapToBindingAndBoxes(t *testing.T) {
	source, target := transferVault(t, 1, nil), transferVault(t, 1, nil)
	before, value := transferSample(t, source)
	refuseTransfer(t, source, target, "other", "purpose", before)
	refuseTransfer(t, source, target, "object", "other", before)
	for _, binding := range [][2]string{{"", "purpose"}, {"object", ""}, {"a\x00b", "c"}, {"a", "b\x00c"}} {
		sl, err := source.Seal(binding[0], binding[1], value)
		if err != nil {
			t.Fatal("cannot build invalid binding fixture")
		}
		refuseTransfer(t, source, target, binding[0], binding[1], sl)
	}
	if source.AddKey(2, source.keys[1].Reveal()) != nil {
		t.Fatal("cannot isolate version binding")
	}
	changed := before
	changed.KeyVersion = 2
	refuseTransfer(t, source, target, "object", "purpose", changed)
	for _, box := range []string{"wrapped", "payload"} {
		bad := Sealed{before.KeyVersion, bytes.Clone(before.WrappedDEK), bytes.Clone(before.Ciphertext)}
		field := &bad.WrappedDEK
		if box == "payload" {
			field = &bad.Ciphertext
		}
		(*field)[0] ^= 1
		refuseTransfer(t, source, target, "object", "purpose", bad)
		*field = nil
		refuseTransfer(t, source, target, "object", "purpose", bad)
	}
	// A valid pair of boxes under a shorter AES key is not a vault DEK.
	short := transferBytes(t, 16)
	ad := aad("object", "purpose", 1)
	wrapped, err := gcmSeal(source.keys[1].Reveal(), short, ad)
	if err != nil {
		t.Fatal("cannot prepare short data key")
	}
	ct, err := gcmSeal(short, value.Reveal(), ad)
	if err != nil {
		t.Fatal("cannot prepare short-key payload")
	}
	refuseTransfer(t, source, target, "object", "purpose", Sealed{1, wrapped, ct})
}
