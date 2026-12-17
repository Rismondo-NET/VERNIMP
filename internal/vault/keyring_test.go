package vault

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestAddKeyExistingVersion(t *testing.T) {
	var first, second [KeySize]byte
	defer clear(first[:])
	defer clear(second[:])
	for _, b := range [][]byte{first[:], second[:]} {
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
	}
	v, err := New(2, second[:])
	if err != nil {
		t.Fatal(err)
	}
	defer v.Zero()
	if err := v.AddKey(1, first[:]); err != nil {
		t.Fatal(err)
	}
	for version, key := range map[uint32][]byte{1: first[:], 2: second[:]} {
		original := v.keys[version]
		defer original.Zero()
		if err := v.AddKey(version, key); err != nil || v.keys[version].p != original.p {
			t.Errorf("identical registration replaced version %d", version)
		}
		other := bytes.Clone(key)
		other[0] ^= 1
		err := v.AddKey(version, other)
		clear(other)
		if err == nil || v.keys[version].p != original.p || !bytes.Equal(original.Reveal(), key) || v.CurrentVersion() != 2 {
			t.Errorf("conflicting registration not refused unchanged for version %d", version)
		}
	}
}

func TestKeyringRewrapAndZero(t *testing.T) {
	var old, next [KeySize]byte
	defer clear(old[:])
	defer clear(next[:])
	for _, key := range [][]byte{old[:], next[:]} {
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
	}
	source, err := New(1, old[:])
	if err != nil {
		t.Fatal(err)
	}
	defer source.Zero()
	value := SecretString("sample")
	defer value.Zero()
	before, err := source.Seal("id", "test", value)
	if err != nil {
		t.Fatal(err)
	}
	v, err := New(2, next[:])
	if err != nil {
		t.Fatal(err)
	}
	defer v.Zero()
	if err := v.AddKey(1, old[:]); err != nil {
		t.Fatal(err)
	}
	clear(old[:])
	clear(next[:])
	after, err := v.Rewrap("id", "test", before)
	if err != nil || after.KeyVersion != 2 || bytes.Equal(before.Ciphertext, after.Ciphertext) || bytes.Equal(before.WrappedDEK, after.WrappedDEK) {
		t.Fatal("rewrap did not renew both boxes")
	}
	openDEK := func(sl Sealed) []byte {
		t.Helper()
		dek, err := gcmOpen(v.keys[sl.KeyVersion].Reveal(), sl.WrappedDEK, aad("id", "test", sl.KeyVersion))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { clear(dek) })
		return dek
	}
	if !bytes.Equal(openDEK(before), openDEK(after)) {
		t.Fatal("rewrap replaced the data key")
	}
	a, b := v.keys[1].Reveal(), v.keys[2].Reveal()
	v.Zero()
	for _, raw := range [][]byte{a, b} {
		if !bytes.Equal(raw, make([]byte, KeySize)) {
			t.Fatal("key not wiped")
		}
	}
	if _, err := v.Open("id", "test", after); !errors.Is(err, ErrOpen) {
		t.Fatal("cleared ring still usable")
	}
}
