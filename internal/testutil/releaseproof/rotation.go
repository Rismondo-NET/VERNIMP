// Package releaseproof makes publisher trust fixtures with test-only keys.
package releaseproof

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

type Rotations struct {
	Pins                     updates.Pins
	Previous, Active, Future *updates.Rotation
	WrongSigner              *updates.Rotation
	key                      ed25519.PrivateKey
}

func NewRotations(t *testing.T) Rotations {
	t.Helper()
	initial, initialKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(initialKey)
	recovery, recoveryKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(recoveryKey)
	publisher, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(key) })
	makeRotation := func(generation uint32, signer ed25519.PrivateKey) *updates.Rotation {
		t.Helper()
		r, err := updates.SignRotation(generation, publisher, signer)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	return Rotations{
		Pins:     updates.Pins{Schema: 1, Publisher: hex.EncodeToString(initial), Recovery: hex.EncodeToString(recovery)},
		Previous: makeRotation(2, recoveryKey), Active: makeRotation(3, recoveryKey),
		Future: makeRotation(4, recoveryKey), WrongSigner: makeRotation(3, initialKey), key: key,
	}
}

func (r Rotations) Sign(t *testing.T, id updates.ReleaseIdentity, manifest string, rotation *updates.Rotation) *updates.Signature {
	t.Helper()
	s, err := updates.SignRelease(id, manifest, r.key, rotation)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
