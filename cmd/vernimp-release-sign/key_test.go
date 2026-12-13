package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
)

func TestProtectedKeyRequiresCorrectPassphrase(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	password := []byte("test-only passphrase")
	sealed, err := sealKey(key, password)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openKey(sealed, password)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("could not round-trip key: %v", err)
	}
	if _, err := openKey(sealed, []byte("incorrect")); !errors.Is(err, errKeyAuth) {
		t.Fatalf("wrong passphrase result: %v", err)
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := openKey(sealed, password); !errors.Is(err, errKeyAuth) {
		t.Fatalf("tampered ciphertext result: %v", err)
	}
}
