package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/argon2"
)

const keyHeader = "VERNIMP encrypted Ed25519 seed v1\n"
const saltSize = 16
const nonceSize = 12

var errKeyAuth = errors.New("could not authenticate key file with this passphrase")

func keyCipher(passphrase, salt []byte) (cipher.AEAD, error) {
	derived := argon2.IDKey(passphrase, salt, 3, 64*1024, 4, 32)
	defer clear(derived)
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealKey(key ed25519.PrivateKey, passphrase []byte) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize || len(passphrase) == 0 {
		return nil, errors.New("invalid key or empty passphrase")
	}
	header := append([]byte(keyHeader), make([]byte, saltSize+nonceSize)...)
	salt, nonce := header[len(keyHeader):len(keyHeader)+saltSize], header[len(keyHeader)+saltSize:]
	if _, err := rand.Read(header[len(keyHeader):]); err != nil {
		return nil, err
	}
	gcm, err := keyCipher(passphrase, salt)
	if err != nil {
		return nil, err
	}
	seed := key.Seed()
	defer clear(seed)
	return append(header, gcm.Seal(nil, nonce, seed, header)...), nil
}

func openKey(raw, passphrase []byte) (ed25519.PrivateKey, error) {
	end := len(keyHeader) + saltSize + nonceSize
	if len(raw) != end+ed25519.SeedSize+16 || !bytes.HasPrefix(raw, []byte(keyHeader)) {
		return nil, errors.New("invalid encrypted key file format")
	}
	salt, nonce := raw[len(keyHeader):len(keyHeader)+saltSize], raw[len(keyHeader)+saltSize:end]
	gcm, err := keyCipher(passphrase, salt)
	if err != nil {
		return nil, err
	}
	seed, err := gcm.Open(nil, nonce, raw[end:], raw[:end])
	if err != nil {
		return nil, errKeyAuth
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}
