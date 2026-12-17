package keystore

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The header doubles as the authenticated purpose. Format 1 uses the same
// envelope and 60-byte wrapped DEK as tenant_keys. One authenticated payload
// commits to the entire ordered history, not just individual records.
const (
	recoveryHeader = "vernimp/tenant-recovery/v1\x00"
	wrappedSize    = 12 + vault.KeySize + 16
	recordSize     = 4 + vault.KeySize
)

var ErrRecovery = errors.New("keystore: invalid recovery package, tenant or code")

// CreateRecoveryPackage generates the code; there is deliberately no password
// argument. Return the code only after all recovery timestamps commit. The
// caller must deliver it separately and Zero it immediately afterwards.
func (k *Keystore) CreateRecoveryPackage(ctx context.Context, platform *store.DB, id string) ([]byte, vault.Secret, error) {
	code, err := randomKey()
	if err != nil {
		return nil, vault.Secret{}, err
	}
	var data []byte
	err = platform.Tx(ctx, func(tx *sql.Tx) error {
		keys, err := k.readKeys(ctx, tx, id)
		if err != nil {
			return err
		}
		defer keys.zero()
		data, err = encodeRecovery(id, keys, code)
		if err != nil {
			return err
		}
		now := k.Clock.Now()
		for _, item := range keys {
			if err := store.RecordTenantRecovery(ctx, tx, id, item.version, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		code.Zero()
		return nil, vault.Secret{}, err
	}
	return data, code, nil
}

func encodeRecovery(id string, keys keySet, code vault.Secret) ([]byte, error) {
	v, err := vault.New(1, code.Reveal())
	if err != nil {
		return nil, err
	}
	defer v.Zero()
	body := vault.NewSecret(make([]byte, len(keys)*recordSize))
	defer body.Zero()
	for i, item := range keys {
		p := body.Reveal()[i*recordSize:]
		binary.BigEndian.PutUint32(p, item.version)
		copy(p[4:], item.key.Reveal())
	}
	sl, err := v.Seal(hex.EncodeToString([]byte(id)), recoveryHeader, body)
	if err != nil {
		return nil, err
	}
	data := append([]byte(recoveryHeader), sl.WrappedDEK...)
	return append(data, sl.Ciphertext...), nil
}

// OpenRecoveryPackage authenticates against the expected tenant, never an ID
// supplied by the package. It does not modify the platform or consume the code.
func OpenRecoveryPackage(id string, data []byte, code vault.Secret) (*vault.Vault, error) {
	const start = len(recoveryHeader)
	const overhead = start + wrappedSize + 12 + 16 // header, wrapped DEK, payload nonce and tag
	if id == "" || code.Len() != vault.KeySize || len(data) < overhead+recordSize ||
		(len(data)-overhead)%recordSize != 0 || string(data[:start]) != recoveryHeader {
		return nil, ErrRecovery
	}
	v, err := vault.New(1, code.Reveal())
	if err != nil {
		return nil, ErrRecovery
	}
	defer v.Zero()
	body, err := v.Open(hex.EncodeToString([]byte(id)), recoveryHeader, vault.Sealed{
		KeyVersion: 1, WrappedDEK: data[start : start+wrappedSize], Ciphertext: data[start+wrappedSize:],
	})
	if err != nil {
		return nil, ErrRecovery
	}
	defer body.Zero()
	if body.Len() == 0 || body.Len()%recordSize != 0 {
		return nil, ErrRecovery
	}
	keys := make(keySet, body.Len()/recordSize)
	defer keys.zero()
	var last uint32
	for i := range keys {
		p := body.Reveal()[i*recordSize:][:recordSize]
		version := binary.BigEndian.Uint32(p)
		if version <= last {
			return nil, ErrRecovery
		}
		keys[i] = tenantKey{version, vault.NewSecret(p[4:])}
		last = version
	}
	return keys.build()
}
