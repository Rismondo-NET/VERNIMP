package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// KeySize is the size of the key-encryption key and of every data key.
const KeySize = 32

// ErrOpen is returned when a sealed value cannot be opened (wrong key, wrong
// associated data, or tampering). It deliberately says nothing more.
var ErrOpen = errors.New("vault: cannot open sealed value")

// Sealed is the stored form of a secret: the data key wrapped by the KEK and
// the secret encrypted by the data key. Neither part is useful alone.
type Sealed struct {
	KeyVersion uint32
	WrappedDEK []byte // nonce || AES-256-GCM(KEK, dek)
	Ciphertext []byte // nonce || AES-256-GCM(dek, plaintext)
}

// Vault seals and opens secrets. Create it with New or Load.
type Vault struct {
	keys    map[uint32]Secret
	current uint32
}

// New builds a vault from an explicit key (used by tests and by Load).
func New(version uint32, kek []byte) (*Vault, error) {
	if len(kek) != KeySize {
		return nil, fmt.Errorf("vault: key-encryption key must be %d bytes, got %d", KeySize, len(kek))
	}
	return &Vault{keys: map[uint32]Secret{version: NewSecret(kek)}, current: version}, nil
}

// Load reads the key-encryption key from path. The file holds exactly 32 raw
// bytes or 64 hex characters (with optional trailing newline). In production
// systemd LoadCredential provides the file.
func Load(path string, version uint32) (*Vault, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("vault: read key file: %w", err)
	}
	if len(raw) != KeySize {
		txt := strings.TrimSpace(string(raw))
		dec, derr := hex.DecodeString(txt)
		if derr != nil || len(dec) != KeySize {
			return nil, fmt.Errorf("vault: key file must hold %d raw bytes or %d hex characters", KeySize, KeySize*2)
		}
		raw = dec
	}
	return New(version, raw)
}

// AddKey registers a key without changing the current version. Registering
// identical bytes again is a no-op; a version cannot be rebound to another key.
func (v *Vault) AddKey(version uint32, kek []byte) error {
	if len(kek) != KeySize {
		return errors.New("vault: bad key size")
	}
	if existing, ok := v.keys[version]; ok {
		if !hmac.Equal(existing.Reveal(), kek) {
			return errors.New("vault: key version already registered with a different key")
		}
		return nil
	}
	v.keys[version] = NewSecret(kek)
	return nil
}

// Zero destroys an unpublished or retired vault. The owner must first drain
// all users; like AddKey this must not race readers.
func (v *Vault) Zero() {
	for _, key := range v.keys {
		key.Zero()
	}
	clear(v.keys)
}

// Format keeps even diagnostic formatting from inspecting key material.
func (Vault) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("[redacted]")) }

// MAC returns a keyed digest (HMAC-SHA-256) of data, under a key derived from
// the current key-encryption key for this one purpose. It is for recognising a
// value the server has seen before without storing anything a holder of the
// database alone could test guesses against: a plain hash of a request that
// contains a password is a fast oracle for that password, this is not.
//
// The key-encryption key itself is never used as the MAC key, and a digest for
// one purpose says nothing about another.
func (v *Vault) MAC(purpose string, data []byte) ([]byte, error) {
	kek, ok := v.keys[v.current]
	if !ok || purpose == "" {
		return nil, errors.New("vault: no key or no purpose for a keyed digest")
	}
	key, err := hkdf.Key(sha256.New, kek.Reveal(), nil, "vernimp keyed digest: "+purpose, KeySize)
	if err != nil {
		return nil, fmt.Errorf("vault: derive digest key: %w", err)
	}
	defer zero(key)
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil), nil
}

// CurrentVersion returns the version new secrets are sealed with.
func (v *Vault) CurrentVersion() uint32 { return v.current }

func aad(objectID, purpose string, version uint32) []byte {
	var b bytes.Buffer
	b.WriteString(objectID)
	b.WriteByte(0)
	b.WriteString(purpose)
	b.WriteByte(0)
	var vb [4]byte
	binary.BigEndian.PutUint32(vb[:], version)
	b.Write(vb[:])
	return b.Bytes()
}

func gcmSeal(key, plaintext, ad []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, plaintext, ad), nil
}

func gcmOpen(key, boxed, ad []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	if len(boxed) < g.NonceSize() {
		return nil, ErrOpen
	}
	pt, err := g.Open(nil, boxed[:g.NonceSize()], boxed[g.NonceSize():], ad)
	if err != nil {
		return nil, ErrOpen
	}
	return pt, nil
}

// Seal encrypts s under a fresh data key. objectID and purpose are bound into
// the associated data, so a ciphertext cannot be replayed for another object
// or purpose.
func (v *Vault) Seal(objectID, purpose string, s Secret) (Sealed, error) {
	ad := aad(objectID, purpose, v.current)
	dek := make([]byte, KeySize)
	if _, err := rand.Read(dek); err != nil {
		return Sealed{}, err
	}
	defer zero(dek)
	wrapped, err := gcmSeal(v.keys[v.current].Reveal(), dek, ad)
	if err != nil {
		return Sealed{}, err
	}
	ct, err := gcmSeal(dek, s.Reveal(), ad)
	if err != nil {
		return Sealed{}, err
	}
	return Sealed{KeyVersion: v.current, WrappedDEK: wrapped, Ciphertext: ct}, nil
}

// Open decrypts a sealed value. objectID and purpose must match those used by Seal.
func (v *Vault) Open(objectID, purpose string, sl Sealed) (Secret, error) {
	kek, ok := v.keys[sl.KeyVersion]
	if !ok {
		return Secret{}, ErrOpen
	}
	ad := aad(objectID, purpose, sl.KeyVersion)
	dek, err := gcmOpen(kek.Reveal(), sl.WrappedDEK, ad)
	if err != nil {
		return Secret{}, ErrOpen
	}
	defer zero(dek)
	pt, err := gcmOpen(dek, sl.Ciphertext, ad)
	if err != nil {
		return Secret{}, ErrOpen
	}
	s := NewSecret(pt)
	zero(pt)
	return s, nil
}

// Rewrap keeps the data key, but re-encrypts both boxes because both bind
// the key version. Plaintext stays inside this call and is wiped on return.
func (v *Vault) Rewrap(objectID, purpose string, sl Sealed) (Sealed, error) {
	return v.rewrap(v, objectID, purpose, sl, false)
}

// RewrapTo transfers a sealed value to an independent key ring, preserving its
// data key and binding. Version numbers are local to each ring: equal versions
// still require two fresh boxes. The rings must share no keys, including
// retained versions. Neither ring is modified or merged. Use ResealTo
// across tenant boundaries, where old copies must not share the data key.
func (v *Vault) RewrapTo(target *Vault, objectID, purpose string, sl Sealed) (Sealed, error) {
	return v.transferTo(target, objectID, purpose, sl, false)
}

// ResealTo authenticates the original envelope and generates a new data
// key under the destination ring. This does not revoke the old envelope
// or rotate the credential inside it. The caller must drain both rings.
func (v *Vault) ResealTo(target *Vault, objectID, purpose string, sl Sealed) (Sealed, error) {
	return v.transferTo(target, objectID, purpose, sl, true)
}

func (v *Vault) transferTo(target *Vault, objectID, purpose string, sl Sealed, fresh bool) (Sealed, error) {
	if v == nil || target == nil || v == target || sl.KeyVersion == 0 ||
		v.current == 0 || target.current == 0 ||
		v.keys[v.current].Len() != KeySize || target.keys[target.current].Len() != KeySize ||
		objectID == "" || purpose == "" || strings.ContainsRune(objectID, 0) || strings.ContainsRune(purpose, 0) {
		return Sealed{}, ErrOpen
	}
	// Retained keys count too: a different version must not disguise shared
	// key material in either domain.
	for _, sourceKey := range v.keys {
		for _, targetKey := range target.keys {
			if hmac.Equal(sourceKey.Reveal(), targetKey.Reveal()) {
				return Sealed{}, ErrOpen
			}
		}
	}
	return v.rewrap(target, objectID, purpose, sl, fresh)
}

func (v *Vault) rewrap(target *Vault, objectID, purpose string, sl Sealed, fresh bool) (Sealed, error) {
	kek, ok := v.keys[sl.KeyVersion]
	if !ok {
		return Sealed{}, ErrOpen
	}
	oldAD := aad(objectID, purpose, sl.KeyVersion)
	dek, err := gcmOpen(kek.Reveal(), sl.WrappedDEK, oldAD)
	if err != nil {
		return Sealed{}, ErrOpen
	}
	defer zero(dek)
	if v != target && len(dek) != KeySize {
		return Sealed{}, ErrOpen
	}
	// Authenticate the ciphertext against the source binding before either
	// preserving the data key or sealing under a fresh one.
	pt, err := gcmOpen(dek, sl.Ciphertext, oldAD)
	if err != nil {
		return Sealed{}, ErrOpen
	}
	defer zero(pt)
	if fresh {
		value := NewSecret(pt)
		defer value.Zero()
		result, err := target.Seal(objectID, purpose, value)
		if err != nil {
			return Sealed{}, ErrOpen
		}
		return result, nil
	}
	newAD := aad(objectID, purpose, target.current)
	wrapped, err := gcmSeal(target.keys[target.current].Reveal(), dek, newAD)
	if err != nil {
		return Sealed{}, err
	}
	ct, err := gcmSeal(dek, pt, newAD)
	if err != nil {
		return Sealed{}, err
	}
	return Sealed{KeyVersion: target.current, WrappedDEK: wrapped, Ciphertext: ct}, nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
