package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const canary = "CANARY-9f3a1c77-not-a-real-secret"

func testVault(t *testing.T) *Vault {
	t.Helper()
	k := bytes.Repeat([]byte{7}, KeySize)
	v, err := New(1, k)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSealOpenRoundTrip(t *testing.T) {
	v := testVault(t)
	sl, err := v.Seal("cert-1", "private-key", SecretString(canary))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sl.Ciphertext, []byte(canary)) || bytes.Contains(sl.WrappedDEK, []byte(canary)) {
		t.Fatal("plaintext visible in sealed form")
	}
	got, err := v.Open("cert-1", "private-key", sl)
	if err != nil || string(got.Reveal()) != canary {
		t.Fatalf("open: %v", err)
	}
}

func TestWrongAssociatedDataFailsToOpen(t *testing.T) {
	v := testVault(t)
	sl, err := v.Seal("cert-1", "private-key", SecretString(canary))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][2]string{
		"other object":  {"cert-2", "private-key"},
		"other purpose": {"cert-1", "api-token"},
	}
	for name, c := range cases {
		if _, err := v.Open(c[0], c[1], sl); !errors.Is(err, ErrOpen) {
			t.Errorf("%s: expected ErrOpen, got %v", name, err)
		}
	}
	wrongVersion := sl
	wrongVersion.KeyVersion = 2
	if _, err := v.Open("cert-1", "private-key", wrongVersion); !errors.Is(err, ErrOpen) {
		t.Errorf("wrong key version: expected ErrOpen, got %v", err)
	}
	other, _ := New(1, bytes.Repeat([]byte{9}, KeySize))
	if _, err := other.Open("cert-1", "private-key", sl); !errors.Is(err, ErrOpen) {
		t.Errorf("wrong key: expected ErrOpen, got %v", err)
	}
	tampered := sl
	tampered.Ciphertext = append([]byte(nil), sl.Ciphertext...)
	tampered.Ciphertext[len(tampered.Ciphertext)-1] ^= 1
	if _, err := v.Open("cert-1", "private-key", tampered); !errors.Is(err, ErrOpen) {
		t.Errorf("tampered: expected ErrOpen, got %v", err)
	}
}

func TestRewrapMovesToCurrentKeyVersion(t *testing.T) {
	old := bytes.Repeat([]byte{1}, KeySize)
	v, _ := New(1, old)
	sl, _ := v.Seal("o", "p", SecretString(canary))
	v2, _ := New(2, bytes.Repeat([]byte{2}, KeySize))
	if err := v2.AddKey(1, old); err != nil {
		t.Fatal(err)
	}
	re, err := v2.Rewrap("o", "p", sl)
	if err != nil || re.KeyVersion != 2 {
		t.Fatalf("rewrap: %v v=%d", err, re.KeyVersion)
	}
	got, err := v2.Open("o", "p", re)
	if err != nil || string(got.Reveal()) != canary {
		t.Fatal("cannot open after rewrap")
	}
	// the old-only vault can no longer open the re-wrapped value
	if _, err := v.Open("o", "p", re); err == nil {
		t.Fatal("old vault opened new version")
	}
}

func TestLoadAcceptsRawAndHexKeyFiles(t *testing.T) {
	dir := t.TempDir()
	raw := filepath.Join(dir, "raw")
	hexf := filepath.Join(dir, "hex")
	_ = os.WriteFile(raw, bytes.Repeat([]byte{5}, KeySize), 0o600)
	_ = os.WriteFile(hexf, []byte(strings.Repeat("05", KeySize)+"\n"), 0o600)
	a, err := Load(raw, 1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Load(hexf, 1)
	if err != nil {
		t.Fatal(err)
	}
	sl, _ := a.Seal("o", "p", SecretString("x"))
	if _, err := b.Open("o", "p", sl); err != nil {
		t.Fatal("raw and hex key files must give the same key")
	}
	bad := filepath.Join(dir, "bad")
	_ = os.WriteFile(bad, []byte("short"), 0o600)
	if _, err := Load(bad, 1); err == nil {
		t.Fatal("expected error for short key")
	}
}

func TestSecretNeverAppearsInOutput(t *testing.T) {
	s := SecretString(canary)
	outputs := []string{
		fmt.Sprint(s), fmt.Sprintf("%v", s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s),
		fmt.Sprintf("%s", s), fmt.Sprintf("%q", s), fmt.Sprintf("%x", s), fmt.Sprintf("%d", s),
		fmt.Sprintf("%v", struct{ S Secret }{s}), fmt.Sprintf("%+v", &struct{ S Secret }{s}),
		fmt.Sprintf("%v", []Secret{s}), fmt.Sprintf("%v", map[string]Secret{"k": s}),
	}
	for i, o := range outputs {
		if strings.Contains(o, canary) {
			t.Errorf("output %d leaks the canary: %s", i, o)
		}
	}
	if _, err := json.Marshal(s); !errors.Is(err, ErrSecretSerialised) {
		t.Errorf("json.Marshal: %v", err)
	}
	if _, err := json.Marshal(struct{ S Secret }{s}); err == nil {
		t.Error("json.Marshal of struct holding Secret must fail")
	}
	if _, err := s.MarshalText(); err == nil {
		t.Error("MarshalText must fail")
	}
	var back Secret
	if err := json.Unmarshal([]byte(`"x"`), &back); err == nil {
		t.Error("UnmarshalJSON must fail")
	}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("msg", "k", s)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("msg", "k", s)
	if strings.Contains(buf.String(), canary) {
		t.Errorf("slog leaked: %s", buf.String())
	}
}

func TestContainsSecret(t *testing.T) {
	s := SecretString(canary)
	if !ContainsSecret(s) || !ContainsSecret(&s) || !ContainsSecret(map[string]any{"a": []any{s}}) {
		t.Fatal("must detect nested secrets")
	}
	// typed containers, unexported fields and slog groups are searched too
	for i, v := range []any{
		map[string]Secret{"a": s}, []Secret{s}, struct{ hidden Secret }{s}, &struct{ S *Secret }{&s},
		slog.Group("g", slog.String("a", "b"), slog.Any("k", s)).Value, slog.AnyValue(s),
	} {
		if !ContainsSecret(v) {
			t.Errorf("case %d: secret not detected", i)
		}
	}
	if ContainsSecret("plain") || ContainsSecret(nil) || ContainsSecret(map[string]any{"a": 1}) {
		t.Fatal("false positive")
	}
}

// A keyed digest recognises a value again and tells a holder of the stored
// digest nothing without the key: it is not the plain hash, it differs per
// purpose and per key, and it is stable for one key.
func TestKeyedDigestNeedsTheKey(t *testing.T) {
	v := testVault(t)
	data := []byte("/api/v1/approvals\n{\"password\":\"" + canary + "\"}")
	a, err := v.MAC("idempotent request", data)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := v.MAC("idempotent request", data)
	if !bytes.Equal(a, b) || len(a) != 32 {
		t.Fatalf("not stable or not 32 bytes: %x %x", a, b)
	}
	plain := sha256.Sum256(data)
	if bytes.Equal(a, plain[:]) {
		t.Fatal("the keyed digest is the plain hash")
	}
	if other, _ := v.MAC("something else", data); bytes.Equal(a, other) {
		t.Error("two purposes give one digest")
	}
	k2 := make([]byte, KeySize)
	k2[0] = 1
	v2, err := New(1, k2)
	if err != nil {
		t.Fatal(err)
	}
	if other, _ := v2.MAC("idempotent request", data); bytes.Equal(a, other) {
		t.Error("two keys give one digest")
	}
	if _, err := v.MAC("", data); err == nil {
		t.Error("a digest without a purpose was made")
	}
}
