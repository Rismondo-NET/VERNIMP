package approval

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"math"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Lexical fixtures only. No directory needs to exist.
func handoffDir() string {
	if filepath.Separator == '\\' {
		return `X:\Synthetic data\Übergabe\attempt`
	}
	return "/Synthetic data/Übergabe/attempt"
}

func sealHandoff(t *testing.T, v *vault.Vault, ref SplitOrderRef, dir string) ([]byte, vault.Secret) {
	t.Helper()
	body, tag, err := SealSplitHandoff(v, ref, dir)
	t.Cleanup(tag.Zero)
	if err != nil || len(body) == 0 || len(body) > 2048 || tag.Len() != sha256.Size {
		t.Fatal("valid handoff did not seal")
	}
	return body, tag
}

func refuseHandoffSeal(t *testing.T, v *vault.Vault, ref SplitOrderRef, dir string) {
	t.Helper()
	body, tag, err := SealSplitHandoff(v, ref, dir)
	defer tag.Zero()
	if err != ErrInvalid || body != nil || !tag.IsZero() {
		t.Fatal("incorrect handoff seal failure")
	}
}

func refuseHandoff(t *testing.T, v *vault.Vault, pins SplitOrderRef, dir string, body []byte, tag vault.Secret) {
	t.Helper()
	got, err := OpenSplitHandoff(v, pins.InstallationID, pins.AttemptID, dir, body, tag)
	if err != ErrInvalid || got != (SplitOrderRef{}) {
		t.Fatal("bad handoff yielded a reference or unexpected error")
	}
}

func TestSplitHandoffContract(t *testing.T) {
	v := orderVault(t, 7, nil)
	o, ref := orderFixture(t)
	dir := handoffDir()
	orderBody, orderTag := sealOrder(t, v, o)
	body, tag := sealHandoff(t, v, ref, dir)
	want := []byte(`{"Format":"offline-split-handoff-v1","KeyVersion":7,"DirectorySHA256":` +
		store.JSONString(sha256.Sum256([]byte(dir))) + `,"Ref":` + store.JSONString(ref) + `}`)
	exact := orderTestTag(t, v, "offline combined to split coordinator handoff v1", want)
	if !bytes.Equal(body, want) || !hmac.Equal(tag.Reveal(), exact.Reveal()) || bytes.Contains(body, []byte("Synthetic data")) {
		t.Fatal("unexpected handoff encoding or MAC")
	}
	second, secondTag := sealHandoff(t, v, ref, dir)
	if !bytes.Equal(second, body) || !hmac.Equal(secondTag.Reveal(), tag.Reveal()) {
		t.Fatal("handoff encoding was not deterministic")
	}
	clear(second)
	secondTag.Zero()
	for range 2 {
		got, err := OpenSplitHandoff(v, ref.InstallationID, ref.AttemptID, dir, body, tag)
		if err != nil || got != ref || !bytes.Equal(body, want) || !hmac.Equal(tag.Reveal(), exact.Reveal()) {
			t.Fatal("handoff did not round trip or borrowed input changed")
		}
		if recovered, err := OpenSplitOrder(v, got, orderBody, orderTag); err != nil || recovered != o {
			t.Fatal("verified handoff did not bind the original order")
		}
	}
	refuseHandoff(t, v, ref, dir, orderBody, orderTag)
	rejectOrder(t, v, ref, body, tag)
	for _, purpose := range []string{splitOrderPurpose, "offline combined to split migration intent v1", "offline combined to split plan preview v1"} {
		refuseHandoff(t, v, ref, dir, body, orderTestTag(t, v, purpose, body))
	}
}

func TestSplitHandoffIndependentPins(t *testing.T) {
	v := orderVault(t, 1, nil)
	o, ref := orderFixture(t)
	dir := handoffDir()
	body, tag := sealHandoff(t, v, ref, dir)
	other := ref
	other.InstallationID = store.NewID("inst")
	refuseHandoff(t, v, other, dir, body, tag)
	other = ref
	other.AttemptID = store.NewID("split")
	refuseHandoff(t, v, other, dir, body, tag)
	refuseHandoff(t, v, SplitOrderRef{}, dir, body, tag)
	refuseHandoff(t, v, ref, dir+"-other", body, tag)
	refuseHandoff(t, v, ref, strings.ToUpper(dir), body, tag)

	// A distinct, well-shaped reference can be authenticated for the same
	// pins; only OpenSplitOrder can match its remaining fields to the order.
	orderBody, orderTag := sealOrder(t, v, o)
	for name, change := range map[string]func(*SplitOrderRef){
		"approval": func(r *SplitOrderRef) { r.ApprovalID = store.NewID("apv") },
		"digest":   func(r *SplitOrderRef) { r.Digest = strings.Repeat("e", 64) },
		"head":     func(r *SplitOrderRef) { r.ChainHead.Hash = strings.Repeat("e", 64) },
		"position": func(r *SplitOrderRef) { r.ChainHead.Seq++; r.ChainHead.Rows++ },
	} {
		t.Run(name, func(t *testing.T) {
			r := ref
			change(&r)
			b, m := sealHandoff(t, v, r, dir)
			refuseHandoff(t, v, ref, dir, b, tag)
			refuseHandoff(t, v, ref, dir, body, m)
			got, err := OpenSplitHandoff(v, ref.InstallationID, ref.AttemptID, dir, b, m)
			if err != nil || got != r {
				t.Fatal("wrong handoff reference returned")
			}
			rejectOrder(t, v, got, orderBody, orderTag)
		})
	}
}

func TestSplitHandoffDirectory(t *testing.T) {
	v := orderVault(t, 1, nil)
	_, ref := orderFixture(t)
	dir, sep := handoffDir(), string(filepath.Separator)
	root := filepath.VolumeName(dir) + sep
	invalid := []string{"", ".", "relative", root, dir + sep, dir + sep + ".", dir + sep + ".." + sep + "attempt",
		dir + sep + sep + "sub", dir + " ", dir + "\x00x", dir + "\nx", dir + "\xff", root + strings.Repeat("a", 16<<10)}
	if filepath.Separator == '\\' {
		invalid = append(invalid, `X:attempt`, `X:/attempt`, `\\server\share\attempt`, `\\?\X:\attempt`,
			`\\.\X:\attempt`, `X:\NUL\attempt`, `X:\alias.\attempt`, `X:\alias \attempt`, `X:\attempt:stream`, `1:\attempt`)
	}
	for _, bad := range invalid {
		refuseHandoffSeal(t, v, ref, bad)
		// Authenticating even the exact hash of a bad directory cannot permit it.
		b := []byte(store.JSONString(splitHandoffEnvelope{splitHandoffFormat, 1, sha256.Sum256([]byte(bad)), ref}))
		refuseHandoff(t, v, ref, bad, b, orderTestTag(t, v, splitHandoffPurpose, b))
	}
}

func TestSplitHandoffInvalidReference(t *testing.T) {
	v := orderVault(t, 1, nil)
	_, ref := orderFixture(t)
	dir := handoffDir()
	for name, change := range map[string]func(*SplitOrderRef){
		"installation prefix": func(r *SplitOrderRef) { r.InstallationID = store.NewID("tenant") },
		"attempt prefix":      func(r *SplitOrderRef) { r.AttemptID = store.NewID("apv") },
		"approval prefix":     func(r *SplitOrderRef) { r.ApprovalID = store.NewID("split") },
		"missing approval":    func(r *SplitOrderRef) { r.ApprovalID = "" },
		"noncanonical ID":     func(r *SplitOrderRef) { r.InstallationID = "inst_" + strings.Repeat("A", 24) },
		"short ID":            func(r *SplitOrderRef) { r.AttemptID = r.AttemptID[:len(r.AttemptID)-1] },
		"zero digest":         func(r *SplitOrderRef) { r.Digest = audit.GenesisHash },
		"short digest":        func(r *SplitOrderRef) { r.Digest = r.Digest[:63] },
		"uppercase digest":    func(r *SplitOrderRef) { r.Digest = strings.Repeat("A", 64) },
		"zero hash":           func(r *SplitOrderRef) { r.ChainHead.Hash = audit.GenesisHash },
		"uppercase hash":      func(r *SplitOrderRef) { r.ChainHead.Hash = strings.Repeat("C", 64) },
		"bad hash":            func(r *SplitOrderRef) { r.ChainHead.Hash = strings.Repeat("g", 64) },
		"row count":           func(r *SplitOrderRef) { r.ChainHead.Rows++ },
		"no H0":               func(r *SplitOrderRef) { r.ChainHead.Seq, r.ChainHead.Rows = 3, 3 },
		"no backup room":      func(r *SplitOrderRef) { r.ChainHead.Seq, r.ChainHead.Rows = math.MaxInt-1, math.MaxInt-1 },
	} {
		t.Run(name, func(t *testing.T) {
			r := ref
			change(&r)
			refuseHandoffSeal(t, v, r, dir)
			b := []byte(store.JSONString(splitHandoffEnvelope{splitHandoffFormat, 1, sha256.Sum256([]byte(dir)), r}))
			refuseHandoff(t, v, r, dir, b, orderTestTag(t, v, splitHandoffPurpose, b))
		})
	}
}

func TestSplitHandoffStrictBytes(t *testing.T) {
	v := orderVault(t, 1, nil)
	_, ref := orderFixture(t)
	dir := handoffDir()
	body, tag := sealHandoff(t, v, ref, dir)
	text := string(body)
	for name, altered := range map[string]string{
		"empty":          "",
		"truncated":      text[:len(text)-1],
		"oversize":       text + strings.Repeat(" ", 2049-len(text)),
		"version":        strings.Replace(text, `"KeyVersion":1`, `"KeyVersion":2`, 1),
		"format":         strings.Replace(text, splitHandoffFormat, splitOrderFormat, 1),
		"unknown":        `{"Phase":1,` + text[1:],
		"duplicate":      `{"KeyVersion":1,` + text[1:],
		"case alias":     strings.Replace(text, `"Ref"`, `"ref"`, 1),
		"escape":         strings.Replace(text, `"Ref"`, `"\u0052ef"`, 1),
		"whitespace":     text + "\n",
		"trailing value": text + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			if altered == text {
				t.Fatal("fixture did not change")
			}
			b := []byte(altered)
			refuseHandoff(t, v, ref, dir, b, orderTestTag(t, v, splitHandoffPurpose, b))
		})
	}
	refuseHandoff(t, v, ref, dir, body, vault.Secret{})
	for _, size := range []int{31, 32, 33} {
		raw := make([]byte, size)
		copy(raw, tag.Reveal())
		if size == 32 {
			raw[0] ^= 1
		}
		bad := vault.NewSecret(raw)
		clear(raw)
		defer bad.Zero()
		refuseHandoff(t, v, ref, dir, body, bad)
	}
}

func TestSplitHandoffInstallationKey(t *testing.T) {
	key := make([]byte, vault.KeySize)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		t.Fatal("test key generation failed")
	}
	v := orderVault(t, 7, key)
	_, ref := orderFixture(t)
	dir := handoffDir()
	body, tag := sealHandoff(t, v, ref, dir)
	refuseHandoff(t, orderVault(t, 8, key), ref, dir, body, tag)
	refuseHandoff(t, orderVault(t, 7, nil), ref, dir, body, tag)
	v.Zero()
	for _, invalid := range []*vault.Vault{nil, {}, orderVault(t, 0, key), v} {
		refuseHandoffSeal(t, invalid, ref, dir)
		refuseHandoff(t, invalid, ref, dir, body, tag)
	}
}
