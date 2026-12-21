package splitrecovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func redundantTestBoxes(t *testing.T, v *vault.Vault) (Prepared, vault.Sealed, vault.Sealed) {
	t.Helper()
	p := testPrepared()
	var raw [vault.KeySize]byte
	defer clear(raw[:])
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal("could not generate synthetic key")
	}
	key := vault.NewSecret(raw[:])
	defer key.Zero()
	seal := func() vault.Sealed {
		s, err := v.Seal(hex.EncodeToString([]byte(p.Intent.TenantID))+":1", "tenant-kek/v1", key)
		if err != nil {
			t.Fatal("could not generate synthetic envelope")
		}
		return s
	}
	first, second := seal(), seal()
	p.CellEnvelopeSHA256 = redundantTestDigest(t, first)
	return p, first, second
}

func redundantTestDigest(t *testing.T, value any) [32]byte {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal("could not encode synthetic input")
	}
	return sha256.Sum256(body)
}

func redundantTestPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(intentDir(t), "cell.key")
}

func refuseRedundantRead(t *testing.T, ctx context.Context, dir, path string, v *vault.Vault, p Prepared) {
	t.Helper()
	want := error(errRedundantKey)
	if ctx.Err() != nil {
		want = ctx.Err()
	}
	box, sum, err := ReadRedundantKey(ctx, dir, path, v, p)
	if err != want || box.KeyVersion != 0 || box.WrappedDEK != nil || box.Ciphertext != nil || sum != ([32]byte{}) {
		t.Fatal("unconfirmed read returned evidence or an unexpected error")
	}
}

func refuseRedundantWrite(t *testing.T, ctx context.Context, dir, path string, v *vault.Vault, p Prepared, s vault.Sealed) {
	t.Helper()
	want := error(errRedundantKey)
	if ctx.Err() != nil {
		want = ctx.Err()
	}
	if sum, err := WriteRedundantKey(ctx, dir, path, v, p, s); err != want || sum != ([32]byte{}) {
		t.Fatal("unconfirmed write returned a digest or an unexpected error")
	}
}

func TestRedundantKeyRoundTrip(t *testing.T) {
	ctx, v := t.Context(), intentVault(t, 3)
	p, box, other := redundantTestBoxes(t, v)
	dir, path := flipAttempt(t, v, p), redundantTestPath(t)
	intent, prepared := preparedBytes(t, dir, intentFile), preparedBytes(t, dir, preparedFile)
	refuseRedundantRead(t, ctx, dir, path, v, p)
	digest, err := WriteRedundantKey(ctx, dir, path, v, p, box)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > maxEvidenceSize ||
		(runtime.GOOS != "windows" && before.Mode().Perm() != 0600) {
		t.Fatal("invalid key file metadata")
	}
	raw := preparedBytes(t, filepath.Dir(path), "cell.key")
	body, err := json.Marshal(redundantKeyEnvelope{
		Format: "offline-split-redundant-key-v1", KeyVersion: 3, Ref: p.Intent.IntentRef,
		DirectorySHA256: sha256.Sum256([]byte(dir)), TargetSHA256: sha256.Sum256([]byte(path)),
		PreparedSHA256: redundantTestDigest(t, p), Sealed: box,
	})
	if err != nil || !bytes.Equal(raw, signedIntent(t, v, "offline combined to split redundant cell key v1", body)) ||
		digest != sha256.Sum256(raw) || digest == sha256.Sum256(body) || digest == p.CellEnvelopeSHA256 {
		t.Fatal("wire format or whole-file digest mismatch")
	}
	for _, s := range []vault.Sealed{box, other} {
		refuseRedundantWrite(t, ctx, dir, path, v, p, s)
		got, sum, err := ReadRedundantKey(ctx, dir, path, v, p)
		if err != nil || digest != sum || got.KeyVersion != box.KeyVersion || !bytes.Equal(got.WrappedDEK, box.WrappedDEK) ||
			!bytes.Equal(got.Ciphertext, box.Ciphertext) || redundantTestDigest(t, box) != p.CellEnvelopeSHA256 {
			t.Fatal("sealed copy changed or caller's envelope modified")
		}
		clear(got.Ciphertext)
		clear(got.WrappedDEK)
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) ||
		!bytes.Equal(raw, preparedBytes(t, filepath.Dir(path), "cell.key")) ||
		!bytes.Equal(intent, preparedBytes(t, dir, intentFile)) || !bytes.Equal(prepared, preparedBytes(t, dir, preparedFile)) {
		t.Fatal("evidence was modified on re-entry")
	}
	checkIntentFiles(t, filepath.Dir(path), "cell.key")
	checkIntentFiles(t, dir, intentFile, preparedFile)
	w := testFlip(t)
	w.Ref.Prepared = p
	w.Ref.RedundantKeyPathSHA256 = sha256.Sum256([]byte(path))
	w.Ref.RedundantKeySHA256 = digest
	if err := WriteFlipWitness(ctx, dir, v, w); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadFlipWitness(ctx, dir, v, w.Ref); err != nil || got != w {
		t.Fatal("flip reference did not bind the redundant key evidence")
	}
}

func TestRedundantKeyRequiresExactPreparation(t *testing.T) {
	ctx, v := t.Context(), intentVault(t, 1)
	p, box, other := redundantTestBoxes(t, v)
	dir, path := preparedAttempt(t, v, p.Intent), redundantTestPath(t)
	refuseRedundantWrite(t, ctx, dir, path, v, p, box)
	if err := WritePrepared(ctx, dir, v, p); err != nil {
		t.Fatal(err)
	}
	// Same key under the same installation, but freshly sealed bytes.
	refuseRedundantWrite(t, ctx, dir, path, v, p, other)
	changed := p
	changed.CellEnvelopeSHA256 = redundantTestDigest(t, other)
	refuseRedundantWrite(t, ctx, dir, path, v, changed, other)
	checkIntentFiles(t, filepath.Dir(path))
	if _, err := WriteRedundantKey(ctx, dir, path, v, p, box); err != nil {
		t.Fatal(err)
	}
	refuseRedundantRead(t, ctx, dir, path, v, changed)
	refuseRedundantRead(t, ctx, flipAttempt(t, v, p), path, v, p)
	for name, change := range map[string]func(*Prepared){
		"attempt":      func(q *Prepared) { q.Intent.AttemptID = "split_" + strings.Repeat("1", 24) },
		"approval":     func(q *Prepared) { q.Intent.ApprovalID = "apv_" + strings.Repeat("2", 24) },
		"installation": func(q *Prepared) { q.Intent.InstallationID = foreign },
		"cell":         func(q *Prepared) { q.Intent.CellInstanceID = foreign },
		"tenant":       func(q *Prepared) { q.Intent.TenantID = otherID },
		"name":         func(q *Prepared) { q.Intent.TenantName += " II" },
		"H":            func(q *Prepared) { q.Intent.ChainHead.Hash = strings.Repeat("1", 64) },
		"B":            func(q *Prepared) { q.CombinedHead.Hash = strings.Repeat("2", 64) },
		"Q":            func(q *Prepared) { q.PlatformHead.Hash = strings.Repeat("3", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			change(&q)
			refuseRedundantRead(t, ctx, dir, path, v, q)
			refuseRedundantWrite(t, ctx, dir, redundantTestPath(t), v, q, box)
		})
	}
	if err := os.Rename(filepath.Join(dir, preparedFile), filepath.Join(dir, "old-prepared")); err != nil {
		t.Fatal(err)
	}
	refuseRedundantRead(t, ctx, dir, path, v, p)
	// Replace only the synthetic preparation with a valid different Q, at
	// the same attempt path and with exactly the same encrypted envelope.
	changed = p
	changed.PlatformHead.Hash = strings.Repeat("3", 64)
	if err := WritePrepared(ctx, dir, v, changed); err != nil {
		t.Fatal(err)
	}
	refuseRedundantRead(t, ctx, dir, path, v, changed)
	refuseRedundantRead(t, ctx, dir, path, v, p)
}

func TestRedundantKeyBoxShape(t *testing.T) {
	v := intentVault(t, 2)
	p, box, _ := redundantTestBoxes(t, v)
	for name, change := range map[string]func(*vault.Sealed){
		"zero version":  func(s *vault.Sealed) { s.KeyVersion = 0 },
		"wrong version": func(s *vault.Sealed) { s.KeyVersion = 1 },
		"empty":         func(s *vault.Sealed) { s.Ciphertext = nil },
		"raw length":    func(s *vault.Sealed) { s.Ciphertext = make([]byte, vault.KeySize) },
		"short DEK":     func(s *vault.Sealed) { s.WrappedDEK = s.WrappedDEK[1:] },
		"long DEK":      func(s *vault.Sealed) { s.WrappedDEK = make([]byte, maxEvidenceSize+1) },
	} {
		t.Run(name, func(t *testing.T) {
			bad, q := box, p
			change(&bad)
			q.CellEnvelopeSHA256 = redundantTestDigest(t, bad)
			dir, path := flipAttempt(t, v, q), redundantTestPath(t)
			refuseRedundantWrite(t, t.Context(), dir, path, v, q, bad)
			checkIntentFiles(t, filepath.Dir(path))
		})
	}
}

func TestRedundantKeyAuthentication(t *testing.T) {
	v := intentVault(t, 1)
	p, box, other := redundantTestBoxes(t, v)
	dir := flipAttempt(t, v, p)
	for _, name := range []string{"tag", "purpose", "version", "format", "target", "preparation", "attempt", "sealed", "duplicate", "extra", "whitespace", "oversize", "short"} {
		t.Run(name, func(t *testing.T) {
			ctx, path := t.Context(), redundantTestPath(t)
			body, err := redundantKeyBody(ctx, dir, path, v, p, box)
			if err != nil {
				t.Fatal(err)
			}
			var env redundantKeyEnvelope
			if err := json.Unmarshal(body, &env); err != nil {
				t.Fatal("invalid synthetic envelope")
			}
			purpose := redundantKeyPurpose
			switch name {
			case "purpose":
				purpose = preparedPurpose
			case "version":
				env.KeyVersion++
			case "format":
				env.Format = preparedFormat
			case "target":
				env.TargetSHA256[0] ^= 1
			case "preparation":
				env.PreparedSHA256[0] ^= 1
			case "attempt":
				env.Ref.AttemptID = "split_" + strings.Repeat("9", 24)
			case "sealed":
				env.Sealed = other
			}
			body, err = json.Marshal(env)
			if err != nil {
				t.Fatal("could not encode synthetic envelope")
			}
			switch name {
			case "duplicate":
				body = append([]byte(`{"KeyVersion":1,`), body[1:]...)
			case "extra":
				body = append([]byte(`{"extra":true,`), body[1:]...)
			case "whitespace":
				body = append(body, '\n')
			}
			raw := signedIntent(t, v, purpose, body)
			switch name {
			case "tag":
				raw[len(raw)-1] ^= 1
			case "oversize":
				raw = make([]byte, maxEvidenceSize+1)
			case "short":
				raw = raw[:sha256.Size]
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			refuseRedundantRead(t, ctx, dir, path, v, p)
			refuseRedundantWrite(t, ctx, dir, path, v, p, box)
			if !bytes.Equal(raw, preparedBytes(t, filepath.Dir(path), redundantKeyFile)) {
				t.Fatal("unconfirmed file replaced")
			}
		})
	}
}

func TestRedundantKeyLocationAndInterruptions(t *testing.T) {
	ctx, v := t.Context(), intentVault(t, 1)
	p, box, _ := redundantTestBoxes(t, v)
	dir, path := flipAttempt(t, v, p), redundantTestPath(t)
	parent := filepath.Dir(path)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuseRedundantWrite(t, cancelled, dir, path, v, p, box)
	sep := string(filepath.Separator)
	for _, bad := range []string{
		"cell.key", path + ".bak", filepath.Join(parent, "CELL.KEY"), parent + sep + "." + sep + "cell.key",
		filepath.Join(parent, "missing", "cell.key"), parent + "\x00" + sep + "cell.key",
	} {
		refuseRedundantWrite(t, ctx, dir, bad, v, p, box)
		refuseRedundantRead(t, ctx, dir, bad, v, p)
	}
	wrong := intentVault(t, 1)
	for _, bad := range []*vault.Vault{nil, wrong, intentVault(t, 0)} {
		refuseRedundantWrite(t, ctx, dir, path, bad, p, box)
	}
	checkIntentFiles(t, parent)
	if _, err := WriteRedundantKey(ctx, dir, path, v, p, box); err != nil {
		t.Fatal(err)
	}
	refuseRedundantRead(t, cancelled, dir, path, v, p)
	refuseRedundantRead(t, ctx, dir, path, wrong, p)
	copyPath := redundantTestPath(t)
	raw := preparedBytes(t, parent, redundantKeyFile)
	if err := os.WriteFile(copyPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	refuseRedundantRead(t, ctx, dir, copyPath, v, p)
	pending := filepath.Join(parent, redundantKeyPending)
	if err := os.Rename(path, pending); err != nil {
		t.Fatal(err)
	}
	refuseRedundantRead(t, ctx, dir, path, v, p)
	refuseRedundantWrite(t, ctx, dir, path, v, p, box)
	checkIntentFiles(t, parent, redundantKeyPending)
	if !bytes.Equal(raw, preparedBytes(t, parent, redundantKeyPending)) {
		t.Fatal("pending file modified")
	}
	// Model a crash after the exclusive link but before stage cleanup.
	if err := os.Link(pending, path); err != nil {
		t.Fatal(err)
	}
	if _, sum, err := ReadRedundantKey(ctx, dir, path, v, p); err != nil || sum != sha256.Sum256(raw) {
		t.Fatal("published file could not be inspected independently of abandoned stage")
	}
	refuseRedundantWrite(t, ctx, dir, path, v, p, box)
	checkIntentFiles(t, parent, redundantKeyPending, redundantKeyFile)
}

func TestRedundantKeyExclusivePublication(t *testing.T) {
	ctx, v := t.Context(), intentVault(t, 1)
	p, box, _ := redundantTestBoxes(t, v)
	dir, path := flipAttempt(t, v, p), redundantTestPath(t)
	type outcome struct {
		digest [32]byte
		err    error
	}
	start := make(chan struct{})
	results := make(chan outcome, 2)
	for range 2 {
		go func() {
			<-start
			sum, err := WriteRedundantKey(ctx, dir, path, v, p, box)
			results <- outcome{sum, err}
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first.err != nil {
		first, second = second, first
	}
	if first.err != nil || second.err != errRedundantKey || second.digest != ([32]byte{}) {
		t.Fatal("expected exactly one confirmed publisher")
	}
	if _, digest, err := ReadRedundantKey(ctx, dir, path, v, p); err != nil || digest != first.digest {
		t.Fatal("winning publication was not preserved")
	}
}

func TestRedundantKeyPrivateEntries(t *testing.T) {
	ctx, v := t.Context(), intentVault(t, 1)
	p, box, _ := redundantTestBoxes(t, v)
	dir, path := flipAttempt(t, v, p), redundantTestPath(t)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	refuseRedundantRead(t, ctx, dir, path, v, p)
	refuseRedundantWrite(t, ctx, dir, path, v, p, box)
	if runtime.GOOS == "windows" {
		for _, bad := range []string{`\\server\share\cell.key`, `\\?\C:\test\cell.key`, `C:\test.\cell.key`, `C:\test:stream\cell.key`} {
			if validRedundantKeyDir(filepath.Dir(bad)) {
				t.Fatal("non-local or ambiguous Windows target accepted")
			}
		}
	} else {
		path = redundantTestPath(t)
		parent := filepath.Dir(path)
		if err := os.Chmod(parent, 0755); err != nil {
			t.Fatal(err)
		}
		refuseRedundantWrite(t, ctx, dir, path, v, p, box)
		if err := os.Chmod(parent, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := WriteRedundantKey(ctx, dir, path, v, p, box); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		refuseRedundantRead(t, ctx, dir, path, v, p)
	}
}
