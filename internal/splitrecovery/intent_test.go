package splitrecovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func testIntent() Intent {
	return Intent{
		IntentRef:      IntentRef{AttemptID: "split_" + strings.Repeat("a", 24), InstallationID: installation, ApprovalID: "apv_" + strings.Repeat("b", 24)},
		CellInstanceID: cell, TenantID: defaultID, TenantName: "Prüfung & Beispiel", AdminID: "usr_" + strings.Repeat("c", 24),
		ServerVersion: "0.1.36", ChainHead: audit.Head{Seq: 7, Rows: 7, Hash: strings.Repeat("d", 64)},
	}
}

func intentVault(t *testing.T, version uint32) *vault.Vault {
	t.Helper()
	key := make([]byte, vault.KeySize)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(version, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Zero)
	return v
}

func intentDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "attempt")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func checkIntentFiles(t *testing.T, dir string, want ...string) {
	t.Helper()
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != len(want) {
		t.Fatal("unexpected attempt directory contents")
	}
	for n, file := range files {
		if file.Name() != want[n] {
			t.Fatal("unexpected file in attempt directory")
		}
	}
}

func refuseIntent(t *testing.T, dir string, v *vault.Vault, ref IntentRef) {
	t.Helper()
	if got, err := ReadIntent(context.Background(), dir, v, ref); err != errIntent || got != (Intent{}) {
		t.Fatal("unconfirmed intent returned data or an unexpected error")
	}
}

func signedIntent(t *testing.T, v *vault.Vault, purpose string, body []byte) []byte {
	t.Helper()
	tag, err := v.MAC(purpose, body)
	if err != nil {
		t.Fatal(err)
	}
	return append(body, tag...)
}

func intentBody(t *testing.T, env intentEnvelope) []byte {
	t.Helper()
	body, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestIntentRoundTrip(t *testing.T) {
	ctx, dir, v, i := context.Background(), intentDir(t), intentVault(t, 3), testIntent()
	ref := i.IntentRef
	refuseIntent(t, dir, v, ref)
	checkIntentFiles(t, dir)
	if err := WriteIntent(ctx, dir, v, i); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "migration.intent")
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > 16<<10 || (runtime.GOOS != "windows" && before.Mode().Perm() != 0600) {
		t.Fatal("unexpected published intent metadata")
	}
	env := intentEnvelope{Format: "offline-split-intent-v1", KeyVersion: 3, DirectorySHA256: sha256.Sum256([]byte(dir)), Intent: i}
	want := signedIntent(t, v, "offline combined to split migration intent v1", intentBody(t, env))
	changed := i
	changed.TenantID = otherID
	for _, next := range []Intent{i, changed} {
		if err := WriteIntent(ctx, dir, v, next); err != errIntent {
			t.Fatal("existing publication accepted by writer")
		}
		if got, err := ReadIntent(ctx, dir, v, ref); err != nil || got != i {
			t.Fatal("original intent did not survive re-entry")
		}
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) {
			t.Fatal("published intent replaced")
		}
		if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, want) {
			t.Fatal("unexpected intent encoding or MAC")
		}
		checkIntentFiles(t, dir, intentFile)
	}
}

func TestIntentInvalidFields(t *testing.T) {
	v := intentVault(t, 1)
	for name, change := range map[string]func(*Intent){
		"attempt":         func(i *Intent) { i.AttemptID = i.ApprovalID },
		"installation":    func(i *Intent) { i.InstallationID = "" },
		"approval":        func(i *Intent) { i.ApprovalID = "" },
		"approval type":   func(i *Intent) { i.ApprovalID = i.TenantID },
		"cell":            func(i *Intent) { i.CellInstanceID = foreign + "a" },
		"reused instance": func(i *Intent) { i.CellInstanceID = i.InstallationID },
		"tenant":          func(i *Intent) { i.TenantID = i.AdminID },
		"admin":           func(i *Intent) { i.AdminID = i.TenantID },
		"admin case":      func(i *Intent) { i.AdminID = strings.ToUpper(i.AdminID) },
		"name":            func(i *Intent) { i.TenantName = "" },
		"untrimmed":       func(i *Intent) { i.TenantName += " " },
		"invalid utf8":    func(i *Intent) { i.TenantName = "x\xff" },
		"control":         func(i *Intent) { i.TenantName = "x\ny" },
		"version":         func(i *Intent) { i.ServerVersion = " " },
		"null":            func(i *Intent) { i.ServerVersion += "\x00" },
		"sequence":        func(i *Intent) { i.ChainHead.Seq, i.ChainHead.Rows = 0, 0 },
		"rows":            func(i *Intent) { i.ChainHead.Rows++ },
		"genesis":         func(i *Intent) { i.ChainHead.Hash = audit.GenesisHash },
		"hash":            func(i *Intent) { i.ChainHead.Hash = strings.Repeat("G", 64) },
		"text limit":      func(i *Intent) { i.TenantName = strings.Repeat("x", maxEvidenceSize+1) },
		"encoded limit":   func(i *Intent) { i.TenantName = strings.Repeat("&", maxEvidenceSize/4) },
	} {
		t.Run(name, func(t *testing.T) {
			dir, i := intentDir(t), testIntent()
			change(&i)
			if err := WriteIntent(context.Background(), dir, v, i); err != errIntent {
				t.Fatal("invalid intent not refused")
			}
			checkIntentFiles(t, dir)
		})
	}
}

func TestIntentIndependentBindings(t *testing.T) {
	ctx, dir, v, i := context.Background(), intentDir(t), intentVault(t, 1), testIntent()
	if err := WriteIntent(ctx, dir, v, i); err != nil {
		t.Fatal(err)
	}
	attempt, inst, approval := i.IntentRef, i.IntentRef, i.IntentRef
	attempt.AttemptID = "split_" + strings.Repeat("b", 24)
	inst.InstallationID = foreign
	approval.ApprovalID = "apv_" + strings.Repeat("a", 24)
	for _, ref := range []IntentRef{{}, attempt, inst, approval} {
		refuseIntent(t, dir, v, ref)
	}
	refuseIntent(t, dir, intentVault(t, 1), i.IntentRef)
	copyDir := intentDir(t)
	path := filepath.Join(dir, intentFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copyDir, intentFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
	refuseIntent(t, copyDir, v, i.IntentRef)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		refuseIntent(t, dir, v, i.IntentRef)
	}
}

func TestIntentUnavailableInputs(t *testing.T) {
	ctx, dir, v, i := context.Background(), intentDir(t), intentVault(t, 1), testIntent()
	cleared := intentVault(t, 1)
	cleared.Zero()
	for _, bad := range []*vault.Vault{nil, intentVault(t, 0), cleared} {
		if err := WriteIntent(ctx, dir, bad, i); err != errIntent {
			t.Fatal("invalid vault accepted")
		}
		refuseIntent(t, dir, bad, i.IntentRef)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := WriteIntent(cancelled, dir, v, i); err != context.Canceled {
		t.Fatal("write lost cancellation")
	}
	if got, err := ReadIntent(cancelled, dir, v, i.IntentRef); err != context.Canceled || got != (Intent{}) {
		t.Fatal("read lost cancellation")
	}
	for _, bad := range []string{".", filepath.Join(dir, "missing"), dir + string(os.PathSeparator) + "."} {
		if err := WriteIntent(ctx, bad, v, i); err != errIntent {
			t.Fatal("invalid attempt directory accepted")
		}
		refuseIntent(t, bad, v, i.IntentRef)
	}
	checkIntentFiles(t, dir)
	if err := os.Mkdir(filepath.Join(dir, intentFile), 0700); err != nil {
		t.Fatal(err)
	}
	refuseIntent(t, dir, v, i.IntentRef)
	if err := WriteIntent(ctx, dir, v, i); err != errIntent {
		t.Fatal("non-regular target accepted")
	}
	checkIntentFiles(t, dir, intentFile)
}

func TestIntentCorruptOrNoncanonical(t *testing.T) {
	v, i := intentVault(t, 1), testIntent()
	for _, name := range []string{"tag", "truncated", "short", "oversized", "purpose", "unknown", "duplicate", "whitespace", "alias", "format", "version", "cell", "head"} {
		t.Run(name, func(t *testing.T) {
			dir := intentDir(t)
			env := intentEnvelope{Format: intentFormat, KeyVersion: 1, DirectorySHA256: sha256.Sum256([]byte(dir)), Intent: i}
			switch name {
			case "format":
				env.Format += "-future"
			case "version":
				env.KeyVersion++
			case "cell":
				env.Intent.CellInstanceID = installation
			case "head":
				env.Intent.ChainHead.Rows++
			}
			purpose, body := intentPurpose, intentBody(t, env)
			switch name {
			case "purpose":
				purpose = "unrelated test purpose"
			case "unknown":
				body = append([]byte(`{"extra":1,`), body[1:]...)
			case "duplicate":
				body = append([]byte(`{"KeyVersion":1,`), body[1:]...)
			case "whitespace":
				body = append(body, '\n')
			case "alias":
				body = bytes.Replace(body, []byte(`"Format"`), []byte(`"format"`), 1)
			}
			raw := signedIntent(t, v, purpose, body)
			switch name {
			case "tag":
				raw[len(raw)-1] ^= 1
			case "truncated":
				raw = raw[:len(raw)-1]
			case "short":
				raw = raw[:sha256.Size]
			case "oversized":
				raw = make([]byte, maxEvidenceSize+1)
			}
			path := filepath.Join(dir, intentFile)
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			refuseIntent(t, dir, v, i.IntentRef)
			if err := WriteIntent(context.Background(), dir, v, i); err != errIntent {
				t.Fatal("writer attempted repair")
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, after) {
				t.Fatal("unconfirmed evidence changed")
			}
			checkIntentFiles(t, dir, intentFile)
		})
	}
}

func TestIntentExclusivePublication(t *testing.T) {
	ctx, dir, v, i := context.Background(), intentDir(t), intentVault(t, 1), testIntent()
	file := evidenceFile{intentFile, intentPurpose}
	env := intentEnvelope{Format: intentFormat, KeyVersion: 1, DirectorySHA256: sha256.Sum256([]byte(dir)), Intent: i}
	body := intentBody(t, env)
	raw := signedIntent(t, v, intentPurpose, body)
	other := env
	other.Intent.TenantID = otherID
	if err := file.publish(ctx, dir, v, intentBody(t, other), raw); !errors.Is(err, errEvidence) {
		t.Fatal("different authenticated staging data accepted")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := file.publish(cancelled, dir, v, body, raw); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation before link ignored")
	}
	checkIntentFiles(t, dir)
	// Simulate another writer winning after the first writer's absence check.
	if err := WriteIntent(ctx, dir, v, other.Intent); err != nil {
		t.Fatal(err)
	}
	if err := file.publish(ctx, dir, v, body, raw); !errors.Is(err, os.ErrExist) {
		t.Fatal("link did not enforce exclusive creation")
	}
	if got, err := ReadIntent(ctx, dir, v, i.IntentRef); err != nil || got != other.Intent {
		t.Fatal("winning publication lost")
	}
	checkIntentFiles(t, dir, intentFile)
}
