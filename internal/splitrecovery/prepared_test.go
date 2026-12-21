package splitrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func testPrepared() Prepared {
	return Prepared{
		CellEnvelopeSHA256: sha256.Sum256([]byte("synthetic sealed envelope")),
		Intent:             testIntent(),
		PlatformHead:       audit.Head{Seq: 2, Rows: 2, Hash: strings.Repeat("a", 64)},
		CombinedHead:       audit.Head{Seq: 9, Rows: 9, Hash: strings.Repeat("b", 64)},
	}
}

func preparedAttempt(t *testing.T, v *vault.Vault, i Intent) string {
	t.Helper()
	dir := intentDir(t)
	if err := WriteIntent(context.Background(), dir, v, i); err != nil {
		t.Fatal(err)
	}
	return dir
}

func preparedBytes(t *testing.T, dir, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPreparedRoundTrip(t *testing.T) {
	ctx, v, p := context.Background(), intentVault(t, 3), testPrepared()
	// A near-limit valid intent must still fit the separate receipt.
	p.Intent.TenantName = strings.Repeat("x", maxEvidenceSize-1024)
	dir := preparedAttempt(t, v, p.Intent)
	original := preparedBytes(t, dir, intentFile)
	if err := CheckPrepared(ctx, dir, v, p); err != errPrepared {
		t.Fatal("intent mistaken for preparation")
	}
	if err := WritePrepared(ctx, dir, v, p); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "migration.prepared")
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > maxEvidenceSize {
		t.Fatal("invalid preparation file")
	}
	canonical, err := json.Marshal(p.Intent)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(preparedEnvelope{
		Format: "offline-split-prepared-v2", KeyVersion: 3, DirectorySHA256: sha256.Sum256([]byte(dir)),
		IntentSHA256: sha256.Sum256(canonical), PlatformHead: p.PlatformHead, CombinedHead: p.CombinedHead, CellEnvelopeSHA256: p.CellEnvelopeSHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := signedIntent(t, v, "offline combined to split prepared platform v2", body)
	other := p
	other.PlatformHead.Hash = strings.Repeat("c", 64)
	for _, next := range []Prepared{p, other} {
		if err := WritePrepared(ctx, dir, v, next); err != errPrepared {
			t.Fatal("writer accepted an existing preparation")
		}
		if err := CheckPrepared(ctx, dir, v, p); err != nil {
			t.Fatal(err)
		}
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) || !bytes.Equal(want, preparedBytes(t, dir, preparedFile)) ||
			!bytes.Equal(original, preparedBytes(t, dir, intentFile)) {
			t.Fatal("intent or preparation changed on re-entry")
		}
		checkIntentFiles(t, dir, intentFile, preparedFile)
	}
}

func TestPreparedBindsFullIntent(t *testing.T) {
	ctx, v, p := context.Background(), intentVault(t, 1), testPrepared()
	for field, change := range map[string]func(*Intent){
		"attempt":       func(i *Intent) { i.AttemptID = "split_" + strings.Repeat("c", 24) },
		"installation":  func(i *Intent) { i.InstallationID = foreign },
		"approval":      func(i *Intent) { i.ApprovalID = "apv_" + strings.Repeat("c", 24) },
		"cell":          func(i *Intent) { i.CellInstanceID = foreign },
		"tenant":        func(i *Intent) { i.TenantID = otherID },
		"name":          func(i *Intent) { i.TenantName += " II" },
		"admin":         func(i *Intent) { i.AdminID = "usr_" + strings.Repeat("a", 24) },
		"version":       func(i *Intent) { i.ServerVersion += ".1" },
		"original hash": func(i *Intent) { i.ChainHead.Hash = strings.Repeat("e", 64) },
	} {
		t.Run(field, func(t *testing.T) {
			dir := preparedAttempt(t, v, p.Intent)
			other := p
			change(&other.Intent)
			if err := WritePrepared(ctx, dir, v, other); err != errPrepared {
				t.Fatal("preparation not checked against published intent")
			}
			checkIntentFiles(t, dir, intentFile)
			if err := WritePrepared(ctx, dir, v, p); err != nil {
				t.Fatal(err)
			}
			if err := CheckPrepared(ctx, dir, v, other); err != errPrepared {
				t.Fatal("different expected intent accepted")
			}
			// Model separately authenticated but mismatched evidence in a
			// synthetic fixture. Even a matching new intent must not suffice.
			if err := os.Rename(filepath.Join(dir, intentFile), filepath.Join(dir, "original")); err != nil {
				t.Fatal(err)
			}
			if err := CheckPrepared(ctx, dir, v, p); err != errPrepared {
				t.Fatal("preparation alone accepted")
			}
			if err := WriteIntent(ctx, dir, v, other.Intent); err != nil {
				t.Fatal(err)
			}
			for _, expected := range []Prepared{p, other} {
				if err := CheckPrepared(ctx, dir, v, expected); err != errPrepared {
					t.Fatal("mixed authenticated evidence accepted")
				}
			}
		})
	}
}

func TestPreparedAuditBoundaries(t *testing.T) {
	ctx, v, p := context.Background(), intentVault(t, 1), testPrepared()
	dir := preparedAttempt(t, v, p.Intent)
	for name, change := range map[string]func(*Prepared){
		"missing envelope": func(q *Prepared) { q.CellEnvelopeSHA256 = [sha256.Size]byte{} },
		"no platform":      func(q *Prepared) { q.PlatformHead = audit.Head{} },
		"no source":        func(q *Prepared) { q.CombinedHead = audit.Head{} },
		"swapped":          func(q *Prepared) { q.PlatformHead, q.CombinedHead = q.CombinedHead, q.PlatformHead },
		"early platform":   func(q *Prepared) { q.PlatformHead.Seq, q.PlatformHead.Rows = 1, 1 },
		"later platform":   func(q *Prepared) { q.PlatformHead.Seq, q.PlatformHead.Rows = 3, 3 },
		"pending backup":   func(q *Prepared) { q.CombinedHead.Seq, q.CombinedHead.Rows = 8, 8 },
		"later source":     func(q *Prepared) { q.CombinedHead.Seq, q.CombinedHead.Rows = 10, 10 },
		"platform rows":    func(q *Prepared) { q.PlatformHead.Rows-- },
		"source rows":      func(q *Prepared) { q.CombinedHead.Rows-- },
		"platform genesis": func(q *Prepared) { q.PlatformHead.Hash = audit.GenesisHash },
		"source hash":      func(q *Prepared) { q.CombinedHead.Hash = "x" },
		"old source":       func(q *Prepared) { q.CombinedHead.Hash = q.Intent.ChainHead.Hash },
		"old platform":     func(q *Prepared) { q.PlatformHead.Hash = q.Intent.ChainHead.Hash },
		"same hash":        func(q *Prepared) { q.PlatformHead.Hash = q.CombinedHead.Hash },
	} {
		t.Run(name, func(t *testing.T) {
			bad := p
			change(&bad)
			if err := WritePrepared(ctx, dir, v, bad); err != errPrepared {
				t.Fatal("invalid audit boundary accepted")
			}
			checkIntentFiles(t, dir, intentFile)
		})
	}
	if err := WritePrepared(ctx, dir, v, p); err != nil {
		t.Fatal(err)
	}
	platform, source := p, p
	platform.PlatformHead.Hash = strings.Repeat("c", 64)
	source.CombinedHead.Hash = strings.Repeat("e", 64)
	for _, expected := range []Prepared{platform, source} {
		if err := CheckPrepared(ctx, dir, v, expected); err != errPrepared {
			t.Fatal("same sequence with different audit hash accepted")
		}
	}
}

func TestPreparedAuthentication(t *testing.T) {
	ctx, v, p := context.Background(), intentVault(t, 1), testPrepared()
	for _, name := range []string{"tag", "intent domain", "unknown", "duplicate", "whitespace", "version", "format", "oversized", "short", "intent file"} {
		t.Run(name, func(t *testing.T) {
			dir := preparedAttempt(t, v, p.Intent)
			body, err := p.body(ctx, dir, v)
			if err != nil {
				t.Fatal(err)
			}
			purpose := preparedPurpose
			switch name {
			case "intent domain":
				purpose = intentPurpose
			case "unknown":
				body = append([]byte(`{"extra":true,`), body[1:]...)
			case "duplicate":
				body = append([]byte(`{"KeyVersion":1,`), body[1:]...)
			case "whitespace":
				body = append(body, '\n')
			case "version":
				body = bytes.Replace(body, []byte(`"KeyVersion":1`), []byte(`"KeyVersion":2`), 1)
			case "format":
				body = bytes.Replace(body, []byte(preparedFormat), []byte(intentFormat), 1)
			}
			raw := signedIntent(t, v, purpose, body)
			switch name {
			case "tag":
				raw[len(raw)-1] ^= 1
			case "oversized":
				raw = make([]byte, maxEvidenceSize+1)
			case "short":
				raw = raw[:sha256.Size]
			case "intent file":
				raw = preparedBytes(t, dir, intentFile)
			}
			if err := os.WriteFile(filepath.Join(dir, preparedFile), raw, 0600); err != nil {
				t.Fatal(err)
			}
			if CheckPrepared(ctx, dir, v, p) != errPrepared || WritePrepared(ctx, dir, v, p) != errPrepared ||
				!bytes.Equal(raw, preparedBytes(t, dir, preparedFile)) {
				t.Fatal("unconfirmed evidence accepted or replaced")
			}
			checkIntentFiles(t, dir, intentFile, preparedFile)
		})
	}
}

func TestPreparedLocationAndCancellation(t *testing.T) {
	ctx, v, p := context.Background(), intentVault(t, 1), testPrepared()
	if err := WritePrepared(ctx, intentDir(t), v, p); err != errPrepared {
		t.Fatal("missing intent accepted")
	}
	dir := preparedAttempt(t, v, p.Intent)
	wrong := intentVault(t, 1)
	for _, bad := range []*vault.Vault{nil, wrong, intentVault(t, 0)} {
		if err := WritePrepared(ctx, dir, bad, p); err != errPrepared {
			t.Fatal("unusable or foreign vault accepted")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if WritePrepared(cancelled, dir, v, p) != context.Canceled {
		t.Fatal("write lost cancellation")
	}
	checkIntentFiles(t, dir, intentFile)
	if err := WritePrepared(ctx, dir, v, p); err != nil {
		t.Fatal(err)
	}
	if CheckPrepared(cancelled, dir, v, p) != context.Canceled || CheckPrepared(ctx, dir, wrong, p) != errPrepared {
		t.Fatal("read ignored cancellation or accepted a foreign vault")
	}
	copyDir := preparedAttempt(t, v, p.Intent)
	if err := os.WriteFile(filepath.Join(copyDir, preparedFile), preparedBytes(t, dir, preparedFile), 0600); err != nil {
		t.Fatal(err)
	}
	if CheckPrepared(ctx, copyDir, v, p) != errPrepared {
		t.Fatal("copied receipt accepted for another directory")
	}
}
