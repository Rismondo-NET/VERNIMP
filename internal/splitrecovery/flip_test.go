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

func testFlip(t *testing.T) FlipWitness {
	t.Helper()
	p, _ := testPlan(t)
	d, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	// Synthetic opaque inputs, not a claim about a database or a real backup.
	sum := func(label string) [32]byte { return sha256.Sum256([]byte("synthetic flip " + label)) }
	return FlipWitness{
		Ref: FlipRef{
			Plan: p, Digest: d, Prepared: testPrepared(), OrderSHA256: sum("order"),
			OriginalPathSHA256: sum("original path"), StagedPathSHA256: sum("staged path"),
			PlatformPathSHA256: sum("platform path"), ArchivePathSHA256: sum("archive path"),
			RedundantKeyPathSHA256: sum("redundant path"), ReceiptSHA256: sum("receipt"),
			ArchiveSHA256: sum("archive"), RedundantKeySHA256: sum("redundant envelope"),
		},
		Generation: 1, Phase: "staging_started", Revision: 3, AdmittedMS: 2000, ChangedMS: 3000,
		FlipHead: audit.Head{Seq: 10, Rows: 10, Hash: strings.Repeat("c", 64)}, FlipMS: 4000,
		RetainedSHA256: sum("boxes"), RetainedCount: 2, RetainedReferencesSHA256: sum("ownership"),
		CombinedProjectionMAC: sum("combined"), CellUsersMAC: sum("users"),
		CellReferencesMAC: sum("references"), CellInventoryMAC: sum("cell inventory"), PlatformInventoryMAC: sum("platform"),
	}
}

func flipAttempt(t *testing.T, v *vault.Vault, p Prepared) string {
	t.Helper()
	dir := preparedAttempt(t, v, p.Intent)
	if err := WritePrepared(t.Context(), dir, v, p); err != nil {
		t.Fatal(err)
	}
	return dir
}

func refuseFlip(t *testing.T, dir string, v *vault.Vault, ref FlipRef) {
	t.Helper()
	if got, err := ReadFlipWitness(t.Context(), dir, v, ref); err != errFlip || got != (FlipWitness{}) {
		t.Fatal("unconfirmed witness returned data or an unexpected error")
	}
}

func flipBody(t *testing.T, dir string, v *vault.Vault, w FlipWitness) []byte {
	t.Helper()
	body, err := json.Marshal(flipEnvelope{
		Format: "offline-split-flip-v2", KeyVersion: v.CurrentVersion(),
		DirectorySHA256: sha256.Sum256([]byte(dir)), Witness: w,
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestFlipRoundTrip(t *testing.T) {
	ctx, v, w := t.Context(), intentVault(t, 3), testFlip(t)
	w.RetainedCount = 1 // the original probe alone is sufficient
	w.AdmittedMS = w.Ref.Plan.PreviewMS
	w.ChangedMS, w.FlipMS = w.Ref.Plan.DeadlineMS-1, w.Ref.Plan.DeadlineMS-1
	dir := flipAttempt(t, v, w.Ref.Prepared)
	intent, prepared := preparedBytes(t, dir, intentFile), preparedBytes(t, dir, preparedFile)
	refuseFlip(t, dir, v, w.Ref)
	if err := WriteFlipWitness(ctx, dir, v, w); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "migration.flip")
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > maxEvidenceSize {
		t.Fatal("invalid published witness")
	}
	want := signedIntent(t, v, "offline combined to split precommit flip witness v2", flipBody(t, dir, v, w))
	other := w
	other.RetainedSHA256[0] ^= 1
	other.RetainedCount++
	for _, next := range []FlipWitness{w, other} {
		if WriteFlipWitness(ctx, dir, v, next) != errFlip {
			t.Fatal("existing witness accepted by writer")
		}
		if got, err := ReadFlipWitness(ctx, dir, v, w.Ref); err != nil || got != w {
			t.Fatal("original witness not recovered")
		}
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) || !bytes.Equal(want, preparedBytes(t, dir, flipFile)) ||
			!bytes.Equal(intent, preparedBytes(t, dir, intentFile)) || !bytes.Equal(prepared, preparedBytes(t, dir, preparedFile)) {
			t.Fatal("witness or predecessor changed on re-entry")
		}
		checkIntentFiles(t, dir, flipFile, intentFile, preparedFile)
	}
}

func TestFlipRequiredBindings(t *testing.T) {
	t.Parallel()
	v, w := intentVault(t, 1), testFlip(t)
	for name, change := range map[string]func(*FlipWitness){
		"order":                func(x *FlipWitness) { x.Ref.OrderSHA256 = [32]byte{} },
		"original path":        func(x *FlipWitness) { x.Ref.OriginalPathSHA256 = [32]byte{} },
		"staged path":          func(x *FlipWitness) { x.Ref.StagedPathSHA256 = [32]byte{} },
		"platform path":        func(x *FlipWitness) { x.Ref.PlatformPathSHA256 = [32]byte{} },
		"archive path":         func(x *FlipWitness) { x.Ref.ArchivePathSHA256 = [32]byte{} },
		"key path":             func(x *FlipWitness) { x.Ref.RedundantKeyPathSHA256 = [32]byte{} },
		"same path":            func(x *FlipWitness) { x.Ref.StagedPathSHA256 = x.Ref.PlatformPathSHA256 },
		"receipt":              func(x *FlipWitness) { x.Ref.ReceiptSHA256 = [32]byte{} },
		"archive":              func(x *FlipWitness) { x.Ref.ArchiveSHA256 = [32]byte{} },
		"redundancy":           func(x *FlipWitness) { x.Ref.RedundantKeySHA256 = [32]byte{} },
		"retained":             func(x *FlipWitness) { x.RetainedSHA256 = [32]byte{} },
		"E as inventory":       func(x *FlipWitness) { x.RetainedSHA256 = x.Ref.Prepared.CellEnvelopeSHA256 },
		"zero count":           func(x *FlipWitness) { x.RetainedCount = 0 },
		"negative count":       func(x *FlipWitness) { x.RetainedCount = -1 },
		"ownership":            func(x *FlipWitness) { x.RetainedReferencesSHA256 = [32]byte{} },
		"combined":             func(x *FlipWitness) { x.CombinedProjectionMAC = [32]byte{} },
		"cell users":           func(x *FlipWitness) { x.CellUsersMAC = [32]byte{} },
		"references":           func(x *FlipWitness) { x.CellReferencesMAC = [32]byte{} },
		"cell inventory":       func(x *FlipWitness) { x.CellInventoryMAC = [32]byte{} },
		"cell inventory alias": func(x *FlipWitness) { x.CellInventoryMAC = x.CellReferencesMAC },
		"platform":             func(x *FlipWitness) { x.PlatformInventoryMAC = [32]byte{} },
		"reused MAC":           func(x *FlipWitness) { x.CellUsersMAC = x.PlatformInventoryMAC },
		"plan digest":          func(x *FlipWitness) { x.Ref.Digest = strings.Repeat("a", 64) },
		"schema":               func(x *FlipWitness) { x.Ref.Plan.SchemaVersion-- },
		"intent":               func(x *FlipWitness) { x.Ref.Prepared.Intent.TenantName += " II" },
		"envelope":             func(x *FlipWitness) { x.Ref.Prepared.CellEnvelopeSHA256 = [32]byte{} },
		"generation":           func(x *FlipWitness) { x.Generation++ },
		"phase":                func(x *FlipWitness) { x.Phase = "completed" },
		"revision":             func(x *FlipWitness) { x.Revision++ },
		"before preview":       func(x *FlipWitness) { x.AdmittedMS = x.Ref.Plan.PreviewMS - 1 },
		"before booking":       func(x *FlipWitness) { x.ChangedMS = x.AdmittedMS - 1 },
		"before staging":       func(x *FlipWitness) { x.FlipMS = x.ChangedMS - 1 },
		"deadline":             func(x *FlipWitness) { x.FlipMS = x.Ref.Plan.DeadlineMS },
		"absent head":          func(x *FlipWitness) { x.FlipHead = audit.Head{} },
		"rows":                 func(x *FlipWitness) { x.FlipHead.Rows-- },
		"early":                func(x *FlipWitness) { x.FlipHead.Seq--; x.FlipHead.Rows-- },
		"late":                 func(x *FlipWitness) { x.FlipHead.Seq++; x.FlipHead.Rows++ },
		"genesis":              func(x *FlipWitness) { x.FlipHead.Hash = audit.GenesisHash },
		"H0":                   func(x *FlipWitness) { x.FlipHead.Hash = x.Ref.Plan.H0.Hash },
		"H":                    func(x *FlipWitness) { x.FlipHead.Hash = x.Ref.Prepared.Intent.ChainHead.Hash },
		"B":                    func(x *FlipWitness) { x.FlipHead.Hash = x.Ref.Prepared.CombinedHead.Hash },
		"Q":                    func(x *FlipWitness) { x.FlipHead.Hash = x.Ref.Prepared.PlatformHead.Hash },
	} {
		t.Run(name, func(t *testing.T) {
			dir := flipAttempt(t, v, w.Ref.Prepared)
			bad := w
			change(&bad)
			if WriteFlipWitness(t.Context(), dir, v, bad) != errFlip {
				t.Fatal("invalid precommit facts published")
			}
			checkIntentFiles(t, dir, intentFile, preparedFile)
			// Even an authentic canonical file and a matching caller reference
			// cannot turn invalid facts into a usable witness.
			raw := signedIntent(t, v, flipPurpose, flipBody(t, dir, v, bad))
			if err := os.WriteFile(filepath.Join(dir, flipFile), raw, 0600); err != nil {
				t.Fatal(err)
			}
			refuseFlip(t, dir, v, bad.Ref)
		})
	}
}

func TestFlipIndependentReference(t *testing.T) {
	v, w := intentVault(t, 1), testFlip(t)
	dir := flipAttempt(t, v, w.Ref.Prepared)
	if err := WriteFlipWitness(t.Context(), dir, v, w); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*FlipRef){
		"order":         func(r *FlipRef) { r.OrderSHA256[0] ^= 1 },
		"original path": func(r *FlipRef) { r.OriginalPathSHA256[0] ^= 1 },
		"staged path":   func(r *FlipRef) { r.StagedPathSHA256[0] ^= 1 },
		"platform path": func(r *FlipRef) { r.PlatformPathSHA256[0] ^= 1 },
		"archive path":  func(r *FlipRef) { r.ArchivePathSHA256[0] ^= 1 },
		"key path":      func(r *FlipRef) { r.RedundantKeyPathSHA256[0] ^= 1 },
		"receipt":       func(r *FlipRef) { r.ReceiptSHA256[0] ^= 1 },
		"archive":       func(r *FlipRef) { r.ArchiveSHA256[0] ^= 1 },
		"redundancy":    func(r *FlipRef) { r.RedundantKeySHA256[0] ^= 1 },
		"envelope":      func(r *FlipRef) { r.Prepared.CellEnvelopeSHA256[0] ^= 1 },
		"combined":      func(r *FlipRef) { r.Prepared.CombinedHead.Hash = strings.Repeat("1", 64) },
		"platform":      func(r *FlipRef) { r.Prepared.PlatformHead.Hash = strings.Repeat("2", 64) },
		"admission":     func(r *FlipRef) { r.Prepared.Intent.ChainHead.Hash = strings.Repeat("3", 64) },
		"different plan": func(r *FlipRef) {
			r.Plan.DeadlineMS++
			r.Digest, _ = r.Plan.Digest()
		},
	} {
		t.Run(name, func(t *testing.T) {
			other := w.Ref
			change(&other)
			refuseFlip(t, dir, v, other)
		})
	}
	copyDir := flipAttempt(t, v, w.Ref.Prepared)
	if err := os.WriteFile(filepath.Join(copyDir, flipFile), preparedBytes(t, dir, flipFile), 0600); err != nil {
		t.Fatal(err)
	}
	refuseFlip(t, copyDir, v, w.Ref)
}

func TestFlipPredecessors(t *testing.T) {
	ctx, v, w := t.Context(), intentVault(t, 1), testFlip(t)
	dir := preparedAttempt(t, v, w.Ref.Prepared.Intent)
	if WriteFlipWitness(ctx, dir, v, w) != errFlip {
		t.Fatal("published without preparation")
	}
	checkIntentFiles(t, dir, intentFile)
	if err := WritePrepared(ctx, dir, v, w.Ref.Prepared); err != nil {
		t.Fatal(err)
	}
	other := w
	other.Ref.Prepared.CellEnvelopeSHA256[0] ^= 1
	if WriteFlipWitness(ctx, dir, v, other) != errFlip {
		t.Fatal("published against a different preparation")
	}
	if err := WriteFlipWitness(ctx, dir, v, w); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, preparedFile), filepath.Join(dir, "old-prepared")); err != nil {
		t.Fatal(err)
	}
	refuseFlip(t, dir, v, w.Ref)
	if err := WritePrepared(ctx, dir, v, other.Ref.Prepared); err != nil {
		t.Fatal(err)
	}
	refuseFlip(t, dir, v, w.Ref)
	refuseFlip(t, dir, v, other.Ref)
	dir = flipAttempt(t, v, w.Ref.Prepared)
	if err := WriteFlipWitness(ctx, dir, v, w); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, intentFile), filepath.Join(dir, "old-intent")); err != nil {
		t.Fatal(err)
	}
	refuseFlip(t, dir, v, w.Ref)
}

func TestFlipAuthentication(t *testing.T) {
	v, w := intentVault(t, 1), testFlip(t)
	for _, name := range []string{"tag", "body", "purpose", "extra", "duplicate", "whitespace", "format", "version", "oversize", "short"} {
		t.Run(name, func(t *testing.T) {
			dir := flipAttempt(t, v, w.Ref.Prepared)
			body := flipBody(t, dir, v, w)
			purpose := flipPurpose
			switch name {
			case "purpose":
				purpose = preparedPurpose
			case "extra":
				body = append([]byte(`{"extra":true,`), body[1:]...)
			case "duplicate":
				body = append([]byte(`{"KeyVersion":1,`), body[1:]...)
			case "whitespace":
				body = append(body, '\n')
			case "format":
				body = bytes.Replace(body, []byte(flipFormat), []byte(preparedFormat), 1)
			case "version":
				body = bytes.Replace(body, []byte(`"KeyVersion":1`), []byte(`"KeyVersion":2`), 1)
			}
			raw := signedIntent(t, v, purpose, body)
			switch name {
			case "tag":
				raw[len(raw)-1] ^= 1
			case "body":
				raw = bytes.Replace(raw, []byte(`"RetainedCount":2`), []byte(`"RetainedCount":3`), 1)
			case "oversize":
				raw = make([]byte, maxEvidenceSize+1)
			case "short":
				raw = raw[:sha256.Size]
			}
			if err := os.WriteFile(filepath.Join(dir, flipFile), raw, 0600); err != nil {
				t.Fatal(err)
			}
			refuseFlip(t, dir, v, w.Ref)
			if WriteFlipWitness(t.Context(), dir, v, w) != errFlip || !bytes.Equal(raw, preparedBytes(t, dir, flipFile)) {
				t.Fatal("unconfirmed witness replaced")
			}
		})
	}
}

func TestFlipRejectsLegacyCellEvidence(t *testing.T) {
	v, w := intentVault(t, 1), testFlip(t)
	const legacyPurpose = "offline combined to split precommit flip witness v1"
	for _, name := range []string{"v1", "v1 format", "v1 purpose", "missing field"} {
		t.Run(name, func(t *testing.T) {
			dir := flipAttempt(t, v, w.Ref.Prepared)
			body, purpose := flipBody(t, dir, v, w), flipPurpose
			if name == "v1" || name == "missing field" {
				mac, err := json.Marshal(w.CellInventoryMAC)
				projectionOK(t, err)
				body = bytes.Replace(body, []byte(`,"CellInventoryMAC":`+string(mac)), nil, 1)
				if bytes.Contains(body, []byte("CellInventoryMAC")) || !json.Valid(body) {
					t.Fatal("invalid synthetic legacy body")
				}
			}
			if name == "v1" || name == "v1 format" {
				body = bytes.Replace(body, []byte(flipFormat), []byte("offline-split-flip-v1"), 1)
			}
			if name == "v1" || name == "v1 purpose" {
				purpose = legacyPurpose
			}
			raw := signedIntent(t, v, purpose, body)
			projectionOK(t, os.WriteFile(filepath.Join(dir, flipFile), raw, 0600))
			refuseFlip(t, dir, v, w.Ref)
			if WriteFlipWitness(t.Context(), dir, v, w) != errFlip || !bytes.Equal(raw, preparedBytes(t, dir, flipFile)) {
				t.Fatal("incompatible witness replaced")
			}
		})
	}
}

func TestFlipUnavailable(t *testing.T) {
	v, w := intentVault(t, 1), testFlip(t)
	dir := flipAttempt(t, v, w.Ref.Prepared)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if WriteFlipWitness(cancelled, dir, v, w) != context.Canceled {
		t.Fatal("write ignored cancellation")
	}
	wrong := intentVault(t, 1)
	if WriteFlipWitness(t.Context(), dir, nil, w) != errFlip || WriteFlipWitness(t.Context(), dir, wrong, w) != errFlip {
		t.Fatal("missing or foreign installation accepted")
	}
	checkIntentFiles(t, dir, intentFile, preparedFile)
	if err := WriteFlipWitness(t.Context(), dir, v, w); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadFlipWitness(cancelled, dir, v, w.Ref); err != context.Canceled || got != (FlipWitness{}) {
		t.Fatal("cancelled read returned data or lost cancellation")
	}
	refuseFlip(t, dir, nil, w.Ref)
	refuseFlip(t, dir, wrong, w.Ref)
	refuseFlip(t, dir+string(filepath.Separator)+".", v, w.Ref)
}
