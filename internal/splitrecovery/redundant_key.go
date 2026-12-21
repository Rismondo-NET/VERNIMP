package splitrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	redundantKeyFile    = "cell.key"
	redundantKeyPending = ".cell.key.pending"
	redundantKeyFormat  = "offline-split-redundant-key-v1"
	redundantKeyPurpose = "offline combined to split redundant cell key v1"
	// v1 stores two vault boxes, each a nonce, a 32-byte key encrypted
	// under GCM, and the authentication tag. Never accept raw key bytes.
	redundantBoxSize = 12 + vault.KeySize + 16
)

var errRedundantKey = errors.New("the redundant cell key could not be confirmed; inspect the original attempt")

type redundantKeyEnvelope struct {
	Format          string
	KeyVersion      uint32
	Ref             IntentRef
	DirectorySHA256 [sha256.Size]byte
	TargetSHA256    [sha256.Size]byte
	PreparedSHA256  [sha256.Size]byte
	Sealed          vault.Sealed
}

// ValidEvidenceDirectoryPath checks the native path syntax shared by the
// evidence writers. It cannot verify permissions, ownership or durability.
func ValidEvidenceDirectoryPath(dir string) bool {
	return validRedundantKeyDir(dir)
}

// The caller pins both native paths under the offline locks, protects their
// ancestors and verifies ownership/ACLs. Never normalize an input into a target.
func validRedundantKeyDir(dir string) bool {
	if len(dir) > maxEvidenceSize || !utf8.ValidString(dir) || strings.IndexFunc(dir, unicode.IsControl) >= 0 ||
		!filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return false
	}
	volume := filepath.VolumeName(dir)
	if len(dir) <= len(volume)+1 || !filepath.IsLocal(dir[len(volume)+1:]) {
		return false
	}
	if runtime.GOOS == "windows" {
		if len(volume) != 2 || volume[1] != ':' || !unicode.IsLetter(rune(volume[0])) || volume[0] > unicode.MaxASCII {
			return false
		}
		for _, part := range strings.Split(dir[len(volume)+1:], `\`) {
			if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") || strings.ContainsAny(part, `<>:"|?*`) {
				return false
			}
		}
	}
	return true
}

func redundantKeyRoot(attempt, path string, installation *vault.Vault) (*os.Root, error) {
	if len(path) > maxEvidenceSize || !validRedundantKeyDir(attempt) {
		return nil, errRedundantKey
	}
	dir := filepath.Dir(path)
	if filepath.Join(dir, redundantKeyFile) != path {
		return nil, errRedundantKey
	}
	return openEvidenceRoot(dir, installation)
}

func redundantKeyBody(ctx context.Context, dir, path string, installation *vault.Vault, p Prepared, sealed vault.Sealed) ([]byte, error) {
	if installation == nil || sealed.KeyVersion == 0 || sealed.KeyVersion != installation.CurrentVersion() ||
		len(sealed.WrappedDEK) != redundantBoxSize || len(sealed.Ciphertext) != redundantBoxSize {
		return nil, errRedundantKey
	}
	// This is the exact representation committed by app.splitCellEnvelope.
	box, err := json.Marshal(sealed)
	if err != nil || sha256.Sum256(box) != p.CellEnvelopeSHA256 || CheckPrepared(ctx, dir, installation, p) != nil {
		return nil, errRedundantKey
	}
	prepared, err := json.Marshal(p)
	if err != nil {
		return nil, errRedundantKey
	}
	return json.Marshal(redundantKeyEnvelope{
		Format: redundantKeyFormat, KeyVersion: installation.CurrentVersion(), Ref: p.Intent.IntentRef,
		DirectorySHA256: sha256.Sum256([]byte(dir)), TargetSHA256: sha256.Sum256([]byte(path)),
		PreparedSHA256: sha256.Sum256(prepared), Sealed: sealed,
	})
}

// WriteRedundantKey publishes the exact borrowed, already verified v1 envelope
// at the independently selected absolute cell.key path. dir is the private
// attempt directory, not necessarily the target's parent. No decryption, key
// creation or recovery registration. Even an error may follow publication:
// inspect with ReadRedundantKey, never retry, replace or promote a pending file.
func WriteRedundantKey(ctx context.Context, dir, path string, installation *vault.Vault, p Prepared, sealed vault.Sealed) ([32]byte, error) {
	if err := ctx.Err(); err != nil {
		return [32]byte{}, err
	}
	root, err := redundantKeyRoot(dir, path, installation)
	if err != nil {
		return [32]byte{}, errRedundantKey
	}
	defer root.Close()
	body, err := redundantKeyBody(ctx, dir, path, installation, p, sealed)
	file := exclusiveEvidence{redundantKeyFile, redundantKeyPending, redundantKeyPurpose}
	if err != nil || file.publish(ctx, root, installation, body) != nil {
		return [32]byte{}, redundantKeyFailure(ctx)
	}
	got, digest, err := ReadRedundantKey(ctx, dir, path, installation, p)
	if err != nil || got.KeyVersion != sealed.KeyVersion || !bytes.Equal(got.WrappedDEK, sealed.WrappedDEK) ||
		!bytes.Equal(got.Ciphertext, sealed.Ciphertext) || ctx.Err() != nil {
		return [32]byte{}, redundantKeyFailure(ctx)
	}
	return digest, nil
}

// ReadRedundantKey returns only the sealed copy and the SHA-256 of the entire
// authenticated file (including its tag) for FlipRef.RedundantKeySHA256. It
// checks the supplied preparation against both earlier files, not the platform
// DB, key usability, authorization, freshness or the outcome of any commit.
func ReadRedundantKey(ctx context.Context, dir, path string, installation *vault.Vault, expected Prepared) (vault.Sealed, [32]byte, error) {
	if err := ctx.Err(); err != nil {
		return vault.Sealed{}, [32]byte{}, err
	}
	root, err := redundantKeyRoot(dir, path, installation)
	if err != nil {
		return vault.Sealed{}, [32]byte{}, errRedundantKey
	}
	defer root.Close()
	file := exclusiveEvidence{redundantKeyFile, redundantKeyPending, redundantKeyPurpose}
	body, digest, err := file.read(root, file.name, installation)
	var env redundantKeyEnvelope
	if err != nil || json.Unmarshal(body, &env) != nil {
		return vault.Sealed{}, [32]byte{}, redundantKeyFailure(ctx)
	}
	canonical, err := redundantKeyBody(ctx, dir, path, installation, expected, env.Sealed)
	if err != nil || !bytes.Equal(body, canonical) || ctx.Err() != nil {
		return vault.Sealed{}, [32]byte{}, redundantKeyFailure(ctx)
	}
	return env.Sealed, digest, nil
}

func redundantKeyFailure(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errRedundantKey
}
