package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	flipReservationFile    = "migration.reserved"
	flipReservationPending = ".migration.reserved.pending"
	flipReservationFormat  = "offline-split-flip-reservation-v1"
	flipReservationPurpose = "offline combined to split coordinator flip reservation v1"
)

var errFlipReservation = errors.New("the offline flip reservation could not be confirmed; inspect the original coordinator record")

type flipReservationEnvelope struct {
	Format, WitnessFormat            string
	KeyVersion                       uint32
	CoordinatorSHA256, WitnessSHA256 [sha256.Size]byte
}

// Build the expectation without consulting migration.flip or any attempt file.
// w.valid includes the B/Q boundaries without needing CheckPrepared here.
func flipReservationBody(dir string, version uint32, w FlipWitness) ([]byte, error) {
	return flipReservationBytes(dir, version, w, false)
}

func flipReservationBytes(dir string, version uint32, w FlipWitness, historical bool) ([]byte, error) {
	if !w.validate(historical) {
		return nil, errFlipReservation
	}
	canonical, err := json.Marshal(w)
	if err != nil || len(canonical) > maxEvidenceSize {
		return nil, errFlipReservation
	}
	return json.Marshal(flipReservationEnvelope{
		Format: flipReservationFormat, WitnessFormat: flipFormat, KeyVersion: version,
		CoordinatorSHA256: sha256.Sum256([]byte(dir)), WitnessSHA256: sha256.Sum256(canonical),
	})
}

// WriteFlipReservation reserves one fixed slot in an existing private absolute
// coordinator directory. The caller pins this location independently outside
// both rollback domains, protects its ancestors and holds the offline locks.
// Supply the already authenticated ReadFlipWitness result. Even an error can
// follow publication: inspect the same slot, never retry or replace it.
func WriteFlipReservation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness) error {
	return flipReservation(ctx, dir, installation, w, true)
}

// CheckFlipReservation only compares an authenticated record with an independent
// expected witness and location. It cannot establish monotonic progress, absence
// of later effects, commit, authorization or permission to start the service.
func CheckFlipReservation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness) error {
	return flipReservation(ctx, dir, installation, w, false)
}

func flipReservation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, publish bool) error {
	if ctx == nil {
		return errFlipReservation
	}
	refuse := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return errFlipReservation
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	root, err := openEvidenceRoot(dir, installation)
	if err != nil {
		return refuse()
	}
	defer root.Close()
	body, err := flipReservationBody(dir, installation.CurrentVersion(), w)
	if err != nil || !reservationLocation(root, dir) || !reservationDecisionState(root, publish) {
		return refuse()
	}
	beforeLink := func() bool { return reservationDecisionState(root, true) }
	if publish && reservationEntry().publishGuarded(ctx, root, installation, body, beforeLink) != nil {
		return refuse()
	}
	if _, err := checkedReservation(root, dir, installation, body); err != nil || !reservationDecisionState(root, publish) {
		return refuse()
	}
	return ctx.Err()
}

func reservationEntry() exclusiveEvidence {
	return exclusiveEvidence{flipReservationFile, flipReservationPending, flipReservationPurpose}
}

// Return the digest of the same complete file (including tag) that matched the
// independent flipReservationBody, without reopening the coordinator directory.
func checkedReservation(root *os.Root, dir string, installation *vault.Vault, want []byte) ([sha256.Size]byte, error) {
	file := reservationEntry()
	got, digest, err := file.read(root, file.name, installation)
	if err != nil || !hmac.Equal(got, want) || !reservationLocation(root, dir) {
		return [sha256.Size]byte{}, errFlipReservation
	}
	return digest, nil
}

// Refuse an unfinished publication even if its final link already exists.
// Reject obvious co-location with attempt or restart evidence; this cannot
// prove storage isolation or rule out restoring an older directory in place.
func reservationLocation(root *os.Root, dir string) bool {
	for _, name := range []string{flipReservationPending, intentFile, preparedFile, flipFile, redundantKeyFile, restartRefPending, restartRefFile} {
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	pinned, err := root.Stat(".")
	if err != nil || !privateEvidenceEntry(pinned) {
		return false
	}
	current, err := os.Lstat(dir)
	return err == nil && current.IsDir() && privateEvidenceEntry(current) && os.SameFile(pinned, current)
}
