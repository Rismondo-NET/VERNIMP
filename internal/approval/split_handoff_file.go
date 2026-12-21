package approval

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"runtime"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	splitHandoffFile    = "migration.handoff"
	splitHandoffPending = ".migration.handoff.pending"
)

func privateHandoffEntry(st os.FileInfo) bool {
	return st.Mode()&os.ModeSymlink == 0 && (runtime.GOOS == "windows" || st.Mode().Perm()&0077 == 0)
}

// Keep all operations relative to one opened directory. The coordinator must
// protect the ancestors and enforce ownership/ACLs under its offline locks.
func openHandoffRoot(dir string) (*os.Root, error) {
	if !validHandoffDir(dir) {
		return nil, ErrInvalid
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || !privateHandoffEntry(st) {
		return nil, ErrInvalid
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, ErrInvalid
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(st, opened) || !privateHandoffEntry(opened) {
		root.Close()
		return nil, ErrInvalid
	}
	return root, nil
}

func syncHandoffRoot(root *os.Root) error {
	if runtime.GOOS == "windows" {
		return nil // file data is flushed, directory handles cannot be synced here
	}
	d, err := root.Open(".")
	if err != nil {
		return ErrInvalid
	}
	return errors.Join(d.Sync(), d.Close())
}

// The only wire format is the canonical handoff body followed by its raw MAC.
// Both the writer's staged readback and the published file use this verifier.
func readHandoffEntry(root *os.Root, name string, installation *vault.Vault, installationID, attemptID string) (SplitOrderRef, error) {
	st, err := root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || !privateHandoffEntry(st) ||
		st.Size() <= sha256.Size || st.Size() > maxSplitHandoffSize+sha256.Size {
		return SplitOrderRef{}, ErrInvalid
	}
	f, err := root.Open(name)
	if err != nil {
		return SplitOrderRef{}, ErrInvalid
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) || !privateHandoffEntry(opened) || opened.Size() != st.Size() {
		f.Close()
		return SplitOrderRef{}, ErrInvalid
	}
	// Ask for one byte past the observed size: only EOF exactly at that
	// boundary is valid. Never allocate for further growth or follow a tail.
	raw := make([]byte, int(st.Size())+1)
	defer clear(raw)
	n, readErr := io.ReadFull(f, raw)
	if closeErr := f.Close(); closeErr != nil || readErr != io.ErrUnexpectedEOF || int64(n) != st.Size() {
		return SplitOrderRef{}, ErrInvalid
	}
	after, err := root.Lstat(name)
	if err != nil || !os.SameFile(st, after) || !privateHandoffEntry(after) || after.Size() != st.Size() || !after.ModTime().Equal(st.ModTime()) {
		return SplitOrderRef{}, ErrInvalid
	}
	tag := vault.NewSecret(raw[n-sha256.Size : n])
	defer tag.Zero()
	return OpenSplitHandoff(installation, installationID, attemptID, root.Name(), raw[:n-sha256.Size], tag)
}

// WriteSplitHandoff publishes once in an existing private attempt directory.
// An error may follow publication. Never retry or remove evidence: reconcile
// via ReadSplitHandoff and independently protected coordinator state instead.
func WriteSplitHandoff(ctx context.Context, installation *vault.Vault, ref SplitOrderRef, dir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	body, tag, err := SealSplitHandoff(installation, ref, dir)
	if err != nil {
		return ErrInvalid
	}
	defer tag.Zero()
	root, err := openHandoffRoot(dir)
	if err != nil {
		return ErrInvalid
	}
	defer root.Close()
	if _, err := root.Lstat(splitHandoffFile); !errors.Is(err, os.ErrNotExist) {
		return ErrInvalid
	}
	// A fixed exclusive staging name also blocks re-entry after interruption.
	// Do not adopt, replace or clean up a failed or abandoned stage.
	f, err := root.OpenFile(splitHandoffPending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrInvalid
	}
	// Recheck once we own the stage: a concurrent publisher may have
	// finished between the absence check and our exclusive create.
	if _, err := root.Lstat(splitHandoffFile); !errors.Is(err, os.ErrNotExist) {
		f.Close()
		return ErrInvalid
	}
	_, err = f.Write(body)
	if err == nil {
		_, err = f.Write(tag.Reveal())
	}
	if errors.Join(err, f.Sync(), f.Close(), syncHandoffRoot(root)) != nil {
		return ErrInvalid
	}
	got, err := readHandoffEntry(root, splitHandoffPending, installation, ref.InstallationID, ref.AttemptID)
	if err != nil || got != ref {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The link is the no-replace decision, not the earlier absence check.
	if root.Link(splitHandoffPending, splitHandoffFile) != nil {
		return ErrInvalid
	}
	// Persist the final name before dropping the only other link. Never
	// remove the publication if cleanup, directory sync or readback fails.
	if syncHandoffRoot(root) != nil || root.Remove(splitHandoffPending) != nil || syncHandoffRoot(root) != nil {
		return ErrInvalid
	}
	got, err = ReadSplitHandoff(ctx, installation, ref.InstallationID, ref.AttemptID, dir)
	if err != nil {
		return err
	}
	if got != ref {
		return ErrInvalid
	}
	return nil
}

// ReadSplitHandoff only considers the published name. All inputs must be
// independent of the candidate. No file repair, freshness or authorization.
func ReadSplitHandoff(ctx context.Context, installation *vault.Vault, installationID, attemptID, dir string) (SplitOrderRef, error) {
	if err := ctx.Err(); err != nil {
		return SplitOrderRef{}, err
	}
	if installation == nil || installation.CurrentVersion() == 0 || !handoffInstallation.MatchString(installationID) || !handoffAttempt.MatchString(attemptID) {
		return SplitOrderRef{}, ErrInvalid
	}
	root, err := openHandoffRoot(dir)
	if err != nil {
		return SplitOrderRef{}, ErrInvalid
	}
	defer root.Close()
	ref, err := readHandoffEntry(root, splitHandoffFile, installation, installationID, attemptID)
	if err != nil {
		return SplitOrderRef{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return SplitOrderRef{}, err
	}
	return ref, nil
}
