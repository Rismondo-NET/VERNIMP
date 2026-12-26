package windowscrl

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// FileError says which uploaded file is wrong, and why.
type FileError struct {
	Delta bool
	Err   error
}

func (e *FileError) Error() string { return e.Err.Error() }
func (e *FileError) Unwrap() error { return e.Err }

// LowerUpload asks for the decision about lists with a lower number. Review
// covers the signer, the saved numbers and exactly these signed contents.
type LowerUpload struct {
	Lower  []LowerNumber
	Review string
}

func (e *LowerUpload) Error() string { return "the list is older than the saved one" }

// decodeFile accepts DER, or one PEM block with nothing around it. The size is
// checked before anything is parsed.
func decodeFile(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("the file is empty")
	}
	if len(raw) > MaxBytes {
		return nil, errors.New("the file is larger than 16 MiB")
	}
	text := bytes.TrimSpace(raw)
	if !bytes.HasPrefix(text, []byte("-----BEGIN")) {
		return raw, nil
	}
	block, rest := pem.Decode(text)
	if block == nil || block.Type != "X509 CRL" || len(block.Headers) != 0 {
		return nil, errors.New("this is not a revocation list")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("the file has more than one part. Choose a file with one list")
	}
	return block.Bytes, nil
}

// Upload checks a full list and an optional delta from an administrator exactly
// like files that were read. It finds the issuer key itself: loaded gives the
// saved state of a key. A result covers all files or none.
func Upload(ctx context.Context, sources []Source, states map[string]Status, now time.Time, full, delta []byte, accepted string) (Source, *Snapshot, error) {
	ctx, cancel := clock.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	refuse := func(second bool, err error) (Source, *Snapshot, error) {
		return Source{}, nil, &FileError{second, err}
	}
	full, err := decodeFile(full)
	if err != nil {
		return refuse(false, err)
	}
	if delta != nil {
		if delta, err = decodeFile(delta); err != nil {
			return refuse(true, err)
		}
	}
	list, err := x509.ParseRevocationList(full)
	if err != nil || len(list.Raw) != len(full) {
		return refuse(false, errors.New("this is not a complete revocation list. Export it again from the CA"))
	}
	err = errors.New("this list is from another CA, or from a CA key that has issued no certificate here")
	for _, src := range sources {
		if src.Signer == nil || !bytes.Equal(src.Signer.RawSubject, list.RawIssuer) || !bytes.Equal(src.Signer.SubjectKeyId, list.AuthorityKeyId) {
			continue
		}
		prev := states[src.Key].Checkpoint
		var snap *Snapshot
		var lower []LowerNumber
		snap, err = verifyBase(ctx, src.Signer, now, full, prev, src.Points...)
		var one *LowerNumber
		if errors.As(err, &one) {
			lower = append(lower, *one)
			next := prev
			next.Base = one.Publication
			snap, err = verifyBase(ctx, src.Signer, now, full, next, src.Points...)
		}
		if errors.Is(err, errDeltaAsFull) {
			err = errors.New("this is a delta list. Choose the full list here and add the delta below")
		}
		if err != nil {
			continue // Another key can have the same name and identifier.
		}
		if delta != nil {
			// The signed full list says where its delta is published, so a
			// delta may name that address as its scope.
			scope := append(append([]string{}, src.Points...), snap.Freshest...)
			merged, err := snap.withDelta(ctx, src.Signer, now, delta, scope...)
			if errors.As(err, &one) {
				lower = append(lower, *one)
				retry := *snap
				retry.Checkpoint.Delta = one.Publication
				merged, err = retry.withDelta(ctx, src.Signer, now, delta, scope...)
			}
			if err != nil {
				return refuse(true, err)
			}
			snap = merged
		}
		if len(lower) > 0 {
			ask := &LowerUpload{lower, digest([]byte(store.JSONString([]any{src.Key, prev, lower})))}
			if accepted != ask.Review {
				return src, nil, ask
			}
		}
		return src, snap, nil
	}
	return refuse(false, err)
}
