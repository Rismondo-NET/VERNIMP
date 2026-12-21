package splitrecovery

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	livePayloadLimit = 1 << 20
	liveFileLimit    = livePayloadLimit + 2048
	livePurpose      = "supervised tenant live receipt v1"
)

var errLiveReceipt = errors.New("live receipt unavailable; keep stopped and inspect the original records")

// LiveReceipt is temporary evidence for one generation, never authority to
// start. The owner protects the directory against rollback and replacement,
// excludes other writers, serializes all methods (including copies), and
// keeps the vault alive until the last invalidation. Do not retry on error.
type LiveReceipt struct{ state *liveReceiptState }

type liveReceiptState struct {
	dir, name, pending string
	key                *vault.Vault
	version            uint32
	binding, previous  [32]byte
	directory, file    os.FileInfo
	digest             [32]byte
	failed             bool
}

type liveEnvelope struct {
	Version                      uint32
	Directory, Binding, Previous [32]byte
	Publication                  [16]byte
	Data                         json.RawMessage
}

// NewLiveReceipt borrows key. A zero previous digest identifies the first
// generation. Other generations and unrelated stop records are never scanned.
func NewLiveReceipt(dir string, key *vault.Vault, binding, previous [32]byte) (*LiveReceipt, error) {
	if key == nil || key.CurrentVersion() == 0 || binding == [32]byte{} {
		return nil, errLiveReceipt
	}
	tag, err := key.MAC(livePurpose, nil)
	clear(tag)
	if err != nil {
		return nil, errLiveReceipt
	}
	root, err := openEvidenceRoot(dir, key)
	if err != nil {
		return nil, errLiveReceipt
	}
	name := "live-" + hex.EncodeToString(previous[:]) + ".receipt"
	s := &liveReceiptState{dir: dir, key: key, version: key.CurrentVersion(), binding: binding, previous: previous, name: name, pending: "." + name + ".pending"}
	s.directory, err = root.Stat(".")
	valid := err == nil && s.current(root) && liveAbsent(root, s.pending)
	if root.Close() != nil || !valid {
		return nil, errLiveReceipt
	}
	return &LiveReceipt{state: s}, nil
}

func liveAbsent(root *os.Root, name string) bool {
	_, err := root.Lstat(name)
	return errors.Is(err, os.ErrNotExist)
}

func (s *liveReceiptState) current(root *os.Root) bool {
	if s.key.CurrentVersion() != s.version {
		return false
	}
	path, err := filepath.EvalSymlinks(s.dir)
	if err != nil || path != s.dir {
		return false
	}
	st, err := os.Lstat(s.dir)
	if err != nil || !st.IsDir() || !os.SameFile(s.directory, st) || runtime.GOOS != "windows" && st.Mode().Perm() != 0700 {
		return false
	}
	got, err := root.Stat(".")
	return err == nil && os.SameFile(s.directory, got)
}

// Poison before entering the operation. Only an unambiguous result after
// closing the pinned directory permits another use.
func (r *LiveReceipt) use(ctx context.Context, fn func(*liveReceiptState, *os.Root) bool) bool {
	if r == nil || r.state == nil || r.state.failed {
		return false
	}
	s := r.state
	s.failed = true
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	root, err := openEvidenceRoot(s.dir, s.key)
	if err != nil {
		return false
	}
	ok := s.current(root) && liveAbsent(root, s.pending) && fn(s, root) &&
		s.current(root) && liveAbsent(root, s.pending)
	if root.Close() != nil || !ok || ctx.Err() != nil {
		return false
	}
	s.failed = false
	return true
}

func (s *liveReceiptState) encode(data []byte, publication [16]byte) ([]byte, error) {
	if len(data) < 2 || len(data) > livePayloadLimit || data[0] != '{' || data[len(data)-1] != '}' || !utf8.Valid(data) || !json.Valid(data) {
		return nil, errLiveReceipt
	}
	body, err := json.Marshal(liveEnvelope{s.version, sha256.Sum256([]byte(s.dir)), s.binding, s.previous, publication, data})
	// RawMessage is the last field. Reject normalization by the encoder
	// before creating a pending file or issuing an authenticated envelope.
	if err != nil || len(body) > liveFileLimit-sha256.Size || !bytes.HasSuffix(body[:len(body)-1], data) {
		return nil, errLiveReceipt
	}
	return body, nil
}

// CheckEmpty verifies the initial writer fence without consuming anything.
// The caller holds the generation lock through the first and all later writes.
func (r *LiveReceipt) CheckEmpty(ctx context.Context) error {
	if !r.use(ctx, func(s *liveReceiptState, root *os.Root) bool {
		return s.file == nil && liveAbsent(root, s.name)
	}) {
		return errLiveReceipt
	}
	return nil
}

// Publish requires a quiescent, independently fenced database set. A prior
// receipt must already be durably invalidated. Never adopt a leftover stage.
func (r *LiveReceipt) Publish(ctx context.Context, data []byte) error {
	ok := r.use(ctx, func(s *liveReceiptState, root *os.Root) bool {
		if s.file != nil || !liveAbsent(root, s.name) {
			return false
		}
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return false
		}
		body, err := s.encode(data, id)
		if err != nil {
			return false
		}
		tag, err := s.key.MAC(livePurpose, body)
		defer clear(tag)
		if err != nil || ctx.Err() != nil {
			return false
		}
		raw := append(body, tag...)
		f, err := root.OpenFile(s.pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return false
		}
		created, e := f.Stat()
		_, writeErr := f.Write(raw)
		if errors.Join(e, writeErr, f.Sync(), f.Close(), syncEvidenceDir(root)) != nil {
			return false
		}
		closed, e := root.Lstat(s.pending)
		if e != nil || !os.SameFile(created, closed) {
			return false
		}
		s.file, s.digest = closed, sha256.Sum256(raw)
		staged, valid := s.read(root, s.pending)
		if !valid || !bytes.Equal(staged, data) || ctx.Err() != nil || !s.current(root) {
			return false
		}
		// The link is the exclusive publication point. A crash with both
		// names still present blocks every reader, including a new process.
		if root.Link(s.pending, s.name) != nil || syncEvidenceDir(root) != nil || !s.matches(root, s.pending) ||
			!s.matches(root, s.name) || !s.current(root) || ctx.Err() != nil ||
			root.Remove(s.pending) != nil || syncEvidenceDir(root) != nil {
			return false
		}
		got, valid := s.read(root, s.name)
		return valid && bytes.Equal(got, data)
	})
	if !ok {
		return errLiveReceipt
	}
	return nil
}

func (s *liveReceiptState) matches(root *os.Root, name string) bool {
	st, err := root.Lstat(name)
	return err == nil && st.Mode().IsRegular() && s.file != nil && os.SameFile(st, s.file) &&
		st.Size() == s.file.Size() && st.ModTime().Equal(s.file.ModTime()) && (runtime.GOOS == "windows" || st.Mode().Perm() == 0600)
}

// Authenticate the exact bounded read, then re-encode all fields against
// the independent expectations. The application checks its typed payload.
func (s *liveReceiptState) read(root *os.Root, name string) ([]byte, bool) {
	st, err := root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= sha256.Size || st.Size() > liveFileLimit ||
		runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
		return nil, false
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, false
	}
	current := func() bool { return instancelock.OfflineFileMatches(filepath.Join(s.dir, name), f) }
	info, err := f.Stat()
	if err != nil || !os.SameFile(st, info) || !current() {
		_ = f.Close()
		return nil, false
	}
	raw, e := io.ReadAll(io.LimitReader(f, st.Size()+1))
	same := current()
	if f.Close() != nil || !same || e != nil || int64(len(raw)) != st.Size() {
		return nil, false
	}
	digest := sha256.Sum256(raw)
	if s.file != nil && (s.digest != digest || !os.SameFile(s.file, info)) {
		return nil, false
	}
	body := raw[:len(raw)-sha256.Size]
	tag, err := s.key.MAC(livePurpose, body)
	defer clear(tag)
	if err != nil || !hmac.Equal(tag, raw[len(body):]) {
		return nil, false
	}
	var env liveEnvelope
	if json.Unmarshal(body, &env) != nil {
		return nil, false
	}
	expected, err := s.encode(env.Data, env.Publication)
	if err != nil || !bytes.Equal(expected, body) {
		return nil, false
	}
	if s.file == nil {
		s.file, s.digest = info, digest
	}
	if !s.matches(root, name) {
		return nil, false
	}
	return env.Data, true
}

// Read pins the authenticated file for a later invalidation. No application
// bytes are returned on drift, cancellation, or ambiguous filesystem state.
func (r *LiveReceipt) Read(ctx context.Context) ([]byte, error) {
	var data []byte
	if !r.use(ctx, func(s *liveReceiptState, root *os.Root) bool {
		var ok bool
		data, ok = s.read(root, s.name)
		return ok
	}) {
		return nil, errLiveReceipt
	}
	return data, nil
}

// Invalidate is synchronous and independent of SQLite. The caller must veto
// the commit on false. A fresh process first calls Read and verifies the
// application payload against the stopped files before attempting removal.
func (r *LiveReceipt) Invalidate() bool {
	return r.use(context.Background(), func(s *liveReceiptState, root *os.Root) bool {
		if s.file == nil {
			return false
		}
		if _, ok := s.read(root, s.name); !ok || !s.current(root) || !liveAbsent(root, s.pending) || !s.matches(root, s.name) ||
			root.Remove(s.name) != nil || syncEvidenceDir(root) != nil || !liveAbsent(root, s.name) {
			return false
		}
		s.file, s.digest = nil, [32]byte{}
		return true
	})
}
