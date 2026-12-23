// Package erasure records destroyed certificate keys outside the database, in
// an append-only file next to it (<database>.erasures). A restored or rolled
// back database cannot know about a later deletion, because it is the older
// one; the ledger tells it. Only the server that holds the database's write
// lock appends. An offline restore may extend a ledger by a longer one with
// the same beginning, never merge two different histories.
package erasure

import (
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	// Suffix is appended to the database path to name its ledger.
	Suffix = ".erasures"
	// MaxSize bounds the ledger. At about 200 bytes an entry it holds more
	// than 300,000 deleted keys.
	MaxSize = 64 << 20
	header  = "VERNIMP erasures 1\n"
	// copyPrefix names the unfinished copy that install renames.
	copyPrefix = Suffix + "-"
	maxLine    = 512
)

// ErrLedger means the ledger cannot be trusted: it is unreadable, does not
// authenticate, belongs to another installation, or misses a deletion the
// database itself records. Nothing is deleted on the strength of such a ledger.
var ErrLedger = errors.New("the certificate key erasure ledger is missing, unreadable, inconsistent or not authenticated; recover the latest intact ledger of this installation")

var (
	secretID = regexp.MustCompile(`^sec_[a-f0-9]{24}$`)
	// token is what a version ID or a fingerprint may look like in the ledger:
	// no spaces, no line breaks, bounded.
	token       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	partialLine = regexp.MustCompile(`^[A-Za-z0-9_.: -]+$`)
)

// Key identifies one sealed certificate key. VersionID and Fingerprint (of
// the version's certificate) are empty for a key of an order or signing
// request that never became a version. Never key material, never a name.
type Key struct {
	SecretID, VersionID, Fingerprint string
}

func (k Key) valid() bool {
	return secretID.MatchString(k.SecretID) && (k.VersionID == "" || token.MatchString(k.VersionID)) &&
		(k.Fingerprint == "" || token.MatchString(k.Fingerprint))
}

// ledger is a parsed, authenticated ledger. raw is the authenticated part,
// beginning with the header; valid is how many bytes of the file that part
// occupies (0 when there is no file, or when a crash interrupted its creation).
// Only live recovery can treat an unfinished line as an interrupted append,
// after checking the database's witnesses. Offline it may be a short copy.
type ledger struct {
	raw   []byte
	valid int64
	size  int64
	keys  []Key
	seen  map[string]bool
	tip   string
	info  os.FileInfo // nil when there is no file
}

func empty() ledger { return ledger{raw: []byte(header), seen: map[string]bool{}} }

// An absent ledger is distinct from a supplied file with no complete header.
func (l ledger) incomplete() bool {
	return l.info != nil && (l.valid == 0 || l.size != l.valid)
}

// tag authenticates one entry and, through the previous tag, every entry
// before it. It is bound to the installation, even if two installations
// were given the same key-encryption key.
func tag(v *vault.Vault, instance, previous, body string) (string, error) {
	mac, err := v.MAC("certificate key erasures v1:"+instance, []byte(previous+body))
	if err != nil {
		return "", ErrLedger
	}
	return hex.EncodeToString(mac), nil
}

func parse(raw []byte, instance string, v *vault.Vault) (ledger, error) {
	l := empty()
	if len(raw) > MaxSize {
		return ledger{}, ErrLedger
	}
	if len(raw) < len(header) {
		// Nothing, or the creation of the file was interrupted.
		if !bytes.HasPrefix([]byte(header), raw) {
			return ledger{}, ErrLedger
		}
		return l, nil
	}
	if !bytes.HasPrefix(raw, []byte(header)) {
		return ledger{}, ErrLedger
	}
	valid := len(header)
	for rest := raw[valid:]; len(rest) > 0; {
		line, tail, complete := bytes.Cut(rest, []byte{'\n'})
		if len(line) > maxLine || instance == "" {
			return ledger{}, ErrLedger
		}
		if !complete {
			if !partialLine.Match(line) {
				return ledger{}, ErrLedger
			}
			break
		}
		rest = tail
		fields := strings.Split(string(line), " ")
		if len(fields) != 5 {
			return ledger{}, ErrLedger
		}
		k := Key{fields[0], fields[1], fields[2]}
		if !k.valid() || l.seen[k.SecretID] {
			return ledger{}, ErrLedger
		}
		if ms, err := strconv.ParseInt(fields[3], 10, 64); err != nil || ms < 0 || strconv.FormatInt(ms, 10) != fields[3] {
			return ledger{}, ErrLedger
		}
		want, err := tag(v, instance, l.tip, strings.Join(fields[:4], " "))
		if err != nil || !hmac.Equal([]byte(want), []byte(fields[4])) {
			return ledger{}, ErrLedger
		}
		l.tip = want
		l.keys = append(l.keys, k)
		l.seen[k.SecretID] = true
		valid += len(line) + 1
	}
	l.raw = raw[:valid]
	l.valid = int64(valid)
	return l, nil
}

// safeMode checks the link itself, not its target. Unix permission bits
// have no equivalent meaning on Windows.
func safeMode(mode os.FileMode, windows bool) bool {
	return mode.IsRegular() && (windows || mode.Perm()&0o077 == 0)
}

// read parses the ledger at path. A missing file is normal before the first
// deletion; the database's own audit rows tell that apart from a lost file.
func read(path, instance string, v *vault.Vault) (ledger, error) {
	raw, info, err := load(path)
	if err != nil {
		return ledger{}, err
	}
	if info == nil {
		return empty(), nil
	}
	l, err := parse(raw, instance, v)
	if err != nil {
		return ledger{}, err
	}
	l.info, l.size = info, int64(len(raw))
	return l, nil
}

// load returns the unverified bytes, and no info when there is no file.
func load(path string) ([]byte, os.FileInfo, error) {
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil || !safeMode(st.Mode(), runtime.GOOS == "windows") || st.Size() > MaxSize {
		return nil, nil, ErrLedger
	}
	f, err := instancelock.OpenPlain(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, ErrLedger
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return nil, nil, ErrLedger
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, nil, ErrLedger
	}
	return raw, opened, nil
}

// flush makes sure what was read is on disk before anything is deleted on
// its strength: an earlier append may have returned before its sync was
// confirmed.
func (l ledger) flush(path string) error {
	if l.info == nil {
		return nil
	}
	f, err := instancelock.OpenPlain(path, os.O_RDWR, 0)
	if err != nil {
		return ErrLedger
	}
	st, err := f.Stat()
	if err != nil || !os.SameFile(l.info, st) {
		_ = f.Close()
		return ErrLedger
	}
	if errors.Join(f.Sync(), f.Close()) != nil || syncParent(path) != nil {
		return ErrLedger
	}
	return nil
}

func syncParent(path string) error {
	// Directory handles cannot be flushed on Windows.
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// entries authenticates new entries after the current tip.
func (l ledger) entries(instance string, v *vault.Vault, keys []Key, ms int64) ([]byte, error) {
	var b bytes.Buffer
	tip := l.tip
	for _, k := range keys {
		body := fmt.Sprintf("%s %s %s %d", k.SecretID, k.VersionID, k.Fingerprint, ms)
		mac, err := tag(v, instance, tip, body)
		if err != nil {
			return nil, err
		}
		b.WriteString(body + " " + mac + "\n")
		tip = mac
	}
	return b.Bytes(), nil
}

// appendIntents writes the entries and syncs file and directory. Only the
// holder of the database's write lock calls it, so the file is exactly as it
// was read; anything else refuses.
func (l ledger) appendIntents(path, instance string, v *vault.Vault, keys []Key, ms int64) error {
	lines, err := l.entries(instance, v, keys, ms)
	if err != nil {
		return err
	}
	return l.writeTail(path, lines)
}

// writeTail replaces only the unfinished suffix under the live writer lock.
// With no new lines this trims a torn entry or completes the initial header.
func (l ledger) writeTail(path string, lines []byte) error {
	if l.valid == 0 {
		lines = append([]byte(header), lines...)
	}
	if l.valid+int64(len(lines)) > MaxSize {
		return errors.New("the certificate key erasure ledger has reached its size limit")
	}
	flags := os.O_WRONLY
	if l.info == nil {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := instancelock.OpenPlain(path, flags, 0o600)
	if err != nil {
		return ErrLedger
	}
	if l.info != nil {
		st, err := f.Stat()
		if err != nil || !os.SameFile(l.info, st) || st.Size() != l.size {
			_ = f.Close()
			return ErrLedger
		}
		if l.size != l.valid {
			// Cut off an append that never finished.
			if err := f.Truncate(l.valid); err != nil {
				_ = f.Close()
				return ErrLedger
			}
		}
	}
	if len(lines) > 0 {
		_, err = f.WriteAt(lines, l.valid)
	}
	if errors.Join(err, f.Sync(), f.Close()) != nil || syncParent(path) != nil {
		return ErrLedger
	}
	return nil
}

// install publishes an authenticated, longer ledger with the same beginning
// before a restored database is published. It never appends to, changes the
// mode of, or hands over a file the destination supplied (restore can run as
// root); it replaces it by rename.
func install(path string, raw []byte, own func(*os.File) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), copyPrefix+"*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err == nil && own != nil {
		err = own(f)
	}
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncParent(path)
}
