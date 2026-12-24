// Package backup implements local, verifiable SQLite backups and offline recovery.
package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	legacyFormat    = 1
	preLedgerFormat = 2
	formatVersion   = 3
	erasureName     = "erasures"
	manifestName    = "manifest.json"
	databaseName    = "database.sqlite"
	anchorName      = "audit-anchor"
	maxManifest     = 16 << 10
	maxAnchor       = 64 << 20
	// Leave room for growth but bound work on untrusted input. No compression:
	// restore requires at most as much staging space as the archive holds.
	maxDatabase = int64(8<<30 - 1) // largest size representable by USTAR
)

var (
	errArchive      = errors.New("the backup archive is incomplete, corrupt, or uses an unsupported format")
	instancePattern = regexp.MustCompile(`^inst_[a-f0-9]{24}$`)
	digestPattern   = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// Manifest identifies the data and audit head at the snapshot boundary.
type Manifest struct {
	FormatVersion int               `json:"formatVersion"`
	InstanceID    string            `json:"instanceId"`
	SchemaVersion int               `json:"schemaVersion"`
	ServerVersion string            `json:"serverVersion"`
	CreatedAt     time.Time         `json:"createdAt"`
	ChainHead     audit.Head        `json:"chainHead"`
	SHA256        map[string]string `json:"sha256"`
	// Set says that ReadManifest read it from the backup of separate tenants.
	Set bool `json:"-"`
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

type sidecars struct {
	anchor, ledger []byte
	// On unpack, bind set evidence to the exact stream extracted, including its trailer.
	archiveInfo   os.FileInfo
	archiveSHA256 string
}

// The file is strict, uncompressed tar, followed by SHA-256 of every tar
// byte, then a MAC over the raw manifest and that digest. Legacy format 1
// ends after SHA-256. Only tests create that format now.
func writeArchive(ctx context.Context, w io.Writer, m Manifest, dbPath string, files *sidecars, v *vault.Vault) error {
	h := sha256.New()
	tarw := tar.NewWriter(io.MultiWriter(w, h))
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	db, err := os.Open(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	st, err := db.Stat()
	if err != nil {
		return err
	}
	for _, member := range []struct {
		name string
		n    int64
		r    io.Reader
	}{
		{manifestName, int64(len(raw)), bytes.NewReader(raw)},
		{databaseName, st.Size(), db},
		{anchorName, int64(len(files.anchor)), bytes.NewReader(files.anchor)},
		{erasureName, int64(len(files.ledger)), bytes.NewReader(files.ledger)},
	} {
		if member.name == erasureName && m.FormatVersion < formatVersion {
			continue
		}
		if err := tarw.WriteHeader(&tar.Header{Name: member.name, Size: member.n, Mode: 0o600, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			return err
		}
		if _, err := io.Copy(tarw, contextReader{ctx, member.r}); err != nil {
			return err
		}
	}
	if err := tarw.Close(); err != nil {
		return err
	}
	sum := h.Sum(nil)
	if _, err := w.Write(sum); err != nil || m.FormatVersion == legacyFormat {
		return err
	}
	mac, err := archiveMAC(v, raw, sum)
	if err != nil {
		return err
	}
	_, err = w.Write(mac)
	return err
}

func archiveMAC(v *vault.Vault, manifest, digest []byte) ([]byte, error) {
	if v == nil {
		return nil, errors.New("a key-encryption key is required to authenticate the archive")
	}
	return v.MAC("backup archive", append(bytes.Clone(manifest), digest...))
}

func header(tr *tar.Reader, name string, limit int64) (int64, error) {
	h, err := tr.Next()
	if err != nil || h.Name != name || h.Format != tar.FormatUSTAR || h.Typeflag != tar.TypeReg || h.Size < 1 || h.Size > limit {
		return 0, errArchive
	}
	return h.Size, nil
}

func readManifest(tr *tar.Reader) (Manifest, []byte, error) {
	var m Manifest
	if _, err := header(tr, manifestName, maxManifest); err != nil {
		return m, nil, err
	}
	raw, err := io.ReadAll(tr)
	if err != nil {
		return m, nil, errArchive
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return m, nil, errArchive
	}
	if _, err := d.Token(); err != io.EOF {
		return m, nil, errArchive
	}
	members := 2
	if m.FormatVersion == formatVersion {
		members++
		if !digestPattern.MatchString(m.SHA256[erasureName]) {
			return m, nil, errArchive
		}
	} else if m.FormatVersion != preLedgerFormat && m.FormatVersion != legacyFormat {
		return m, nil, errArchive
	}
	if m.SchemaVersion < 1 || !instancePattern.MatchString(m.InstanceID) ||
		m.CreatedAt.IsZero() || m.ServerVersion == "" || m.ChainHead.Seq < 1 || int64(m.ChainHead.Rows) != m.ChainHead.Seq ||
		!digestPattern.MatchString(m.ChainHead.Hash) || len(m.SHA256) != members ||
		!digestPattern.MatchString(m.SHA256[databaseName]) || !digestPattern.MatchString(m.SHA256[anchorName]) {
		return m, nil, errArchive
	}
	return m, raw, nil
}

// ReadManifest reads what an archive says about itself. Nothing in it is proven
// before a restore has checked the archive with its key.
func ReadManifest(ctx context.Context, path string) (Manifest, error) {
	path, set, err := platformArchive(ctx, path)
	if err != nil {
		return Manifest{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return Manifest{}, fileError(err)
	}
	defer f.Close()
	m, _, err := readManifest(tar.NewReader(f))
	if err != nil {
		return Manifest{}, wrap("backup_archive_invalid", errArchive.Error(), err)
	}
	m.Set = set
	return m, nil
}

// unpack checks every byte and extracts only the SQLite member to dst, whose
// location is chosen by the caller (never by the archive). Both are staged in
// a private directory. An empty archive or any trailing bytes are refused.
func unpack(ctx context.Context, path, dst string, v *vault.Vault, allowLegacy bool) (Manifest, *sidecars, error) {
	var m Manifest
	f, err := os.Open(path)
	if err != nil {
		return m, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < sha256.Size || st.Size() > maxDatabase+maxAnchor+erasure.MaxSize+maxManifest+(1<<20) {
		return m, nil, errArchive
	}
	section := io.NewSectionReader(f, 0, st.Size())
	whole := sha256.New()
	tarR := tar.NewReader(io.TeeReader(contextReader{ctx, section}, whole))
	m, raw, err := readManifest(tarR)
	if err != nil {
		return m, nil, err
	}
	trailerSize := int64(sha256.Size)
	if m.FormatVersion == legacyFormat {
		if !allowLegacy {
			return m, nil, wrap("backup_archive_unauthenticated", "this legacy archive has no authentication; use -unauthenticated-archive only if you trust its origin and custody", nil)
		}
	} else {
		trailerSize += sha256.Size
	}
	end := st.Size() - trailerSize
	// A complete USTAR is block-aligned before the trailer.
	if end < 0 || end%512 != 0 {
		return m, nil, errArchive
	}
	var trailer [2 * sha256.Size]byte
	if _, err := f.ReadAt(trailer[:trailerSize], end); err != nil {
		return m, nil, errArchive
	}
	if m.FormatVersion != legacyFormat {
		mac, err := archiveMAC(v, raw, trailer[:sha256.Size])
		if err != nil || !hmac.Equal(mac, trailer[sha256.Size:]) {
			return m, nil, wrap("backup_archive_authentication_failed", "the backup authentication does not match; the archive is damaged or changed, or the original key and version were not supplied", err)
		}
	}
	if _, err = header(tarR, databaseName, maxDatabase); err != nil {
		return m, nil, err
	}
	if err := extractDB(tarR, dst, m.SHA256[databaseName]); err != nil {
		return m, nil, err
	}
	if _, err = header(tarR, anchorName, maxAnchor); err != nil {
		return m, nil, err
	}
	anchor, err := io.ReadAll(tarR)
	if err != nil || digest(anchor) != m.SHA256[anchorName] {
		return m, nil, errArchive
	}
	var ledger []byte
	if m.FormatVersion == formatVersion {
		if _, err = header(tarR, erasureName, erasure.MaxSize); err != nil {
			return m, nil, err
		}
		ledger, err = io.ReadAll(tarR)
		if err != nil || digest(ledger) != m.SHA256[erasureName] {
			return m, nil, errArchive
		}
	}
	if _, err = tarR.Next(); err != io.EOF {
		return m, nil, errArchive
	}
	if pos, err := section.Seek(0, io.SeekCurrent); err != nil || pos != end {
		return m, nil, errArchive
	}
	if !bytes.Equal(trailer[:sha256.Size], whole.Sum(nil)) {
		return m, nil, errArchive
	}
	// Refuse a file that grew while it was read.
	if n, err := f.ReadAt(make([]byte, 1), st.Size()); n != 0 || err != io.EOF {
		return m, nil, errArchive
	}
	whole.Write(trailer[:trailerSize])
	return m, &sidecars{anchor: anchor, ledger: ledger, archiveInfo: st, archiveSHA256: hex.EncodeToString(whole.Sum(nil))}, nil
}

func extractDB(r io.Reader, path, want string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), r)
	if err := errors.Join(err, f.Close()); err != nil {
		return errors.Join(errArchive, err)
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return errArchive
	}
	return nil
}

func digest(p []byte) string { return fmt.Sprintf("%x", sha256.Sum256(p)) }

func fileDigest(ctx context.Context, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, contextReader{ctx, f})
	return hex.EncodeToString(h.Sum(nil)), err
}

const nameTime = "20060102T150405.000000000Z"

var archiveName = regexp.MustCompile(`^vernimp-(inst_[a-f0-9]{24})-[0-9]{8}T[0-9]{6}\.[0-9]{9}Z-[a-f0-9]{24}\.vbackup$`)

func namePrefix(m Manifest) string {
	return "vernimp-" + m.InstanceID + "-" + m.CreatedAt.UTC().Format(nameTime) + "-"
}

func candidate(path, instance string) (Manifest, os.FileInfo, bool) {
	name := filepath.Base(path)
	match := archiveName.FindStringSubmatch(name)
	if len(match) != 2 || match[1] != instance {
		return Manifest{}, nil, false
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return Manifest{}, nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return Manifest{}, nil, false
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return Manifest{}, nil, false
	}
	m, _, err := readManifest(tar.NewReader(f))
	return m, st, err == nil && m.InstanceID == instance && len(namePrefix(m)) < len(name) && name[:len(namePrefix(m))] == namePrefix(m)
}
