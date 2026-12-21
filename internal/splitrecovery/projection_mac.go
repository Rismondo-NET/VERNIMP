package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	projectionFieldLimit = 1 << 20
	platformMACPurpose   = "offline combined to split preparing platform inventory stream key v1"

	// A converted directory sign-in uses its own keys, so neither stream can
	// stand in for the other, while local-only evidence keeps its v1 bytes.
	platformDirectoryMACPurpose = "offline combined to split preparing platform directory inventory stream key v1"

	// projectionAnyRows admits zero or more rows. An empty table is framed
	// with its descriptor and a zero count, never with a synthetic row.
	projectionAnyRows = -2
)

var errProjectionMAC = errors.New("the offline migration inventory could not be confirmed")

// PlatformInventoryMAC binds a verified, local-only preparing platform to
// FlipWitness. Supply the independently authenticated Prepared and the SAME
// locked query_only transaction used to verify schema, file, anchor, source
// projection, authority and key usability. This checks neither eligibility nor
// freshness. Compare with an authenticated prior MAC using hmac.Equal; never
// replace the expected commitment with a new observation during recovery.
func PlatformInventoryMAC(ctx context.Context, tx *sql.Tx, installation *vault.Vault, p Prepared) ([32]byte, error) {
	return platformInventoryMAC(ctx, tx, installation, p, preparingReader, audit.Head{})
}

// PlatformWriterInventoryMAC observes Q in the caller's exclusive platform
// writer before FinishSplitPlatform. It issues no writes. Compare the result
// with the authenticated FlipWitness.PlatformInventoryMAC using hmac.Equal
// before changing anything in this same transaction. A valid but changed Q
// can produce a different MAC without an error; never adopt it as the target.
func PlatformWriterInventoryMAC(ctx context.Context, tx *sql.Tx, installation *vault.Vault, p Prepared) ([32]byte, error) {
	return platformInventoryMAC(ctx, tx, installation, p, preparingWriter, audit.Head{})
}

type platformObservation uint8

const (
	preparingReader platformObservation = iota + 1
	preparingWriter
	activePlatform
)

func platformInventoryMAC(ctx context.Context, tx *sql.Tx, installation *vault.Vault, p Prepared, mode platformObservation, f audit.Head) ([32]byte, error) {
	if ctx == nil {
		return [32]byte{}, errProjectionMAC
	}
	refuse := func() ([32]byte, error) {
		if err := ctx.Err(); err != nil {
			return [32]byte{}, err
		}
		return [32]byte{}, errProjectionMAC
	}
	if ctx.Err() != nil || tx == nil || installation == nil || installation.CurrentVersion() == 0 ||
		!p.Intent.valid() || !p.validBoundaries() {
		return refuse()
	}
	// Mode gates access, not the MAC domain. Never toggle a connection pragma.
	var queryOnly, foreignKeys int
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&queryOnly) != nil {
		return refuse()
	}
	if queryOnly == 0 {
		if tx.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys) != nil || foreignKeys != 1 {
			return refuse()
		}
	} else if queryOnly != 1 {
		return refuse()
	}
	// Keep Q's original two-field header byte-for-byte. Only the explicit
	// active entry point can select A; a missing F must never fall back to Q.
	// The access mode only selects a separate key; the stream binds its event.
	directory, known := platformAccessMode(ctx, tx)
	if !known {
		return refuse()
	}
	version := installation.CurrentVersion()
	purpose := platformMACPurpose
	if directory {
		purpose = platformDirectoryMACPurpose
	}
	var flip *audit.Head
	switch mode {
	case preparingReader:
		if queryOnly != 1 {
			return refuse()
		}
	case preparingWriter:
		if queryOnly != 0 {
			return refuse()
		}
	case activePlatform:
		if !validHead(f) || f.Seq-1 != p.CombinedHead.Seq || f.Hash == p.CombinedHead.Hash ||
			f.Hash == p.PlatformHead.Hash || f.Hash == p.Intent.ChainHead.Hash {
			return refuse()
		}
		purpose, flip = activePlatformMACPurpose, &f
		if directory {
			purpose = activePlatformDirectoryMACPurpose
		}
	default:
		return refuse()
	}
	// Derive a private streaming key, never a public digest over verifiers.
	header, err := json.Marshal(struct {
		Version  uint32
		Prepared Prepared
		FlipHead *audit.Head `json:",omitempty"`
	}{version, p, flip})
	defer clear(header)
	if err != nil {
		return refuse()
	}
	key, err := installation.MAC(purpose, header)
	defer clear(key)
	if err != nil || len(key) != sha256.Size {
		return refuse()
	}
	h := hmac.New(sha256.New, key)
	clear(key)
	var ok bool
	if mode == activePlatform {
		ok = activePlatformInventory(ctx, tx, p, version, f, directory, h)
	} else {
		ok = preparingInventory(ctx, tx, p, version, directory, h)
	}
	if !ok || ctx.Err() != nil {
		return refuse()
	}
	var result [sha256.Size]byte
	h.Sum(result[:0])
	return result, nil
}

// All descriptors and ORDER BY clauses are compiled constants. Fields use
// column:type, with i=integer, t=text, b=blob; ? permits SQL NULL. The format
// authenticates the descriptor, ordered rows and count. Required empty tables
// are bound separately by name and zero count.
type projectionTable struct {
	name, fields, order string
	rows                int64 // -1 means one or more, projectionAnyRows zero or more
}

func projectionNumber(h hash.Hash, v int64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	h.Write(buf[:])
}

func projectionBytes(h hash.Hash, value []byte) {
	projectionNumber(h, int64(len(value)))
	h.Write(value)
}

// Check the original storage class BEFORE conversion. Return only bounded
// BLOBs for byte fields (including TEXT verifiers), never a Go string. An
// invalid value yields an unexpected driver type, never a truncated prefix.
func projectionColumn(field string) string {
	name, kind, _ := strings.Cut(field, ":")
	col := `s."` + name + `"`
	check := `CASE `
	if strings.HasSuffix(kind, "?") {
		check += `WHEN ` + col + ` IS NULL THEN NULL `
	}
	switch kind[0] {
	case 'i':
		check += `WHEN typeof(` + col + `)='integer' THEN ` + col
	case 't', 'b':
		typ := "text"
		if kind[0] == 'b' {
			typ = "blob"
		}
		value := `CAST(` + col + ` AS BLOB)`
		check += `WHEN typeof(` + col + `)='` + typ + `' AND length(` + value + `)<=?1 THEN ` + value
	}
	return check + ` ELSE 'invalid' END`
}

func (t projectionTable) write(ctx context.Context, tx *sql.Tx, h hash.Hash) bool {
	fields := strings.Fields(t.fields)
	var ok bool
	if tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM main.pragma_table_xinfo(?, 'main'))=?
		FROM main.sqlite_schema WHERE type='table' AND name=?`, t.name, len(fields), t.name).Scan(&ok) != nil || !ok {
		return false
	}
	projectionBytes(h, []byte(t.name))
	projectionBytes(h, []byte(t.fields))
	projectionBytes(h, []byte(t.order))
	columns := make([]string, len(fields))
	values := make([]any, len(fields))
	dest := make([]any, len(fields))
	for n, field := range fields {
		columns[n] = projectionColumn(field)
		dest[n] = &values[n]
	}
	query := `SELECT ` + strings.Join(columns, ",") + ` FROM main."` + t.name + `" AS s ORDER BY ` + t.order
	var args []any
	if strings.Contains(query, "?1") {
		args = []any{projectionFieldLimit}
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return false
	}
	defer rows.Close()
	var count int64
	for rows.Next() {
		if !writeProjectionRow(h, rows, fields, values, dest) {
			return false
		}
		count++
		if t.rows >= 0 && count > t.rows {
			return false
		}
	}
	if rows.Err() != nil || rows.Close() != nil || (count == 0 && t.rows != projectionAnyRows) || (t.rows >= 0 && count != t.rows) {
		return false
	}
	h.Write([]byte{'E'})
	projectionNumber(h, count)
	return true
}

func writeProjectionRow(h hash.Hash, rows *sql.Rows, fields []string, values, dest []any) bool {
	defer func() {
		for n, value := range values {
			if b, ok := value.([]byte); ok {
				clear(b)
			}
			values[n] = nil
		}
	}()
	if rows.Scan(dest...) != nil {
		return false
	}
	h.Write([]byte{'R'})
	for n, value := range values {
		_, kind, _ := strings.Cut(fields[n], ":")
		switch v := value.(type) {
		case nil:
			if !strings.HasSuffix(kind, "?") {
				return false
			}
			h.Write([]byte{'n'})
		case int64:
			if kind[0] != 'i' {
				return false
			}
			h.Write([]byte{'i'})
			projectionNumber(h, v)
		case []byte:
			if (kind[0] != 't' && kind[0] != 'b') || len(v) > projectionFieldLimit {
				return false
			}
			h.Write([]byte{kind[0]})
			projectionBytes(h, v)
		default:
			return false
		}
	}
	return true
}
