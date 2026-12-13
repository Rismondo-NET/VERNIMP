package reports

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var ErrRange = errors.New("use UTC dates or RFC 3339 timestamps with from before to and a range of at most 366 days")

type Range struct{ From, To time.Time }

func AuditRange(from, to string, now time.Time) (Range, error) {
	parse := func(s string, fallback time.Time) (time.Time, error) {
		if s == "" {
			return fallback, nil
		}
		if t, err := time.Parse(time.DateOnly, s); err == nil {
			return t, nil
		}
		t, err := time.Parse(time.RFC3339Nano, s)
		return t.UTC(), err
	}
	end, err := parse(to, now.UTC().Truncate(time.Millisecond).Add(time.Millisecond))
	if err != nil {
		return Range{}, ErrRange
	}
	start, err := parse(from, end.AddDate(0, 0, -30))
	if err != nil || !start.Before(end) || end.Sub(start) > 366*24*time.Hour {
		return Range{}, ErrRange
	}
	return Range{From: start, To: end}, nil
}

const auditPageSize = 1000

// AuditExport freezes the sequence range without holding a database cursor
// while the download waits for the client.
type AuditExport struct {
	q                        store.Querier
	after, through, from, to int64
}

func OpenAudit(ctx context.Context, q store.Querier, r Range, head int64) (AuditExport, error) {
	ceilMillis := func(t time.Time) int64 {
		if t.Truncate(time.Millisecond).Before(t) {
			return store.Ms(t) + 1
		}
		return store.Ms(t)
	}
	from, to := ceilMillis(r.From), ceilMillis(r.To)
	var first, last sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT MIN(seq),MAX(seq) FROM audit_log INDEXED BY audit_log_by_time
		WHERE ts_ms>=? AND ts_ms<?`, from, to).Scan(&first, &last); err != nil {
		return AuditExport{}, err
	}
	if !first.Valid {
		return AuditExport{q: q}, nil
	}
	return AuditExport{q: q, after: first.Int64 - 1, through: min(last.Int64, head), from: from, to: to}, nil
}

type auditRow struct {
	Seq        int64  `json:"seq"`
	TimeMS     int64  `json:"time_ms"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	ObjectType string `json:"object_type"`
	ObjectID   string `json:"object_id"`
	Outcome    string `json:"outcome"`
	Detail     string `json:"detail_json"`
	PrevHash   string `json:"prev_hash"`
	Hash       string `json:"hash"`
}

func (e AuditExport) page(ctx context.Context, after int64) ([]auditRow, error) {
	// Seek by sequence using the primary key. Apply the time predicate even
	// inside the sequence bounds because the wall clock can move backwards.
	cursor, err := e.q.QueryContext(ctx, `SELECT seq,ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash
		FROM audit_log NOT INDEXED WHERE seq>? AND seq<=? AND ts_ms>=? AND ts_ms<? ORDER BY seq LIMIT ?`,
		after, e.through, e.from, e.to, auditPageSize)
	if err != nil {
		return nil, err
	}
	defer cursor.Close()
	rows := make([]auditRow, 0, auditPageSize)
	for cursor.Next() {
		var row auditRow
		if err := cursor.Scan(&row.Seq, &row.TimeMS, &row.Actor, &row.Action, &row.ObjectType, &row.ObjectID,
			&row.Outcome, &row.Detail, &row.PrevHash, &row.Hash); err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, cursor.Err()
}

func (e AuditExport) Write(ctx context.Context, w io.Writer, format string, beforeWrite func() error) error {
	buf := bufio.NewWriter(w)
	csvOut := newCSV(buf)
	jsonOut := json.NewEncoder(buf)
	columns := []string{"seq", "time_ms", "actor", "action", "object_type", "object_id", "outcome", "detail_json", "prev_hash", "hash"}
	if format == "csv" {
		if err := csvOut.write(append(columns, "spreadsheet_escaped_fields")); err != nil {
			return err
		}
	}
	writeCSV := func(row auditRow) error {
		record := []string{strconv.FormatInt(row.Seq, 10), strconv.FormatInt(row.TimeMS, 10), row.Actor, row.Action,
			row.ObjectType, row.ObjectID, row.Outcome, row.Detail, row.PrevHash, row.Hash}
		var escaped []string
		for i, cell := range record {
			if safe, changed := spreadsheetCell(cell); changed {
				record[i] = safe
				escaped = append(escaped, columns[i])
			}
		}
		return csvOut.write(append(record, strings.Join(escaped, " ")))
	}
	writeRow := func(row auditRow) error { return jsonOut.Encode(row) }
	if format == "csv" {
		writeRow = writeCSV
	}
	for after := e.after; after < e.through; {
		rows, err := e.page(ctx, after)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			break
		}
		if err := beforeWrite(); err != nil {
			return err
		}
		for _, row := range rows {
			if err := writeRow(row); err != nil {
				return err
			}
		}
		if err := buf.Flush(); err != nil {
			return err
		}
		after = rows[len(rows)-1].Seq
	}
	return buf.Flush()
}
