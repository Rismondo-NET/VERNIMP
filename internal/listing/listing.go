// Package listing searches, sorts and pages one table on the server, so that a
// list in the console answers for every row and not only for those it loaded.
//
// Only a Table supplies SQL. It is written in the source and names each column
// a caller may sort by. Everything from a request is a parameter, or a key in
// that list of columns.
package listing

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ErrQuery is a list request that cannot be answered as it was asked.
var ErrQuery = errors.New("invalid list request")

const (
	maxSearch    = 256
	maxCursor    = 4096
	minID        = 6
	maxText      = 256 // bytes of a text that decide its place; the key settles the rest
	defaultLimit = 50
	maxLimit     = 200
)

// Column is an expression a list may be sorted by. Text sorts as people read
// it, without case and with numbers by value. Anything else is an integer.
type Column struct {
	Expr string
	Text bool
}

// Condition is a constant piece of SQL with its parameters.
type Condition struct {
	SQL  string
	Args []any
}

// Table is what a list reads. Key is a unique integer that grows with every
// new row: it settles ties, newest first, and keeps the pages stable.
type Table struct {
	From    string
	Key     string
	Columns map[string]Column
	// Names joins what only text columns and the search read, at most one row each.
	Names string
	// Search is one text expression per value a search reads, and Detail a JSON
	// document it reads as well. IDs are random, so only a word of minID or more
	// characters is looked for in them: a search for "web 4" is not about an ID
	// with a 4 in it.
	Search []string
	Detail string
	IDs    []string
}

// Query is what somebody asked of a list.
type Query struct {
	Words []string
	Since time.Time
	Limit int
	// sort names a column of the table and must be checked against it.
	sort   string
	desc   bool
	cursor *cursor
}

// cursor is the last row of a page: where the next one starts, in one order.
type cursor struct {
	Sort string `json:"s"`
	Key  int64  `json:"k"`
	// One of these is the value of the sort column. None is an empty value.
	Number *int64  `json:"n,omitempty"`
	Text   *string `json:"t,omitempty"`
}

// Asked reports whether a request uses any of the parameters of a list, so a
// route that had none before keeps answering its older callers as it did.
func Asked(values url.Values, filters ...string) bool {
	return slices.ContainsFunc(append(filters, "q", "sort", "since", "limit", "after"), values.Has)
}

// Parse reads q, sort, since, limit and after. A sort is the name of a column,
// with a leading minus for the reverse order.
func (t Table) Parse(values url.Values, standard string) (Query, error) {
	q := Query{Limit: defaultLimit}
	search := values.Get("q")
	if len(search) > maxSearch || !utf8.ValidString(search) {
		return q, fmt.Errorf("%w: search for at most %d characters", ErrQuery, maxSearch)
	}
	q.Words = strings.Fields(strings.ToLower(search))
	sort := cmp.Or(values.Get("sort"), standard)
	q.sort, q.desc = strings.CutPrefix(sort, "-")
	if _, known := t.Columns[q.sort]; !known {
		names := make([]string, 0, len(t.Columns))
		for name := range t.Columns {
			names = append(names, name)
		}
		slices.Sort(names)
		return q, fmt.Errorf("%w: sort must be one of %s", ErrQuery, strings.Join(names, ", "))
	}
	if raw := values.Get("since"); raw != "" {
		at, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return q, fmt.Errorf("%w: since must be an RFC3339 timestamp", ErrQuery)
		}
		q.Since = at
	}
	if raw := values.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxLimit {
			return q, fmt.Errorf("%w: limit must be between 1 and %d", ErrQuery, maxLimit)
		}
		q.Limit = n
	}
	if raw := values.Get("after"); raw != "" {
		c, err := parseCursor(raw)
		if err != nil || c.Sort != sort || c.Text != nil && !t.Columns[q.sort].Text || c.Number != nil && t.Columns[q.sort].Text {
			return q, fmt.Errorf("%w: after must be the next value of the previous page in the same order", ErrQuery)
		}
		q.cursor = &c
	}
	return q, nil
}

func parseCursor(raw string) (cursor, error) {
	var c cursor
	if len(raw) > maxCursor {
		return c, ErrQuery
	}
	body, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	if _, err := d.Token(); err != io.EOF {
		return c, ErrQuery
	}
	return c, nil
}

// Page is one part of a list by the keys of its rows, in order.
type Page struct {
	Keys []int64
	// Total counts what matches, All what the reader may see at all.
	Total, All int
	// Next continues after the last row, or is empty at the end.
	Next string
}

// row is what the order of a list depends on.
type row struct {
	key    int64
	empty  bool
	number int64
	text   string
}

// Read returns the page of rows within scope that meet every filter. Scope is
// what the reader may see. Rows outside it change no number in the answer.
func (t Table) Read(ctx context.Context, q store.Querier, ask Query, scope Condition, filters ...Condition) (Page, error) {
	if scope.SQL == "" {
		scope.SQL = "1"
	}
	where, args := scope.SQL, slices.Clone(scope.Args)
	for _, f := range filters {
		where, args = where+" AND "+f.SQL, append(args, f.Args...)
	}
	var page Page
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM `+t.From+` WHERE `+scope.SQL, scope.Args...).Scan(&page.All); err != nil {
		return page, err
	}
	var rows []row
	var err error
	if column := t.Columns[ask.sort]; len(ask.Words) > 0 || column.Text {
		rows, page.Total, err = t.scan(ctx, q, ask, where, args)
	} else {
		rows, page.Total, err = t.query(ctx, q, ask, where, args)
	}
	if err != nil {
		return page, err
	}
	if len(rows) > ask.Limit {
		rows = rows[:ask.Limit]
		page.Next, err = ask.after(rows[ask.Limit-1], t.Columns[ask.sort].Text)
	}
	page.Keys = make([]int64, len(rows))
	for i, r := range rows {
		page.Keys[i] = r.key
	}
	return page, err
}

func (q Query) after(last row, text bool) (string, error) {
	c := cursor{Sort: q.sort, Key: last.key}
	if q.desc {
		c.Sort = "-" + q.sort
	}
	if !last.empty {
		if text {
			c.Text = &last.text
		} else {
			c.Number = &last.number
		}
	}
	body, err := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(body), err
}

// query leaves a number order without a search to SQLite, which reads only one
// page when the order is that of the key.
func (t Table) query(ctx context.Context, q store.Querier, ask Query, where string, args []any) ([]row, int, error) {
	var total int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM `+t.From+` WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	expr := t.Columns[ask.sort].Expr
	direction, past := "ASC", ">"
	if ask.desc {
		direction, past = "DESC", "<"
	}
	order := `(` + expr + `) IS NULL,` + expr + ` ` + direction + `,` + t.Key + ` DESC`
	if expr == t.Key {
		order = t.Key + ` ` + direction
	}
	if c := ask.cursor; c != nil {
		switch {
		case expr == t.Key:
			where, args = where+` AND `+t.Key+past+`?`, append(args, c.Key)
		case c.Number == nil:
			where, args = where+` AND (`+expr+`) IS NULL AND `+t.Key+`<?`, append(args, c.Key)
		default:
			where += ` AND ((` + expr + `) IS NULL OR (` + expr + `)` + past + `? OR (` + expr + `)=? AND ` + t.Key + `<?)`
			args = append(args, *c.Number, *c.Number, c.Key)
		}
	}
	rows, err := q.QueryContext(ctx, `SELECT `+t.Key+`,`+expr+` FROM `+t.From+` WHERE `+where+` ORDER BY `+order+` LIMIT ?`, append(args, ask.Limit+1)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []row
	for rows.Next() {
		var r row
		var n *int64
		if err := rows.Scan(&r.key, &n); err != nil {
			return nil, 0, err
		}
		if r.empty = n == nil; !r.empty {
			r.number = *n
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// scan reads every row the filters leave and compares text here: SQLite knows
// neither upper and lower case outside ASCII nor numbers within a name. It
// keeps no more than a few pages in memory.
func (t Table) scan(ctx context.Context, q store.Querier, ask Query, where string, args []any) ([]row, int, error) {
	column := t.Columns[ask.sort]
	columns := t.Key + `,` + column.Expr
	if len(ask.Words) > 0 {
		columns += `,` + lines(t.Search) + `,` + cmp.Or(t.Detail, `''`) + `,` + lines(t.IDs)
	}
	rows, err := q.QueryContext(ctx, `SELECT `+columns+` FROM `+t.From+` `+t.Names+` WHERE `+where, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	// A detail is searched for what it says, not for how JSON writes it.
	readable := strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\u003c`, "<", `\u003e`, ">", `\u0026`, "&", `\n`, "\n", `\t`, "\t")
	pick := NewPicker[struct{}](t, ask)
	for rows.Next() {
		var key int64
		var number *int64
		var text *string
		var search, detail, ids string
		into := []any{&key, &number}
		if column.Text {
			into[1] = &text
		}
		if len(ask.Words) > 0 {
			into = append(into, &search, &detail, &ids)
		}
		if err := rows.Scan(into...); err != nil {
			return nil, 0, err
		}
		if ask.Finds(search+"\n"+readable.Replace(detail), ids) {
			pick.add(row{key: key, number: value(number), text: value(text), empty: number == nil && value(text) == ""}, struct{}{})
		}
	}
	return pick.rows(), pick.total, rows.Err()
}

func value[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}

// Picker finds one page among rows that arrive in any order. It keeps no more
// than a few pages of them.
type Picker[T any] struct {
	ask   Query
	text  bool
	start *row
	kept  []picked[T]
	total int
}

type picked[T any] struct {
	row
	item T
}

// NewPicker picks the page a query asks of a table for a list that is not only SQL.
func NewPicker[T any](t Table, ask Query) *Picker[T] {
	p := &Picker[T]{ask: ask, text: t.Columns[ask.sort].Text}
	if c := ask.cursor; c != nil {
		p.start = &row{key: c.Key, number: value(c.Number), text: value(c.Text), empty: c.Number == nil && c.Text == nil}
	}
	return p
}

// Sort is the column the rows are sorted by.
func (q Query) Sort() string { return q.sort }

// Add offers one row that matches. Key is unique and grows with every new row.
// By is what the row is sorted by: a string for a text column, else an int64.
func (p *Picker[T]) Add(key int64, by any, item T) {
	r := row{key: key}
	switch by := by.(type) {
	case string:
		r.text, r.empty = by, by == ""
	case int64:
		r.number = by
	default:
		r.empty = true
	}
	p.add(r, item)
}

func (p *Picker[T]) add(r row, item T) {
	p.total++
	// The cursor carries the text, so it cannot have any length.
	r.text = shorten(r.text)
	if p.start != nil && p.order(r, *p.start) <= 0 {
		return
	}
	if p.kept = append(p.kept, picked[T]{r, item}); len(p.kept) >= 8*(maxLimit+1) {
		p.trim()
	}
}

func shorten(text string) string {
	if len(text) <= maxText {
		return text
	}
	end := maxText
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end]
}

func (p *Picker[T]) trim() {
	slices.SortFunc(p.kept, func(a, b picked[T]) int { return p.order(a.row, b.row) })
	p.kept = p.kept[:min(len(p.kept), p.ask.Limit+1)]
}

func (p *Picker[T]) order(a, b row) int {
	if a.empty != b.empty {
		if a.empty {
			return 1
		}
		return -1
	}
	by := cmp.Compare(a.number, b.number)
	if p.text {
		by = Compare(a.text, b.text)
	}
	if p.ask.desc {
		by = -by
	}
	return cmp.Or(by, cmp.Compare(b.key, a.key))
}

func (p *Picker[T]) rows() []row {
	p.trim()
	out := make([]row, len(p.kept))
	for i, x := range p.kept {
		out[i] = x.row
	}
	return out
}

// Page returns the picked rows in order, how many were offered in all and
// where the next page starts.
func (p *Picker[T]) Page() (items []T, total int, next string, err error) {
	p.trim()
	if len(p.kept) > p.ask.Limit {
		p.kept = p.kept[:p.ask.Limit]
		next, err = p.ask.after(p.kept[p.ask.Limit-1].row, p.text)
	}
	items = make([]T, len(p.kept))
	for i, x := range p.kept {
		items[i] = x.item
	}
	return items, p.total, next, err
}

// lines puts the values of several expressions into one text.
func lines(exprs []string) string {
	parts := []string{`''`}
	for _, expr := range exprs {
		parts = append(parts, `COALESCE(`+expr+`,'')`)
	}
	return strings.Join(parts, `||char(10)||`)
}

// Finds reports whether every word of the search occurs in text, or in ids when
// it is long enough. An empty search finds everything.
func (q Query) Finds(text, ids string) bool { return matches(text, ids, q.Words) }

func matches(text, ids string, words []string) bool {
	if len(words) == 0 {
		return true
	}
	text, ids = strings.ToLower(text), strings.ToLower(ids)
	for _, word := range words {
		if !strings.Contains(text, word) && (len(word) < minID || !strings.Contains(ids, word)) {
			return false
		}
	}
	return true
}

// Compare orders names as people read them: without case, and web2 before web10.
func Compare(a, b string) int {
	for a != "" && b != "" {
		if digit(a[0]) && digit(b[0]) {
			var x, y string
			x, a = number(a)
			y, b = number(b)
			if by := cmp.Or(cmp.Compare(len(x), len(y)), strings.Compare(x, y)); by != 0 {
				return by
			}
			continue
		}
		x, n := utf8.DecodeRuneInString(a)
		y, m := utf8.DecodeRuneInString(b)
		if by := cmp.Compare(unicode.ToLower(x), unicode.ToLower(y)); by != 0 {
			return by
		}
		a, b = a[n:], b[m:]
	}
	return cmp.Compare(len(a), len(b))
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

// number splits off the leading digits without their leading zeros.
func number(s string) (digits, rest string) {
	end := 0
	for end < len(s) && digit(s[end]) {
		end++
	}
	return strings.TrimLeft(s[:end], "0"), s[end:]
}
