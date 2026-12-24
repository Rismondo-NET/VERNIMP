// Package customer builds the report a service provider sends to a customer.
// It selects one customer's certificates, never names internal objects, and
// keeps a confirmed live check apart from a delivery without one.
package customer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // Named zones must also work on a host without zone files.
	"unicode"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var (
	// ErrInvalid wraps a sentence that says what to correct.
	ErrInvalid = errors.New("invalid customer report")
	// ErrTeamMissing stops a report whose team was deleted. Falling back to a
	// wider selection could show one customer another customer's certificates.
	ErrTeamMissing = errors.New("the team selected for this customer report no longer exists. Edit the report and choose its certificates again")
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Provider is the sender printed on every report.
type Provider struct {
	Revision int    `json:"revision"`
	Name     string `json:"name"`
	Contact  string `json:"contact"`
	Email    string `json:"email"`
	Phone    string `json:"phone"`
	Website  string `json:"website"`
	LogoType string `json:"logoType"`
	// Logo is base64 of an image this server decoded and wrote again.
	Logo string `json:"logo"`
}

// Scopes. All is an explicit choice, so a combined installation cannot send
// every customer's certificates because a filter was left empty.
const (
	ScopeAll   = "all"
	ScopeTeam  = "team"
	ScopeNames = "names"
)

type Spec struct {
	Scope       string   `json:"scope"`
	TeamID      string   `json:"teamId,omitempty"`
	Domains     []string `json:"domains"`
	Language    string   `json:"language"`
	TimeZone    string   `json:"timeZone"`
	ShowTargets bool     `json:"showTargets"`
	// Own is a report about the organisation's own certificates.
	Own bool `json:"own"`
	// Paper is a4 or letter.
	Paper string `json:"paper"`
	// Annex adds the list of all certificates.
	Annex bool `json:"annex"`
	// Delivery is nil until somebody enters who receives the report.
	Delivery *Schedule `json:"delivery,omitempty"`
}

type Definition struct {
	ID       string `json:"id"`
	Revision int    `json:"revision"`
	Customer string `json:"customer"`
	Spec
	NextAt  *time.Time `json:"nextAt,omitempty"`
	Created time.Time  `json:"-"`
}

// SameSubject says that both are about the same customer and certificates.
func (d Definition) SameSubject(x Definition) bool {
	return d.Customer == x.Customer && d.Scope == x.Scope && d.TeamID == x.TeamID && slices.Equal(d.Domains, x.Domains)
}

// OwnName is what lists and alerts call the report on the own certificates.
const OwnName = "Management report"

// Own is the report on the own certificates before anybody saved it.
func Own(timeZone string) (Definition, error) {
	return Definition{ID: "own", Spec: Spec{Scope: ScopeAll, Own: true, Language: "en", TimeZone: timeZone}}.normalize()
}

func line(field, value string, limit int) (string, error) {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) > limit {
		return "", invalid("%s must be at most %d characters", field, limit)
	}
	if !utf8.ValidString(value) || strings.ContainsFunc(value, unprintable) {
		return "", invalid("%s must be plain text on one line", field)
	}
	return value, nil
}

// Direction overrides could make a printed name read as another one.
func unprintable(r rune) bool {
	return unicode.IsControl(r) || r == 0x2028 || r == 0x2029 || r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069
}

func (p Provider) normalize() (Provider, error) {
	var err error
	for _, f := range []struct {
		name  string
		value *string
	}{{"provider name", &p.Name}, {"contact", &p.Contact}, {"email", &p.Email}, {"phone", &p.Phone}, {"website", &p.Website}} {
		if *f.value, err = line(f.name, *f.value, 120); err != nil {
			return p, err
		}
	}
	if p.Name == "" {
		return p, invalid("enter the provider name")
	}
	if p.Email != "" {
		if a, err := mail.ParseAddress(p.Email); err != nil || a.Address != p.Email {
			return p, invalid("enter one email address without a display name")
		}
	}
	if p.Website != "" {
		u, err := url.Parse(p.Website)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return p, invalid("the website must be an https:// address")
		}
	}
	return p, nil
}

// normalize checks everything that does not need the database.
func (d Definition) normalize() (Definition, error) {
	var err error
	if d.Customer, err = line("customer name", d.Customer, 120); err != nil {
		return d, err
	}
	if d.Customer == "" && d.Own {
		d.Customer = OwnName
	}
	if d.Customer == "" {
		return d, invalid("enter the customer name")
	}
	switch d.Scope {
	case ScopeAll:
		d.TeamID, d.Domains = "", nil
	case ScopeTeam:
		if d.Domains = nil; d.TeamID == "" {
			return d, invalid("choose a team")
		}
	case ScopeNames:
		d.TeamID = ""
		if d.Domains, err = domains(d.Domains); err != nil {
			return d, err
		}
	default:
		return d, invalid("scope must be all, team or names")
	}
	if d.Domains == nil {
		d.Domains = []string{}
	}
	if texts[d.Language] == nil {
		return d, invalid("language must be en or de")
	}
	if _, err := location(d.TimeZone); err != nil {
		return d, err
	}
	if d.Paper == "" {
		d.Paper = "a4"
	}
	if d.Paper != "a4" && d.Paper != "letter" {
		return d, invalid("paper must be a4 or letter")
	}
	if d.Delivery != nil {
		if d.Delivery, err = d.Delivery.normalize(); err != nil {
			return d, err
		}
	}
	return d, nil
}

func domains(in []string) ([]string, error) {
	var out []string
	for _, name := range in {
		name = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "*."), ".")
		if name == "" {
			continue
		}
		if !namepolicy.ValidDNSName(name) {
			return nil, invalid("enter domains such as example.test, without a path or port")
		}
		out = append(out, name)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 || len(out) > 50 {
		return nil, invalid("enter between 1 and 50 domains")
	}
	return out, nil
}

func location(name string) (*time.Location, error) {
	if name == "" || name == "Local" {
		return nil, invalid("choose UTC or a named time zone such as Europe/Vienna")
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, invalid("choose UTC or a named time zone such as Europe/Vienna")
	}
	return loc, nil
}

// covers says whether name is one of the domains or below one of them.
func covers(domains []string, name string) bool {
	name = strings.TrimPrefix(strings.ToLower(name), "*.")
	return slices.ContainsFunc(domains, func(d string) bool { return name == d || strings.HasSuffix(name, "."+d) })
}

// match selects a certificate. Partial means some of its names belong to the
// customer and some do not: it stays out of the report, because its other
// names could belong to someone else.
func (s Spec) match(names []string, team string) (match, partial bool) {
	switch s.Scope {
	case ScopeAll:
		return true, false
	case ScopeTeam:
		return s.TeamID != "" && team == s.TeamID, false
	}
	n := 0
	for _, name := range names {
		if covers(s.Domains, name) {
			n++
		}
	}
	return n > 0 && n == len(names), n > 0 && n < len(names)
}

// Period is a half-open range in the report's time zone.
type Period struct {
	From, To time.Time
	kind     string
}

// Key names the period in links and in storage: 2026-11, 2026-Q4 or two dates.
func (p Period) Key() string {
	switch p.kind {
	case "month":
		return p.From.Format("2006-01")
	case "quarter":
		return fmt.Sprintf("%d-Q%d", p.From.Year(), (int(p.From.Month())+2)/3)
	}
	return p.From.Format(time.DateOnly) + "/" + p.To.Add(-time.Hour).Format(time.DateOnly)
}

// Text checks what somebody wrote for the reader.
func Text(what, value string, limit int) (string, error) {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\r\n", "\n"))
	if utf8.RuneCountInString(value) > limit {
		return "", invalid("%s must be at most %d characters", what, limit)
	}
	if !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool { return r != '\n' && unprintable(r) }) {
		return "", invalid("%s must be plain text", what)
	}
	return value, nil
}

// ParsePeriod accepts 2026-11, 2026-Q4 or two dates that both belong to the
// period. It must have started and may span at most 366 days.
func (s Spec) ParsePeriod(period, from, to string, now time.Time) (Period, error) {
	loc, err := location(s.TimeZone)
	if err != nil {
		return Period{}, err
	}
	p := Period{}
	switch {
	case period != "" && (from != "" || to != ""):
		return p, invalid("use either period or from and to")
	case len(period) == 7 && period[5] == 'Q':
		year, err := time.ParseInLocation("2006", period[:4], loc)
		q := int(period[6] - '0')
		if err != nil || period[4] != '-' || q < 1 || q > 4 {
			return p, invalid("write a quarter as 2026-Q4")
		}
		p = Period{From: year.AddDate(0, 3*(q-1), 0), To: year.AddDate(0, 3*q, 0), kind: "quarter"}
	case period != "":
		start, err := time.ParseInLocation("2006-01", period, loc)
		if err != nil {
			return p, invalid("write a month as 2026-11 or a quarter as 2026-Q4")
		}
		p = Period{From: start, To: start.AddDate(0, 1, 0), kind: "month"}
	default:
		start, err1 := time.ParseInLocation(time.DateOnly, from, loc)
		last, err2 := time.ParseInLocation(time.DateOnly, to, loc)
		if err1 != nil || err2 != nil {
			return p, invalid("choose a first and a last day")
		}
		p = Period{From: start, To: last.AddDate(0, 0, 1), kind: "custom"}
		if !p.From.Before(p.To) {
			return p, invalid("the last day must not be before the first day")
		}
		if p.From.AddDate(0, 0, 366).Before(p.To) {
			return p, invalid("a report covers at most 366 days")
		}
	}
	// Some zones change the clock at midnight. Such a day starts at 01:00, and
	// midnight is read as 23:00 of the day before.
	for _, t := range []*time.Time{&p.From, &p.To} {
		if t.Hour() == 23 {
			*t = t.Add(time.Hour)
		}
	}
	if p.From.After(now) {
		return p, invalid("the period has not started yet")
	}
	return p, nil
}

func GetProvider(ctx context.Context, q store.Querier) (Provider, error) {
	var p Provider
	var details string
	err := q.QueryRowContext(ctx, `SELECT revision,details,logo_type,logo FROM report_provider`).Scan(&p.Revision, &details, &p.LogoType, &p.Logo)
	if errors.Is(err, sql.ErrNoRows) {
		return Provider{}, nil
	}
	if err != nil {
		return Provider{}, err
	}
	revision, kind, logo := p.Revision, p.LogoType, p.Logo
	err = json.Unmarshal([]byte(details), &p)
	p.Revision, p.LogoType, p.Logo = revision, kind, logo
	return p, err
}

// SaveProvider replaces the details. A nil upload keeps the stored logo, an
// empty one removes it.
func SaveProvider(ctx context.Context, tx *sql.Tx, in Provider, upload *string) (Provider, error) {
	old, err := GetProvider(ctx, tx)
	if err != nil {
		return in, err
	}
	if in.Revision != old.Revision {
		return in, store.ErrConflict
	}
	if in, err = in.normalize(); err != nil {
		return in, err
	}
	in.LogoType, in.Logo = old.LogoType, old.Logo
	if upload != nil {
		if in.LogoType, in.Logo, err = cleanLogo(*upload); err != nil {
			return in, err
		}
	}
	in.Revision++
	details := store.JSONString(map[string]string{"name": in.Name, "contact": in.Contact, "email": in.Email, "phone": in.Phone, "website": in.Website})
	_, err = tx.ExecContext(ctx, `INSERT INTO report_provider(singleton,revision,details,logo_type,logo) VALUES(1,?,?,?,?)
		ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision,details=excluded.details,logo_type=excluded.logo_type,logo=excluded.logo`,
		in.Revision, details, in.LogoType, in.Logo)
	return in, err
}

const definitionCols = `id,revision,customer,spec,next_ms,created_ms`

func scanDefinition(row interface{ Scan(...any) error }) (Definition, error) {
	var d Definition
	var spec string
	var created int64
	var next sql.NullInt64
	if err := row.Scan(&d.ID, &d.Revision, &d.Customer, &spec, &next, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = store.ErrNotFound
		}
		return d, err
	}
	d.Created = store.T(created)
	if next.Valid {
		at := store.T(next.Int64)
		d.NextAt = &at
	}
	return d, json.Unmarshal([]byte(spec), &d.Spec)
}

func Get(ctx context.Context, q store.Querier, id string) (Definition, error) {
	return scanDefinition(q.QueryRowContext(ctx, `SELECT `+definitionCols+` FROM customer_reports WHERE id=?`, id))
}

func List(ctx context.Context, q store.Querier) ([]Definition, error) {
	return query(ctx, q, ` ORDER BY customer COLLATE NOCASE,id`)
}

func query(ctx context.Context, q store.Querier, where string, args ...any) ([]Definition, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+definitionCols+` FROM customer_reports`+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Definition{}
	for rows.Next() {
		d, err := scanDefinition(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Save creates a report when d.ID is empty and otherwise replaces the
// revision the caller read.
func Save(ctx context.Context, tx *sql.Tx, d Definition, now time.Time) (Definition, error) {
	d, err := d.normalize()
	if err != nil {
		return d, err
	}
	if d.Scope == ScopeTeam {
		if err := teamExists(ctx, tx, d.TeamID); err != nil {
			return d, invalid("choose an existing team")
		}
	}
	d.NextAt = nil
	if d.Scheduled() {
		next, err := d.nextSend(now)
		if err != nil {
			return d, err
		}
		d.NextAt = &next
	}
	if d.ID == "" {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM customer_reports`).Scan(&n); err != nil {
			return d, err
		}
		if n >= 500 {
			return d, invalid("an installation keeps at most 500 customer reports")
		}
		if d.Own {
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM customer_reports WHERE json_extract(spec,'$.own')=1`).Scan(&n); err != nil {
				return d, err
			}
			if n > 0 {
				return d, store.ErrConflict
			}
		}
		d.ID, d.Revision, d.Created = store.NewID("crp"), 1, now
		_, err := tx.ExecContext(ctx, `INSERT INTO customer_reports(id,revision,customer,spec,next_ms,created_ms) VALUES(?,?,?,?,?,?)`,
			d.ID, d.Revision, d.Customer, store.JSONString(d.Spec), nextMs(d), store.Ms(now))
		return d, err
	}
	old, err := Get(ctx, tx, d.ID)
	if err != nil {
		return d, err
	}
	if old.Revision != d.Revision {
		return d, store.ErrConflict
	}
	// An unrelated edit must not skip a send date that has just passed.
	if d.NextAt != nil && old.NextAt != nil && old.NextAt.Before(*d.NextAt) &&
		d.TimeZone == old.TimeZone && d.Delivery.Frequency == old.Delivery.Frequency && d.Delivery.Day == old.Delivery.Day {
		d.NextAt = old.NextAt
	}
	d.Revision, d.Created = d.Revision+1, old.Created
	_, err = tx.ExecContext(ctx, `UPDATE customer_reports SET revision=?,customer=?,spec=?,next_ms=? WHERE id=?`, d.Revision, d.Customer, store.JSONString(d.Spec), nextMs(d), d.ID)
	return d, err
}

func nextMs(d Definition) any {
	if d.NextAt == nil {
		return nil
	}
	return store.Ms(*d.NextAt)
}

func Delete(ctx context.Context, tx *sql.Tx, id string) error {
	r, err := tx.ExecContext(ctx, `DELETE FROM customer_reports WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, store.ErrNotFound)
	}
	return nil
}

func teamExists(ctx context.Context, q store.Querier, id string) error {
	var one int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM teams WHERE id=?`, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrTeamMissing
	}
	return err
}
