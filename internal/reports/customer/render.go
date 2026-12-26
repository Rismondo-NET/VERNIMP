package customer

import (
	"encoding/csv"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/reports"
)

var latin = strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "ß", "ss")

// Filename names the document after the customer and period in ASCII.
func (r *Report) Filename(extension string) string {
	name := strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			return c
		}
		return '-'
	}, latin.Replace(strings.ToLower(r.Customer)))
	name = strings.Join(strings.FieldsFunc(name, func(c rune) bool { return c == '-' }), "-")
	if len(name) > 60 {
		name = strings.TrimSuffix(name[:60], "-")
	}
	parts := []string{"certificate-report", name, r.Period.From.Format("2006-01-02"), r.Period.To.AddDate(0, 0, -1).Format("2006-01-02")}
	if name == "" {
		parts = slices.Delete(parts, 1, 2)
	}
	return strings.Join(parts, "-") + "." + extension
}

// T returns a text in the report's language.
func (r *Report) T(key string, args ...any) string {
	text, ok := texts[r.Language][key]
	if !ok {
		panic("customer report: no text for " + key)
	}
	if len(args) == 0 {
		return text
	}
	return fmt.Sprintf(text, args...)
}

// N writes a count with its noun.
func (r *Report) N(n int, noun string) string {
	if n == 1 {
		return r.T("n." + noun + ".one")
	}
	return r.T("n."+noun, n)
}

func (r *Report) Date(t any) string {
	if at, ok := when(t); ok {
		return at.In(r.loc).Format(map[string]string{"en": "2 Jan 2006", "de": "02.01.2006"}[r.Language])
	}
	return r.T("unknown")
}

func (r *Report) Time(t any) string {
	if at, ok := when(t); ok {
		return r.Date(at) + at.In(r.loc).Format(" 15:04")
	}
	return r.T("unknown")
}

func when(t any) (time.Time, bool) {
	switch t := t.(type) {
	case time.Time:
		return t, !t.IsZero()
	case *time.Time:
		if t != nil {
			return *t, true
		}
	}
	return time.Time{}, false
}

func (r *Report) Title(c *Certificate) string {
	if c == nil || c.Name == "" {
		return r.T("unnamed")
	}
	return c.Name
}

func (r *Report) NextStep(c *Certificate) string {
	if c.Next == "planned" {
		return r.T("next.planned", r.Date(c.RenewalStart))
	}
	return r.T("next." + c.Next)
}

// newestLive is when a check last saw the newest version.
func (c *Certificate) newestLive() *time.Time {
	if c.Served == nil || c.NotAfter == nil || !c.Served.Equal(*c.NotAfter) {
		return nil
	}
	return c.LastLive
}

func (r *Report) Use(c *Certificate) string {
	if c.Places == 0 {
		return r.T("live.none")
	}
	return r.T("live.of", c.Live, c.Places)
}

func (r *Report) Where(d Delivery) string {
	if len(d.Places) == 0 {
		return r.T("internal")
	}
	return strings.Join(d.Places, ", ")
}

func (r *Report) ServiceName(s Service) string {
	if s.Name == "" {
		return r.T("internal")
	}
	return s.Name
}

func (r *Report) Subject(i Incident) string {
	if i.Subject == "" {
		return r.T("internal")
	}
	return i.Subject
}

func (r *Report) Start(i Incident) string {
	if i.Before {
		return r.T("before", r.Date(i.Opened))
	}
	return r.Time(i.Opened)
}

func (r *Report) Resolution(i Incident) string {
	if i.Closed == nil {
		return r.T("resolved.open")
	}
	return r.T("resolved." + i.Resolution)
}

type Point struct {
	Subject, Text string
	always        bool // Said also if something else is said about the subject.
}

// ForProvider lists what the provider follows up.
func (r *Report) ForProvider() (out []Point) {
	add := func(c *Certificate, key string, args ...any) {
		out = append(out, Point{Subject: r.Title(c), Text: r.T(key, args...)})
	}
	for _, c := range r.Certificates {
		status := r.Status(c)
		switch {
		case status == "missing":
			add(c, "do.missing")
		case c.Client || status == "valid":
		case c.State == reports.StateRevoked:
			add(c, "do.revoked")
		case status == "expired":
			add(c, "do.expired", r.Date(c.NotAfter))
		default:
			add(c, "do."+c.Next, r.Date(c.NotAfter))
		}
		if c.Failed > 0 {
			add(c, "do.failed", r.N(c.Failed, "place"))
		}
		if c.Unconfirmed > 0 {
			add(c, "do.unconfirmed", r.N(c.Unconfirmed, "place"))
		}
	}
	open := map[[2]string]bool{}
	for _, i := range r.Incidents {
		if i.Closed != nil || i.about != nil && i.about.device {
			continue
		}
		open[[2]string{i.service, i.Kind}] = true
		key := "do.incident"
		if i.Before {
			key = "do.incident.before"
		}
		out = append(out, Point{r.Subject(i), r.T(key, r.T("incident."+i.Kind), r.Date(i.Opened)), i.Kind == "leaked" || i.Kind == "revoked"})
	}
	// The last check of a service can show a problem without an open incident.
	kinds := map[string]string{"expired": "expired", "different": "serving", "name": "name", "unreachable": "unreachable", "chain": "chain", "expectedchain": "chain"}
	for _, s := range r.Services {
		if kind := kinds[s.Result]; kind != "" && !open[[2]string{s.id, kind}] {
			out = append(out, Point{Subject: r.ServiceName(s), Text: r.T("do.service", r.T("service."+s.Result), r.Date(s.Checked))})
		}
	}
	// Another certificate can have the same first name. Both points count.
	for _, c := range r.current {
		if c.NotAfter != nil && !c.NotAfter.After(r.At) {
			out = append(out, Point{r.Title(c), r.T("do.expired", r.Date(c.NotAfter)), true})
		}
	}
	return append(out, r.devicePoints()...)
}

// ---- CSV ----

// WriteCSV writes the facts of all tables as one flat list. Excel opens it
// correctly in both languages: German lists are separated by semicolons.
func (r *Report) WriteCSV(w io.Writer) error {
	if _, err := io.WriteString(w, "\ufeff"); err != nil {
		return err
	}
	out := csv.NewWriter(w)
	out.UseCRLF = true
	if r.Language == "de" {
		out.Comma = ';'
	}
	stamp := func(t any) string {
		if at, ok := when(t); ok {
			return at.In(r.loc).Format("2006-01-02 15:04:05")
		}
		return ""
	}
	columns := []string{"csv.record", "col.certificate", "col.names", "col.event", "col.result", "col.date", "col.end", "col.resolution", "col.place", "col.checked",
		"col.previous", "col.expiry", "col.next", "col.live", "col.issuer", "col.serial", "csv.fingerprint", "csv.customer", "csv.from", "csv.to", "csv.asof", "csv.zone"}
	head := make([]string, len(columns))
	for i, key := range columns {
		head[i] = r.T(key)
	}
	if err := out.Write(head); err != nil {
		return err
	}
	write := func(kind string, values map[string]string) error {
		values["csv.record"], values["csv.customer"], values["csv.asof"], values["csv.zone"] = r.T("csv.kind."+kind), r.Customer, stamp(r.At), r.TimeZone
		values["csv.from"], values["csv.to"] = r.Period.From.Format(time.DateOnly), r.Period.To.AddDate(0, 0, -1).Format(time.DateOnly)
		row := make([]string, len(columns))
		for i, key := range columns {
			row[i] = reports.SafeCell(values[key])
		}
		return out.Write(row)
	}
	names := func(c *Certificate) string { return strings.Join(c.names, " ") }
	for _, c := range r.inventory() {
		values := map[string]string{"col.certificate": r.Title(c), "col.names": names(c), "col.expiry": stamp(c.NotAfter),
			"col.issuer": strings.TrimSuffix(c.Issuer+", "+c.Authority, ", "), "col.serial": c.Serial}
		if r.currentOnly[c.id] {
			values["col.result"] = r.currentState(c)
		} else {
			values["col.result"], values["col.next"] = r.T("cert."+r.Status(c)), r.NextStep(c)
			values["col.live"], values["col.checked"] = r.Use(c), stamp(c.newestLive())
		}
		if err := write("certificate", values); err != nil {
			return err
		}
	}
	for _, c := range r.devices {
		words, _ := r.say().deviceState(c.state)
		values := map[string]string{"col.certificate": r.Title(c), "col.names": names(c), "col.result": up(words), "col.expiry": stamp(c.NotAfter),
			"col.issuer": strings.TrimSuffix(c.Issuer+", "+c.Authority, ", "), "col.serial": c.Serial}
		if r.currentOnly[c.id] {
			values["col.result"] = r.currentState(c)
		} else {
			// Issued, reported to Intune and installed are three facts, and only
			// the first two are known.
			values["col.date"], values["col.live"] = stamp(c.issuedAt), r.T("device.unseen")
			if c.intune != "" {
				values["col.event"] = r.T("intune." + c.intune)
			}
		}
		if err := write("device", values); err != nil {
			return err
		}
	}
	for _, i := range r.Issues {
		if err := write("issue", map[string]string{"col.certificate": r.Title(i.Certificate), "col.names": names(i.Certificate), "col.event": r.T("issue." + i.Kind), "col.date": stamp(i.At),
			"col.previous": stamp(i.Previous), "col.expiry": stamp(i.NotAfter), "col.serial": i.Serial, "csv.fingerprint": i.Fingerprint}); err != nil {
			return err
		}
	}
	for _, d := range r.Deliveries {
		place := r.Where(d)
		if d.Target != "" {
			place += " · " + d.Target
		}
		if err := write("delivery", map[string]string{"col.certificate": r.Title(d.Certificate), "col.names": names(d.Certificate), "col.result": r.T("delivery." + d.Result), "col.date": stamp(d.At),
			"col.place": place, "col.checked": stamp(d.Checked), "col.serial": d.Serial}); err != nil {
			return err
		}
	}
	for _, s := range r.Services {
		values := map[string]string{"col.result": r.T("service." + s.Result), "col.place": r.ServiceName(s) + ":" + strconv.Itoa(s.Port), "col.checked": stamp(s.Checked), "col.expiry": stamp(s.NotAfter)}
		if s.cert != nil {
			values["col.certificate"], values["col.names"] = r.Title(s.cert), names(s.cert)
		}
		if err := write("service", values); err != nil {
			return err
		}
	}
	for _, d := range r.Down {
		values := map[string]string{"col.certificate": d.Name, "col.event": r.T("incident.shown"), "col.date": stamp(d.Start), "col.end": stamp(d.End), "col.expiry": stamp(d.Expired), "col.resolution": r.T("resolved.repaired")}
		switch {
		case d.open():
			values["col.resolution"] = r.T("resolved.open")
		case d.Left:
			values["col.end"], values["col.resolution"] = stamp(d.Until), r.T("resolved.moved")
		case d.Until != nil:
			values["col.end"], values["col.resolution"] = stamp(d.Until), r.T("resolved.lost")
		}
		if err := write("incident", values); err != nil {
			return err
		}
	}
	for _, i := range r.Incidents {
		start := stamp(i.Opened)
		if i.Before {
			start = r.Start(i)
		}
		if err := write("incident", map[string]string{"col.certificate": r.Subject(i), "col.event": r.T("incident." + i.Kind), "col.date": start, "col.end": stamp(i.Closed), "col.resolution": r.Resolution(i)}); err != nil {
			return err
		}
	}
	out.Flush()
	return out.Error()
}
