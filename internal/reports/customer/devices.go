package customer

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The states of the certificate of a client or device, in the order of the
// report. They mean the same as in the console. Each has exactly one, so the
// counts add up.
const (
	deviceInOrder = "in_order" // issued and valid; nobody sees whether it is installed
	deviceEnding  = "ending"   // without a renewal
	deviceEnded   = "ended"    // without a renewal
	deviceWaiting = "waiting"  // the provider has to do something
	deviceRevoked = "revoked"
	deviceCurrent = "current" // its names were once outside this report, so nothing more is said
)

var deviceStates = []string{deviceInOrder, deviceEnding, deviceEnded, deviceWaiting, deviceRevoked, deviceCurrent}

// DeviceCounts are the clients and devices in this report. store.Categories
// decides which certificates these are. There can be thousands, so the document
// counts them and only the CSV file names each. The reader is a customer: no
// profile of the provider is named, neither here nor there.
type DeviceCounts struct {
	Total  int
	States map[string]int
	// Issued got a certificate in the period, and Renewed of these had one before.
	Issued, Renewed int
	// Reports is by what Intune answered to the last report: pending, sent or
	// failed, and "" without one. Sent means accepted, not installed.
	Reports map[string]int
	Leaked  int // with a leaked key that is still valid
}

// classify marks the clients and devices among these certificates.
func (b *builder) classify(ctx context.Context, lists ...[]*Certificate) error {
	ids := []string{} // Nil would ask for all certificates.
	for _, list := range lists {
		for _, c := range list {
			ids = append(ids, c.id)
		}
	}
	all, err := store.Categories(ctx, b.db, ids)
	if err != nil {
		return err
	}
	for _, list := range lists {
		for _, c := range list {
			if c.device = store.CategoryOf(all, c.id) == store.Devices; c.device {
				c.intune = all[c.id].Report
			}
		}
	}
	return nil
}

// countDevices needs the issues of the period.
func (b *builder) countDevices(ctx context.Context) error {
	b.Devices = DeviceCounts{Total: len(b.devices), States: map[string]int{}, Reports: map[string]int{}}
	alerts := map[string]string{} // The open one that is not about the expiry wins.
	if err := b.rows(ctx, func(rows *sql.Rows) error {
		var id, condition string
		err := rows.Scan(&id, &condition)
		if alerts[id] == "" || alerts[id] == cause.Expiring {
			alerts[id] = condition
		}
		return err
	}, `SELECT object_id,condition FROM alerts WHERE state='open' AND object_type='certificate' AND opened_ms<=?`, store.Ms(b.At)); err != nil {
		return err
	}
	for _, c := range slices.Concat(b.devices, b.later) {
		if c.device {
			c.state = b.deviceState(c, alerts[c.id])
		}
	}
	issued := map[*Certificate]bool{} // whether as a renewal
	for _, i := range b.Issues {
		if i.Kind != "added" {
			issued[i.Certificate] = issued[i.Certificate] || i.Kind == "renewed"
		}
	}
	for _, c := range b.devices {
		b.Devices.States[c.state]++
		if b.currentOnly[c.id] {
			continue
		}
		b.Devices.Reports[c.intune]++
		if renewed, ok := issued[c]; ok {
			b.Devices.Issued++
			if renewed {
				b.Devices.Renewed++
			}
		}
		if b.leaked[c.id] {
			b.Devices.Leaked++
		}
		if list := b.versions[c.id]; len(list) > 0 {
			c.issuedAt = &list[len(list)-1].at
		}
	}
	return nil
}

func (b *builder) deviceState(c *Certificate, alert string) string {
	ended := c.NotAfter != nil && !c.NotAfter.After(b.At)
	switch {
	case b.currentOnly[c.id]:
		return pick(ended, deviceEnded, deviceCurrent)
	case alert != "" && alert != cause.Expiring:
		return deviceWaiting
	case c.State == reports.StateRevoked:
		return deviceRevoked
	case ended:
		return deviceEnded
	case alert != "" || b.Status(c) != "valid":
		return deviceEnding
	}
	return deviceInOrder
}

// askDevices is one request for all devices that did not renew, whatever their
// number. The list of them is in the CSV file.
func (b *builder) askDevices() {
	var ended, ending int
	var first *time.Time
	for _, c := range slices.Concat(b.devices, b.later) {
		switch {
		case !c.device:
		case c.state == deviceEnded:
			ended++
		case c.state == deviceEnding:
			ending++
			if first == nil || c.NotAfter.Before(*first) {
				first = c.NotAfter
			}
		}
	}
	if ended+ending == 0 {
		return
	}
	var by *time.Time
	if ended == 0 {
		if by = first; first.AddDate(0, 0, -3).After(b.At) {
			by = new(first.AddDate(0, 0, -3))
		}
	}
	what, why := b.say().checkDevices(ended, ending)
	b.Asks = append(b.Asks, Ask{By: by, What: what, Why: why})
}

// devicePoints is what the provider has to do about devices, one line for each
// kind of work.
func (r *Report) devicePoints() (out []Point) {
	say := r.say()
	for _, of := range []struct {
		n    int
		text string
	}{{r.Devices.States[deviceWaiting], say.devicesWait()}, {r.Devices.Leaked, say.devicesLeaked()}} {
		if of.n > 0 {
			out = append(out, Point{say.devices(of.n), of.text, true})
		}
	}
	return out
}

// services is how many certificates are of servers and services. With the
// clients and devices they are all certificates of this report.
func (r *Report) services() int { return r.Total + len(r.current) }

// onlyDevices says that there is no server certificate to speak of. A key that
// leaked, for example, still has its sentence.
func (r *Report) onlyDevices() bool {
	return r.Devices.Total > 0 && !r.limited && len(r.current) == 0 && r.Total == 0 && r.Checkable == 0 &&
		len(r.Down)+len(r.Rows)+len(r.Lapsed)+len(r.Unknown) == 0
}

type devicesView struct {
	Title, Lead, Notes string
	Rows               []deviceRow
}

type deviceRow struct{ Count, State, Meaning string }

func (r *Report) deviceView() *devicesView {
	d, say := r.Devices, r.say()
	if d.Total == 0 {
		return nil
	}
	v := &devicesView{Title: say.devicesTitle(), Lead: say.devicesOf(d.Total, r.services())}
	for _, state := range deviceStates {
		if n := d.States[state]; n > 0 {
			words, meaning := say.deviceState(state)
			v.Rows = append(v.Rows, deviceRow{say.number(n), up(words), meaning})
		}
	}
	notes := []string{}
	if d.Issued > 0 {
		notes = append(notes, say.devicesIssued(d.Issued, d.Renewed, r.Period))
	}
	if sent, pending, failed := d.Reports["sent"], d.Reports["pending"], d.Reports["failed"]; sent+pending+failed > 0 {
		notes = append(notes, say.devicesReported(sent, pending, failed))
	}
	v.Notes = strings.Join(append(notes, say.devicesUnseen(), say.devicesListed()), " ")
	return v
}

// deviceLine is the section in one sentence, for the mail.
func (r *Report) deviceLine() string {
	say := r.say()
	var parts []string
	for _, state := range deviceStates {
		if n := r.Devices.States[state]; n > 0 {
			words, _ := say.deviceState(state)
			parts = append(parts, say.number(n)+" "+words)
		}
	}
	return say.devicesTitle() + ": " + strings.Join(parts, ", ") + "."
}

// ---- the sentences ----

func (english) number(n int) string  { return grouping(n, ",") }
func (english) devicesTitle() string { return "Clients and devices" }
func (e english) devices(n int) string {
	return pick(n == 1, "1 client or device", e.number(n)+" clients and devices")
}
func (e english) devicesOf(n, services int) string {
	s := pick(n == 1, "One certificate belongs to a client or device, such as a phone or a laptop.", e.number(n)+" certificates belong to clients and devices, such as phones and laptops.")
	if services > 0 {
		s += " With the " + pick(services == 1, "server certificate", e.number(services)+" server certificates") + ", this report covers " + e.number(n+services) + "."
	}
	return s
}
func (english) deviceState(state string) (words, meaning string) {
	switch state {
	case deviceInOrder:
		return "in order", "Issued and valid."
	case deviceEnding:
		return "ending soon", "No renewal came yet."
	case deviceEnded:
		return "ended", "No renewal came."
	case deviceWaiting:
		return "waiting for us", "We have to act before the next renewal."
	case deviceRevoked:
		return "revoked", "No longer valid. Nothing has to be done."
	}
	return "with current details only", "They used to have names outside these domains."
}
func (e english) devicesIssued(n, renewed int, p Period) string {
	s := up(e.in(p)) + ", " + e.number(n) + " got a new certificate"
	return s + pick(renewed == 0, "", pick(renewed == n, ", as a renewal", ", "+e.number(renewed)+" of them as a renewal")) + "."
}
func (e english) devicesReported(sent, pending, failed int) string {
	return "Reports to Intune: " + e.number(sent) + " accepted, " + e.number(pending) + " still to be sent, " + e.number(failed) + " failed."
}
func (english) devicesUnseen() string {
	return "We see that a certificate was issued, not whether the device installed it."
}
func (english) devicesListed() string { return "The CSV file lists each of them." }
func (english) onlyDevices() string {
	return "All certificates in this report belong to clients and devices."
}
func (english) devicesWait() string { return "Their next renewal waits for us." }
func (english) devicesLeaked() string {
	return "The private key was reported as leaked, and the certificate is still valid."
}
func (e english) checkDevices(ended, ending int) (what, why string) {
	n := ended + ending
	var parts []string
	if ended > 0 {
		parts = append(parts, e.number(ended)+pick(ended == 1, " has ended", " have ended"))
	}
	if ending > 0 {
		parts = append(parts, e.number(ending)+pick(ending == 1, " ends soon", " end soon"))
	}
	return "Check " + e.devices(n) + " that did not renew.",
		"They renew on their own. " + strings.Join(parts, " and ") + ". Tell us which are no longer in use. The CSV file lists them."
}

func (german) number(n int) string  { return grouping(n, ".") }
func (german) devicesTitle() string { return "Clients und Geräte" }
func (g german) devices(n int) string {
	return pick(n == 1, "1 Client oder Gerät", g.number(n)+" Clients und Geräte")
}
func (g german) devicesOf(n, services int) string {
	s := pick(n == 1, "Ein Zertifikat gehört zu einem Client oder Gerät, etwa einem Telefon oder Laptop.", g.number(n)+" Zertifikate gehören zu Clients und Geräten, etwa Telefonen und Laptops.")
	if services > 0 {
		s += " Mit " + pick(services == 1, "dem Serverzertifikat", "den "+g.number(services)+" Serverzertifikaten") + " umfasst dieser Bericht " + g.number(n+services) + "."
	}
	return s
}
func (german) deviceState(state string) (words, meaning string) {
	switch state {
	case deviceInOrder:
		return "in Ordnung", "Ausgestellt und gültig."
	case deviceEnding:
		return "bald ablaufend", "Noch keine Erneuerung."
	case deviceEnded:
		return "abgelaufen", "Es kam keine Erneuerung."
	case deviceWaiting:
		return "wartend auf uns", "Wir müssen vor der nächsten Erneuerung etwas tun."
	case deviceRevoked:
		return "widerrufen", "Nicht mehr gültig. Es ist nichts zu tun."
	}
	return "nur mit aktuellem Stand", "Sie hatten früher Namen außerhalb dieser Domains."
}
func (g german) devicesIssued(n, renewed int, p Period) string {
	s := up(g.in(p)) + pick(n == 1, " erhielt ", " erhielten ") + g.number(n) + " ein neues Zertifikat"
	return s + pick(renewed == 0, "", pick(renewed == n, ", als Erneuerung", ", davon "+g.number(renewed)+" als Erneuerung")) + "."
}
func (g german) devicesReported(sent, pending, failed int) string {
	return "Meldungen an Intune: " + g.number(sent) + " angenommen, " + g.number(pending) + " noch zu senden, " + g.number(failed) + " fehlgeschlagen."
}
func (german) devicesUnseen() string {
	return "Wir sehen, dass ein Zertifikat ausgestellt wurde, nicht, ob das Gerät es installiert hat."
}
func (german) devicesListed() string { return "Die CSV-Datei nennt jedes einzeln." }
func (german) onlyDevices() string {
	return "Alle Zertifikate in diesem Bericht gehören zu Clients und Geräten."
}
func (german) devicesWait() string { return "Die nächste Erneuerung wartet auf uns." }
func (german) devicesLeaked() string {
	return "Der private Schlüssel wurde als bekannt geworden gemeldet, und das Zertifikat ist noch gültig."
}
func (g german) checkDevices(ended, ending int) (what, why string) {
	n := ended + ending
	var parts []string
	if ended > 0 {
		parts = append(parts, g.number(ended)+pick(ended == 1, " ist abgelaufen", " sind abgelaufen"))
	}
	if ending > 0 {
		parts = append(parts, g.number(ending)+pick(ending == 1, " läuft bald ab", " laufen bald ab"))
	}
	return "Prüfen Sie " + g.devices(n) + " ohne Erneuerung.",
		"Sie erneuern sich selbst. " + strings.Join(parts, " und ") + ". Sagen Sie uns, welche nicht mehr verwendet werden. Die CSV-Datei nennt sie."
}
