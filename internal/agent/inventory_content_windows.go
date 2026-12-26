package agent

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"golang.org/x/sys/windows"
)

// inventoryMail is the row of the connectors, IMAP and POP of Exchange. The
// website and the snapshot of Exchange have a result of their own.
const inventoryMail = "exchange_mail"

func inventoryService(k string) string {
	switch k {
	case "personal_store":
		return "Personal certificate store"
	case "ldaps":
		return "Active Directory LDAPS"
	case "iis":
		return "Website in IIS"
	case "http_sys":
		return "HTTP.sys"
	case "exchange":
		return "Exchange"
	case inventoryMail:
		return "Exchange mail services"
	case "adfs":
		return "AD FS"
	case "rdgw":
		return "Remote Desktop Gateway"
	case "rdp_listener":
		return "Remote Desktop"
	case "winrm_https":
		return "WinRM over HTTPS"
	case "sstp":
		return "SSTP VPN"
	case "rds_role":
		return "Remote Desktop Services role"
	case "iis_ftp":
		return "IIS FTP"
	case "wmsvc":
		return "IIS Management Service"
	case "wsus":
		return "WSUS"
	case "mecm":
		return "Configuration Manager"
	case "rd_web":
		return "Remote Desktop Web Access"
	case "adcs_web":
		return "AD CS web services"
	case "storefront":
		return "Citrix StoreFront"
	case "reporting_services":
		return "SQL Server Reporting Services"
	case "wap":
		return "Web Application Proxy"
	case "direct_access":
		return "DirectAccess"
	case "http_sys_app":
		return "HTTP.sys application"
	case "nps":
		return "Network Policy Server"
	case "sql_server":
		return "SQL Server"
	case "hyperv_replica":
		return "Hyper-V Replica"
	case "smb_quic":
		return "SMB over QUIC"
	case "entra_connector":
		return "Entra private network connector"
	case "prtg":
		return "PRTG"
	case "horizon":
		return "Horizon Connection Server"
	case "web_hosting_store":
		return "Web Hosting store"
	case "service_stores":
		return "Service certificate store"
	}
	return strings.ReplaceAll(inventoryLine(k), "_", " ")
}

func (r localInventory) displayName(i int) string {
	d := r.Certificates[i].Details
	if friendly := inventoryLine(d.Friendly); friendly != "" {
		return friendly
	}
	for _, dns := range d.DNS {
		if v := inventoryLine(dns); v != "" {
			return v
		}
	}
	if cn := inventoryLine(d.CN); cn != "" {
		return cn
	}
	if name := inventoryLine(d.Name); name != "" {
		return name
	}
	return "Unnamed certificate"
}

func (r localInventory) certificateIndex(fp string) int {
	if !requesttrack.Digest(fp) {
		return -1
	}
	match := -1
	for i, c := range r.Certificates {
		if c.Fingerprint == fp {
			if match >= 0 {
				return -1
			}
			match = i
		}
	}
	return match
}

// byUse returns the certificates in the order of the list: those with a use
// first, then by the end of their validity. One without an end comes last.
func (p *inventoryControls) byUse() []int {
	r := p.view.inventory
	order := make([]int, len(r.Certificates))
	used := make([]bool, len(order))
	for i := range order {
		order[i], used[i] = i, len(r.usedBy(i)) > 0
	}
	slices.SortStableFunc(order, func(a, b int) int {
		if used[a] != used[b] {
			return 1 - 2*int(trayFlag(used[a]))
		}
		x, y := r.Certificates[a].Expires, r.Certificates[b].Expires
		if ended := p.expired(x); !used[a] && ended != p.expired(y) {
			return 2*int(trayFlag(ended)) - 1
		}
		if x.IsZero() != y.IsZero() {
			return 1 - 2*int(trayFlag(y.IsZero()))
		}
		return x.Compare(y)
	})
	return order
}

func (p *inventoryControls) changeSection(mode int) {
	if mode < 0 || mode >= len(p.tabs) {
		return
	}
	p.mode, p.asking, p.scroll = mode, false, 0
	for i, h := range p.tabs {
		traySend.Call(h, 0xf1, trayFlag(i == mode), 0)
	}
	inventorySet(p.heading, inventorySections[mode])
	traySend.Call(p.list, 0x184, 0, 0)
	p.rows = p.sectionRows()
	for i, row := range p.rows {
		// Screen readers and type-to-select use the whole entry.
		text := row.name
		for _, part := range []string{row.use, row.state} {
			if part != "" {
				text += ", " + part
			}
		}
		n, _, _ := traySend.Call(p.list, 0x180, 0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))))
		if n != uintptr(i) {
			traySend.Call(p.list, 0x184, 0, 0)
			p.rows, p.order = nil, nil
			p.stopRequest()
			p.details("The list can’t be shown", "", "", [2]string{"", "Close this window and open it again."})
			return
		}
	}
	if len(p.rows) > 0 {
		traySend.Call(p.list, 0x186, 0, 0)
	}
	if p.width > 0 { // An empty section has no list, only its message.
		p.layout(trayRect{right: p.width, bottom: p.height})
	}
	p.scrollTo(p.list, 0)
	p.selectRow()
}

func (p *inventoryControls) sectionRows() []inventoryRow {
	r := p.view.inventory
	var rows []inventoryRow
	if p.mode == 0 {
		p.order = p.byUse()
		for _, i := range p.order {
			c := r.Certificates[i]
			row := inventoryRow{name: r.displayName(i), use: strings.Join(r.usedBy(i), ", ")}
			row.state, row.tone = p.validity(c.Expires, row.use != "")
			if row.use == "" {
				row.use = "No use found"
				if slices.ContainsFunc(r.Discovery.Uses, func(u requesttrack.Use) bool { return u.Fingerprint == c.Fingerprint && inventoryCandidate(u) }) {
					row.use = "Use not confirmed"
				}
			}
			rows = append(rows, row)
		}
		return rows
	}
	p.checked = p.checkedServices()
	for _, s := range p.checked {
		row := inventoryRow{name: inventoryService(s.key), tone: s.tone}
		row.state = inventoryCoverage(s.state)
		switch s.state {
		case "present": // Two facts, which one line has no room for.
			row.use, row.state = "Installed", "Certificate not read"
		case "read":
			row.use = "No use found"
		}
		if s.key == "personal_store" {
			row.use = inventoryCount(len(r.Certificates), "certificate")
		} else if n := len(s.places); n > 0 {
			row.use = inventoryCount(n, "place")
			if s.unmatched > 0 {
				row.use += fmt.Sprintf(", %d without a match", s.unmatched)
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// inventoryDays warns this long before a certificate ends.
const inventoryDays = 30

// validity is the state of a certificate in the list. An ended one matters
// only where something still uses it.
func (p *inventoryControls) validity(at time.Time, used bool) (string, trayTone) {
	const day = "2 Jan 2006"
	if at.IsZero() {
		return "End date unknown", toneUnknown
	}
	local := at.In(time.Local)
	if p.view.at.IsZero() {
		return "Until " + local.Format(day), toneSuccess
	}
	if p.expired(at) {
		if used {
			return "Ended " + local.Format(day), toneRefused
		}
		return "Ended " + local.Format(day), toneEnded
	}
	date := func(t time.Time) time.Time {
		y, m, d := t.In(time.Local).Date()
		return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	}
	switch days := int(date(at).Sub(date(p.view.at)) / (24 * time.Hour)); {
	case days == 0:
		return "Ends today", toneWaiting
	case days <= inventoryDays:
		return "Ends in " + inventoryCount(days, "day"), toneWaiting
	}
	return "Until " + local.Format(day), toneSuccess
}

func (p *inventoryControls) expired(at time.Time) bool {
	return !at.IsZero() && !p.view.at.IsZero() && !at.After(p.view.at)
}

func (p *inventoryControls) until(at time.Time) string {
	switch {
	case at.IsZero():
		return "Unknown"
	case p.expired(at):
		return trayTime(at) + ", ended"
	}
	return trayTime(at)
}

// A certificate in the NTDS store is only a candidate. Windows chooses.
func inventoryCandidate(u requesttrack.Use) bool { return u.Place == "NTDS candidate" }

// inventoryDigest is how much of a digest tells two certificates apart. The
// list of certificates has all of it.
const inventoryDigest = 16

const inventoryReplaced = "Replaced certificate"

func inventoryPlace(u requesttrack.Use) string {
	place := inventoryLine(u.Place)
	if inventoryCandidate(u) {
		place = "NTDS candidate, use not confirmed"
	}
	if u.Shared {
		place += " (shared: other places use the same registration)"
	}
	return place
}

// usedBy names the services that this inspection saw with the certificate.
func (r localInventory) usedBy(i int) []string {
	fp := r.Certificates[i].Fingerprint
	if r.certificateIndex(fp) != i {
		return nil
	}
	var services []string
	add := func(name string) {
		if !slices.Contains(services, name) {
			services = append(services, name)
		}
	}
	for _, u := range r.Discovery.Uses {
		if u.Fingerprint == fp && !inventoryCandidate(u) {
			add(inventoryService(u.Provider))
		}
	}
	for _, s := range r.Discovery.Services {
		for _, u := range s.Uses {
			if u.Fingerprint == fp && u.Place != inventoryReplaced {
				add(inventoryService(s.Service))
			}
		}
	}
	return services
}

// uses lists every place with the certificate below its service, and leaves a
// line empty before the next service.
func (r localInventory) uses(i int) string {
	fp := r.Certificates[i].Fingerprint
	if r.certificateIndex(fp) != i {
		return ""
	}
	var services []string
	places := map[string][]string{}
	add := func(service, place string) {
		if places[service] == nil {
			services = append(services, service)
		}
		places[service] = append(places[service], place)
	}
	for _, u := range r.Discovery.Uses {
		if u.Fingerprint == fp {
			add(inventoryService(u.Provider), inventoryPlace(u))
		}
	}
	for _, s := range r.Discovery.Services {
		for _, u := range s.Uses {
			if u.Fingerprint == fp {
				add(inventoryService(s.Service), inventoryLine(u.Place))
			}
		}
	}
	groups := make([]string, len(services))
	for i, s := range services {
		groups[i] = s + "\n" + strings.Join(places[s], "\n")
	}
	return strings.Join(groups, "\n\n")
}

// checkedService is what the inspection says about one service: the result
// and every place, also those without a certificate of this computer.
type checkedService struct {
	key, state string
	tone       trayTone
	places     []string
	unmatched  int
}

func (p *inventoryControls) checkedServices() []checkedService {
	r := p.view.inventory
	var all []checkedService
	at := func(key, state string) *checkedService {
		if i := slices.IndexFunc(all, func(s checkedService) bool { return s.key == key }); i >= 0 {
			return &all[i]
		}
		all = append(all, checkedService{key: key, state: state})
		return &all[len(all)-1]
	}
	for _, key := range r.coverageKeys() {
		at(key, r.Discovery.Coverage[key])
	}
	add := func(s *checkedService, place string, u localUse) {
		fingerprint, ends, found := u.Fingerprint, u.Expires, inventoryNote(s.key, u)
		if i := r.certificateIndex(fingerprint); i >= 0 {
			// A label, because a name can read like one of the notes, and the
			// digest, because several certificates can have the same name.
			found = "Certificate: " + r.displayName(i) + "\nSHA-256 " + fingerprint[:inventoryDigest] + "…"
			if at := r.Certificates[i].Expires; !at.IsZero() {
				found += "\nValid until " + p.until(at)
			}
		} else {
			if fingerprint != "" || u.Note == "" || u.Note == "missing" {
				s.unmatched++
			}
			if fingerprint != "" {
				found = "No unique match in the list of certificates\nSHA-256 " + fingerprint
				if !ends.IsZero() {
					found += "\nValid until " + p.until(ends)
				}
			}
		}
		s.places = append(s.places, place+"\n"+found)
	}
	for _, u := range r.Discovery.Uses {
		add(at(u.Provider, ""), inventoryPlace(u), localUse{Fingerprint: u.Fingerprint})
	}
	for _, v := range r.Discovery.Services {
		key := v.Service
		if v.State == "absent" {
			continue
		} else if key == "exchange" {
			key = inventoryMail
		}
		s := at(key, v.State)
		for _, u := range v.Uses {
			add(s, inventoryLine(u.Place), u)
		}
	}
	for i := range all {
		s := &all[i]
		switch s.state {
		case "read":
			s.tone = toneSuccess
			if s.unmatched > 0 {
				s.tone = toneWaiting
			}
		case "partial", "truncated", "present":
			s.tone = toneWaiting
		case "unavailable":
			s.tone = toneRefused
		case "absent", "unsupported":
			s.tone = toneEnded
		default:
			s.tone = toneUnknown
		}
	}
	// What isn't on this computer comes last.
	slices.SortStableFunc(all, func(a, b checkedService) int {
		return cmp.Or(cmp.Compare(trayFlag(a.tone == toneEnded), trayFlag(b.tone == toneEnded)),
			cmp.Compare(trayFlag(a.key != "personal_store"), trayFlag(b.key != "personal_store")),
			cmp.Compare(strings.ToLower(inventoryService(a.key)), strings.ToLower(inventoryService(b.key))))
	})
	return all
}

func (r localInventory) coverageKeys() []string {
	keys := make([]string, 0, len(r.Discovery.Coverage))
	for key := range r.Discovery.Coverage {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// The same words as the console's inspection coverage.
func inventoryCoverage(state string) string {
	switch state {
	case "":
		return "No result"
	case "read":
		return "Read"
	case "present":
		return "Installed, certificate not read"
	case "partial":
		return "Partly read"
	case "truncated":
		return "Result limit reached"
	case "absent":
		return "Not installed"
	case "unavailable":
		return "Could not read"
	case "unsupported":
		return "Not supported"
	}
	return strings.ReplaceAll(inventoryLine(state), "_", " ")
}

// inventoryNote says why a place has no certificate, as the console does.
func inventoryNote(service string, u localUse) string {
	if service == inventoryMail {
		switch {
		case u.Names != "":
			issuer, subject, _ := strings.Cut(strings.TrimPrefix(inventoryLine(u.Names), "<I>"), "<S>")
			return "Names " + cmp.Or(subject, "a certificate without a subject") + " of issuer " + issuer + ". The agent saw no certificate."
		case u.Note == "automatic":
			return "The connector names no certificate, and the agent can’t ask its port."
		case u.Note == "no_tls":
			return "STARTTLS was not advertised to this agent."
		}
		return "The agent could not read a certificate."
	}
	switch u.Note {
	case "automatic":
		return "No certificate selected. The service chooses or creates one itself."
	case "missing":
		return "The selected certificate couldn’t be read"
	case "no_tls":
		return "No certificate configured"
	case "central_store":
		return "From the IIS central certificate store"
	}
	return "No certificate identified"
}

// selectRow shows the details of the selected entry, or the request
// that is being prepared for it.
func (p *inventoryControls) selectRow() {
	p.stopRequest()
	p.showRow(p.row())
}

func (p *inventoryControls) row() int {
	index, _, _ := traySend.Call(p.list, 0x188, 0, 0) // LB_GETCURSEL
	return int(int32(index))
}

// certificate is the place of the selected certificate in the inspection.
func (p *inventoryControls) certificate() int {
	if i := p.row(); p.mode == 0 && i >= 0 && i < len(p.order) {
		return p.order[i]
	}
	return -1
}

// details shows a title and up to eight fields. A field without a label is a
// paragraph, and one without a value is left out.
func (p *inventoryControls) details(title, summary, hint string, fields ...[2]string) {
	inventorySet(p.title, title)
	for h, text := range map[uintptr]string{p.summary: summary, p.hint: hint} {
		inventorySet(h, text)
		inventoryShow(h, text != "")
	}
	i := 0
	for _, f := range fields {
		if i == len(p.values) || inventoryLine(f[1]) == "" {
			continue
		}
		inventorySet(p.labels[i], f[0])
		inventorySet(p.values[i], f[1])
		font := fontBody
		if f[0] == "SHA-256" {
			font = fontMono
		}
		p.setFont(p.values[i], font)
		inventoryShow(p.labels[i], f[0] != "")
		inventoryShow(p.values[i], true)
		i++
	}
	for ; i < len(p.values); i++ {
		for _, h := range []uintptr{p.labels[i], p.values[i]} {
			inventorySet(h, "")
			inventoryShow(h, false)
		}
	}
	p.offset = 0
	p.arrangeDetails()
}

func (p *inventoryControls) loading() {
	p.details("Reading certificates…", "", "", [2]string{"", "This can take a minute or two. Nothing is changed or sent."})
}

const inventoryProof = "Read on this computer. Only VERNIMP can check what visitors receive."

func (p *inventoryControls) showRow(i int) {
	r := p.view.inventory
	if r.Certificates == nil {
		p.details("Certificates can’t be shown", "", "", [2]string{"", p.view.text})
		return
	}
	if p.mode == 1 {
		p.showChecked(i)
		return
	}
	if i < 0 || i >= len(p.order) {
		p.details("No certificates found", "", "", [2]string{"", "What was checked shows which services were read on this computer."})
		return
	}
	i = p.order[i]
	c := r.Certificates[i]
	d := c.Details
	name := r.displayName(i)
	uses := r.uses(i)
	if uses == "" {
		uses = "No use found"
	}
	unlessName := func(s string) string {
		if inventoryLine(s) == name {
			return ""
		}
		return s
	}
	subject := unlessName(d.Name)
	if d.Name == d.CN {
		subject = ""
	}
	dns := slices.Clone(d.DNS)
	if d.More {
		dns = append(dns, "More names aren’t shown (partial list)")
	}
	p.details(name, "", inventoryProof,
		[2]string{"Used by", uses},
		[2]string{"Issued by", d.Issuer},
		[2]string{"Valid until", p.until(c.Expires)},
		[2]string{"DNS names", strings.Join(dns, "\n")},
		[2]string{"SHA-256", c.Fingerprint},
		[2]string{"Common name", unlessName(d.CN)},
		[2]string{"Friendly name", unlessName(d.Friendly)},
		[2]string{"Subject", subject})
}

func (p *inventoryControls) showChecked(i int) {
	if i < 0 || i >= len(p.checked) {
		p.details("Nothing was checked", "", "")
		return
	}
	s := p.checked[i]
	places := [2]string{"Places", strings.Join(s.places, "\n\n")}
	switch {
	case s.key == "personal_store":
		places = [2]string{"Certificates", fmt.Sprint(len(p.view.inventory.Certificates))}
	case len(s.places) == 0 && s.state == "read":
		places[1] = "None with a certificate"
	}
	p.details(inventoryService(s.key), "", inventoryProof,
		[2]string{"Result", inventoryCoverage(s.state)},
		places,
		[2]string{"Computer", p.view.status.Hostname},
		[2]string{"Server", p.view.status.Server})
}
