package agent

import (
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"golang.org/x/sys/windows"
)

func inventoryService(k string) string {
	switch k {
	case "personal_store":
		return "Personal certificate store"
	case "ldaps":
		return "LDAPS"
	case "iis":
		return "IIS"
	case "http_sys":
		return "HTTP.sys"
	case "exchange":
		return "Exchange"
	case "adfs":
		return "AD FS"
	case "rdgw":
		return "RD Gateway"
	case "rdp_listener":
		return "RDP listener"
	case "winrm_https":
		return "WinRM HTTPS"
	case "sstp":
		return "SSTP"
	case "rds_role":
		return "Remote Desktop Services"
	case "iis_ftp":
		return "IIS FTP"
	case "wmsvc":
		return "IIS Management Service"
	case "wsus":
		return "WSUS"
	case "mecm":
		return "Configuration Manager"
	case "rd_web":
		return "RD Web Access"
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

func (p *inventoryControls) changeSection(mode int) {
	if mode < 0 || mode >= len(p.tabs) {
		return
	}
	p.mode = mode
	for i, h := range p.tabs {
		traySend.Call(h, 0xf1, trayFlag(i == mode), 0)
	}
	traySend.Call(p.list, 0x184, 0, 0)
	p.rows = p.sectionRows()
	if p.width > 0 { // An empty section has no list, only its message.
		p.layout(trayRect{right: p.width, bottom: p.height})
	}
	for i, row := range p.rows {
		// Screen readers and type-to-select use the whole entry.
		text := row.name
		for _, part := range []string{row.use, row.expired, row.note} {
			if part != "" {
				text += ", " + part
			}
		}
		n, _, _ := traySend.Call(p.list, 0x180, 0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))))
		if n != uintptr(i) {
			traySend.Call(p.list, 0x184, 0, 0)
			p.rows = nil
			p.clearRequest()
			p.details("The list can’t be shown", "", [2]string{"", "Close this window and open it again."})
			return
		}
	}
	if len(p.rows) > 0 {
		traySend.Call(p.list, 0x186, 0, 0)
	}
	p.scrollTo(p.list, 0)
	p.selectRow()
}

func (p *inventoryControls) sectionRows() []inventoryRow {
	r := p.view.inventory
	var rows []inventoryRow
	switch p.mode {
	case 0:
		for i, c := range r.Certificates {
			row := inventoryRow{name: r.displayName(i), use: r.usedBy(i), note: inventoryLine(c.Details.Issuer)}
			expiry := p.expiry(c.Expires, "2 Jan 2006")
			switch {
			case p.expired(c.Expires):
				row.expired = expiry
			case row.note == "":
				row.note = expiry
			default:
				row.note = expiry + "  ·  " + row.note
			}
			rows = append(rows, row)
		}
	case 1:
		for _, u := range r.Discovery.Uses {
			row := inventoryRow{name: inventoryService(u.Provider), note: inventoryPlace(u)}
			if u.Shared {
				row.use = "Shared"
			}
			rows = append(rows, row)
		}
	case 2:
		for _, key := range r.coverageKeys() {
			rows = append(rows, inventoryRow{name: inventoryService(key), note: inventoryCoverage(r.Discovery.Coverage[key])})
		}
	}
	return rows
}

func (p *inventoryControls) expired(at time.Time) bool {
	return !at.IsZero() && !p.view.at.IsZero() && !at.After(p.view.at)
}

func (p *inventoryControls) expiry(at time.Time, layout string) string {
	switch {
	case at.IsZero():
		return "Expiry unknown"
	case p.expired(at):
		return "Expired " + at.In(time.Local).Format(layout)
	}
	return "Expires " + at.In(time.Local).Format(layout)
}

// A certificate in the NTDS store is only a candidate. Windows chooses.
func inventoryCandidate(u requesttrack.Use) bool { return u.Place == "NTDS candidate" }

func inventoryPlace(u requesttrack.Use) string {
	if inventoryCandidate(u) {
		return "NTDS candidate, use not confirmed"
	}
	return inventoryLine(u.Place)
}

// usedBy names the services that this inspection saw with the certificate.
func (r localInventory) usedBy(i int) string {
	fp := r.Certificates[i].Fingerprint
	if r.certificateIndex(fp) != i {
		return ""
	}
	var services []string
	for _, u := range r.Discovery.Uses {
		if name := inventoryService(u.Provider); u.Fingerprint == fp && !inventoryCandidate(u) && !slices.Contains(services, name) {
			services = append(services, name)
		}
	}
	for _, s := range r.Discovery.Services {
		for _, u := range s.Uses {
			if name := inventoryService(s.Service); u.Fingerprint == fp && u.Place != "Replaced certificate" && !slices.Contains(services, name) {
				services = append(services, name)
			}
		}
	}
	switch len(services) {
	case 0:
		return ""
	case 1:
		return "Used by " + services[0]
	}
	return "Used by " + inventoryCount(len(services), "service")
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
	case "read":
		return "Read"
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

func (p *inventoryControls) clearRequest() {
	p.draft = 0
	trayEnable.Call(p.review, 0)
	for _, h := range []uintptr{p.binding, p.purpose} {
		traySend.Call(h, 0x14e, 0, 0)
	}
	p.explainRequest()
}

func (p *inventoryControls) selectRow() {
	p.clearRequest()
	index, _, _ := traySend.Call(p.list, 0x188, 0, 0)
	p.showRow(int(int32(index)))
}

// details shows a title and up to eight fields. A field without a label is a
// paragraph, and one without a value is left out.
func (p *inventoryControls) details(title, summary string, fields ...[2]string) {
	inventorySet(p.title, title)
	inventorySet(p.summary, summary)
	inventoryShow(p.summary, summary != "")
	i := 0
	for _, f := range fields {
		if i == len(p.values) || inventoryLine(f[1]) == "" {
			continue
		}
		inventorySet(p.labels[i], f[0])
		inventorySet(p.values[i], f[1])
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
	p.details("Reading certificates…", "", [2]string{"", "This can take a minute or two. Nothing is sent."})
}

func (p *inventoryControls) showRow(i int) {
	r := p.view.inventory
	if r.Certificates == nil {
		p.details("Inspection unavailable", "", [2]string{"", p.view.text})
		return
	}
	const when = "2 Jan 2006, 15:04 MST"
	const proof = "Read on this computer. Only a live check from the VERNIMP server can confirm what clients receive."
	switch p.mode {
	case 0:
		if i < 0 || i >= len(r.Certificates) {
			p.details("No certificates found", "", [2]string{"", "Inspection shows what was read on this computer."})
			return
		}
		c := r.Certificates[i]
		d := c.Details
		name := r.displayName(i)
		var uses []string
		if r.certificateIndex(c.Fingerprint) == i {
			for _, u := range r.Discovery.Uses {
				if u.Fingerprint == c.Fingerprint {
					use := inventoryService(u.Provider) + "  ·  " + inventoryPlace(u)
					if u.Shared {
						use += " (shared)"
					}
					uses = append(uses, use)
				}
			}
			for _, s := range r.Discovery.Services {
				for _, u := range s.Uses {
					if u.Fingerprint == c.Fingerprint {
						uses = append(uses, inventoryService(s.Service)+"  ·  "+inventoryLine(u.Place))
					}
				}
			}
		}
		if len(uses) == 0 {
			uses = []string{"None seen in this inspection"}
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
		p.details(name, "",
			[2]string{"Service bindings", strings.Join(uses, "\n")},
			[2]string{"Issued by", d.Issuer},
			[2]string{"Validity", p.expiry(c.Expires, when)},
			[2]string{"SHA-256", c.Fingerprint},
			[2]string{"DNS names", strings.Join(dns, "\n")},
			[2]string{"Common name", unlessName(d.CN)},
			[2]string{"Friendly name", unlessName(d.Friendly)},
			[2]string{"Subject", subject})
	case 1:
		if i < 0 || i >= len(r.Discovery.Uses) {
			p.details("No service bindings found", "", [2]string{"", "Inspection shows which services were read."})
			return
		}
		u := r.Discovery.Uses[i]
		name, issuer, expiry := "No unique match in this list", "", ""
		if j := r.certificateIndex(u.Fingerprint); j >= 0 {
			c := r.Certificates[j]
			name, issuer, expiry = r.displayName(j), c.Details.Issuer, p.expiry(c.Expires, when)
		}
		shared := ""
		if u.Shared {
			shared = "Other bindings use the same registration"
		}
		p.details(inventoryService(u.Provider), "",
			[2]string{"Location", inventoryPlace(u)},
			[2]string{"Certificate", name},
			[2]string{"Issued by", issuer},
			[2]string{"Validity", expiry},
			[2]string{"SHA-256", u.Fingerprint},
			[2]string{"Shared", shared},
			[2]string{"", proof})
	case 2:
		keys := r.coverageKeys()
		if i < 0 || i >= len(keys) {
			p.details("No inspection results", "")
			return
		}
		count := 0
		for _, u := range r.Discovery.Uses {
			if u.Provider == keys[i] {
				count++
			}
		}
		found := [2]string{"Bindings found", strconv.Itoa(count)}
		if keys[i] == "personal_store" {
			found = [2]string{"Certificates", strconv.Itoa(len(r.Certificates))}
		}
		p.details(inventoryService(keys[i]), "",
			[2]string{"Result", inventoryCoverage(r.Discovery.Coverage[keys[i]])},
			found,
			[2]string{"Computer", p.view.status.Hostname},
			[2]string{"Server", p.view.status.Server},
			[2]string{"", proof})
	}
}
