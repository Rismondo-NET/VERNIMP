package agent

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"golang.org/x/sys/windows"
)

// Keep the local inspector independent of the text export. Display strings
// never supply request destinations, service permissions or identities.
type inventoryPane struct {
	parent, heading, host, list, title, summary, caption uintptr
	tabs                                                 [3]uintptr
	fonts                                                [3]uintptr
	mode                                                 int
	contrast                                             bool
	resizing                                             bool
}

const inventoryTab = 21

func inventoryLine(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s))
}

func inventorySet(h uintptr, s string) {
	traySetText.Call(h, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(inventoryLine(s)))))
}

func inventoryShow(h uintptr, visible bool) {
	var state uintptr
	if visible {
		state = 5
	}
	user32.NewProc("ShowWindow").Call(h, state)
}

func (p *inventoryControls) initPane(parent uintptr, child func(string, string, uintptr, uintptr) uintptr) bool {
	p.parent = parent
	p.contrast = trayHighContrast()
	p.fonts = [3]uintptr{statusFont(-25, 600), statusFont(-19, 600), statusFont(-15, 600)}
	p.heading = child("STATIC", "Certificates and bindings", 30, 0x50004080)
	p.host = child("STATIC", "Inspecting this computer…", 31, 0x50004080)
	for i, label := range []string{"Certificates", "Bindings", "Inspection"} {
		// Native radio buttons retain their keyboard and accessibility behavior.
		style := uintptr(0x50000009)
		if i == 0 {
			style |= 0x30000
		}
		p.tabs[i] = child("BUTTON", label, inventoryTab+uintptr(i), style)
	}
	p.list = child("LISTBOX", "", 24, 0x50210101) // notify, no integral height
	p.title = child("STATIC", "Reading certificates…", 25, 0x50004080)
	p.summary = child("STATIC", "", 26, 0x50004080)
	p.caption = child("STATIC", "", 27, 0x50004080)
	for _, h := range []uintptr{p.fonts[0], p.fonts[1], p.fonts[2], p.heading, p.host, p.tabs[0], p.tabs[1], p.tabs[2], p.list, p.title, p.summary, p.caption} {
		if h == 0 {
			return false
		}
	}
	traySend.Call(p.heading, 0x30, p.fonts[0], 0)
	traySend.Call(p.title, 0x30, p.fonts[1], 0)
	traySend.Call(p.list, 0x1a0, 0, 30)         // LB_SETITEMHEIGHT
	traySend.Call(p.edit, 0xd3, 3, 12|(12<<16)) // EM_SETMARGINS
	traySend.Call(p.tabs[0], 0xf1, 1, 0)
	for _, h := range p.tabs {
		trayEnable.Call(h, 0)
	}
	p.styleActions()
	if !p.contrast {
		on := uint32(1)
		if dll := windows.NewLazySystemDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute"); dll.Find() == nil {
			dll.Call(parent, 20, uintptr(unsafe.Pointer(&on)), 4)
		}
		if theme := windows.NewLazySystemDLL("uxtheme.dll").NewProc("SetWindowTheme"); theme.Find() == nil {
			for _, h := range []uintptr{p.list, p.edit, p.binding, p.purpose, p.review} {
				theme.Call(h, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("DarkMode_Explorer"))), 0)
			}
			for _, h := range p.tabs {
				theme.Call(h, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(""))), 0)
			}
		}
	}
	return true
}

func (p *inventoryControls) freePane() {
	for _, f := range p.fonts {
		if f != 0 {
			deleteTrayBitmap.Call(f)
		}
	}
}

func (p *inventoryControls) colors(dc, h uintptr) uintptr {
	t := statusColors(p.contrast)
	ink, bg := t.ink, t.canvas
	if h == p.list || h == p.edit {
		bg = t.rail
	}
	if h == p.host || h == p.summary || h == p.caption || h == p.bindingLabel || h == p.purposeLabel {
		ink = t.muted
	}
	statusTextColor.Call(dc, statusBGR(ink))
	statusBackColor.Call(dc, statusBGR(bg))
	return statusBrush(dc, bg)
}

func (p *inventoryControls) layout(r trayRect) {
	move := func(h uintptr, x, y, w, height int32) {
		user32.NewProc("MoveWindow").Call(h, uintptr(x), uintptr(y), uintptr(max(1, w)), uintptr(max(1, height)), 1)
	}
	width := r.right - 40
	move(p.heading, 20, 13, width, 35)
	move(p.host, 20, 51, width, 23)
	for i, h := range p.tabs {
		span := min(int32(196), width/3)
		move(h, 20+span*int32(i), 78, span-8, 33)
	}
	hasRequest := len(p.view.choices) > 0
	bottom := r.bottom - 16
	if hasRequest {
		if width < 620 {
			bottom -= 156
			move(p.bindingLabel, 20, bottom+6, width, 22)
			move(p.binding, 20, bottom+28, width, 224)
			move(p.purposeLabel, 20, bottom+61, width, 22)
			move(p.purpose, 20, bottom+83, width, 144)
			move(p.review, 20, bottom+119, width, 36)
		} else {
			bottom -= 84
			move(p.bindingLabel, 20, bottom+12, width-370, 21)
			move(p.binding, 20, bottom+39, width-370, 235)
			move(p.purposeLabel, 20+width-354, bottom+12, 168, 21)
			move(p.purpose, 20+width-354, bottom+39, 168, 140)
			move(p.review, 20+width-170, bottom+33, 170, 38)
		}
	}
	for _, h := range []uintptr{p.bindingLabel, p.binding, p.purposeLabel, p.purpose, p.review} {
		inventoryShow(h, hasRequest)
	}
	x, y, w := int32(20), int32(127), width
	if width < 620 {
		height := max(34, (bottom-y-110)/3)
		move(p.list, 20, y, width, height)
		y += height + 8
	} else {
		left := min(width*39/100, 420)
		move(p.list, 20, y, left, bottom-y-32)
		x += left + 22
		w -= left + 22
	}
	move(p.title, x, y, w, 27)
	move(p.summary, x, y+30, w, 24)
	move(p.edit, x, y+61, w, bottom-y-93)
	move(p.caption, 20, bottom-24, width, 24)
}

func (p *inventoryControls) resizePane() {
	if p.resizing {
		return
	}
	var r trayRect
	client := user32.NewProc("GetClientRect")
	if ok, _, _ := client.Call(p.parent, uintptr(unsafe.Pointer(&r))); ok == 0 {
		return
	}
	// Leave room for the stacked pickers and at least four lines of the
	// scrollable preview. Read sizes from our window, never a message pointer.
	const minWidth, minHeight = 420, 540
	if r.right < minWidth || r.bottom < minHeight {
		var frame trayRect
		if ok, _, _ := user32.NewProc("GetWindowRect").Call(p.parent, uintptr(unsafe.Pointer(&frame))); ok != 0 {
			width := frame.right - frame.left + max(0, minWidth-r.right)
			height := frame.bottom - frame.top + max(0, minHeight-r.bottom)
			// Resize in place without activation. SetWindowPos sends a nested WM_SIZE.
			const flags = 0x02 | 0x04 | 0x10 // SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE
			p.resizing = true
			user32.NewProc("SetWindowPos").Call(p.parent, 0, 0, 0, uintptr(width), uintptr(height), flags)
			p.resizing = false
			client.Call(p.parent, uintptr(unsafe.Pointer(&r)))
		}
	}
	p.layout(r)
}

func inventoryService(k string) string {
	switch k {
	case "personal_store":
		return "Personal certificate store"
	case "ldaps":
		return "LDAPS"
	case "iis":
		return "IIS"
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
	user32.NewProc("InvalidateRect").Call(p.parent, 0, 1)
	for i, h := range p.tabs {
		var checked uintptr
		if i == mode {
			checked = 1
		}
		traySend.Call(h, 0xf1, checked, 0)
	}
	traySend.Call(p.list, 0x184, 0, 0)
	r := p.view.inventory
	var items []string
	switch mode {
	case 0:
		for i := range r.Certificates {
			items = append(items, fmt.Sprintf("  %d   %s", i+1, r.displayName(i)))
		}
	case 1:
		for _, u := range r.Discovery.Uses {
			items = append(items, "  "+inventoryService(u.Provider)+"   "+inventoryLine(u.Place))
		}
	case 2:
		for key := range r.Discovery.Coverage {
			items = append(items, key)
		}
		slices.Sort(items)
		for i, key := range items {
			items[i] = "  " + inventoryService(key)
		}
	}
	for i, label := range items {
		n, _, _ := traySend.Call(p.list, 0x180, 0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(label))))
		if n != uintptr(i) {
			traySend.Call(p.list, 0x184, 0, 0)
			p.clearRequest()
			p.details("Could not display the list", "Close this window and inspect again.", "")
			return
		}
	}
	if len(items) > 0 {
		traySend.Call(p.list, 0x186, 0, 0)
	}
	p.selectRow()
}

func (p *inventoryControls) clearRequest() {
	p.draft = 0
	trayEnable.Call(p.review, 0)
	for _, h := range []uintptr{p.binding, p.purpose} {
		traySend.Call(h, 0x14e, 0, 0)
	}
}

func (p *inventoryControls) selectRow() {
	p.clearRequest()
	index, _, _ := traySend.Call(p.list, 0x188, 0, 0)
	p.showRow(int(index))
}

func (p *inventoryControls) details(title, summary, body string) {
	inventorySet(p.title, title)
	inventorySet(p.summary, summary)
	p.display(body)
}

func (p *inventoryControls) showRow(i int) {
	r := p.view.inventory
	if r.Certificates == nil {
		p.details("Inspection unavailable", "", p.view.text)
		return
	}
	var b strings.Builder
	field := func(label, value string) {
		if v := inventoryLine(value); v != "" {
			fmt.Fprintf(&b, "%s\n%s\n\n", label, v)
		}
	}
	switch p.mode {
	case 0:
		if i < 0 || i >= len(r.Certificates) {
			p.details("No certificates found", "See Inspection for the stores checked.", "")
			return
		}
		c := r.Certificates[i]
		d := c.Details
		expiry := "Expiry unknown"
		if !c.Expires.IsZero() {
			expiry = "Expires " + c.Expires.Local().Format("2 Jan 2006, 15:04 MST")
		}
		var uses []string
		if r.certificateIndex(c.Fingerprint) == i {
			for _, u := range r.Discovery.Uses {
				if u.Fingerprint == c.Fingerprint {
					name := inventoryService(u.Provider) + "   ·   " + inventoryLine(u.Place)
					if u.Shared {
						name += " (shared)"
					}
					uses = append(uses, name)
				}
			}
		}
		if len(uses) == 0 {
			uses = []string{"No confirmed link in this inspection."}
		}
		fmt.Fprintf(&b, "Service bindings\n%s\n\n", strings.Join(uses, "\n"))
		field("Issued by", d.Issuer)
		if inventoryLine(d.Friendly) != r.displayName(i) || len(d.Friendly) > 30 {
			field("Friendly name", d.Friendly)
		}
		if inventoryLine(d.CN) != r.displayName(i) || len(d.CN) > 30 {
			field("Common name", d.CN)
		}
		if d.Name != d.CN {
			field("Subject", d.Name)
		}
		dns := strings.Join(d.DNS, ", ")
		if d.More {
			dns += " (partial list)"
		}
		field("DNS names", dns)
		field("SHA-256", c.Fingerprint)
		p.details(r.displayName(i), expiry, strings.TrimSpace(b.String()))
	case 1:
		if i < 0 || i >= len(r.Discovery.Uses) {
			p.details("No service bindings found", "See Inspection for coverage.", "")
			return
		}
		u := r.Discovery.Uses[i]
		field("Service location", u.Place)
		if j := r.certificateIndex(u.Fingerprint); j >= 0 {
			field("Certificate", fmt.Sprintf("%d   %s", j+1, r.displayName(j)))
			field("Issued by", r.Certificates[j].Details.Issuer)
		} else {
			field("Certificate", "No unique match in this list.")
		}
		field("SHA-256", u.Fingerprint)
		summary := "Local observation"
		if u.Shared {
			summary = "Shared service"
		}
		p.details(inventoryService(u.Provider), summary, strings.TrimSpace(b.String()))
	case 2:
		var keys []string
		for k := range r.Discovery.Coverage {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if i < 0 || i >= len(keys) {
			p.details("No inspection results", "", "")
			return
		}
		k := keys[i]
		note := map[string]string{"read": "Inspection complete", "partial": "Only part of this service was inspected."}[r.Discovery.Coverage[k]]
		if note == "" {
			note = strings.ReplaceAll(r.Discovery.Coverage[k], "_", " ")
		}
		field("Computer", p.view.status.Hostname)
		field("Worker server", p.view.status.Server)
		b.WriteString("Only a live check from the VERNIMP server can confirm what clients receive.")
		p.details(inventoryService(k), note, b.String())
	}
}

// Keep the real radio buttons and push button for keyboard and assistive
// technology. Paint only their surface, using the same palette as Status.
func (p *inventoryControls) styleActions() {
	common := windows.NewLazySystemDLL("comctl32.dll")
	set := common.NewProc("SetWindowSubclass")
	next := common.NewProc("DefSubclassProc")
	if set.Find() != nil || next.Find() != nil {
		return
	}
	cb := windows.NewCallback(func(h uintptr, msg uint32, w, l, id, data uintptr) uintptr {
		if (msg == 15 || msg == 0x318) && !p.contrast {
			// PAINTSTRUCT belongs to this process. No window message supplies a pointer.
			var paint struct {
				dc              uintptr
				erase           int32
				r               trayRect
				restore, update int32
				reserved        [32]byte
			}
			dc := w
			if msg == 15 {
				dc, _, _ = user32.NewProc("BeginPaint").Call(h, uintptr(unsafe.Pointer(&paint)))
				defer user32.NewProc("EndPaint").Call(h, uintptr(unsafe.Pointer(&paint)))
			}
			if dc != 0 {
				p.paintAction(h, dc)
			}
			return 0
		}
		out, _, _ := next.Call(h, uintptr(msg), w, l)
		switch msg {
		case 7, 8, 10, 0xf1, 0xf3: // focus, enabled, checked or pressed
			user32.NewProc("InvalidateRect").Call(h, 0, 1)
		}
		return out
	})
	for _, h := range []uintptr{p.tabs[0], p.tabs[1], p.tabs[2], p.review} {
		set.Call(h, cb, 1, 0)
	}
}

func (p *inventoryControls) paintAction(h, dc uintptr) {
	var r trayRect
	user32.NewProc("GetClientRect").Call(h, uintptr(unsafe.Pointer(&r)))
	if r.right < 12 || r.bottom < 12 {
		return
	}
	t := statusColors(false)
	state, _, _ := traySend.Call(h, 0xf2, 0, 0)
	enabled, _, _ := user32.NewProc("IsWindowEnabled").Call(h)
	bg, ink := t.canvas, t.muted
	if h == p.review {
		bg, ink = t.accent, t.onAccent
	} else if state&1 != 0 {
		bg, ink = t.secondary, t.ink
	}
	if state&4 != 0 {
		bg, ink = t.muted, t.canvas
	}
	if enabled == 0 {
		bg, ink = t.rail, t.disabled
	}
	statusRect(dc, r, t.canvas)
	statusAction(dc, r, t.canvas, bg)
	var text [64]uint16
	user32.NewProc("GetWindowTextW").Call(h, uintptr(unsafe.Pointer(&text[0])), uintptr(len(text)))
	old, _, _ := statusSelect.Call(dc, p.fonts[2])
	defer statusSelect.Call(dc, old)
	mode, _, _ := gdi32.NewProc("SetBkMode").Call(dc, 1)
	defer gdi32.NewProc("SetBkMode").Call(dc, mode)
	color, _, _ := statusTextColor.Call(dc, statusBGR(ink))
	defer statusTextColor.Call(dc, color)
	statusText.Call(dc, uintptr(unsafe.Pointer(&text[0])), 0xffffffff, uintptr(unsafe.Pointer(&r)), 0x8825)
	if focus, _, _ := user32.NewProc("GetFocus").Call(); focus == h {
		r.left += 4
		r.top += 4
		r.right -= 4
		r.bottom -= 4
		user32.NewProc("DrawFocusRect").Call(dc, uintptr(unsafe.Pointer(&r)))
	}
}
