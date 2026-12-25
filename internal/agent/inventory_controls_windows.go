package agent

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	inventoryReview  = 13
	inventoryRequest = 14
	inventoryCancel  = 15
)

type inventoryControls struct {
	inventoryPane
	bindingLabel, binding, purposeLabel, purpose uintptr
	request, cancel, review                      uintptr
	lists                                        [2]uintptr // open lists of the two pickers
	chosen                                       [2]string  // what counts while a list is open
	view                                         inventoryView
	asking                                       bool   // a request is being prepared
	offers                                       []int  // choices of the selected certificate, in picker order
	blocked                                      string // why no request is possible at all
	selected                                     int
	draft                                        inventoryDraft
}

// create makes the controls in tab order. All of them keep their native
// names, roles and keys. This window only draws their surface.
func (p *inventoryControls) create(hwnd, module uintptr) bool {
	p.texts = map[uintptr]int{}
	complete := true
	add := func(parent uintptr, class, text string, id, style uintptr, font int) uintptr {
		h, _, _ := createTrayWindow.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(class))),
			uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))), style, 0, 0, 1, 1, parent, id, module, 0)
		complete = complete && h != 0
		p.texts[h] = font
		return h
	}
	const (
		visible  = 0x50000000 // WS_CHILD | WS_VISIBLE
		stop     = 0x10000    // WS_TABSTOP
		group    = 0x20000    // WS_GROUP
		static   = visible | 0x80
		ellipsis = 0x4000
		radio    = visible | 0x9                  // BS_AUTORADIOBUTTON
		list     = visible | stop | group | 0x151 // LBS_NOTIFY | OWNERDRAWFIXED | HASSTRINGS | NOINTEGRALHEIGHT
		panel    = visible | group | 0x2000000    // WS_CLIPCHILDREN
		readOnly = visible | 0x804                // ES_MULTILINE | ES_READONLY
		combo    = 0x40210213                     // as the lists of the tray window
		controls = 0x10000                        // WS_EX_CONTROLPARENT: Tab enters the details
		class    = "VernimpLocalInventory"
	)
	for i, label := range inventorySections {
		// Native radio buttons retain their keyboard and accessibility behavior.
		style := uintptr(radio)
		if i == 0 {
			style |= stop | group
		}
		p.tabs[i] = add(hwnd, "BUTTON", label, inventoryTab+uintptr(i), style, fontSmallStrong)
	}
	// The text right before a native list gives it its name.
	p.heading = add(hwnd, "STATIC", inventorySections[0], 30, static|group|ellipsis, fontTitle)
	p.list = add(hwnd, "LISTBOX", "", 24, list, fontBody)
	p.detail, _, _ = createTrayWindow.Call(controls, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(class))), 0,
		panel, 0, 0, 1, 1, hwnd, 28, module, 0)
	if p.detail == 0 {
		return false
	}
	p.title = add(p.detail, "EDIT", "", 25, readOnly, fontSection)
	p.summary = add(p.detail, "STATIC", "", 26, static, fontBody)
	for i := range p.values {
		p.labels[i] = add(p.detail, "STATIC", "", 40+uintptr(i), static|ellipsis, fontBody)
		p.values[i] = add(p.detail, "EDIT", "", 60+uintptr(i), readOnly|stop, fontBody)
	}
	p.hint = add(p.detail, "STATIC", "", 29, static, fontSmall)
	p.caption = add(hwnd, "STATIC", "", 27, static|group, fontSmall)
	p.bindingLabel = add(hwnd, "STATIC", "Service", 0, static|ellipsis, fontStrong)
	p.binding = add(hwnd, "COMBOBOX", "", 11, combo, fontBody)
	p.purposeLabel = add(hwnd, "STATIC", "Purpose", 0, static|ellipsis, fontStrong)
	p.purpose = add(hwnd, "COMBOBOX", "", 12, combo, fontBody)
	p.cancel = add(hwnd, "BUTTON", "Cancel", inventoryCancel, visible|stop, fontStrong)
	p.review = add(hwnd, "BUTTON", "Review in the tray…", inventoryReview, visible|stop, fontStrong)
	p.request = add(hwnd, "BUTTON", "Request a new certificate…", inventoryRequest, visible|stop, fontStrong)
	if !complete {
		return false
	}
	p.hwnd, p.hotRow = hwnd, -1
	p.look = windowsLook()
	for i, h := range []uintptr{p.binding, p.purpose} {
		info := struct {
			size                  uint32
			item, button          trayRect
			state                 uint32
			combo, edit, dropList uintptr
		}{}
		info.size = uint32(unsafe.Sizeof(info))
		user32.NewProc("GetComboBoxInfo").Call(h, uintptr(unsafe.Pointer(&info)))
		p.lists[i] = info.dropList
	}
	for _, h := range []uintptr{p.tabs[0], p.tabs[1], p.binding, p.purpose, p.review, p.request} {
		trayEnable.Call(h, 0)
	}
	traySend.Call(p.tabs[0], 0xf1, 1, 0)
	p.hookSurfaces()
	if !p.setDPI(windowDPI(hwnd)) {
		return false
	}
	p.styleFrame()
	p.showRequest() // Nothing to offer before the certificates are read.
	return true
}

// hookSurfaces lets this window draw its controls. Their messages carry
// handles only, so no message here supplies a pointer.
func (p *inventoryControls) hookSurfaces() {
	set := windows.NewLazySystemDLL("comctl32.dll").NewProc("SetWindowSubclass")
	if set.Find() != nil {
		return
	}
	for _, h := range []uintptr{p.tabs[0], p.tabs[1], p.list, p.binding, p.purpose, p.cancel, p.review, p.request, p.lists[0], p.lists[1]} {
		if h != 0 {
			set.Call(h, trayControlHook(), trayDestination, p.hwnd)
		}
	}
}

func (p *inventoryControls) populate(v inventoryView) {
	p.view = v
	defer p.resizePane()
	if v.inventory.Certificates == nil {
		p.showRow(-1)
		return
	}
	for _, h := range p.tabs {
		trayEnable.Call(h, 1)
	}
	switch {
	case v.status.RequestStatus == "pending":
		p.view.choices = nil
		p.blocked = "A request is waiting. The tray shows it under Requests."
	case len(v.choices) > 0:
	default:
		switch destinationGap(v.status, v.at) {
		case gapOff:
			p.blocked = "Suggestions are off for this computer. Request a certificate in the tray instead."
		case gapNone, gapServices:
			p.blocked = "No certificate here matches exactly one service that can be requested."
		default:
			p.blocked = "Requests aren’t available right now. The tray says why under Requests."
		}
	}
	p.changeSection(0)
}

func inventoryCount(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

// stopRequest drops a request that is being prepared and offers a new one for
// the selected certificate.
func (p *inventoryControls) stopRequest() {
	p.draft, p.asking, p.offers = 0, false, nil
	if at := p.certificate(); at >= 0 {
		for i, c := range p.view.choices {
			if c.number == at+1 {
				p.offers = append(p.offers, i)
			}
		}
	}
	p.showRequest()
}

// startRequest opens the step that prepares a request for the selected
// certificate. It never starts with a purpose.
func (p *inventoryControls) startRequest() {
	if p.asking || len(p.offers) == 0 || p.certificate() < 0 {
		return
	}
	fill := func(h uintptr, entries []string, at uintptr) bool {
		traySend.Call(h, 0x14b, 0, 0) // CB_RESETCONTENT
		for i, s := range entries {
			if n, _, _ := traySend.Call(h, 0x143, 0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(s)))); n != uintptr(i) {
				return false
			}
		}
		n, _, _ := traySend.Call(h, 0x14e, at, 0)
		return n == at
	}
	services := []string{"Choose a service"}
	for _, i := range p.offers {
		services = append(services, p.view.choices[i].label())
	}
	if !fill(p.binding, services, trayFlag(len(p.offers) == 1)) || !fill(p.purpose, []string{"Choose a purpose", "Renewal", "Adoption"}, 0) {
		p.view.choices, p.offers = nil, nil
		p.blocked = "Requests can’t be prepared. Close this window and open it again."
		p.showRequest()
		return
	}
	p.asking, p.scroll = true, 0
	p.preview()
	if len(p.offers) == 1 {
		trayFocus.Call(p.purpose)
	} else {
		trayFocus.Call(p.binding)
	}
	p.showFocus()
}

func (p *inventoryControls) cancelRequest() {
	p.stopRequest()
	p.showRow(p.row())
	if p.certificate() >= 0 {
		trayFocus.Call(p.request)
		p.showFocus()
	}
}

// showRequest shows the step or its button. The caption names what is missing.
func (p *inventoryControls) showRequest() {
	focus, _, _ := trayFocused.Call()
	offered := p.mode == 0 && len(p.rows) > 0
	show := func(h uintptr, visible, enabled bool) {
		if focus != 0 && focus == h && !(visible && enabled) {
			trayFocus.Call(p.list) // Before its control goes away.
		}
		trayEnable.Call(h, trayFlag(enabled))
		inventoryShow(h, visible)
	}
	text := ""
	switch {
	case p.asking:
		text = p.missing()
	case !offered:
	case p.blocked != "":
		text = p.blocked
	case len(p.offers) == 0:
		text = "This certificate doesn’t match exactly one service that can be requested."
	}
	if windowText(p.caption) != text {
		inventorySet(p.caption, text)
	}
	for _, h := range []uintptr{p.bindingLabel, p.binding, p.purposeLabel, p.purpose, p.cancel} {
		show(h, p.asking, p.asking)
	}
	show(p.review, p.asking, p.canReview())
	show(p.request, offered && !p.asking && p.blocked == "", len(p.offers) > 0)
	if p.width > 0 {
		p.layout(trayRect{right: p.width, bottom: p.height})
		trayRedraw.Call(p.hwnd, 0, 0, 0x85)
	}
}

// missing names what Review in the tray… still needs.
func (p *inventoryControls) missing() string {
	service, _, _ := traySend.Call(p.binding, 0x147, 0, 0)
	purpose, _, _ := traySend.Call(p.purpose, 0x147, 0, 0)
	switch {
	case p.draft != 0:
		return "Nothing has been sent. Review and send it in the tray."
	case int32(service) <= 0 && int32(purpose) <= 0:
		return "Choose a service and a purpose."
	case int32(service) <= 0:
		return "Choose a service."
	case int32(purpose) <= 0:
		return "Choose a purpose."
	}
	return "This request can’t be prepared. Choose the service again."
}

// choice returns the place in view.choices that the pickers name.
func (p *inventoryControls) choice() (int, bool) {
	index, _, _ := traySend.Call(p.binding, 0x147, 0, 0)
	purpose, _, _ := traySend.Call(p.purpose, 0x147, 0, 0)
	if !p.asking || index == 0 || index > uintptr(len(p.offers)) || (purpose != 1 && purpose != 2) {
		return -1, false
	}
	i := p.offers[index-1]
	if i >= len(p.view.choices) || p.view.choices[i].number != p.certificate()+1 {
		return -1, false
	}
	return i, purpose == 2
}

// pickerCommand follows the notifications of the two lists.
func (p *inventoryControls) pickerCommand(h, code uintptr) {
	switch code {
	case 7: // CBN_DROPDOWN: from now on the field can show a mere pointer position.
		p.chosen = [2]string{windowText(p.binding), windowText(p.purpose)}
	case 1: // CBN_SELCHANGE
		p.preview()
		p.chosen = [2]string{windowText(p.binding), windowText(p.purpose)}
	case 8: // CBN_CLOSEUP: Escape can take back what an arrow key chose.
		if p.draft != 0 && !p.canReview() {
			p.preview()
		}
	}
	trayRedraw.Call(h, 0, 0, 1)
}

// preview shows the request in the place of the details.
func (p *inventoryControls) preview() {
	p.draft = 0
	i, adoption := p.choice()
	if i >= 0 {
		p.selected = i
		p.draft = newInventoryDraft(p.view.choices[i].destination, adoption)
	}
	if p.draft != 0 {
		c := p.view.choices[i]
		fields := c.preview(p.view.status.Hostname, p.view.inventory.displayName(c.number-1), p.draft)
		p.details("Review the request", "", inventoryPromise, fields...)
	} else {
		p.showRow(p.row())
	}
	p.showRequest()
}

func (p *inventoryControls) canReview() bool {
	i, adoption := p.choice()
	return i >= 0 && i == p.selected && p.draft != 0 && adoption == (p.draft&draftAdoption != 0) &&
		p.draft.destination() == p.view.choices[i].destination
}
