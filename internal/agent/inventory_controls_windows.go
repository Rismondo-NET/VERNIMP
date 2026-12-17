package agent

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const inventoryReview = 13

type inventoryControls struct {
	inventoryPane
	bindingLabel, binding, purposeLabel, purpose, review uintptr
	lists                                                [2]uintptr // open lists of the two pickers
	chosen                                               [2]string  // what counts while a list is open
	view                                                 inventoryView
	selected                                             int
	draft                                                inventoryDraft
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
	p.heading = add(hwnd, "STATIC", "Certificates and bindings", 30, static|ellipsis, fontTitle)
	p.host = add(hwnd, "STATIC", "This computer", 31, static|ellipsis, fontBody)
	for i, label := range inventorySections {
		// Native radio buttons retain their keyboard and accessibility behavior.
		style := uintptr(radio)
		if i == 0 {
			style |= stop | group
		}
		p.tabs[i] = add(hwnd, "BUTTON", label, inventoryTab+uintptr(i), style, fontStrong)
	}
	p.list = add(hwnd, "LISTBOX", "", 24, list, fontBody)
	p.detail, _, _ = createTrayWindow.Call(controls, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(class))), 0,
		panel, 0, 0, 1, 1, hwnd, 28, module, 0)
	if p.detail == 0 {
		return false
	}
	p.title = add(p.detail, "EDIT", "", 25, readOnly, fontCode)
	p.summary = add(p.detail, "STATIC", "", 26, static, fontBody)
	for i := range p.values {
		p.labels[i] = add(p.detail, "STATIC", "", 40+uintptr(i), static|ellipsis, fontBody)
		p.values[i] = add(p.detail, "EDIT", "", 60+uintptr(i), readOnly|stop, fontBody)
	}
	p.caption = add(hwnd, "STATIC", "", 27, static|group, fontBody)
	p.bindingLabel = add(hwnd, "STATIC", "Service", 0, static|ellipsis, fontBody)
	p.binding = add(hwnd, "COMBOBOX", "", 11, combo, fontBody)
	p.purposeLabel = add(hwnd, "STATIC", "Purpose", 0, static|ellipsis, fontBody)
	p.purpose = add(hwnd, "COMBOBOX", "", 12, combo, fontBody)
	p.review = add(hwnd, "BUTTON", "Review in tray…", inventoryReview, visible|stop, fontStrong)
	if !complete {
		return false
	}
	p.hwnd, p.primary = hwnd, p.review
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
	for _, h := range []uintptr{p.tabs[0], p.tabs[1], p.tabs[2], p.binding, p.purpose, p.review} {
		trayEnable.Call(h, 0)
	}
	traySend.Call(p.tabs[0], 0xf1, 1, 0)
	p.styleFrame()
	p.hookSurfaces()
	return p.setDPI(windowDPI(hwnd))
}

// hookSurfaces lets this window draw its controls. Their messages carry
// handles only, so no message here supplies a pointer.
func (p *inventoryControls) hookSurfaces() {
	set := windows.NewLazySystemDLL("comctl32.dll").NewProc("SetWindowSubclass")
	if set.Find() != nil {
		return
	}
	for _, h := range []uintptr{p.tabs[0], p.tabs[1], p.tabs[2], p.list, p.binding, p.purpose, p.review, p.lists[0], p.lists[1]} {
		if h != 0 {
			set.Call(h, trayControlHook(), trayDestination, p.hwnd)
		}
	}
}

func (p *inventoryControls) populate(v inventoryView) {
	p.view = v
	defer p.resizePane()
	if v.inventory.Certificates == nil {
		p.details("Inspection unavailable", "", [2]string{"", v.text})
		return
	}
	name := v.status.Hostname
	if name == "" {
		name = "This computer"
	}
	inventorySet(p.host, fmt.Sprintf("%s  ·  %s  ·  %s", name, inventoryCount(len(v.inventory.Certificates), "certificate"), inventoryCount(len(v.inventory.Discovery.Uses), "binding")))
	for _, h := range p.tabs {
		trayEnable.Call(h, 1)
	}
	p.changeSection(0)
	if v.status.RequestStatus == "pending" {
		p.view.choices = nil
		inventorySet(p.caption, "A request is pending. Check Requests in the tray.")
		return
	}
	if len(v.choices) == 0 {
		switch destinationGap(v.status, v.at) {
		case gapOff:
			inventorySet(p.caption, "Suggestions are off for this computer. Use Requests in the tray.")
		case gapNone, gapServices:
			inventorySet(p.caption, "No certificate here matches exactly one service that can be requested.")
		default:
			inventorySet(p.caption, "Requests aren’t available right now. Requests in the tray says why.")
		}
		return
	}
	items := []string{"Choose a service"}
	for _, c := range v.choices {
		items = append(items, c.label())
	}
	load := func(h uintptr, list []string) bool {
		for i, s := range list {
			idx, _, _ := traySend.Call(h, 0x143, 0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(s))))
			if idx != uintptr(i) {
				return false
			}
		}
		idx, _, _ := traySend.Call(h, 0x14e, 0, 0)
		return idx == 0
	}
	if !load(p.binding, items) || !load(p.purpose, []string{"Choose a purpose", "Renewal", "Adoption"}) {
		p.view.choices = nil
		inventorySet(p.caption, "Requests can’t be prepared. Close this window and open it again.")
		return
	}
	trayEnable.Call(p.binding, 1)
	trayEnable.Call(p.purpose, 1)
	p.explainRequest()
}

func inventoryCount(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

// explainRequest names what Review in tray… still needs.
func (p *inventoryControls) explainRequest() {
	if len(p.view.choices) == 0 {
		return // The caption already says why no request is possible.
	}
	service, _, _ := traySend.Call(p.binding, 0x147, 0, 0)
	purpose, _, _ := traySend.Call(p.purpose, 0x147, 0, 0)
	text := "Ready to review in the tray. Nothing has been sent."
	switch {
	case p.draft != 0:
	case int32(service) <= 0 && int32(purpose) <= 0:
		text = "To review a request, choose a service and a purpose."
	case int32(service) <= 0:
		text = "To review a request, choose a service."
	case int32(purpose) <= 0:
		text = "To review a request, choose a purpose."
	default:
		text = "This request can’t be prepared. Choose the service again."
	}
	if windowText(p.caption) != text {
		inventorySet(p.caption, text)
	}
}

func (p *inventoryControls) choice() (int, bool) {
	index, _, _ := traySend.Call(p.binding, 0x147, 0, 0)
	purpose, _, _ := traySend.Call(p.purpose, 0x147, 0, 0)
	if index == 0 || index > uintptr(len(p.view.choices)) || (purpose != 1 && purpose != 2) {
		return -1, false
	}
	return int(index) - 1, purpose == 2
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

func (p *inventoryControls) preview() {
	trayEnable.Call(p.review, 0)
	p.draft = 0
	defer p.explainRequest()
	// Keep the visible certificate in sync even when the service picker
	// is used before the purpose picker.
	item, _, _ := traySend.Call(p.binding, 0x147, 0, 0)
	if item > 0 && item <= uintptr(len(p.view.choices)) {
		dst := p.view.choices[item-1]
		if p.mode != 0 {
			purpose, _, _ := traySend.Call(p.purpose, 0x147, 0, 0)
			p.changeSection(0)
			traySend.Call(p.binding, 0x14e, item, 0)
			traySend.Call(p.purpose, 0x14e, purpose, 0)
		}
		traySend.Call(p.list, 0x186, uintptr(dst.number-1), 0)
	}
	i, adoption := p.choice()
	if i >= 0 {
		p.selected = i
		p.draft = newInventoryDraft(p.view.choices[i].destination, adoption)
	}
	if p.draft == 0 {
		idx, _, _ := traySend.Call(p.list, 0x188, 0, 0)
		p.showRow(int(int32(idx)))
		return
	}
	c := p.view.choices[i]
	p.details("Review request", "Nothing has been sent yet.", c.preview(p.view.status.Hostname, p.view.inventory.displayName(c.number-1), p.draft)...)
	trayEnable.Call(p.review, 1)
}

func (p *inventoryControls) canReview() bool {
	i, adoption := p.choice()
	return i >= 0 && i == p.selected && p.draft != 0 && adoption == (p.draft&draftAdoption != 0) &&
		p.draft.destination() == p.view.choices[i].destination
}
