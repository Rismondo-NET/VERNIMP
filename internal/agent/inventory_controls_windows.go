package agent

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const inventoryReview = 13

type inventoryControls struct {
	inventoryPane
	edit, bindingLabel, binding, purposeLabel, purpose, review uintptr
	view                                                       inventoryView
	selected                                                   int
	draft                                                      inventoryDraft
}

func (p *inventoryControls) create(hwnd, module, edit, font uintptr) bool {
	p.edit = edit
	child := func(class, name string, id, style uintptr) uintptr {
		h, _, _ := createTrayWindow.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(class))),
			uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))), style, 0, 0, 0, 0, hwnd, id, module, 0)
		if h != 0 && font != 0 {
			traySend.Call(h, 0x30, font, 0)
		}
		return h
	}
	p.bindingLabel = child("STATIC", "Certificate and service", 0, 0x50000000)
	p.binding = child("COMBOBOX", "", 11, 0x50210003)
	p.purposeLabel = child("STATIC", "Purpose", 0, 0x50000000)
	p.purpose = child("COMBOBOX", "", 12, 0x50210003)
	p.review = child("BUTTON", "Review in tray\u2026", inventoryReview, 0x50010000)
	if p.bindingLabel == 0 || p.binding == 0 || p.purposeLabel == 0 || p.purpose == 0 || p.review == 0 {
		return false
	}
	for _, h := range []uintptr{p.binding, p.purpose, p.review} {
		trayEnable.Call(h, 0)
	}
	return p.initPane(hwnd, child)
}

func (p *inventoryControls) display(text string) {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")
	traySetText.Call(p.edit, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))))
	traySend.Call(p.edit, 0xb1, 0, 0) // EM_SETSEL
	traySend.Call(p.edit, 0xb7, 0, 0) // EM_SCROLLCARET
}

func (p *inventoryControls) populate(v inventoryView) {
	p.view = v
	defer p.resizePane()
	if v.inventory.Certificates == nil {
		inventorySet(p.host, "Local inspection")
		p.details("Inspection unavailable", "", v.text)
		return
	}
	name := v.status.Hostname
	if name == "" {
		name = "This computer"
	}
	inventorySet(p.host, fmt.Sprintf("%s   \u00b7   %d certificates   \u00b7   %d bindings", name, len(v.inventory.Certificates), len(v.inventory.Discovery.Uses)))
	for _, h := range p.tabs {
		trayEnable.Call(h, 1)
	}
	p.changeSection(0)
	if v.status.RequestStatus == "pending" {
		p.view.choices = nil
		inventorySet(p.caption, "Request pending. Check Requests in the tray.")
		return
	}
	if len(v.choices) == 0 {
		inventorySet(p.caption, "No eligible service for a request.")
		return
	}
	items := []string{"Choose a certificate and service"}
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
		inventorySet(p.caption, "Requests unavailable. Reopen this window to try again.")
		return
	}
	trayEnable.Call(p.binding, 1)
	trayEnable.Call(p.purpose, 1)
	inventorySet(p.caption, "Select a service and purpose for a request.")
}

func (p *inventoryControls) choice() (int, bool) {
	index, _, _ := traySend.Call(p.binding, 0x147, 0, 0)
	purpose, _, _ := traySend.Call(p.purpose, 0x147, 0, 0)
	if index == 0 || index > uintptr(len(p.view.choices)) || (purpose != 1 && purpose != 2) {
		return -1, false
	}
	return int(index) - 1, purpose == 2
}

func (p *inventoryControls) preview() {
	trayEnable.Call(p.review, 0)
	p.draft = 0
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
	if i < 0 {
		idx, _, _ := traySend.Call(p.list, 0x188, 0, 0)
		p.showRow(int(idx))
		return
	}
	c := p.view.choices[i]
	p.selected = i
	p.draft = newInventoryDraft(c.destination, adoption)
	if p.draft == 0 {
		idx, _, _ := traySend.Call(p.list, 0x188, 0, 0)
		p.showRow(int(idx))
		return
	}
	preview := c.preview(p.view.status.Hostname, p.draft)
	p.details("Review request", "Nothing has been sent yet.", preview)
	trayEnable.Call(p.review, 1)
}

func (p *inventoryControls) canReview() bool {
	i, adoption := p.choice()
	return i >= 0 && i == p.selected && p.draft != 0 && adoption == (p.draft&draftAdoption != 0) &&
		p.draft.destination() == p.view.choices[i].destination
}
