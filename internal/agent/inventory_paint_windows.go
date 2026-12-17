package agent

import (
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

func (p *inventoryControls) paintBackground(dc uintptr) {
	t := statusColors(p.contrast)
	line := t.secondary
	if p.contrast {
		line = t.ink
	}
	statusRect(dc, trayRect{0, 0, p.width, p.band}, t.rail)
	statusRect(dc, trayRect{0, p.band, p.width, p.height}, t.canvas)
	if p.contrast {
		statusRect(dc, trayRect{0, p.band - p.px(1), p.width, p.band}, line)
	}
	size := p.px(statusSymbol)
	if key := [2]uint32{uint32(size), t.rail}; p.mark == nil || p.markKey != key {
		p.mark, p.markKey = brandArtwork(p.contrast, int(size), t.rail), key
	}
	statusBitmap(dc, uintptr(p.px(inventoryMargin)), uintptr(p.px(16)), uintptr(size), uintptr(size), p.mark)
	if p.separator != 0 {
		statusRect(dc, trayRect{p.px(inventoryMargin), p.separator, p.width - p.px(inventoryMargin), p.separator + p.px(1)}, line)
	}
	if p.listArea.right > p.listArea.left {
		p.shape(dc, p.listArea, t.canvas, t.rail, t.ink, true, false)
	}
	for _, h := range []uintptr{p.list, p.detail} {
		if _, thumb, ok := p.scrollBar(h); ok {
			back := t.canvas
			if h == p.list {
				back = t.rail
			}
			fill := statusBlend(back, t.muted, 0.6)
			if p.contrast || p.dragging == h {
				fill = t.ink
			}
			statusRound(dc, thumb, (thumb.right-thumb.left)/2, back, fill)
		}
	}
}

func (p *inventoryControls) colors(dc, h uintptr) uintptr {
	t := statusColors(p.contrast)
	ink, back := t.ink, t.canvas
	switch {
	case h == p.heading:
		back = t.rail
	case h == p.host:
		ink, back = t.muted, t.rail
	case h == p.lists[0] || h == p.lists[1]:
		back = t.rail
	case h == p.summary || h == p.bindingLabel || h == p.purposeLabel || slices.Contains(p.labels[:], h):
		ink = t.muted
	}
	statusTextColor.Call(dc, statusBGR(ink))
	statusBackColor.Call(dc, statusBGR(back))
	return statusBrush(dc, back)
}

// detailProc is the window procedure of the scrolled area. Its controls are
// native labels and read-only fields.
func (p *inventoryControls) detailProc(msg uint32, w, l uintptr) uintptr {
	switch msg {
	case 0x14: // WM_ERASEBKGND
		p.paintDetails(w)
		return 1
	case 0x138: // WM_CTLCOLORSTATIC, also for read-only fields
		return p.colors(w, l)
	case 0x111: // WM_COMMAND
		if l != 0 && slices.Contains(p.values[:], l) {
			switch w >> 16 {
			case 0x100: // EN_SETFOCUS
				if down, _, _ := user32.NewProc("GetKeyState").Call(1); down&0x8000 == 0 { // not with the mouse
					p.reveal(l)
				}
				trayRedraw.Call(p.detail, 0, 0, 5)
			case 0x200: // EN_KILLFOCUS
				trayRedraw.Call(p.detail, 0, 0, 5)
			}
		}
		return 0
	}
	v, _, _ := defTrayWindowProc.Call(p.detail, uintptr(msg), w, l)
	return v
}

func (p *inventoryControls) paintDetails(dc uintptr) {
	var r trayRect
	trayClientRect.Call(p.detail, uintptr(unsafe.Pointer(&r)))
	t := statusColors(p.contrast)
	statusRect(dc, r, t.canvas)
	line := t.secondary
	if p.contrast {
		line = t.ink
	}
	statusRect(dc, trayRect{p.px(4), p.rule, r.right - p.px(4), p.rule + p.px(1)}, line)
	if focus, _, _ := trayFocused.Call(); focus != 0 && slices.Contains(p.values[:], focus) && p.cues(focus) {
		p.shape(dc, p.within(p.detail, focus).inset(-p.px(4)), t.canvas, t.canvas, t.ink, false, true)
	}
}

// cues reports whether focus is shown, which starts with the keyboard.
func (p *inventoryControls) cues(h uintptr) bool {
	state, _, _ := traySend.Call(h, wmQueryUIState, 0, 0) // UISF_HIDEFOCUS
	return state&1 == 0
}

// within returns the place of a control inside a window above it.
func (p *inventoryControls) within(window, h uintptr) trayRect {
	var r trayRect
	user32.NewProc("GetWindowRect").Call(h, uintptr(unsafe.Pointer(&r)))
	user32.NewProc("MapWindowPoints").Call(0, window, uintptr(unsafe.Pointer(&r)), 2)
	return r
}

// paintControl draws one of the hooked controls without flicker.
func (p *inventoryControls) paintControl(h, dc uintptr) {
	var draw func(uintptr, trayRect)
	switch {
	case h == 0:
		return
	case h == p.list:
		draw = p.paintList
	case h == p.lists[0]:
		draw = func(dc uintptr, r trayRect) { p.paintChoices(p.binding, h, dc, r) }
	case h == p.lists[1]:
		draw = func(dc uintptr, r trayRect) { p.paintChoices(p.purpose, h, dc, r) }
	case h == p.binding || h == p.purpose:
		draw = func(dc uintptr, r trayRect) {
			p.drawField(h, dc, p.elide(p.chosenEntry(h), fontBody, r.right-p.px(12+6+14+12)))
		}
	case h == p.review || slices.Contains(p.tabs[:], h):
		draw = func(dc uintptr, r trayRect) { p.paintButton(h, dc, r) }
	default:
		return
	}
	var r trayRect
	trayClientRect.Call(h, uintptr(unsafe.Pointer(&r)))
	if r.right < 1 || r.bottom < 1 {
		return
	}
	memory, _, _ := gdi32.NewProc("CreateCompatibleDC").Call(dc)
	bitmap, _, _ := gdi32.NewProc("CreateCompatibleBitmap").Call(dc, uintptr(r.right), uintptr(r.bottom))
	if memory != 0 && bitmap != 0 {
		old, _, _ := statusSelect.Call(memory, bitmap)
		draw(memory, r)
		gdi32.NewProc("BitBlt").Call(dc, 0, 0, uintptr(r.right), uintptr(r.bottom), memory, 0, 0, 0x00cc0020) // SRCCOPY
		statusSelect.Call(memory, old)
	}
	if bitmap != 0 {
		deleteTrayBitmap.Call(bitmap)
	}
	if memory != 0 {
		gdi32.NewProc("DeleteDC").Call(memory)
	}
}

// chosenEntry is the text that counts. While the list is open, Windows gives
// the field the text of the entry under the pointer, which is no choice yet.
func (p *inventoryControls) chosenEntry(h uintptr) string {
	if open, _, _ := traySend.Call(h, 0x157, 0, 0); open == 0 { // CB_GETDROPPEDSTATE
		return windowText(h)
	}
	if h == p.binding {
		return p.chosen[0]
	}
	return p.chosen[1]
}

func (p *inventoryControls) paintButton(h, dc uintptr, r trayRect) {
	state, _, _ := traySend.Call(h, 0xf2, 0, 0) // BM_GETSTATE
	enabled, _, _ := user32.NewProc("IsWindowEnabled").Call(h)
	focus, _, _ := trayFocused.Call()
	ring := focus == h && p.cues(h)
	if h == p.review {
		p.drawAction(dc, r, windowText(h), true, state&4 != 0, enabled == 0, p.hot == h, ring)
		return
	}
	i := slices.Index(p.tabs[:], h)
	ink := statusColors(p.contrast).disabled
	if enabled != 0 {
		_, ink = p.drawItem(dc, r, i == p.mode, state&4 != 0, p.hot == h, ring)
	} else {
		statusRect(dc, r, statusColors(p.contrast).rail)
	}
	p.write(dc, inventorySections[i], r, fontStrong, ink, true)
}

// visibleRows calls draw for every entry of a native list that is in view.
func visibleRows(h uintptr, bottom int32, draw func(i int, r trayRect)) {
	count, _, _ := traySend.Call(h, 0x18b, 0, 0) // LB_GETCOUNT
	top, _, _ := traySend.Call(h, 0x18e, 0, 0)   // LB_GETTOPINDEX
	for i := int(int32(top)); i < int(int32(count)); i++ {
		var r trayRect
		traySend.Call(h, 0x198, uintptr(i), uintptr(unsafe.Pointer(&r))) // LB_GETITEMRECT
		if r.top >= bottom || r.bottom <= r.top {
			return
		}
		draw(i, r)
	}
}

func (p *inventoryControls) paintList(dc uintptr, area trayRect) {
	t := statusColors(p.contrast)
	statusRect(dc, area, t.rail)
	selected, _, _ := traySend.Call(p.list, 0x188, 0, 0)
	focus, _, _ := trayFocused.Call()
	ring := focus == p.list && p.cues(p.list)
	_, strong := p.measure("Ag", fontStrong, 0)
	_, small := p.measure("Ag", fontSmall, 0)
	visibleRows(p.list, area.bottom, func(i int, r trayRect) {
		if i >= len(p.rows) {
			return
		}
		row, active := p.rows[i], i == int(int32(selected))
		r.bottom -= p.px(2)
		fill, ink := p.drawItem(dc, r, active, false, false, active && ring)
		note, good, bad := t.muted, toneColor(toneSuccess, false), toneColor(toneRefused, false)
		if p.contrast {
			if !active {
				ink = t.ink
			}
			note, good, bad = ink, ink, ink
		} else {
			ink = t.ink
		}
		left, right := r.left+p.px(18), r.right-p.px(12)
		y := (r.top + r.bottom - strong - small - p.px(3)) / 2
		end := right
		if row.use != "" {
			width, _ := p.measure(row.use, fontSmall, 0)
			at := right - width - p.px(2)
			p.write(dc, row.use, trayRect{at, y, right, y + strong}, fontSmall, ink, false)
			if p.mode == 0 { // a certificate that a service uses
				size := p.px(14)
				at -= size + p.px(5)
				statusBitmap(dc, uintptr(at), uintptr(y+(strong-size)/2), uintptr(size), uintptr(size), toneSymbol(toneSuccess, int(size), fill, good))
			}
			end = at - p.px(12)
		}
		p.write(dc, p.elide(row.name, fontStrong, end-left), trayRect{left, y, end, y + strong}, fontStrong, ink, false)
		y += strong + p.px(3)
		if row.expired != "" {
			p.write(dc, row.expired, trayRect{left, y, right, y + small}, fontSmall, bad, false)
			width, _ := p.measure(row.expired+"  ", fontSmall, 0)
			left += width
			if row.note != "" {
				row.note = "·  " + row.note
			}
		}
		p.write(dc, p.elide(row.note, fontSmall, right-left), trayRect{left, y, right, y + small}, fontSmall, note, false)
	})
	if top, _, _ := traySend.Call(p.list, 0x18e, 0, 0); int32(top) != p.listTop {
		p.listTop = int32(top)
		p.redrawBar(p.listArea)
	}
}

// paintChoices draws the open list of a picker.
func (p *inventoryControls) paintChoices(picker, h, dc uintptr, area trayRect) {
	t := statusColors(p.contrast)
	statusRect(dc, area, t.rail)
	current, _, _ := traySend.Call(h, 0x188, 0, 0)
	visibleRows(h, area.bottom, func(i int, r trayRect) {
		n, _, _ := traySend.Call(picker, 0x149, uintptr(i), 0) // CB_GETLBTEXTLEN
		if n > 4096 {
			return // also the error value
		}
		b := make([]uint16, n+1)
		traySend.Call(picker, 0x148, uintptr(i), uintptr(unsafe.Pointer(&b[0]))) // CB_GETLBTEXT
		fill, ink := t.rail, t.ink
		if i == int(int32(current)) {
			fill, ink = t.accent, t.onAccent
		}
		statusRect(dc, r, fill)
		r.left += p.px(12)
		r.right -= p.px(8)
		p.write(dc, p.elide(windows.UTF16ToString(b), fontBody, r.right-r.left), r, fontBody, ink, false)
	})
}

// redrawList answers a changed entry. The identifier is enough to find it.
func (p *inventoryControls) redrawList(id uintptr) {
	switch id {
	case 24:
		trayRedraw.Call(p.list, 0, 0, 1)
	case 11:
		trayRedraw.Call(p.lists[0], 0, 0, 1)
		trayRedraw.Call(p.binding, 0, 0, 1)
	case 12:
		trayRedraw.Call(p.lists[1], 0, 0, 1)
		trayRedraw.Call(p.purpose, 0, 0, 1)
	}
}

func (p *inventoryControls) dropped() bool {
	for _, h := range []uintptr{p.binding, p.purpose} {
		if open, _, _ := traySend.Call(h, 0x157, 0, 0); open != 0 {
			return true
		}
	}
	return false
}

// elide shortens a text in the middle. Names of one kind often differ at
// their end. The details always have the full value.
func (p *statusSurface) elide(text string, font int, width int32) string {
	if w, _ := p.measure(text, font, 0); w <= width {
		return text
	}
	runes := []rune(text)
	low, high, best := 0, len(runes)-1, "…"
	for low <= high {
		keep := (low + high) / 2
		short := string(runes[:(keep+1)/2]) + "…" + string(runes[len(runes)-keep/2:])
		if w, _ := p.measure(short, font, 0); w <= width {
			best, low = short, keep+1
		} else {
			high = keep - 1
		}
	}
	return best
}
