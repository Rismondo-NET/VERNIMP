package agent

import (
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

func (p *inventoryControls) paintBackground(dc uintptr) {
	t := statusColors(p.look.theme)
	line := p.px(1)
	statusRect(dc, trayRect{0, 0, p.width, p.height}, t.surface)
	statusRect(dc, trayRect{0, p.band, p.width, p.band + line}, t.line)
	p.shape(dc, p.segment, t.surface, t.raised, t.line, false)
	if p.separator != 0 {
		statusRect(dc, trayRect{0, p.separator, p.width, p.separator + line}, t.line)
	}
	if p.listStacked {
		statusRect(dc, trayRect{0, p.listArea.bottom, p.width, p.listArea.bottom + line}, t.line)
	} else if p.listArea.right > 0 {
		statusRect(dc, trayRect{p.listArea.right - line, p.listArea.top, p.listArea.right, p.listArea.bottom}, t.line)
	}
	for _, h := range []uintptr{p.list, p.detail, p.hwnd} {
		if _, thumb, ok := p.scrollBar(h); ok && (h != p.list || p.listArea.right > 0) {
			p.paintThumb(dc, thumb, t.surface, p.dragging == h)
		}
	}
}

func (p *inventoryControls) colors(dc, h uintptr) uintptr {
	t := statusColors(p.look.theme)
	ink := t.ink
	if h == p.summary || h == p.hint || h == p.caption || slices.Contains(p.labels[:], h) {
		ink = t.muted
	}
	statusTextColor.Call(dc, statusBGR(ink))
	statusBackColor.Call(dc, statusBGR(t.surface))
	return statusBrush(dc, t.surface)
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
	t := statusColors(p.look.theme)
	statusRect(dc, r, t.surface)
	for _, y := range p.rules {
		statusRect(dc, trayRect{p.px(4), y, r.right - p.px(4), y + p.px(1)}, t.soft)
	}
	if focus, _, _ := trayFocused.Call(); focus != 0 && slices.Contains(p.values[:], focus) && cues(focus) {
		p.shape(dc, within(p.detail, focus).inset(-p.px(4)), t.surface, t.surface, t.surface, true)
	}
}

// paintControl draws one of the hooked controls without flicker.
func (p *inventoryControls) paintControl(h, dc uintptr) {
	switch {
	case h == 0:
	case h == p.list:
		buffered(h, dc, p.paintList)
	case h == p.lists[0]:
		buffered(h, dc, func(dc uintptr, r trayRect) { p.paintChoices(p.binding, h, dc, r) })
	case h == p.lists[1]:
		buffered(h, dc, func(dc uintptr, r trayRect) { p.paintChoices(p.purpose, h, dc, r) })
	case h == p.binding || h == p.purpose:
		buffered(h, dc, func(dc uintptr, r trayRect) {
			p.drawField(h, dc, p.elide(p.chosenEntry(h), fontBody, r.right-p.px(12+8+12)-p.tx(12)))
		})
	case h == p.review || h == p.cancel || h == p.request || slices.Contains(p.tabs[:], h):
		buffered(h, dc, func(dc uintptr, r trayRect) { p.paintButton(h, dc, r) })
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
	ring, pressed, hot := focus == h && cues(h), state&4 != 0, p.hot == h
	i := slices.Index(p.tabs[:], h)
	if i < 0 {
		p.drawAction(dc, r, windowText(h), h == p.primary, pressed, enabled == 0, hot, ring)
		return
	}
	// The open view has a surface, a border and stronger text.
	t := statusColors(p.look.theme)
	fill, border, ink, font := t.raised, t.raised, t.ink, fontSmall
	switch {
	case enabled == 0:
		ink = p.disabled(ink)
	case p.look.theme == themeContrast && (i == p.mode || hot || pressed):
		fill, border, ink = t.accent, t.accent, t.onAccent
	case pressed:
		fill, border = t.press, t.press
	case i == p.mode:
		fill, border = t.surface, t.control
	case hot:
		fill, border = t.hover, t.hover
	}
	if i == p.mode {
		font = fontSmallStrong
	}
	p.shape(dc, r, t.raised, fill, border, ring)
	p.write(dc, inventorySections[i], r, font, ink, true)
}

func (p *inventoryControls) paintList(dc uintptr, area trayRect) {
	t := statusColors(p.look.theme)
	statusRect(dc, area, t.surface)
	selected := p.row()
	focus, _, _ := trayFocused.Call()
	ring := focus == p.list && cues(p.list)
	_, strong := p.measure("Ag", fontStrong, 0)
	_, small := p.measure("Ag", fontSmall, 0)
	symbol, line := p.tx(14), p.px(1)
	visibleRows(p.list, area.bottom, func(i int, r trayRect) {
		if i >= len(p.rows) {
			return
		}
		row, active := p.rows[i], i == selected
		fill, ink, muted, tone := t.surface, t.ink, t.muted, t.tone(row.tone)
		switch hot := p.hot == p.list && p.hotRow == i; {
		case active:
			fill = t.selected
		case hot:
			fill = t.hover
		}
		if p.look.theme == themeContrast && fill != t.surface {
			ink, muted, tone = t.onAccent, t.onAccent, t.onAccent
		}
		statusRect(dc, trayRect{r.left, r.top, r.right, r.bottom - line}, fill)
		statusRect(dc, trayRect{r.left, r.bottom - line, r.right, r.bottom}, t.soft)
		if active {
			// A bar marks the open entry besides its fill.
			bar := t.accent
			if p.look.theme == themeContrast {
				bar = t.onAccent
			}
			statusRect(dc, trayRect{r.left, r.top + p.px(12), r.left + p.px(3), r.bottom - p.px(12)}, bar)
			if ring {
				edge, inner := p.px(2), trayRect{r.left, r.top, r.right, r.bottom - line}
				color := t.focus
				if p.look.theme == themeContrast {
					color = t.onAccent
				}
				for _, side := range []trayRect{{inner.left, inner.top, inner.right, inner.top + edge}, {inner.left, inner.bottom - edge, inner.right, inner.bottom},
					{inner.left, inner.top, inner.left + edge, inner.bottom}, {inner.right - edge, inner.top, inner.right, inner.bottom}} {
					statusRect(dc, side, color)
				}
			}
		}
		left, right := r.left+p.px(21), r.right-p.px(4)
		lines := strong + 2*small + p.px(4)
		use := !p.compact && row.use != ""
		if !use {
			lines -= small
		}
		y := r.top + (r.bottom-line-r.top-lines)/2
		p.write(dc, p.elide(row.name, fontStrong, right-left), trayRect{left, y, right, y + strong}, fontStrong, ink, false)
		y += strong
		if use {
			p.write(dc, row.use, trayRect{left, y, right, y + small}, fontSmall, muted, false)
			y += small
		}
		y += p.px(4)
		statusSquare(dc, left, y+(small-symbol)/2, symbol, toneSymbol(row.tone, int(symbol), fill, tone))
		p.write(dc, row.state, trayRect{left + symbol + p.px(8), y, right, y + small}, fontSmallStrong, tone, false)
	})
	if top, _, _ := traySend.Call(p.list, 0x18e, 0, 0); int32(top) != p.listTop {
		p.listTop = int32(top)
		p.redrawBar(p.listArea)
	}
}

// paintChoices draws the open list of a picker.
func (p *inventoryControls) paintChoices(picker, h, dc uintptr, area trayRect) {
	statusRect(dc, area, statusColors(p.look.theme).surface)
	current, _, _ := traySend.Call(h, 0x188, 0, 0)
	visibleRows(h, area.bottom, func(i int, r trayRect) {
		n, _, _ := traySend.Call(picker, 0x149, uintptr(i), 0) // CB_GETLBTEXTLEN
		if n > 4096 {
			return // also the error value
		}
		b := make([]uint16, n+1)
		traySend.Call(picker, 0x148, uintptr(i), uintptr(unsafe.Pointer(&b[0]))) // CB_GETLBTEXT
		p.drawEntry(dc, r, windows.UTF16ToString(b), i == int(int32(current)))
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
