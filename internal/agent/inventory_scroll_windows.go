package agent

import (
	"slices"
	"unsafe"
)

// Windows versions without dark scroll bars would show bright ones here, so
// the window draws its own. The list and the details scroll by keyboard,
// wheel and bar alike.

// scrollExtent returns the first unit, the units in view and all units.
func (p *inventoryControls) scrollExtent(h uintptr) (top, page, total int32) {
	var r trayRect
	trayClientRect.Call(h, uintptr(unsafe.Pointer(&r)))
	switch h {
	case p.detail:
		return p.offset, r.bottom, p.content
	case p.hwnd:
		return p.scroll, p.height, p.full
	}
	first, _, _ := traySend.Call(p.list, 0x18e, 0, 0) // LB_GETTOPINDEX
	return int32(first), max(1, r.bottom/max(1, p.item)), int32(len(p.rows))
}

func (p *inventoryControls) scrollBar(h uintptr) (track, thumb trayRect, ok bool) {
	switch h {
	case p.detail:
		track = p.detailBar
	case p.hwnd:
		track = trayRect{p.width - p.px(inventoryGutter+2), 0, p.width - p.px(2), p.height}
	default:
		track = trayRect{p.listArea.right - p.px(inventoryGutter), p.listArea.top + p.px(4), p.listArea.right - p.px(2), p.listArea.bottom - p.px(4)}
	}
	top, page, total := p.scrollExtent(h)
	thumb, ok = p.thumb(track, top, page, total)
	return track, thumb, ok
}

func (p *inventoryControls) scrollTo(h uintptr, top int32) {
	_, page, total := p.scrollExtent(h)
	top = min(max(0, top), max(0, total-page))
	switch {
	case h == p.list:
		traySend.Call(p.list, 0x197, uintptr(top), 0) // LB_SETTOPINDEX
		p.redrawBar(p.listArea)
	case h == p.detail && top != p.offset:
		p.offset = top
		p.arrangeDetails()
	case h == p.hwnd && top != p.scroll:
		p.scroll = top
		p.layout(trayRect{right: p.width, bottom: p.height})
		trayRedraw.Call(p.hwnd, 0, 0, 0x85)
	}
}

func (p *inventoryControls) redrawBar(r trayRect) {
	trayRedraw.Call(p.hwnd, uintptr(unsafe.Pointer(&r)), 0, 5) // invalidate and erase
}

// dragScroll handles the mouse beside the list and the details.
func (p *inventoryControls) dragScroll(msg uint32, at trayPoint) {
	switch msg {
	case 0x201: // WM_LBUTTONDOWN
		for _, h := range []uintptr{p.list, p.detail, p.hwnd} {
			track, thumb, ok := p.scrollBar(h)
			if !ok || !track.contains(at) {
				continue
			}
			top, page, _ := p.scrollExtent(h)
			switch {
			case at.y < thumb.top:
				p.scrollTo(h, top-page)
			case at.y >= thumb.bottom:
				p.scrollTo(h, top+page)
			default:
				p.dragging, p.grab = h, at.y-thumb.top
				user32.NewProc("SetCapture").Call(p.hwnd)
				p.redrawBar(track)
			}
			return
		}
	case 0x200: // WM_MOUSEMOVE
		if p.dragging == 0 {
			return
		}
		track, thumb, ok := p.scrollBar(p.dragging)
		_, page, total := p.scrollExtent(p.dragging)
		if ok {
			p.scrollTo(p.dragging, thumbTarget(track, thumb, at.y-p.grab, page, total))
		}
	case 0x202: // WM_LBUTTONUP
		if p.dragging != 0 {
			user32.NewProc("ReleaseCapture").Call() // sends WM_CAPTURECHANGED
		}
	case 0x215: // WM_CAPTURECHANGED
		p.dragging = 0
		p.redrawBar(p.listArea)
		p.redrawBar(p.detailBar)
		if track, _, ok := p.scrollBar(p.hwnd); ok {
			p.redrawBar(track)
		}
	}
}

// handleKeys gives the window the keys of a dialog. It reports whether the
// message is done.
func (p *inventoryControls) handleKeys(m *trayMessage) bool {
	if p.staleEnter(m) {
		return true
	}
	if !p.dropped() { // An open list keeps its own keys and wheel.
		switch m.message {
		case 0x100: // WM_KEYDOWN
			shift, _, _ := user32.NewProc("GetKeyState").Call(0x10)
			if m.wParam == 27 {
				if p.asking {
					p.cancelRequest()
				} else {
					destroyTrayWindow.Call(p.hwnd)
				}
				return true
			}
			if p.scrollKey(uintptr(m.hwnd), m.wParam, shift&0x8000 != 0) || m.wParam == 9 && p.leaveField(uintptr(m.hwnd), shift&0x8000 != 0) {
				return true
			}
		case 0x20a: // WM_MOUSEWHEEL
			if p.wheel(m.point, int32(int16(m.wParam>>16))) {
				return true
			}
		}
	}
	handled, _, _ := trayDialogMessage.Call(p.hwnd, uintptr(unsafe.Pointer(m)))
	if handled != 0 && m.message == 0x100 && m.wParam == 9 { // Tab
		p.showFocus()
	}
	return handled != 0
}

// leaveField moves on with Tab. An edit control with several lines asks for
// every key itself and would otherwise keep the focus for good.
func (p *inventoryControls) leaveField(h uintptr, back bool) bool {
	if h == 0 || !slices.Contains(p.values[:], h) {
		return false
	}
	next, _, _ := user32.NewProc("GetNextDlgTabItem").Call(p.hwnd, h, trayFlag(back))
	if next == 0 {
		return false
	}
	traySend.Call(p.hwnd, wmChangeUIState, 1<<16|2, 0) // UIS_CLEAR, UISF_HIDEFOCUS
	trayFocus.Call(next)
	if slices.Contains(p.values[:], next) {
		traySend.Call(next, 0xb1, 0, ^uintptr(0)) // EM_SETSEL, as in a dialog
	}
	p.showFocus()
	return true
}

// wheel scrolls what is under the pointer, whichever control has the focus.
func (p *inventoryControls) wheel(at trayPoint, delta int32) bool {
	user32.NewProc("ScreenToClient").Call(p.hwnd, uintptr(unsafe.Pointer(&at)))
	details := within(p.hwnd, p.detail)
	details.right = p.width
	step := int32(1)
	if delta > 0 {
		step = -1
	}
	top, page, total := p.scrollExtent(p.list)
	switch {
	case p.listArea.contains(at) && !(p.flow && (top+step < 0 || top+step > total-page)): // At its end the window goes on.
		p.scrollTo(p.list, top+step)
	case p.flow:
		p.scrollTo(p.hwnd, p.scroll-delta*p.tx(60)/120)
	case details.contains(at):
		p.scrollTo(p.detail, p.offset-delta*p.tx(60)/120)
	default:
		return false
	}
	return true
}

// scrollKey scrolls the details while one of their fields has the focus.
// Left, Right and Shift with the arrow keys still select text there. Where the
// whole window scrolls, Page Up and Page Down do so from every button too.
func (p *inventoryControls) scrollKey(h, key uintptr, shift bool) bool {
	field, area := slices.Contains(p.values[:], h), p.detail
	if p.flow {
		area = p.hwnd
		field = field || (key == 0x21 || key == 0x22) && h != p.list && h != p.binding && h != p.purpose
	}
	if h == 0 || shift || !field {
		return false
	}
	top, page, _ := p.scrollExtent(area)
	line := min(p.tx(34), page/2)
	step, ok := map[uintptr]int32{0x26: -line, 0x28: line, 0x21: line - page, 0x22: page - line}[key] // Up, Down, Page Up, Page Down
	if ok {
		p.scrollTo(area, top+step)
	}
	return ok
}

// showFocus follows the keyboard where the whole window scrolls, and to the
// fields of the details, which always do.
func (p *inventoryControls) showFocus() {
	focus, _, _ := trayFocused.Call()
	if _, own := p.texts[focus]; own && (p.flow || slices.Contains(p.values[:], focus)) {
		p.reveal(focus)
	}
}

// reveal scrolls a control into view when the keyboard reaches it, a picker
// together with its question.
func (p *inventoryControls) reveal(h uintptr) {
	area := p.detail
	if p.flow {
		area = p.hwnd
	}
	r := within(area, h)
	switch h {
	case p.binding:
		r.top = within(area, p.bindingLabel).top
	case p.purpose:
		r.top = within(area, p.purposeLabel).top
	}
	top, page, _ := p.scrollExtent(area)
	edge := p.px(10)
	switch {
	case r.top < edge:
		p.scrollTo(area, top+r.top-edge)
	case r.bottom > page-edge:
		p.scrollTo(area, top+min(r.top-edge, r.bottom-page+edge))
	}
}
