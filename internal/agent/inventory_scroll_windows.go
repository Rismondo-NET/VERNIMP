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
	if h == p.detail {
		return p.offset, r.bottom, p.content
	}
	first, _, _ := traySend.Call(p.list, 0x18e, 0, 0) // LB_GETTOPINDEX
	return int32(first), max(1, r.bottom/p.px(inventoryItem)), int32(len(p.rows))
}

func (p *inventoryControls) scrollBar(h uintptr) (track, thumb trayRect, ok bool) {
	track = p.detailBar
	if h == p.list {
		track = trayRect{p.listArea.right - p.px(inventoryGutter), p.listArea.top + p.px(4), p.listArea.right, p.listArea.bottom - p.px(4)}
	}
	top, page, total := p.scrollExtent(h)
	high := track.bottom - track.top
	if total <= page || high < p.px(32) {
		return track, thumb, false
	}
	size := max(p.px(28), int32(int64(high)*int64(page)/int64(total)))
	y := track.top + int32(int64(high-size)*int64(min(top, total-page))/int64(total-page))
	middle := (track.left + track.right) / 2
	return track, trayRect{middle - p.px(3), y, middle + p.px(3), y + size}, true
}

func (p *inventoryControls) scrollTo(h uintptr, top int32) {
	_, page, total := p.scrollExtent(h)
	top = min(max(0, top), max(0, total-page))
	if h == p.list {
		traySend.Call(p.list, 0x197, uintptr(top), 0) // LB_SETTOPINDEX
		p.redrawBar(p.listArea)
	} else if top != p.offset {
		p.offset = top
		p.arrangeDetails()
	}
}

func (p *inventoryControls) redrawBar(r trayRect) {
	trayRedraw.Call(p.hwnd, uintptr(unsafe.Pointer(&r)), 0, 5) // invalidate and erase
}

// dragScroll handles the mouse beside the list and the details.
func (p *inventoryControls) dragScroll(msg uint32, at trayPoint) {
	switch msg {
	case 0x201: // WM_LBUTTONDOWN
		for _, h := range []uintptr{p.list, p.detail} {
			track, thumb, ok := p.scrollBar(h)
			if !ok || at.x < track.left || at.x >= track.right || at.y < track.top || at.y >= track.bottom {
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
		if room := track.bottom - track.top - (thumb.bottom - thumb.top); ok && room > 0 {
			p.scrollTo(p.dragging, int32((int64(at.y-p.grab-track.top)*int64(total-page)+int64(room)/2)/int64(room)))
		}
	case 0x202: // WM_LBUTTONUP
		if p.dragging != 0 {
			user32.NewProc("ReleaseCapture").Call() // sends WM_CAPTURECHANGED
		}
	case 0x215: // WM_CAPTURECHANGED
		p.dragging = 0
		p.redrawBar(p.listArea)
		p.redrawBar(p.detailBar)
	}
}

// handleKeys gives the window the keys of a dialog. It reports whether the
// message is done.
func (p *inventoryControls) handleKeys(m *trayMessage) bool {
	if !p.dropped() { // An open list keeps its own keys and wheel.
		switch m.message {
		case 0x100: // WM_KEYDOWN
			shift, _, _ := user32.NewProc("GetKeyState").Call(0x10)
			if m.wParam == 27 {
				destroyTrayWindow.Call(p.hwnd)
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
	return true
}

// wheel scrolls what is under the pointer, whichever control has the focus.
func (p *inventoryControls) wheel(at trayPoint, delta int32) bool {
	user32.NewProc("ScreenToClient").Call(p.hwnd, uintptr(unsafe.Pointer(&at)))
	inside := func(r trayRect) bool {
		return at.x >= r.left && at.x < r.right && at.y >= r.top && at.y < r.bottom
	}
	details := p.within(p.hwnd, p.detail)
	details.right = p.width
	switch {
	case inside(p.listArea):
		top, _, _ := p.scrollExtent(p.list)
		step := int32(1)
		if delta > 0 {
			step = -1
		}
		p.scrollTo(p.list, top+step)
	case inside(details):
		p.scrollTo(p.detail, p.offset-delta*p.px(60)/120)
	default:
		return false
	}
	return true
}

// scrollKey scrolls the details while one of their fields has the focus.
// Left, Right and Shift with the arrow keys still select text there.
func (p *inventoryControls) scrollKey(h, key uintptr, shift bool) bool {
	if h == 0 || shift || !slices.Contains(p.values[:], h) {
		return false
	}
	_, page, _ := p.scrollExtent(p.detail)
	line := p.px(34)
	step, ok := map[uintptr]int32{0x26: -line, 0x28: line, 0x21: line - page, 0x22: page - line}[key] // Up, Down, Page Up, Page Down
	if ok {
		p.scrollTo(p.detail, p.offset+step)
	}
	return ok
}

// reveal scrolls a field into view when the keyboard reaches it.
func (p *inventoryControls) reveal(h uintptr) {
	r := p.within(p.detail, h)
	_, page, _ := p.scrollExtent(p.detail)
	edge := p.px(10)
	switch {
	case r.top < edge:
		p.scrollTo(p.detail, p.offset+r.top-edge)
	case r.bottom > page-edge:
		p.scrollTo(p.detail, p.offset+min(r.top-edge, r.bottom-page+edge))
	}
}
