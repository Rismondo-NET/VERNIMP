package agent

import (
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// All theme values are RGB, like brand.json. Win32 uses COLORREF (BGR)
// for text and brushes, while a 32-bit top-down DIB uses RGB.
type statusPalette struct {
	canvas, rail, ink, muted, accent, onAccent, secondary, disabled uint32
}

func statusColors(contrast bool) statusPalette {
	if contrast {
		system := func(n uintptr) uint32 { v, _, _ := traySystemColor.Call(n); return trayRGB(v) & 0xffffff }
		return statusPalette{system(5), system(5), system(8), system(8), system(13), system(14), system(5), system(17)}
	}
	return statusPalette{0x11161d, 0x1e252e, 0xf5f7fa, 0xb0bccb, 0xb9474f, 0xffffff, 0x303b49, 0x97a4b5}
}

// toneColor uses the tray icon's badge colours, for the same meanings.
func toneColor(tone trayTone, contrast bool) uint32 {
	if contrast {
		return statusColors(true).ink
	}
	switch tone {
	case toneSuccess:
		return 0x51e286
	case toneWaiting:
		return 0x93c0ff
	case toneRefused:
		return 0xff8f8f
	}
	return 0x98a2ad
}

func statusBGR(rgb uint32) uintptr {
	return uintptr(trayRGB(uintptr(rgb)) & 0xffffff)
}

var (
	statusStock      = gdi32.NewProc("GetStockObject")
	statusBrushColor = gdi32.NewProc("SetDCBrushColor")
	statusTextColor  = gdi32.NewProc("SetTextColor")
	statusBackColor  = gdi32.NewProc("SetBkColor")
	statusBackMode   = gdi32.NewProc("SetBkMode")
	statusText       = user32.NewProc("DrawTextW")
	statusFill       = user32.NewProc("FillRect")
	statusPixels     = gdi32.NewProc("SetDIBitsToDevice")
	statusSelect     = gdi32.NewProc("SelectObject")
)

func statusBrush(dc uintptr, rgb uint32) uintptr {
	brush, _, _ := statusStock.Call(18) // DC_BRUSH, owned by Windows
	statusBrushColor.Call(dc, statusBGR(rgb))
	return brush
}

func statusRect(dc uintptr, area trayRect, color uint32) {
	statusFill.Call(dc, uintptr(unsafe.Pointer(&area)), statusBrush(dc, color))
}

func statusBitmap(dc, x, y, width, height uintptr, pixels []uint32) {
	if len(pixels) == 0 {
		return
	}
	header := trayBitmapHeader{width: int32(width), height: -int32(height), planes: 1, bitCount: 32}
	header.size = uint32(unsafe.Sizeof(header))
	statusPixels.Call(dc, x, y, width, height, 0, 0, 0, height, uintptr(unsafe.Pointer(&pixels[0])), uintptr(unsafe.Pointer(&header)), 0)
}

func (p *statusWindow) paintBackground(dc uintptr) {
	t := statusColors(p.contrast)
	edge, rail := p.px(1), p.px(p.metrics.rail)
	line := t.secondary
	if p.contrast {
		line = t.ink
	}
	// A frame separates the dark window from a dark desktop.
	statusRect(dc, trayRect{0, 0, p.width, p.height}, line)
	statusRect(dc, trayRect{rail, edge, p.width - edge, p.height - edge}, t.canvas)
	statusRect(dc, trayRect{edge, edge, rail, p.height - edge}, t.rail)
	if p.contrast {
		statusRect(dc, trayRect{rail - edge, edge, rail, p.height - edge}, line)
	}
	left, width := p.content()
	if p.separator != 0 {
		statusRect(dc, trayRect{left, p.separator, left + width, p.separator + edge}, line)
	}
	size := p.px(statusSymbol)
	if key := [3]uint32{uint32(size), uint32(p.last.glyph), t.rail}; p.mark == nil || p.markKey != key {
		p.mark, p.markKey = statusArtwork(p.last.glyph, p.contrast, int(size), t.rail), key
	}
	statusBitmap(dc, uintptr(p.px(16)), uintptr(p.px(p.metrics.top-8)), uintptr(size), uintptr(size), p.mark)
	symbol := toneSymbol(p.tone, int(size), t.canvas, toneColor(p.tone, p.contrast))
	if p.tone == toneNone {
		symbol = statusGlyph(p.page, int(size), t.canvas, t.muted)
	}
	statusBitmap(dc, uintptr(left), uintptr(p.px(p.metrics.top)), uintptr(size), uintptr(size), symbol)
}

func (p *statusWindow) staticColors(dc, h uintptr) uintptr {
	t := statusColors(p.contrast)
	color, back := t.ink, t.canvas
	switch h {
	case p.labels[0], p.labels[1], p.labels[2], p.labels[3], p.hint:
		color = t.muted
	case p.brand:
		back = t.rail
	case p.product:
		color, back = t.muted, t.rail
	}
	statusTextColor.Call(dc, statusBGR(color))
	statusBackColor.Call(dc, statusBGR(back))
	return statusBrush(dc, back)
}

// Mirrors DRAWITEMSTRUCT. Native BUTTON controls retain their real names,
// focus order and disabled states even when the tray supplies the artwork.
type statusDrawItem struct {
	kind, id, item, action, state uint32
	window, dc                    uintptr
	rect                          trayRect
	data                          uintptr
}

func (r trayRect) inset(n int32) trayRect {
	return trayRect{r.left + n, r.top + n, r.right - n, r.bottom - n}
}

func statusRound(dc uintptr, r trayRect, radius int32, bg, fill uint32) {
	if radius < 1 {
		statusRect(dc, r, fill)
		return
	}
	statusRect(dc, trayRect{r.left + radius, r.top, r.right - radius, r.bottom}, fill)
	statusRect(dc, trayRect{r.left, r.top + radius, r.right, r.bottom - radius}, fill)
	n := int(radius)
	var corners [4][]uint32
	for k := range corners {
		corners[k] = make([]uint32, n*n)
	}
	for y := range n {
		for x := range n {
			var inside int
			for i := range 4 {
				for j := range 4 {
					dx, dy := x*8+i*2+1, y*8+j*2+1
					if dx*dx+dy*dy <= 64*n*n {
						inside++
					}
				}
			}
			c := statusBlend(bg, fill, float64(inside)/16)
			for k := range corners {
				xx, yy := x, y
				if k&1 == 0 {
					xx = n - x - 1
				}
				if k&2 == 0 {
					yy = n - y - 1
				}
				corners[k][yy*n+xx] = c
			}
		}
	}
	for i, corner := range corners {
		x, y := r.left, r.top
		if i&1 != 0 {
			x = r.right - radius
		}
		if i&2 != 0 {
			y = r.bottom - radius
		}
		statusBitmap(dc, uintptr(x), uintptr(y), uintptr(n), uintptr(n), corner)
	}
}

// shape draws a control's rounded area. High contrast adds an outline where
// the fill matches the surface, and keyboard focus a solid ring at the edge.
func (p *statusSurface) shape(dc uintptr, r trayRect, bg, fill, ink uint32, outline, focus bool) {
	radius := p.px(6)
	statusRect(dc, r, bg)
	line := int32(0)
	switch {
	case focus:
		line = p.px(2)
	case outline && p.contrast:
		line = p.px(1)
	}
	if line > 0 {
		statusRound(dc, r, radius, bg, ink)
		r, radius, bg = r.inset(line), max(0, radius-line), ink
	}
	if focus && fill != bg {
		// A gap in the surface colour keeps the ring visible on any fill.
		gap := statusColors(p.contrast).canvas
		statusRound(dc, r, radius, bg, gap)
		r, radius, bg = r.inset(line), max(0, radius-line), gap
	}
	statusRound(dc, r, radius, bg, fill)
}

// write draws one line of text, vertically centred, with an ellipsis.
func (p *statusSurface) write(dc uintptr, text string, r trayRect, font int, ink uint32, centred bool) {
	old, _, _ := statusSelect.Call(dc, p.fonts[font])
	mode, _, _ := statusBackMode.Call(dc, 1)
	color, _, _ := statusTextColor.Call(dc, statusBGR(ink))
	statusText.Call(dc, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))), 0xffffffff, uintptr(unsafe.Pointer(&r)), 0x8824|trayFlag(centred))
	statusTextColor.Call(dc, color)
	statusBackMode.Call(dc, mode)
	statusSelect.Call(dc, old)
}

func (p *statusWindow) drawButton(d *statusDrawItem) {
	if d.kind == 3 { // ODT_COMBOBOX
		p.drawChoice(d)
		return
	}
	t := statusColors(p.contrast)
	dc, r := d.dc, d.rect
	pressed, disabled, hot := d.state&1 != 0, d.state&4 != 0, d.window != 0 && p.hot == d.window
	focus := d.state&0x10 != 0 && d.state&0x200 == 0 // ODS_FOCUS without ODS_NOFOCUSRECT
	symbol := func(x, size int32, page int, fill, ink uint32) {
		statusBitmap(dc, uintptr(x), uintptr((r.top+r.bottom-size)/2), uintptr(size), uintptr(size), statusGlyph(page, int(size), fill, ink))
	}
	if i := int(d.id) - statusNav; i >= 0 && i < len(statusPages) {
		active := i == p.page
		fill, ink := p.drawItem(dc, r, active, pressed, hot, focus)
		symbol(r.left+p.px(17), p.px(20), i, fill, ink)
		label := r
		label.left += p.px(46)
		p.write(dc, statusPages[i], label, fontStrong, ink, false)
		return
	}
	if d.id == 2 {
		fill, ink := t.canvas, t.muted
		if pressed || hot {
			fill, ink = t.secondary, t.ink
			if p.contrast {
				fill, ink = t.accent, t.onAccent
			}
		}
		p.shape(dc, r, t.canvas, fill, t.ink, false, focus)
		size := p.px(20)
		symbol((r.left+r.right-size)/2, size, -1, fill, ink)
		return
	}
	p.drawAction(dc, r, windowText(d.window), d.window == p.primary, pressed, disabled, hot, focus)
}

// drawItem draws one entry of a sidebar or list and returns the colours for
// its text. A red bar marks the selected one besides its fill.
func (p *statusSurface) drawItem(dc uintptr, r trayRect, active, pressed, hot, focus bool) (fill, ink uint32) {
	t := statusColors(p.contrast)
	fill, ink = t.rail, t.muted
	switch {
	case pressed || active && p.contrast:
		fill, ink = t.accent, t.onAccent
	case active:
		fill, ink = t.secondary, t.ink
	case hot:
		fill, ink = statusBlend(t.rail, t.secondary, 0.5), t.ink
	}
	p.shape(dc, r, t.rail, fill, t.ink, false, focus)
	if active {
		mark := t.accent
		if fill == t.accent {
			mark = t.onAccent
		}
		middle := (r.top + r.bottom) / 2
		statusRect(dc, trayRect{r.left + p.px(6), middle - p.px(9), r.left + p.px(9), middle + p.px(9)}, mark)
	}
	return fill, ink
}

// drawAction draws a push button. Only the main action has the accent.
func (p *statusSurface) drawAction(dc uintptr, r trayRect, text string, primary, pressed, disabled, hot, focus bool) {
	t := statusColors(p.contrast)
	fill, ink := t.secondary, t.ink
	if primary {
		fill, ink = t.accent, t.onAccent
	}
	switch {
	case disabled:
		fill, ink = t.rail, t.disabled
	case pressed && p.contrast:
		fill, ink = t.onAccent, t.accent
	case pressed:
		fill, ink = t.muted, t.canvas
	case hot && p.contrast:
		fill, ink = t.accent, t.onAccent
	case hot:
		fill = statusBlend(fill, t.ink, 0.1)
	}
	edge := t.ink
	if disabled {
		edge = t.disabled
	}
	p.shape(dc, r, t.canvas, fill, edge, true, focus)
	p.write(dc, text, r, fontStrong, ink, true)
}

// chosenText is the entry that counts. While the list is open, Windows gives
// the field the text of the entry under the pointer, which is no choice yet.
func (p *statusWindow) chosenText(h uintptr) string {
	if open, _, _ := traySend.Call(h, 0x157, 0, 0); open == 0 { // CB_GETDROPPEDSTATE
		return windowText(h)
	}
	if h == p.picker {
		return destinationChoiceLabel(p.choice)
	}
	var b [256]uint16
	at := uintptr(max(0, p.history.selected-1))
	if n, _, _ := traySend.Call(h, 0x149, at, 0); n >= uintptr(len(b)) { // CB_GETLBTEXTLEN, also the error value
		return ""
	}
	traySend.Call(h, 0x148, at, uintptr(unsafe.Pointer(&b[0]))) // CB_GETLBTEXT
	return windows.UTF16ToString(b[:])
}

func (p *statusWindow) paintPicker(h, dc uintptr) {
	p.drawField(h, dc, p.chosenText(h))
}

// drawField draws a closed list like a secondary button with a chevron.
func (p *statusSurface) drawField(h, dc uintptr, text string) {
	var r trayRect
	trayClientRect.Call(h, uintptr(unsafe.Pointer(&r)))
	t := statusColors(p.contrast)
	open, _, _ := traySend.Call(h, 0x157, 0, 0)           // CB_GETDROPPEDSTATE
	state, _, _ := traySend.Call(h, wmQueryUIState, 0, 0) // UISF_HIDEFOCUS
	focus, _, _ := trayFocused.Call()
	fill, ink := t.secondary, t.ink
	if p.hot == h || open != 0 {
		fill = statusBlend(fill, t.ink, 0.1)
		if p.contrast {
			fill, ink = t.accent, t.onAccent
		}
	}
	p.shape(dc, r, t.canvas, fill, t.ink, true, focus == h && state&1 == 0)
	size := p.px(14)
	arrow := r.right - p.px(12) - size
	statusBitmap(dc, uintptr(arrow), uintptr((r.top+r.bottom-size)/2), uintptr(size), uintptr(size), chevronSymbol(int(size), fill, ink))
	p.write(dc, text, trayRect{r.left + p.px(12), r.top, arrow - p.px(6), r.bottom}, fontBody, ink, false)
}

// drawChoice draws one entry of an open list.
func (p *statusWindow) drawChoice(d *statusDrawItem) {
	if d.state&0x1000 != 0 { // ODS_COMBOBOXEDIT: the closed field is drawn as a whole.
		trayRedraw.Call(d.window, 0, 0, 1)
		return
	}
	var b [256]uint16
	if n, _, _ := traySend.Call(d.window, 0x149, uintptr(d.item), 0); n >= uintptr(len(b)) { // CB_GETLBTEXTLEN, also the error value
		return
	}
	traySend.Call(d.window, 0x148, uintptr(d.item), uintptr(unsafe.Pointer(&b[0]))) // CB_GETLBTEXT
	t := statusColors(p.contrast)
	fill, ink := t.rail, t.ink
	if d.state&1 != 0 {
		fill, ink = t.accent, t.onAccent
	}
	statusRect(d.dc, d.rect, fill)
	r := d.rect
	r.left += p.px(12)
	p.write(d.dc, windows.UTF16ToString(b[:]), r, fontBody, ink, false)
}

const (
	wmChangeUIState = 0x127
	wmQueryUIState  = 0x129
	// Sent by a control of this window to its parent.
	trayHover       = 0x8010
	trayPaintPicker = 0x8011
)

// hover keeps track of the control under the pointer.
func (p *statusSurface) hover(h uintptr, over bool) {
	previous := p.hot
	if over == (previous == h) {
		return
	}
	p.hot = 0
	if over {
		p.hot = h
		track := struct {
			size, flags uint32
			window      uintptr
			time        uint32
		}{flags: 2, window: h} // TME_LEAVE
		track.size = uint32(unsafe.Sizeof(track))
		user32.NewProc("TrackMouseEvent").Call(uintptr(unsafe.Pointer(&track)))
	}
	for _, c := range []uintptr{previous, p.hot} {
		if c != 0 {
			trayRedraw.Call(c, 0, 0, 1)
		}
	}
}

// Go can never release a callback, so every window shares this one. It only
// tells the parent what happened to which control.
var trayControlHook = sync.OnceValue(func() uintptr {
	common := windows.NewLazySystemDLL("comctl32.dll")
	next, remove := common.NewProc("DefSubclassProc"), common.NewProc("RemoveWindowSubclass")
	var self uintptr
	self = windows.NewCallback(func(h uintptr, msg uint32, w, l, kind, parent uintptr) uintptr {
		picker := kind == trayDestination
		switch {
		case msg == 0x200: // WM_MOUSEMOVE
			traySend.Call(parent, trayHover, h, 1)
		case msg == 0x2a3: // WM_MOUSELEAVE
			traySend.Call(parent, trayHover, h, 0)
		case msg == 0x82: // WM_NCDESTROY
			remove.Call(h, self, kind)
		case picker && msg == 0x14: // WM_ERASEBKGND
			return 1
		case picker && msg == 0x318: // WM_PRINTCLIENT
			traySend.Call(parent, trayPaintPicker, h, w)
			return 0
		case picker && msg == 15: // WM_PAINT
			// PAINTSTRUCT belongs to this process. No message supplies a pointer.
			var paint struct {
				dc              uintptr
				erase           int32
				r               trayRect
				restore, update int32
				reserved        [32]byte
			}
			if dc, _, _ := user32.NewProc("BeginPaint").Call(h, uintptr(unsafe.Pointer(&paint))); dc != 0 {
				traySend.Call(parent, trayPaintPicker, h, dc)
				user32.NewProc("EndPaint").Call(h, uintptr(unsafe.Pointer(&paint)))
			}
			return 0
		}
		out, _, _ := next.Call(h, uintptr(msg), w, l)
		if picker {
			switch msg {
			case 7, 8, 10, 0xf1, 0xf3, 0x100, 0x102, 0x111, 0x128, 0x14e, 0x14f, 0x186, 0x197, 0x201, 0x202, 0x203, 0x20a, 0x215:
				// Focus, keys, choice, buttons and wheel: Windows draws its
				// own control directly. Replace it before the next frame.
				trayRedraw.Call(h, 0, 0, 0x101) // invalidate, update now
			}
		}
		return out
	})
	return self
})

func (p *statusWindow) hookControls() {
	set := windows.NewLazySystemDLL("comctl32.dll").NewProc("SetWindowSubclass")
	if set.Find() != nil {
		return // Lists and buttons still work, without hover and the drawn field.
	}
	for _, h := range []uintptr{p.picker, p.historyPicker} {
		set.Call(h, trayControlHook(), trayDestination, p.hwnd)
	}
	for _, h := range append(p.actionButtons(), append(p.nav[:], p.close)...) {
		set.Call(h, trayControlHook(), trayBack, p.hwnd)
	}
}
