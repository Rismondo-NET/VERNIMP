package agent

import (
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type trayTheme byte

const (
	themeLight trayTheme = iota
	themeDark
	themeContrast
)

// trayLook is what Windows says about appearance. The windows follow it, also
// while they are open.
type trayLook struct {
	theme trayTheme
	text  int32 // size of text in percent, on top of the display's scale
}

func personalSetting(path, name string) (uint64, bool) {
	key, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer key.Close()
	value, _, err := key.GetIntegerValue(name)
	return value, err == nil
}

const personalizeKey = `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`

func windowsLook() trayLook {
	look := trayLook{text: 100}
	if light, ok := personalSetting(personalizeKey, "AppsUseLightTheme"); ok && light == 0 {
		look.theme = themeDark
	}
	if trayHighContrast() {
		look.theme = themeContrast
	}
	if size, ok := personalSetting(`Software\Microsoft\Accessibility`, "TextScaleFactor"); ok {
		look.text = int32(min(max(size, 100), 225))
	}
	return look
}

// taskbarTheme is a setting of its own: a light taskbar can have dark windows.
func taskbarTheme() trayTheme {
	if trayHighContrast() {
		return themeContrast
	}
	if light, ok := personalSetting(personalizeKey, "SystemUsesLightTheme"); ok && light != 0 {
		return themeLight
	}
	return themeDark
}

// All theme values are RGB and come from the console, web/static/theme.css.
// Win32 uses COLORREF (BGR) for text and brushes, while a 32-bit top-down DIB
// uses RGB.
type statusPalette struct {
	surface, raised, ink, muted uint32
	line, soft, control, idle   uint32 // borders: windows, rows, controls, main action that waits
	hover, press, selected      uint32
	success, waiting, refused   uint32
	focus, link                 uint32
	accent, onAccent            uint32
	rail, railInk, railMuted    uint32 // sidebar, dark in both themes
	railOn, railOnInk           uint32 // its selected page in high contrast
}

func statusColors(theme trayTheme) statusPalette {
	p := statusPalette{accent: 0xb9474f, onAccent: 0xffffff, rail: 0x11161d, railInk: 0xffffff, railMuted: 0xa9b9c7, railOnInk: 0xffffff}
	switch theme {
	case themeContrast:
		system := func(n uintptr) uint32 { v, _, _ := traySystemColor.Call(n); return trayRGB(v) & 0xffffff }
		window, text, high, on := system(5), system(8), system(13), system(14)
		return statusPalette{surface: window, raised: window, ink: text, muted: text, line: text, soft: text, control: text,
			hover: high, press: high, selected: high, success: text, waiting: text, refused: text, focus: text, link: system(26),
			accent: high, onAccent: on, rail: window, railInk: text, railMuted: text, railOn: high, railOnInk: on}
	case themeDark:
		p.surface, p.raised, p.ink, p.muted = 0x12161b, 0x181d23, 0xeceff2, 0x98a2ad
		p.line, p.soft, p.control, p.idle = 0x2c343e, 0x20262e, 0x626e7c, 0x20262e
		p.hover, p.press, p.selected = 0x171c22, 0x2c343e, 0x1a2027
		p.success, p.waiting, p.refused = 0x51e286, 0xffc32c, 0xff8f8f
		p.focus, p.link = 0x93c0ff, 0xa9c4ec
	default:
		p.surface, p.raised, p.ink, p.muted = 0xffffff, 0xf7f9fb, 0x293540, 0x596875
		p.line, p.soft, p.control, p.idle = 0xbdc9d5, 0xe8edf2, 0x7b8793, 0xbdc9d5
		p.hover, p.press, p.selected = 0xe9eef3, 0xbdc9d5, 0xf7f9fb
		p.success, p.waiting, p.refused = 0x16713e, 0x8a5900, 0xb42336
		p.focus, p.link = 0x235cba, 0x285691
	}
	return p
}

func (t statusPalette) tone(tone trayTone) uint32 {
	switch tone {
	case toneSuccess:
		return t.success
	case toneWaiting:
		return t.waiting
	case toneRefused:
		return t.refused
	}
	return t.muted
}

// disabled is the console's opacity for a control that can't be used.
func (p *statusSurface) disabled(ink uint32) uint32 {
	t := statusColors(p.look.theme)
	switch p.look.theme {
	case themeContrast:
		v, _, _ := traySystemColor.Call(17)
		return trayRGB(v) & 0xffffff
	case themeDark:
		return statusBlend(t.surface, ink, 0.84)
	}
	return statusBlend(t.surface, ink, 0.62)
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

// statusSquare draws a square symbol at its place.
func statusSquare(dc uintptr, x, y, size int32, pixels []uint32) {
	statusBitmap(dc, uintptr(x), uintptr(y), uintptr(size), uintptr(size), pixels)
}

// railShade is the console's sidebar gradient, 165 degrees from the top.
func (p *statusWindow) railShade(x, y int32) uint32 {
	if p.look.theme == themeContrast {
		rail, _, _ := traySystemColor.Call(5) // as in statusColors, but for one pixel
		return trayRGB(rail) & 0xffffff
	}
	const down, right = 0.9659, 0.2588 // of a line at 165 degrees
	width, height := float64(p.rail), float64(p.height)
	at := (float64(x)*right + float64(y)*down) / (width*right + height*down)
	if at < 0.55 {
		return statusBlend(0x060c11, 0x11161d, max(0, at)/0.55)
	}
	return statusBlend(0x11161d, 0x271f29, min(1, (at-0.55)/0.45))
}

// paintRail draws a part of the sidebar. area is in window coordinates and
// lands at the origin of dc.
func (p *statusWindow) paintRail(dc uintptr, area trayRect) {
	w, h := area.right-area.left, area.bottom-area.top
	if w < 1 || h < 1 {
		return
	}
	if t := statusColors(p.look.theme); p.look.theme == themeContrast {
		statusRect(dc, trayRect{right: w, bottom: h}, t.rail)
		return
	}
	pixels := make([]uint32, int(w)*int(h))
	for y := range h {
		for x := range w {
			pixels[y*w+x] = p.railShade(area.left+x, area.top+y)
		}
	}
	statusBitmap(dc, 0, 0, uintptr(w), uintptr(h), pixels)
}

func (p *statusWindow) paintBackground(dc uintptr) {
	t := statusColors(p.look.theme)
	edge := p.px(1)
	statusRect(dc, trayRect{p.rail, 0, p.width, p.height}, t.surface)
	if p.look.theme == themeContrast {
		statusRect(dc, trayRect{0, 0, p.rail, p.height}, t.rail)
		statusRect(dc, trayRect{p.rail - edge, 0, p.rail, p.height}, t.line)
	} else {
		if size := int(p.rail) * int(p.height); len(p.shade) != size {
			p.shade = make([]uint32, size)
			for i := range p.shade {
				p.shade[i] = p.railShade(int32(i)%p.rail, int32(i)/p.rail)
			}
		}
		statusBitmap(dc, 0, 0, uintptr(p.rail), uintptr(p.height), p.shade)
	}
	// A red bar at the edge of the window marks the open page besides its fill.
	r := p.navArea[p.page]
	middle := (r.top + r.bottom) / 2
	statusRect(dc, trayRect{0, middle - p.tx(9), p.px(4), middle + p.tx(9)}, t.accent)
	for _, side := range []trayRect{{0, 0, p.width, edge}, {0, p.height - edge, p.width, p.height}, {0, 0, edge, p.height}, {p.width - edge, 0, p.width, p.height}} {
		statusRect(dc, side, t.line)
	}
	size := p.px(28)
	if key := [2]uint32{uint32(size), uint32(p.look.theme)}; p.mark == nil || p.markKey != key {
		p.mark, p.markKey = markArtwork(p.look.theme == themeContrast, int(size), p.railShade(p.px(30), p.brandArea.top+size/2)), key
	}
	statusSquare(dc, p.px(16), (p.brandArea.top+p.brandArea.bottom-size)/2, size, p.mark)
	if p.tone != toneNone {
		size := p.tx(16)
		statusSquare(dc, p.stateArea.left, (p.stateArea.top+p.stateArea.bottom-size)/2, size, toneSymbol(p.tone, int(size), t.surface, t.tone(p.tone)))
	}
	if _, thumb, ok := p.scrollBar(); ok {
		p.paintThumb(dc, thumb, t.surface, p.dragging)
	}
}

// paintBody draws what the controls of the page leave open.
func (p *statusWindow) paintBody(dc uintptr) {
	var area trayRect
	trayClientRect.Call(p.body, uintptr(unsafe.Pointer(&area)))
	t := statusColors(p.look.theme)
	statusRect(dc, area, t.surface)
	for _, y := range p.rules {
		statusRect(dc, trayRect{p.px(bodyInset), y, area.right - p.px(bodyInset), y + p.px(1)}, t.soft)
	}
	if p.linkStop.right > 0 {
		p.write(dc, ".", p.linkStop, fontSmall, t.muted, false)
	}
}

func (p *statusSurface) paintThumb(dc uintptr, thumb trayRect, back uint32, active bool) {
	t := statusColors(p.look.theme)
	fill := t.control
	if active {
		fill = t.ink
	}
	statusRound(dc, thumb, (thumb.right-thumb.left)/2, back, fill)
}

func (p *statusWindow) staticColors(dc, h uintptr) uintptr {
	t := statusColors(p.look.theme)
	color := t.ink
	switch {
	case h == p.state:
		color = t.tone(p.tone)
	case h == p.summary && p.tone == toneNone, h == p.hint, h == p.linkText,
		h == p.note && p.page == statusCertificates:
		color = t.muted
	default:
		for _, label := range p.labels {
			if h == label && p.texts[h] == fontBody {
				color = t.muted
			}
		}
	}
	statusTextColor.Call(dc, statusBGR(color))
	statusBackColor.Call(dc, statusBGR(t.surface))
	return statusBrush(dc, t.surface)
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

func (r trayRect) contains(at trayPoint) bool {
	return at.x >= r.left && at.x < r.right && at.y >= r.top && at.y < r.bottom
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

// shape draws a control's rounded area with its border. Keyboard focus adds a
// ring at the edge and a gap that keeps it visible on any fill.
func (p *statusSurface) shape(dc uintptr, r trayRect, bg, fill, border uint32, focus bool) {
	radius := p.px(6)
	statusRect(dc, r, bg)
	if focus {
		line := p.px(2)
		ring := statusColors(p.look.theme).focus
		statusRound(dc, r, radius, bg, ring)
		r, radius = r.inset(line), max(0, radius-line)
		statusRound(dc, r, radius, ring, bg)
		r, radius = r.inset(line), max(0, radius-line)
	}
	if border != fill {
		line := p.px(1)
		statusRound(dc, r, radius, bg, border)
		r, radius, bg = r.inset(line), max(0, radius-line), border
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

func (p *statusWindow) drawItem(d *statusDrawItem) {
	dc, r := d.dc, d.rect
	switch d.kind {
	case 2: // ODT_LISTBOX: an entry changed. The list draws itself as a whole.
		trayRedraw.Call(p.list, 0, 0, 1)
		return
	case 3: // ODT_COMBOBOX
		p.drawChoice(d)
		return
	case 5: // ODT_STATIC
		p.drawBrand(dc, r)
		return
	}
	t := statusColors(p.look.theme)
	pressed, disabled, hot := d.state&1 != 0, d.state&4 != 0, d.window != 0 && p.hot == d.window
	focus := d.state&0x10 != 0 && d.state&0x200 == 0 // ODS_FOCUS without ODS_NOFOCUSRECT
	if i := int(d.id) - statusNav; i >= 0 && i < len(statusPages) {
		p.drawNav(dc, r, i, pressed, hot, focus)
		return
	}
	switch d.id {
	case 2:
		fill, ink := t.surface, t.muted
		if pressed || hot {
			fill, ink = t.hover, t.ink
			if pressed {
				fill = t.press
			}
			if p.look.theme == themeContrast {
				ink = t.onAccent
			}
		}
		p.shape(dc, r, t.surface, fill, fill, focus)
		size := min(p.tx(16), p.px(26))
		statusSquare(dc, (r.left+r.right-size)/2, (r.top+r.bottom-size)/2, size, statusGlyph(-1, int(size), fill, ink))
	case trayLink:
		p.drawLink(dc, r, pressed, hot, focus)
	default:
		p.drawAction(dc, r, windowText(d.window), d.window == p.primary, pressed, disabled, hot, focus)
	}
}

func (p *statusWindow) drawBrand(dc uintptr, r trayRect) {
	t := statusColors(p.look.theme)
	p.paintRail(dc, p.brandArea)
	if p.slim {
		return
	}
	middle := (r.top + r.bottom) / 2
	p.write(dc, "VERNIMP", trayRect{r.left, r.top, r.right, middle}, fontBrand, t.railInk, false)
	p.write(dc, "Windows agent", trayRect{r.left, middle, r.right, r.bottom}, fontSmall, t.railMuted, false)
}

// drawNav draws one page of the sidebar on its gradient.
func (p *statusWindow) drawNav(dc uintptr, r trayRect, i int, pressed, hot, focus bool) {
	t := statusColors(p.look.theme)
	place := p.navArea[i]
	p.paintRail(dc, place)
	back := p.railShade((place.left+place.right)/2, (place.top+place.bottom)/2)
	fill, ink, active := back, t.railMuted, i == p.page
	if p.look.theme == themeContrast {
		if active || hot || pressed {
			fill, ink = t.railOn, t.railOnInk
		}
	} else {
		switch {
		case pressed:
			fill, ink = statusBlend(back, 0xffffff, 0.14), t.railInk
		case active:
			fill, ink = statusBlend(back, 0xffffff, 0.08), t.railInk
		case hot:
			fill, ink = statusBlend(back, 0xffffff, 0.05), t.railInk
		}
	}
	if focus {
		line := p.px(2)
		statusRound(dc, r, p.px(6), back, t.railInk)
		statusRound(dc, r.inset(line), p.px(4), t.railInk, back)
		r = r.inset(2 * line)
	}
	if fill != back {
		statusRound(dc, r, p.px(6), back, fill)
	}
	size, left := p.tx(18), p.px(12)
	if p.slim {
		left = (place.right - place.left - size) / 2
	}
	statusSquare(dc, left, (place.bottom-place.top-size)/2, size, statusGlyph(i, int(size), fill, ink))
	if p.slim {
		return
	}
	p.write(dc, statusPages[i], trayRect{left + size + p.px(12), 0, place.right - place.left, place.bottom - place.top}, fontBody, ink, false)
}

// drawLink underlines the text itself, so the link differs from the words
// before it by more than its colour.
func (p *statusSurface) drawLink(dc uintptr, r trayRect, pressed, hot, focus bool) {
	t := statusColors(p.look.theme)
	ink := t.link
	if pressed {
		ink = t.ink
	}
	statusRect(dc, r, t.surface)
	p.write(dc, linkText, r, fontSmall, ink, false)
	width, height := p.measure(linkText, fontSmall, 0)
	y := (r.top+r.bottom+height)/2 - p.px(1)
	line := p.px(1)
	if hot {
		line = p.px(2)
	}
	statusRect(dc, trayRect{r.left, y, r.left + width, y + line}, ink)
	if focus {
		for _, side := range []trayRect{{r.left, r.top, r.right, r.top + p.px(1)}, {r.left, r.bottom - p.px(1), r.right, r.bottom}, {r.left, r.top, r.left + p.px(1), r.bottom}, {r.right - p.px(1), r.top, r.right, r.bottom}} {
			statusRect(dc, side, t.focus)
		}
	}
}

// drawAction draws a push button. Only the main action has the accent.
func (p *statusSurface) drawAction(dc uintptr, r trayRect, text string, primary, pressed, disabled, hot, focus bool) {
	t := statusColors(p.look.theme)
	fill, border, ink := t.surface, t.control, t.ink
	contrast := p.look.theme == themeContrast
	switch {
	case disabled && primary && !contrast:
		// Neutral, as in the agent setup. A faded accent still looks usable.
		fill, border, ink = t.raised, t.idle, t.muted
	case disabled:
		border, ink = p.disabled(border), p.disabled(ink)
	case contrast && (hot || pressed || primary):
		fill, border, ink = t.accent, t.accent, t.onAccent
		if primary && (hot || pressed) {
			fill, border, ink = t.surface, t.accent, t.ink
		}
	case primary:
		fill, ink = t.accent, t.onAccent
		if pressed {
			fill = statusBlend(fill, t.rail, 0.2)
		} else if hot {
			fill = statusBlend(0xffffff, fill, 0.94)
		}
		border = fill
	case pressed:
		fill, border = t.press, t.focus
	case hot:
		fill, border = t.hover, t.focus
	}
	p.shape(dc, r, t.surface, fill, border, focus)
	p.write(dc, text, r, fontStrong, ink, true)
}

// chosenText is the entry that counts. While the list is open, Windows gives
// the field the text of the entry under the pointer, which is no choice yet.
func (p *statusWindow) chosenText(h uintptr) string {
	if open, _, _ := traySend.Call(h, 0x157, 0, 0); open == 0 { // CB_GETDROPPEDSTATE
		return windowText(h)
	}
	return destinationChoiceLabel(p.choice)
}

// drawField draws a closed list as a field with a chevron.
func (p *statusSurface) drawField(h, dc uintptr, text string) {
	var r trayRect
	trayClientRect.Call(h, uintptr(unsafe.Pointer(&r)))
	t := statusColors(p.look.theme)
	open, _, _ := traySend.Call(h, 0x157, 0, 0)           // CB_GETDROPPEDSTATE
	state, _, _ := traySend.Call(h, wmQueryUIState, 0, 0) // UISF_HIDEFOCUS
	enabled, _, _ := user32.NewProc("IsWindowEnabled").Call(h)
	focus, _, _ := trayFocused.Call()
	fill, border, ink := t.surface, t.control, t.ink
	switch {
	case enabled == 0:
		border, ink = p.disabled(border), p.disabled(ink)
	case p.look.theme == themeContrast && (p.hot == h || open != 0):
		fill, ink = t.accent, t.onAccent
	case open != 0:
		border = t.focus
	case p.hot == h:
		fill, border = t.hover, t.focus
	}
	p.shape(dc, r, t.surface, fill, border, focus == h && state&1 == 0)
	size := p.tx(12)
	arrow := r.right - p.px(12) - size
	statusSquare(dc, arrow, (r.top+r.bottom-size)/2, size, chevronSymbol(int(size), fill, ink, false))
	p.write(dc, text, trayRect{r.left + p.px(12), r.top, arrow - p.px(8), r.bottom}, fontBody, ink, false)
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
	p.drawEntry(d.dc, d.rect, windows.UTF16ToString(b[:]), d.state&1 != 0)
}

// drawEntry draws an entry of an open list. A bar marks the current one
// besides its fill.
func (p *statusSurface) drawEntry(dc uintptr, r trayRect, text string, current bool) {
	t := statusColors(p.look.theme)
	fill, ink := t.surface, t.ink
	if current {
		fill = t.hover
		if p.look.theme == themeContrast {
			ink = t.onAccent
		}
	}
	statusRect(dc, r, fill)
	if current {
		statusRect(dc, trayRect{r.left, r.top + p.px(6), r.left + p.px(3), r.bottom - p.px(6)}, t.accent)
	}
	r.left += p.px(12)
	r.right -= p.px(8)
	p.write(dc, p.elide(text, fontBody, r.right-r.left), r, fontBody, ink, false)
}

// buffered draws a control in memory first, which avoids flicker.
func buffered(h, dc uintptr, draw func(uintptr, trayRect)) {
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

func (p *statusWindow) paintControl(h, dc uintptr) {
	switch h {
	case 0:
	case p.picker:
		buffered(h, dc, func(dc uintptr, _ trayRect) { p.drawField(h, dc, p.chosenText(h)) })
	case p.list:
		buffered(h, dc, p.paintRequests)
	}
}

// paintRequests draws the list of requests: what for and when, the state with
// its symbol, and a chevron that promises the details.
func (p *statusWindow) paintRequests(dc uintptr, area trayRect) {
	t := statusColors(p.look.theme)
	statusRect(dc, area, t.surface)
	selected, _, _ := traySend.Call(p.list, 0x188, 0, 0)
	focus, _, _ := trayFocused.Call()
	keyboard := focus == p.list && cues(p.list)
	_, strong := p.measure("Ag", fontStrong, 0)
	_, small := p.measure("Ag", fontSmall, 0)
	inset, symbol, arrow := p.px(bodyInset), p.tx(16), p.tx(12)
	visibleRows(p.list, area.bottom, func(i int, r trayRect) {
		if i >= len(p.requests) {
			return
		}
		row := p.requests[i]
		fill, ink, muted, tone := t.surface, t.ink, t.muted, t.tone(row.tone)
		if p.hot == p.list && p.hotRow == i {
			fill = t.hover
			if p.look.theme == themeContrast {
				ink, muted, tone = t.onAccent, t.onAccent, t.onAccent
			}
		}
		ring := keyboard && i == int(int32(selected))
		p.shape(dc, trayRect{r.left, r.top, r.right, r.bottom - p.px(1)}, t.surface, fill, fill, ring)
		statusRect(dc, trayRect{r.left + inset, r.bottom - p.px(1), r.right - inset, r.bottom}, t.soft)
		left, right := r.left+inset, r.right-inset
		at := right - p.px(2) - arrow
		statusSquare(dc, at, (r.top+r.bottom-arrow)/2, arrow, chevronSymbol(int(arrow), fill, ink, true))
		width, _ := p.measure(row.state, fontStrong, 0)
		width += symbol + p.px(8)
		lines := strong + p.px(2) + small
		end := at - p.px(14)
		if !p.stacked {
			x := end - width
			middle := (r.top + r.bottom) / 2
			statusSquare(dc, x, middle-symbol/2, symbol, toneSymbol(row.tone, int(symbol), fill, tone))
			p.write(dc, row.state, trayRect{x + symbol + p.px(8), r.top, end + p.px(2), r.bottom}, fontStrong, tone, false)
			end = x - p.px(12)
		} else {
			lines += p.px(4) + strong
		}
		y := (r.top + r.bottom - lines) / 2
		p.write(dc, p.elide(row.name, fontStrong, end-left), trayRect{left, y, end, y + strong}, fontStrong, ink, false)
		y += strong + p.px(2)
		p.write(dc, row.sent, trayRect{left, y, end, y + small}, fontSmall, muted, false)
		if p.stacked {
			y += small + p.px(4)
			statusSquare(dc, left, y+(strong-symbol)/2, symbol, toneSymbol(row.tone, int(symbol), fill, tone))
			p.write(dc, row.state, trayRect{left + symbol + p.px(8), y, end, y + strong}, fontStrong, tone, false)
		}
	})
}

// cues reports whether focus is shown, which starts with the keyboard.
func cues(h uintptr) bool {
	state, _, _ := traySend.Call(h, wmQueryUIState, 0, 0) // UISF_HIDEFOCUS
	return state&1 == 0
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

// rowUnderPointer returns the entry of a list at the pointer, or -1.
func rowUnderPointer(h uintptr) int {
	var at trayPoint
	getTrayCursor.Call(uintptr(unsafe.Pointer(&at)))
	user32.NewProc("ScreenToClient").Call(h, uintptr(unsafe.Pointer(&at)))
	return rowAt(h, at)
}

func rowAt(h uintptr, at trayPoint) int {
	var area trayRect
	trayClientRect.Call(h, uintptr(unsafe.Pointer(&area)))
	found := -1
	if area.contains(at) {
		visibleRows(h, area.bottom, func(i int, r trayRect) {
			if r.contains(at) {
				found = i
			}
		})
	}
	return found
}

const (
	wmChangeUIState = 0x127
	wmQueryUIState  = 0x129
	// Sent by a control of this window to its parent.
	trayHover       = 0x8010
	trayPaintPicker = 0x8011
	trayPickRow     = 0x8012 // the mouse button came up on an entry
)

// hover keeps track of the control under the pointer, and of the entry if the
// control is a list.
func (p *statusSurface) hover(h, list uintptr, over bool) {
	row := -1
	if over && h == list {
		row = rowUnderPointer(list)
	}
	previous := p.hot
	if over == (previous == h) && row == p.hotRow {
		return
	}
	p.hot, p.hotRow = 0, row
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
		drawn := kind == trayDestination || kind == trayList
		switch {
		case msg == 0x200: // WM_MOUSEMOVE
			traySend.Call(parent, trayHover, h, 1)
		case msg == 0x2a3: // WM_MOUSELEAVE
			traySend.Call(parent, trayHover, h, 0)
		case msg == 0x82: // WM_NCDESTROY
			remove.Call(h, self, kind)
		case drawn && msg == 0x14: // WM_ERASEBKGND
			return 1
		case drawn && msg == 0x318: // WM_PRINTCLIENT
			traySend.Call(parent, trayPaintPicker, h, w)
			return 0
		case drawn && msg == 15: // WM_PAINT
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
		if drawn {
			switch msg {
			case 7, 8, 10, 0xf1, 0xf3, 0x100, 0x102, 0x111, 0x128, 0x14e, 0x14f, 0x186, 0x197, 0x201, 0x202, 0x203, 0x20a, 0x215:
				// Focus, keys, choice, buttons and wheel: Windows draws its
				// own control directly. Replace it before the next frame.
				trayRedraw.Call(h, 0, 0, 0x101) // invalidate, update now
			}
		}
		if kind == trayList && msg == 0x202 { // WM_LBUTTONUP
			traySend.Call(parent, trayPickRow, h, l)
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
	set.Call(p.picker, trayControlHook(), trayDestination, p.hwnd)
	set.Call(p.list, trayControlHook(), trayList, p.hwnd)
	for _, h := range append(p.actionButtons(), append(p.nav[:], p.close, p.link)...) {
		set.Call(h, trayControlHook(), trayBack, p.hwnd)
	}
}
