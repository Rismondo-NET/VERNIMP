package agent

import (
	"strings"
	"unicode"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Keep the local inspector independent of the text export. Display strings
// never supply request destinations, service permissions or identities.
type inventoryPane struct {
	statusSurface
	heading, host, list, detail, title, summary, caption uintptr
	tabs                                                 [3]uintptr
	labels, values                                       [inventoryFields]uintptr
	texts                                                map[uintptr]int // control to font

	mode     int
	rows     []inventoryRow
	resizing bool
	icon     windows.Handle
	mark     []uint32
	markKey  [2]uint32

	// Device pixels of the current layout.
	width, height, band, separator int32
	listArea                       trayRect
	detailBar                      trayRect // beside the details
	listTop                        int32    // first row at the last drawing of the scroll bar
	offset, content                int32    // scroll position and full height of the details
	rule                           int32    // line below the title of the details
	dragging                       uintptr  // list or details
	grab                           int32    // pointer position inside the dragged thumb
}

// inventoryRow is one entry of the list. The first line has the name and, at
// its end, what uses it. The second has the facts that tell two names apart.
type inventoryRow struct {
	name, use, note string
	expired         string // before the note, in the colour of a refusal
}

const (
	inventoryTab    = 21
	inventoryFields = 8
	inventoryWidth  = 960 // logical pixels, as all sizes here
	inventoryHeight = 700

	inventoryMargin = 20
	inventoryLabel  = 132 // label column of the details, with its gap
	inventoryStack  = 380 // details narrower than this put labels above the values
	inventoryItem   = 52  // list row
	inventoryGutter = 14  // for a scroll bar
	inventoryWide   = 660 // from this width the details stand beside the list
)

var inventorySections = [3]string{"Certificates", "Bindings", "Inspection"}

func inventoryLine(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s))
}

// inventoryText keeps line breaks and no other control characters.
func inventoryText(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, line := range lines {
		lines[i] = inventoryLine(line)
	}
	return strings.Join(lines, "\r\n")
}

func inventorySet(h uintptr, s string) {
	traySetText.Call(h, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(inventoryText(s)))))
}

func inventoryShow(h uintptr, visible bool) {
	trayShow.Call(h, 8*trayFlag(visible)) // SW_SHOWNA or SW_HIDE
}

// trayVisible reads the control's own style. Its window may still be hidden.
func trayVisible(h uintptr) bool {
	style, _, _ := user32.NewProc("GetWindowLongW").Call(h, ^uintptr(15)) // GWL_STYLE
	return style&0x10000000 != 0
}

// styleFrame gives the title bar the colours of the window. Windows versions
// without these attributes keep their own.
func (p *inventoryControls) styleFrame() {
	p.contrast = trayHighContrast()
	p.mark = nil
	t := statusColors(p.contrast)
	if set := windows.NewLazySystemDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute"); set.Find() == nil {
		dark, caption, text := uint32(1), uint32(statusBGR(t.rail)), uint32(statusBGR(t.ink))
		if p.contrast {
			dark, caption, text = 0, 0xffffffff, 0xffffffff // DWMWA_COLOR_DEFAULT
		}
		for attribute, value := range map[uintptr]*uint32{20: &dark, 35: &caption, 36: &text} {
			set.Call(p.hwnd, attribute, uintptr(unsafe.Pointer(value)), 4)
		}
	}
	// Only a very long list of services still gets a scroll bar from Windows.
	if theme := windows.NewLazySystemDLL("uxtheme.dll").NewProc("SetWindowTheme"); theme.Find() == nil {
		name := "DarkMode_Explorer"
		if p.contrast {
			name = "Explorer"
		}
		for _, h := range p.lists {
			theme.Call(h, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))), 0)
		}
	}
}

func (p *inventoryControls) freePane() {
	p.freeFonts()
	destroyTrayIcon(p.icon)
	p.icon = 0
}

// setDPI creates the fonts and the fixed control sizes for a display scale.
func (p *inventoryControls) setDPI(dpi int32) bool {
	previous := p.statusSurface
	p.dpi = dpi
	if !p.makeFonts(statusType[fontTitle].size) {
		previous.freeFonts()
		return false
	}
	for h, font := range p.texts {
		traySend.Call(h, 0x30, p.fonts[font], 0) // WM_SETFONT
	}
	previous.freeFonts()
	for _, h := range append([]uintptr{p.title}, p.values[:]...) {
		traySend.Call(h, 0xd3, 3, 0) // EM_SETMARGINS: text starts at the edge, as in a label
	}
	traySend.Call(p.list, 0x1a0, 0, uintptr(p.px(inventoryItem))) // LB_SETITEMHEIGHT
	for _, h := range []uintptr{p.binding, p.purpose} {
		traySend.Call(h, 0x153, ^uintptr(0), uintptr(p.px(statusControl)-6)) // CB_SETITEMHEIGHT of the field, without its edges
		traySend.Call(h, 0x153, 0, uintptr(p.px(28)))
	}
	old := p.icon
	p.icon = brandIcon(p.contrast, int(min(128, p.px(32))))
	for kind := range uintptr(2) {
		traySend.Call(p.hwnd, 0x80, kind, uintptr(p.icon)) // WM_SETICON
	}
	destroyTrayIcon(old)
	return true
}

// openingSize scales the window to its display and keeps it on the desktop.
func (p *inventoryControls) openingSize() {
	area := monitorArea(p.hwnd)
	w, h := min(p.px(inventoryWidth), area.right-area.left), min(p.px(inventoryHeight), area.bottom-area.top)
	x, y := area.left+(area.right-area.left-w)/2, area.top+(area.bottom-area.top-h)/2
	p.resizing = true
	p.move(p.hwnd, trayRect{x, y, x + w, y + h})
	p.resizing = false
}

// rescale follows the window to a display with another scale. The point under
// the pointer stays there, so a drag across the edge doesn't jump.
func (p *inventoryControls) rescale(dpi int32) {
	var old trayRect
	var pointer trayPoint
	user32.NewProc("GetWindowRect").Call(p.hwnd, uintptr(unsafe.Pointer(&old)))
	user32.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&pointer)))
	from := p.dpi
	if dpi == from || from == 0 || !p.setDPI(dpi) {
		return
	}
	scale := func(n int32) int32 { return n * dpi / from }
	x, y := old.left, old.top
	if pointer.x >= old.left && pointer.x < old.right && pointer.y >= old.top && pointer.y < old.bottom {
		x, y = pointer.x-scale(pointer.x-old.left), pointer.y-scale(pointer.y-old.top)
	}
	p.offset = 0
	p.move(p.hwnd, trayRect{x, y, x + scale(old.right-old.left), y + scale(old.bottom-old.top)})
	p.resizePane()
}

// layout places the header, then the request row from the bottom up, and
// gives the rest to the list and the details.
func (p *inventoryControls) layout(r trayRect) {
	p.width, p.height = r.right, r.bottom
	margin, right := p.px(inventoryMargin), r.right-p.px(inventoryMargin)
	width := right - margin
	wide := r.right >= p.px(inventoryWide)
	_, body := p.measure("Ag", fontBody, 0)
	_, title := p.measure("Ag", fontTitle, 0)
	x, y := margin+p.px(statusSymbol+10), p.px(14)
	p.move(p.heading, trayRect{x, y, right, y + title})
	y += title + p.px(2)
	p.move(p.host, trayRect{x, y, right, y + body})
	y += body + p.px(12)
	x = margin
	for i, h := range p.tabs {
		text, _ := p.measure(inventorySections[i], fontStrong, 0)
		w := text + 2*p.px(20)
		p.move(h, trayRect{x, y, x + w, y + p.px(statusControl)})
		x += w + p.px(4)
	}
	p.band = y + p.px(statusControl+12)

	bottom := r.bottom - p.px(16)
	request := len(p.view.choices) > 0
	if request {
		bottom = p.layoutRequest(margin, right, bottom, body, wide)
	}
	for _, h := range []uintptr{p.bindingLabel, p.binding, p.purposeLabel, p.purpose, p.review} {
		inventoryShow(h, request)
	}
	p.separator = 0
	if text := windowText(p.caption); text != "" {
		_, high := p.measure(text, fontBody, width)
		bottom -= high
		p.move(p.caption, trayRect{margin, bottom, right, bottom + high})
		bottom -= p.px(14)
		p.separator = bottom
		bottom -= p.px(16)
	}
	inventoryShow(p.caption, p.separator != 0)

	// Without anything to list, the message has the whole width.
	ready := len(p.rows) > 0
	inventoryShow(p.list, ready)
	x, y = margin, p.band+p.px(16)
	p.listArea = trayRect{}
	if ready {
		p.listArea = trayRect{margin, y, margin + min(width*42/100, p.px(440)), bottom}
		if wide {
			x = p.listArea.right + p.px(24)
		} else {
			p.listArea.right = right
			p.listArea.bottom = y + max(p.px(inventoryItem), (bottom-y)*2/5) + p.px(8)
			y = p.listArea.bottom + p.px(14)
		}
		inset := p.px(4)
		p.move(p.list, trayRect{p.listArea.left + inset, p.listArea.top + inset, p.listArea.right - p.px(inventoryGutter), max(p.listArea.top+inset+1, p.listArea.bottom-inset)})
		top, _, _ := p.scrollExtent(p.list)
		p.scrollTo(p.list, top) // A taller list may have room for earlier rows.
	}
	// The details start a little further left than their text, which leaves
	// room for the focus ring.
	bar := p.px(inventoryGutter)
	p.detailBar = trayRect{r.right - bar - p.px(2), y, r.right - p.px(2), max(y, bottom)}
	p.move(p.detail, trayRect{x - p.px(4), y, right, max(y+1, bottom)})
	p.arrangeDetails()
}

// layoutRequest places the two pickers and the button, and returns the top.
func (p *inventoryControls) layoutRequest(left, right, bottom, body int32, wide bool) int32 {
	control, gap, purpose, above := p.px(statusControl), p.px(statusGap), p.px(190), p.px(6)
	button, _ := p.measure(windowText(p.review), fontStrong, 0)
	button += 2 * p.px(statusPadding+4)
	widest := right - left
	for _, c := range p.view.choices {
		text, _ := p.measure(c.label(), fontBody, 0)
		widest = max(widest, text+2*p.px(statusPadding))
	}
	traySend.Call(p.binding, 0x160, uintptr(widest), 0) // CB_SETDROPPEDWIDTH
	picker := func(label, h uintptr, left, right, top int32) {
		p.move(label, trayRect{left, top - above - body, right, top - above})
		// The height includes the open list. Windows would give it to the
		// field itself while the list is open, so wait until it closes.
		if open, _, _ := traySend.Call(h, 0x157, 0, 0); open == 0 { // CB_GETDROPPEDSTATE
			p.move(h, trayRect{left, top, right, top + p.px(330)})
		}
	}
	top := bottom - control
	p.move(p.review, trayRect{right - button, top, right, bottom})
	if wide {
		at := right - button - gap - purpose
		picker(p.purposeLabel, p.purpose, at, at+purpose, top)
		picker(p.bindingLabel, p.binding, left, at-gap, top)
	} else {
		picker(p.purposeLabel, p.purpose, left, right-button-gap, top)
		top -= above + body + p.px(10) + control
		picker(p.bindingLabel, p.binding, left, right, top)
	}
	return top - above - body - p.px(12)
}

func (p *inventoryControls) resizePane() {
	if p.resizing {
		return
	}
	var r trayRect
	if ok, _, _ := trayClientRect.Call(p.hwnd, uintptr(unsafe.Pointer(&r))); ok == 0 {
		return
	}
	// Leave room for the pickers, some list rows and at least four lines of
	// the details. Read sizes from our window, never a message pointer.
	minWidth, minHeight := p.px(420), p.px(620)
	if r.right >= p.px(inventoryWide) {
		minHeight = p.px(460) // The details stand beside the list.
	}
	if r.right < minWidth || r.bottom < minHeight {
		var frame trayRect
		if ok, _, _ := user32.NewProc("GetWindowRect").Call(p.hwnd, uintptr(unsafe.Pointer(&frame))); ok != 0 {
			width := frame.right - frame.left + max(0, minWidth-r.right)
			height := frame.bottom - frame.top + max(0, minHeight-r.bottom)
			// A small desktop at a large scale has less. The list and the
			// details still scroll.
			if area := monitorArea(p.hwnd); area.right > area.left && area.bottom > area.top {
				width = min(width, max(frame.right-frame.left, area.right-area.left))
				height = min(height, max(frame.bottom-frame.top, area.bottom-area.top))
			}
			// Resize in place without activation. SetWindowPos sends a nested WM_SIZE.
			const flags = 0x02 | 0x04 | 0x10 // SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE
			p.resizing = true
			trayPlace.Call(p.hwnd, 0, 0, 0, uintptr(width), uintptr(height), flags)
			p.resizing = false
			trayClientRect.Call(p.hwnd, uintptr(unsafe.Pointer(&r)))
		}
	}
	p.layout(r)
	trayRedraw.Call(p.hwnd, 0, 0, 0x85) // invalidate, erase and include children
}

// arrangeDetails stacks the title and the fields at the scroll position.
func (p *inventoryControls) arrangeDetails() {
	var area trayRect
	trayClientRect.Call(p.detail, uintptr(unsafe.Pointer(&area)))
	left, right := p.px(4), area.right-p.px(4)
	width := max(1, right-left)
	_, body := p.measure("Ag", fontBody, 0)
	_, big := p.measure("Ag", fontCode, 0)
	// Windows wraps the text of an edit control. Ask it for the result.
	place := func(h uintptr, x, y, width, line int32) int32 {
		p.move(h, trayRect{x, y, x + width, y + line})
		lines, _, _ := traySend.Call(h, 0xba, 0, 0) // EM_GETLINECOUNT
		high := max(1, int32(lines)) * line
		p.move(h, trayRect{x, y, x + width, y + high})
		return high
	}
	arrange := func() int32 {
		y := -p.offset
		y += place(p.title, left, y, width, big)
		if text := windowText(p.summary); text != "" {
			_, high := p.measure(text, fontBody, width)
			p.move(p.summary, trayRect{left, y + p.px(4), right, y + p.px(4) + high})
			y += p.px(4) + high
		}
		y += p.px(12)
		p.rule = y
		y += p.px(5)
		column, space := p.px(inventoryLabel), p.px(7)
		for i, h := range p.values {
			if !trayVisible(h) {
				continue
			}
			y += space
			switch {
			case !trayVisible(p.labels[i]):
				y += place(h, left, y, width, body)
			case width < p.px(inventoryStack):
				p.move(p.labels[i], trayRect{left, y, right, y + body})
				y += body
				y += place(h, left, y, width, body)
			default:
				p.move(p.labels[i], trayRect{left, y, left + column - p.px(8), y + body})
				y += place(h, left+column, y, width-column, body)
			}
			y += space
		}
		return y + p.offset
	}
	p.content = arrange()
	if limit := max(0, p.content-area.bottom); p.offset > limit {
		p.offset = limit
		arrange()
	}
	trayRedraw.Call(p.detail, 0, 0, 0x85)
	p.redrawBar(p.detailBar)
}
