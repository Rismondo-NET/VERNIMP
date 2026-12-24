package agent

import (
	"slices"
	"strings"
	"unicode"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Keep the local inspector independent of the text export. Display strings
// never supply request destinations, service permissions or identities.
type inventoryPane struct {
	statusSurface
	heading, list, detail, title, summary, hint, caption uintptr
	tabs                                                 [len(inventorySections)]uintptr
	labels, values                                       [inventoryFields]uintptr
	texts                                                map[uintptr]int // control to font
	testLook                                             trayLook

	mode     int
	rows     []inventoryRow
	order    []int            // certificates in the order of the list
	checked  []checkedService // services in the order of the list
	resizing bool
	icon     windows.Handle

	// Device pixels of the current layout.
	width, height, band, separator int32
	item                           int32 // height of a list row
	compact                        bool  // no room for the use in a row
	segment                        trayRect
	listArea                       trayRect
	detailBar                      trayRect // beside the details
	listTop                        int32    // first row at the last drawing of the scroll bar
	offset, content                int32    // scroll position and full height of the details
	rules                          []int32  // lines below the fields of the details
	flow                           bool     // the window itself scrolls, for want of height
	listStacked                    bool     // the list stands above the details
	scroll, full                   int32    // its scroll position and full height
	dragging                       uintptr  // list, details or window
	grab                           int32    // pointer position inside the dragged thumb
}

// inventoryRow is one entry of the list: its name, what uses it, and its
// state with a symbol.
type inventoryRow struct {
	name, use, state string
	tone             trayTone
}

const (
	inventoryTab    = 21
	inventoryFields = 8
	inventoryWidth  = 984 // logical pixels, as all sizes here
	inventoryHeight = 660

	inventoryMargin = 24
	inventoryLabel  = 108 // label column of the details, with its gap
	inventoryStack  = 380 // details narrower than this put labels above the values
	inventoryList   = 244 // the list beside the details
	inventoryGutter = 14  // for a scroll bar
	inventoryWide   = 660 // from this width the details stand beside the list
	inventoryRoom   = 150 // with less height for the details the whole window scrolls
)

var inventorySections = [...]string{"Certificates", "What was checked"}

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

// currentLook is what Windows says now, or what a test asks for.
func (p *inventoryControls) currentLook() trayLook {
	if p.testLook.text != 0 {
		return p.testLook
	}
	return windowsLook()
}

// followLook takes over another appearance or size of text.
func (p *inventoryControls) followLook() {
	previous := p.look
	p.look = p.currentLook()
	if p.look.text != previous.text && !p.setDPI(p.dpi) {
		p.look.text = previous.text
	}
	p.styleFrame()
	if p.look != previous {
		p.resizePane()
	}
	trayRedraw.Call(p.hwnd, 0, 0, 0x85) // invalidate, erase and include children
}

// styleFrame gives the title bar the colours of the window. Windows versions
// without these attributes keep their own.
func (p *inventoryControls) styleFrame() {
	t := statusColors(p.look.theme)
	if set := windows.NewLazySystemDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute"); set.Find() == nil {
		dark, caption, text := uint32(0), uint32(statusBGR(t.raised)), uint32(statusBGR(t.ink))
		switch p.look.theme {
		case themeDark:
			dark, caption = 1, uint32(statusBGR(0x0b0e12)) // the console's paper
		case themeContrast:
			caption, text = 0xffffffff, 0xffffffff // DWMWA_COLOR_DEFAULT
		}
		for attribute, value := range map[uintptr]*uint32{20: &dark, 35: &caption, 36: &text} {
			set.Call(p.hwnd, attribute, uintptr(unsafe.Pointer(value)), 4)
		}
	}
	// Only a very long list of services still gets a scroll bar from Windows.
	if theme := windows.NewLazySystemDLL("uxtheme.dll").NewProc("SetWindowTheme"); theme.Find() == nil {
		name := "Explorer"
		if p.look.theme == themeDark {
			name = "DarkMode_Explorer"
		}
		for _, h := range p.lists {
			theme.Call(h, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))), 0)
		}
	}
	old := p.icon
	p.icon = brandIcon(p.look.theme == themeContrast, int(min(128, p.px(32))))
	for kind := range uintptr(2) {
		traySend.Call(p.hwnd, 0x80, kind, uintptr(p.icon)) // WM_SETICON
	}
	destroyTrayIcon(old)
}

func (p *inventoryControls) freePane() {
	p.freeFonts()
	destroyTrayIcon(p.icon)
	p.icon = 0
}

func (p *inventoryControls) setFont(h uintptr, font int) {
	p.texts[h] = font
	traySend.Call(h, 0x30, p.fonts[font], 0) // WM_SETFONT
	if h == p.title || slices.Contains(p.values[:], h) {
		traySend.Call(h, 0xd3, 3, 0) // EM_SETMARGINS: text starts at the edge, as in a label
	}
}

// setDPI creates the fonts and the fixed control sizes for a display scale
// and the size of text.
func (p *inventoryControls) setDPI(dpi int32) bool {
	previous := p.statusSurface
	p.dpi = dpi
	if !p.makeFonts() {
		p.dpi = previous.dpi
		return false
	}
	for h, font := range p.texts {
		p.setFont(h, font)
	}
	previous.freeFonts()
	// Windows allows 255 pixels for a row. With less room than its three
	// lines need, the use stands only in the details.
	_, strong := p.measure("Ag", fontStrong, 0)
	_, small := p.measure("Ag", fontSmall, 0)
	p.item = strong + 2*small + p.px(4+22+1)
	if p.compact = p.item > 255; p.compact {
		p.item = min(255, p.item-small)
	}
	traySend.Call(p.list, 0x1a0, 0, uintptr(p.item)) // LB_SETITEMHEIGHT
	for _, h := range []uintptr{p.binding, p.purpose} {
		traySend.Call(h, 0x153, ^uintptr(0), uintptr(p.control()-6)) // CB_SETITEMHEIGHT of the field, without its edges
		traySend.Call(h, 0x153, 0, uintptr(p.entry()))
	}
	return true
}

// grow is px for the window, which widens with the text only to a point.
func (p *inventoryControls) grow(n int32) int32 {
	return p.px(n) * min(max(100, p.look.text), statusGrow) / 100
}

// openingSize scales the window to its display and keeps it on the desktop.
func (p *inventoryControls) openingSize() {
	area := monitorArea(p.hwnd)
	w, h := min(p.grow(inventoryWidth), area.right-area.left), min(p.grow(inventoryHeight), area.bottom-area.top)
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
	p.styleFrame()
	p.move(p.hwnd, trayRect{x, y, x + scale(old.right-old.left), y + scale(old.bottom-old.top)})
	p.resizePane()
}

// layout places the header, then the footer from the bottom up, and gives the
// rest to the list and the details. Without enough height for the details the
// whole window scrolls instead.
func (p *inventoryControls) layout(r trayRect) {
	p.width, p.height = r.right, r.bottom
	if !p.layoutFixed(r, p.tx(inventoryRoom)) && !p.layoutFlow() {
		p.layoutFixed(r, 0) // All of it fits after all.
	}
}

// layoutFixed keeps the header and the footer in place. It reports false if
// that leaves less than some height for the details.
func (p *inventoryControls) layoutFixed(r trayRect, least int32) bool {
	p.flow, p.full = false, 0
	margin, right := p.px(inventoryMargin), r.right-p.px(inventoryMargin)
	wide := r.right >= p.tx(inventoryWide)
	p.layoutHeader(0)
	bottom := p.layoutFooter(margin, right, r.bottom, wide)

	// Without anything to list, the message has the whole width. A narrow
	// window gives a request that is being prepared the place of the list.
	ready := len(p.rows) > 0 && (wide || !p.asking)
	x, y := margin, p.band+p.px(16)
	p.listArea, p.listStacked = trayRect{}, ready && !wide
	if ready {
		p.listArea = trayRect{0, p.band + p.px(1), min(p.tx(inventoryList), r.right*42/100), bottom}
		if wide {
			if p.separator == 0 {
				p.listArea.bottom = r.bottom // no footer
			}
			x = p.listArea.right + p.px(inventoryMargin)
		} else {
			p.listArea.right = r.right
			p.listArea.bottom = p.listArea.top + max(p.item, (bottom-p.listArea.top)*2/5)
			y = p.listArea.bottom + p.px(14)
		}
	}
	// The details start a little further left than their text, which leaves
	// room for the focus ring.
	bar := p.px(inventoryGutter)
	if bottom-y < least {
		return false
	}
	p.scroll = 0
	p.orderDetails(p.list)
	p.placeList()
	p.detailBar = trayRect{r.right - bar - p.px(2), y, r.right - p.px(2), max(y, bottom)}
	p.move(p.detail, trayRect{x - p.px(4), y, right, max(y+1, bottom)})
	p.arrangeDetails()
	return true
}

// layoutFlow stacks everything below each other in its full height, except a
// long list, which still scrolls by itself. The questions of a request come
// before its preview, so the way to the button leads past what it does. It
// reports false if nothing would have to scroll.
func (p *inventoryControls) layoutFlow() bool {
	left, right := p.px(inventoryMargin), p.width-p.px(inventoryMargin)
	p.flow, p.offset, p.detailBar = true, 0, trayRect{}
	ready := len(p.rows) > 0 && !p.asking
	p.listArea, p.listStacked = trayRect{}, ready
	if p.asking {
		p.orderDetails(p.purpose)
	} else {
		p.orderDetails(p.list)
	}
	stack := func(top int32) int32 {
		p.layoutHeader(top)
		y := p.band
		if ready {
			// Half an entry at the end shows that there are more.
			high := int32(len(p.rows)) * p.item
			if len(p.rows) > 2 {
				high = 2*p.item + p.item/2
			}
			high = min(high, max(p.item, p.height*3/5))
			p.listArea = trayRect{0, y + p.px(1), p.width - p.px(inventoryGutter+4), y + p.px(1) + high}
			y = p.listArea.bottom
		}
		p.placeList()
		y += p.px(16)
		if p.asking {
			y -= p.layoutPickers(left, right, 0, false)
			p.layoutPickers(left, right, y, false)
			y += p.px(16)
		}
		p.move(p.detail, trayRect{left - p.px(4), y, right, y + 1})
		p.arrangeDetails()
		p.move(p.detail, trayRect{left - p.px(4), y, right, y + max(1, p.content)})
		y += p.content - p.layoutFooter(left, right, 0, false)
		p.layoutFooter(left, right, y, false)
		return y
	}
	p.full = stack(-p.scroll) + p.scroll
	if limit := max(0, p.full-p.height); p.scroll > limit {
		p.scroll = limit
		stack(-p.scroll)
	}
	return p.full > p.height
}

// orderDetails gives the details their place in the Tab order.
func (p *inventoryControls) orderDetails(after uintptr) {
	trayPlace.Call(p.detail, after, 0, 0, 0, 0, 0x1b) // no size, move, redraw or activation
}

func (p *inventoryControls) placeList() {
	ready := p.listArea.right > 0
	inventoryShow(p.list, ready)
	if ready {
		p.move(p.list, trayRect{0, p.listArea.top, p.listArea.right - p.px(inventoryGutter), max(p.listArea.top+1, p.listArea.bottom)})
		first, _, _ := p.scrollExtent(p.list)
		p.scrollTo(p.list, first) // A taller list may have room for earlier rows.
	}
}

// layoutHeader places the title and the two views, and sets where it ends.
func (p *inventoryControls) layoutHeader(top int32) {
	margin, right := p.px(inventoryMargin), p.width-p.px(inventoryMargin)
	// The two views stand beside the title, or below it in a narrow window.
	title, titleHeight := p.measure(windowText(p.heading), fontTitle, 0)
	_, line := p.measure("Ag", fontSmallStrong, 0)
	inset, segment := p.px(4), line+p.px(12)
	widths, all := [len(inventorySections)]int32{}, 2*inset
	for i, name := range inventorySections {
		text, _ := p.measure(name, fontSmallStrong, 0)
		widths[i] = text + p.px(26)
		all += widths[i]
	}
	top += p.px(18)
	x, y := right-all, top
	if margin+title+p.px(16) > x {
		p.move(p.heading, trayRect{margin, y, right, y + titleHeight})
		x, y = margin, y+titleHeight+p.px(10)
	} else {
		middle := top + (segment+2*inset)/2
		p.move(p.heading, trayRect{margin, middle - titleHeight/2, x - p.px(12), middle - titleHeight/2 + titleHeight})
	}
	p.segment = trayRect{x, y, x + all, y + segment + 2*inset}
	x += inset
	for i, h := range p.tabs {
		p.move(h, trayRect{x, y + inset, x + widths[i], y + inset + segment})
		x += widths[i]
	}
	p.band = p.segment.bottom + p.px(14)
}

// layoutFooter places the pickers, the caption and the buttons, and returns
// where the content ends.
func (p *inventoryControls) layoutFooter(left, right, bottom int32, wide bool) int32 {
	control, gap, text := p.control(), p.px(statusGap), windowText(p.caption)
	var buttons []uintptr
	switch {
	case trayVisible(p.review):
		buttons = []uintptr{p.cancel, p.review}
	case trayVisible(p.request):
		buttons = []uintptr{p.request}
	}
	p.primary, p.separator = 0, 0
	inventoryShow(p.caption, text != "")
	if len(buttons) == 0 && text == "" {
		return bottom - p.px(16)
	}
	bottom -= p.px(statusBottom)
	start := right
	if len(buttons) > 0 {
		p.primary = buttons[len(buttons)-1]
		for i := len(buttons) - 1; i >= 0; i-- {
			width, _ := p.measure(windowText(buttons[i]), fontStrong, 0)
			width = min(right-left, width+2*p.px(statusPadding+1))
			p.move(buttons[i], trayRect{start - width, bottom - control, start, bottom})
			start -= width + gap
		}
	}
	top := bottom
	if len(buttons) > 0 {
		top -= control
	}
	if text != "" {
		room := start - p.px(8) - left
		_, high := p.measure(text, fontSmall, max(1, room))
		if len(buttons) > 0 && room >= p.tx(200) && high <= control {
			y := bottom - control/2 - high/2
			p.move(p.caption, trayRect{left, y, left + room, y + high})
		} else {
			_, high = p.measure(text, fontSmall, right-left)
			if len(buttons) > 0 {
				top -= gap
			}
			p.move(p.caption, trayRect{left, top - high, right, top})
			top -= high
		}
	}
	if p.asking && !p.flow { // Otherwise they stand above the details.
		top = p.layoutPickers(left, right, top-p.px(14), wide)
	}
	p.separator = top - p.px(14)
	return p.separator
}

// layoutPickers places the two questions of a request and returns their top.
func (p *inventoryControls) layoutPickers(left, right, bottom int32, wide bool) int32 {
	control, above := p.control(), p.px(6)
	_, line := p.measure("Ag", fontStrong, 0)
	widest := right - left
	for _, i := range p.offers {
		text, _ := p.measure(p.view.choices[i].label(), fontBody, 0)
		widest = max(widest, text+2*p.px(statusPadding))
	}
	traySend.Call(p.binding, 0x160, uintptr(widest), 0) // CB_SETDROPPEDWIDTH
	picker := func(label, h uintptr, left, right, bottom int32) {
		top := bottom - control
		p.move(label, trayRect{left, top - above - line, right, top - above})
		// The height includes the open list. Windows would give it to the
		// field itself while the list is open, so wait until it closes.
		if open, _, _ := traySend.Call(h, 0x157, 0, 0); open == 0 { // CB_GETDROPPEDSTATE
			p.move(h, trayRect{left, top, right, bottom + 9*p.entry()})
		}
	}
	step := control + above + line
	if wide {
		purpose := right - p.tx(220)
		picker(p.purposeLabel, p.purpose, purpose, right, bottom)
		picker(p.bindingLabel, p.binding, left, purpose-p.px(16), bottom)
		return bottom - step
	}
	picker(p.purposeLabel, p.purpose, left, right, bottom)
	bottom -= step + p.px(10)
	picker(p.bindingLabel, p.binding, left, right, bottom)
	return bottom - step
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
	minWidth, minHeight := p.grow(420), p.grow(620)
	if r.right >= p.tx(inventoryWide) {
		minHeight = p.grow(460) // The details stand beside the list.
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
	p.resized(r)
}

// resized lays the window out for another size or scale. Scrolling doesn't
// come here, so the wheel can leave the focused control behind.
func (p *inventoryControls) resized(r trayRect) {
	p.layout(r)
	p.showFocus()
	trayRedraw.Call(p.hwnd, 0, 0, 0x85) // invalidate, erase and include children
}

// arrangeDetails stacks the title and the fields at the scroll position.
func (p *inventoryControls) arrangeDetails() {
	var area trayRect
	trayClientRect.Call(p.detail, uintptr(unsafe.Pointer(&area)))
	left, right := p.px(4), area.right-p.px(4)
	width := max(1, right-left)
	// Windows wraps the text of an edit control. Ask it for the result.
	place := func(h uintptr, x, y, width int32) int32 {
		_, line := p.measure("Ag", p.texts[h], 0)
		p.move(h, trayRect{x, y, x + width, y + line})
		lines, _, _ := traySend.Call(h, 0xba, 0, 0) // EM_GETLINECOUNT
		high := max(1, int32(lines)) * line
		p.move(h, trayRect{x, y, x + width, y + high})
		return high
	}
	static := func(h uintptr, x, y, width int32) int32 {
		_, high := p.measure(windowText(h), p.texts[h], width)
		p.move(h, trayRect{x, y, x + width, y + high})
		return high
	}
	column := p.px(inventoryLabel)
	for _, h := range p.labels {
		if trayVisible(h) {
			name, _ := p.measure(windowText(h), fontBody, 0)
			column = max(column, name+p.px(16))
		}
	}
	arrange := func() int32 {
		y := -p.offset
		p.rules = p.rules[:0]
		y += place(p.title, left, y, width) + p.px(4)
		if trayVisible(p.summary) {
			y += static(p.summary, left, y, width) + p.px(4)
		}
		space := p.px(9)
		for i, h := range p.values {
			if !trayVisible(h) {
				continue
			}
			y += space
			switch {
			case !trayVisible(p.labels[i]):
				y += place(h, left, y, width) + space
				continue
			case width < p.tx(inventoryStack):
				y += static(p.labels[i], left, y, width) + p.px(2)
				y += place(h, left, y, width)
			default:
				name := static(p.labels[i], left, y, column-p.px(8))
				y += max(name, place(h, left+column, y, width-column))
			}
			y += space
			p.rules = append(p.rules, y)
			y += p.px(1)
		}
		if trayVisible(p.hint) {
			y += p.px(12)
			y += static(p.hint, left, y, width) + p.px(8)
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
