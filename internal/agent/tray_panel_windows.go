package agent

import (
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	traySend          = user32.NewProc("SendMessageW")
	trayDialogMessage = user32.NewProc("IsDialogMessageW")
	traySetText       = user32.NewProc("SetWindowTextW")
	trayGetText       = user32.NewProc("GetWindowTextW")
	trayEnable        = user32.NewProc("EnableWindow")
	trayShow          = user32.NewProc("ShowWindow")
	trayPlace         = user32.NewProc("SetWindowPos")
	trayFocus         = user32.NewProc("SetFocus")
	trayFocused       = user32.NewProc("GetFocus")
	trayRedraw        = user32.NewProc("RedrawWindow")
	trayClientRect    = user32.NewProc("GetClientRect")
)

const (
	statusNav         = 201
	statusOpen        = "Open VERNIMP"
	statusServices    = "Open Windows services"
	statusRequest     = "Request a certificate…"
	statusDiagnostics = "Show certificates…"
	statusSend        = "Send request"
	statusBrowser     = "Request in the browser"
	statusBack        = "Back"
	statusCancel      = "Cancel"
	statusCodeHelp    = "About this code…"
	statusRetry       = "Try again"

	formQuestion = "What is it for?"
	formOther    = "Something else? Choose “An administrator decides”"
	linkText     = "request it in the browser"
)

// Sizes are logical pixels at 100 %. The window scales all of them with the
// display, and those that hold text also with the size of text in Windows.
const (
	statusWidth   = 720
	statusHeight  = 374
	statusRail    = 172
	statusMargin  = 24
	statusBottom  = 20
	statusControl = 40  // every button and field
	statusGap     = 8   // between buttons
	statusPadding = 14  // beside a button's text
	statusLabel   = 120 // label column, with its gap
	statusStack   = 200 // values narrower than this go below their labels
	statusGrow    = 150 // the window widens with the text up to this percentage
	statusRoom    = 80  // with less height for the body the whole page scrolls

	bodyInset = 6 // room for a focus ring beside the content
)

// The type scale. Every text in the windows uses one of these.
const (
	fontBody = iota
	fontStrong
	fontSmall
	fontSmallStrong
	fontSection
	fontTitle
	fontBrand
	fontMono
	fontCount
)

var statusType = [fontCount]struct{ size, weight int32 }{{14, 400}, {14, 600}, {13, 400}, {13, 600}, {16, 600}, {20, 600}, {15, 700}, {13, 400}}

// statusSurface is what every agent window needs to draw in the same design.
type statusSurface struct {
	hwnd    uintptr
	dpi     int32
	look    trayLook
	fonts   [fontCount]uintptr
	primary uintptr // the one main action
	hot     uintptr // under the pointer
	hotRow  int     // entry under the pointer, if hot is a list

	enterHeld bool    // Enter is down since before this window could be used
	resume    uintptr // had the focus when another window came to the front

	testFont func(height int32, weight uintptr, face string) uintptr // or fonts of a test
}

type statusWindow struct {
	statusSurface
	review        draftReview
	notice        trayNotice
	reviewExpired bool

	body, brand, close          uintptr // body holds what can scroll
	heading, state, summary     uintptr
	question, note, hint        uintptr
	linkText, link              uintptr
	labels, values              [statusRows]uintptr
	nav                         [len(statusPages)]uintptr
	open, services, diagnostics uintptr
	request, send               uintptr
	browserButton               uintptr
	back, codeHelp              uintptr
	picker, list                uintptr
	texts                       map[uintptr]int // control to font

	// Device pixels of the current layout.
	area                 trayRect // of the display, without its taskbar
	width, height, rail  int32
	slim                 bool // the sidebar shows only its symbols
	brandArea, stateArea trayRect
	navArea              [len(statusPages)]trayRect
	bodyArea             trayRect
	rules                []int32  // lines between rows, in the body
	linkStop             trayRect // the full stop after the link
	offset, content      int32    // scroll position, and full height of the body
	full                 int32    // full height of the page if all of it scrolls, or 0
	dragging             bool
	grab                 int32 // pointer position inside the dragged thumb
	stacked              bool  // the state of a request stands below its name

	tone           trayTone
	history        trayHistory
	historyKnown   bool // the agent said what this Windows sign-in requested
	requests       []requestRow
	compose        bool // the form is open
	offer          string
	gap            offerGap
	choice         string   // "" until the person chooses, "auto" for an administrator
	choices        []string // keys in picker order
	latest         string
	browser        bool
	outcome        sendResult
	checks         bool // the service offers to read the state of requests
	availability   sendResult
	icon           windows.Handle
	code, validity string
	page           int
	last           trayView
	origin         string
	canRequest     bool
	drawn          bool     // false repeats the update even without a change
	shade          []uint32 // sidebar of the last background
	mark           []uint32
	markKey        [2]uint32
}

func (p *statusSurface) px(n int32) int32 {
	if p.dpi == 0 {
		return n
	}
	return (n*p.dpi + 48) / 96
}

// tx is px for what grows with the size of text.
func (p *statusSurface) tx(n int32) int32 {
	if p.look.text == 0 {
		return p.px(n)
	}
	return (p.px(n)*p.look.text + 50) / 100
}

// control is the height of a button or field.
func (p *statusSurface) control() int32 {
	_, line := p.measure("Ag", fontStrong, 0)
	return max(p.px(statusControl), line+p.px(16))
}

func (p *statusWindow) actionButtons() []uintptr {
	// The tab order follows the order on screen, the main action last.
	return []uintptr{p.codeHelp, p.back, p.browserButton, p.services, p.open, p.diagnostics, p.request, p.send}
}

// useTrayDPI lets the window draw at the display's own resolution. Without
// it Windows stretches a picture of the window and blurs its text.
func useTrayDPI() {
	if aware := user32.NewProc("SetProcessDpiAwarenessContext"); aware.Find() == nil {
		if ok, _, _ := aware.Call(^uintptr(3)); ok != 0 { // per monitor, version 2
			return
		}
	}
	user32.NewProc("SetProcessDPIAware").Call()
}

func (w *trayWindow) displayDPI(hwnd uintptr) int32 {
	if w.testDPI != 0 {
		return w.testDPI
	}
	return windowDPI(hwnd)
}

func (w *trayWindow) look() trayLook {
	if w.testLook.text != 0 {
		return w.testLook
	}
	return windowsLook()
}

func windowDPI(hwnd uintptr) int32 {
	if get := user32.NewProc("GetDpiForWindow"); get.Find() == nil {
		if dpi, _, _ := get.Call(hwnd); dpi >= 96 && dpi <= 960 {
			return int32(dpi)
		}
	}
	return 96
}

func monitorArea(hwnd uintptr) trayRect {
	monitor, _, _ := user32.NewProc("MonitorFromWindow").Call(hwnd, 2) // nearest
	var info struct {
		size          uint32
		monitor, work trayRect
		flags         uint32
	}
	info.size = uint32(unsafe.Sizeof(info))
	user32.NewProc("GetMonitorInfoW").Call(monitor, uintptr(unsafe.Pointer(&info)))
	return info.work
}

func (w *trayWindow) closeStatus() {
	p := w.panel
	if p.hwnd == 0 {
		return
	}
	destroyTrayWindow.Call(p.hwnd)
	w.panel = statusWindow{}
	w.forgetRequestCode()
	destroyTrayIcon(p.icon)
	p.freeFonts()
}

// makeFonts replaces the fonts without releasing those still in use. Unless
// all of the new ones exist, the old ones stay.
func (p *statusSurface) makeFonts() bool {
	create := statusFont
	if p.testFont != nil {
		create = p.testFont
	}
	var next statusSurface
	text := statusFace()
	for i, f := range statusType {
		face := text
		if i == fontMono {
			face = "Consolas"
		}
		if next.fonts[i] = create(-p.tx(f.size), uintptr(f.weight), face); next.fonts[i] == 0 {
			next.freeFonts()
			return false
		}
	}
	p.fonts = next.fonts
	return true
}

func (p *statusSurface) freeFonts() {
	for i, f := range p.fonts {
		if f != 0 {
			deleteTrayBitmap.Call(f)
		}
		p.fonts[i] = 0
	}
}

func statusFont(height int32, weight uintptr, face string) uintptr {
	f, _, _ := gdi32.NewProc("CreateFontW").Call(uintptr(height), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(face))))
	return f
}

// statusFace is the console's first font that this Windows has. GDI replaces
// a missing font without an error, so ask which one it chose.
func statusFace() string {
	const modern, classic = "Segoe UI Variable Text", "Segoe UI"
	dc, _, _ := gdi32.NewProc("CreateCompatibleDC").Call(0)
	font := statusFont(-14, 400, modern)
	defer deleteTrayBitmap.Call(font)
	defer gdi32.NewProc("DeleteDC").Call(dc)
	old, _, _ := statusSelect.Call(dc, font)
	defer statusSelect.Call(dc, old)
	var b [64]uint16
	gdi32.NewProc("GetTextFaceW").Call(dc, uintptr(len(b)), uintptr(unsafe.Pointer(&b[0])))
	if windows.UTF16ToString(b[:]) == modern {
		return modern
	}
	return classic
}

// Window and buttons stay on the tray thread. Only the polling goroutine
// reads the service pipe. No network lookups are needed to change pages.
func (w *trayWindow) showStatus() {
	p := &w.panel
	if p.hwnd != 0 {
		foregroundTrayWindow.Call(p.hwnd)
		trayFocus.Call(p.nav[p.page])
		return
	}
	if w.buildStatus() == 0 {
		w.dialog(describeTray(w.snapshot(), w.trayVersion, w.clock.Now()).detail)
		return
	}
	// Windows decides from the last input whether focus starts out visible.
	// Opened with the mouse it stays hidden until the keyboard is used.
	traySend.Call(p.hwnd, wmChangeUIState, 3, 0) // UIS_INITIALIZE
	trayShow.Call(p.hwnd, 5)
	foregroundTrayWindow.Call(p.hwnd)
	trayFocus.Call(p.nav[0])
}

func (w *trayWindow) buildStatus() uintptr {
	var area trayRect
	traySystemParams.Call(0x30, 0, uintptr(unsafe.Pointer(&area)), 0) // SPI_GETWORKAREA
	return w.buildStatusForArea(area)
}

func (w *trayWindow) buildStatusForArea(area trayRect) uintptr {
	p := &w.panel
	module, _, _ := getTrayModule.Call(0)
	create := func(class, text string, extended, style, x, y, parent, id uintptr) uintptr {
		h, _, _ := createTrayWindow.Call(extended, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(class))),
			uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))), style, x, y, 1, 1, parent, id, module, 0)
		return h
	}
	p.dpi, p.look, p.hotRow = 96, w.look(), -1
	p.hwnd = create("VERNIMPAgentTrayWindow", "VERNIMP Agent", 0, 0x82000000, uintptr(area.left), uintptr(area.top), uintptr(w.hwnd), 0)
	if p.hwnd == 0 {
		return 0
	}
	p.dpi = w.displayDPI(p.hwnd)
	p.texts = map[uintptr]int{}
	complete := true
	parent := p.hwnd
	add := func(class, text string, style, id uintptr, font int) uintptr {
		h := create(class, text, 0, style, 0, 0, parent, id)
		complete = complete && h != 0
		p.texts[h] = font
		return h
	}
	const (
		static   = 0x50000080 // WS_CHILD | WS_VISIBLE | SS_NOPREFIX
		wrap     = 0x2000     // SS_EDITCONTROL: breaks long words too
		ellipsis = 0x4000     // SS_ENDELLIPSIS, a single line
		drawn    = 0xd        // SS_OWNERDRAW
		button   = 0x5001000b // WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW
		group    = 0x00020000 // WS_GROUP: arrow keys stay within the sidebar
		combo    = 0x40210213 // WS_CHILD | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS
		list     = 0x40010151 // WS_CHILD | WS_TABSTOP | LBS_NOTIFY | OWNERDRAWFIXED | HASSTRINGS | NOINTEGRALHEIGHT
		panel    = 0x52020000 // WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_GROUP
		controls = 0x00010000 // WS_EX_CONTROLPARENT: Tab enters the body
	)
	label := func(text string, style uintptr, font int) uintptr {
		return add("STATIC", text, static|style, 0, font)
	}
	action := func(text string, id uintptr) uintptr { return add("BUTTON", text, button, id, fontStrong) }
	p.brand = add("STATIC", "VERNIMP Windows agent", static|drawn, trayBrand, fontBrand)
	for i, title := range statusPages {
		style := uintptr(button)
		if i == 0 {
			style |= group
		}
		p.nav[i] = add("BUTTON", title, style, statusNav+uintptr(i), fontBody)
	}
	p.heading = label("", group|ellipsis, fontTitle)
	p.state = label("", wrap, fontStrong)
	p.body = create("VERNIMPAgentTrayWindow", "", controls, panel, 0, 0, p.hwnd, 0)
	if p.body == 0 {
		w.closeStatus()
		return 0
	}
	parent = p.body
	for i := range p.values {
		p.labels[i] = label("", wrap, fontBody)
		p.values[i] = label("", wrap, fontBody)
	}
	// The text right before a native list gives it its name.
	p.summary = label("", wrap, fontBody)
	p.list = add("LISTBOX", "", list, trayList, fontBody)
	p.question = label(formQuestion, ellipsis, fontStrong)
	p.picker = add("COMBOBOX", "", combo, trayDestination, fontBody)
	p.note = label("", wrap, fontBody)
	p.linkText = label("", wrap, fontSmall)
	p.link = add("BUTTON", "Request it in the browser", button, trayLink, fontSmall)
	parent = p.hwnd
	p.hint = label("", group|wrap, fontSmall)
	p.codeHelp = action(statusCodeHelp, trayCodeHelp)
	p.back = action(statusBack, trayBack)
	p.browserButton = action(statusBrowser, trayBrowser)
	p.services = action(statusServices, trayServices)
	p.open = action(statusOpen, trayOpen)
	p.diagnostics = action(statusDiagnostics, trayDiagnostics)
	p.request = action(statusRequest, trayRequest)
	p.send = action(statusSend, traySendRequest)
	p.close = action("Close", 2)
	if !complete || !p.fit(area) {
		w.closeStatus()
		return 0
	}
	p.hookControls()
	// Windows 11 rounds the corners and adds a shadow. Others ignore this.
	if corner := windows.NewLazySystemDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute"); corner.Find() == nil {
		round := uint32(2)
		corner.Call(p.hwnd, 33, uintptr(unsafe.Pointer(&round)), unsafe.Sizeof(round))
	}
	w.updateStatus()
	return p.close
}

// fit creates the fonts for the display and the size of text, and places what
// is the same on every page. The page itself follows with selectPage.
func (p *statusWindow) fit(area trayRect) bool {
	previous := p.statusSurface
	if !p.makeFonts() {
		return false
	}
	for h, font := range p.texts {
		traySend.Call(h, 0x30, p.fonts[font], 0) // WM_SETFONT
	}
	previous.freeFonts()
	p.drawn, p.offset, p.area = false, 0, area
	grow := func(n int32) int32 { return p.px(n) * min(max(100, p.look.text), statusGrow) / 100 }
	p.width, p.height = grow(statusWidth), grow(statusHeight)
	if area.right > area.left && area.bottom > area.top {
		p.width, p.height = min(p.width, area.right-area.left), min(p.height, area.bottom-area.top)
	}
	x, y := area.left+max(0, (area.right-area.left-p.width)/2), area.top+max(0, (area.bottom-area.top-p.height)/2)
	p.move(p.hwnd, trayRect{x, y, x + p.width, y + p.height})

	// Both names stand beside the mark, and the pages below it.
	name, brand := p.measure("VERNIMP", fontBrand, 0)
	product, small := p.measure("Windows agent", fontSmall, 0)
	p.rail = max(p.px(statusRail), p.px(54+12)+max(name, product))
	for _, title := range statusPages {
		text, _ := p.measure(title, fontBody, 0)
		p.rail = max(p.rail, p.px(8+12+12+12+8)+p.tx(18)+text)
	}
	// Large text on a small display needs the width for the page. The title
	// of the page and the names for a screen reader stay.
	if p.slim = p.width-p.rail-2*p.px(statusMargin) < p.tx(statusStack); p.slim {
		p.rail = p.px(8+12+12+8) + max(p.tx(18), p.px(24))
	}
	p.brandArea = trayRect{p.px(54), p.px(14), max(p.px(54)+1, p.rail-p.px(8)), p.px(14) + max(p.px(32), brand+small)}
	p.move(p.brand, p.brandArea)
	_, line := p.measure("Ag", fontBody, 0)
	step := max(p.px(40), line+p.px(16))
	top := p.brandArea.bottom + p.px(18)
	for i, h := range p.nav {
		p.navArea[i] = trayRect{p.px(8), top, p.rail - p.px(8), top + step}
		p.move(h, p.navArea[i])
		top += step + p.px(2)
	}
	traySend.Call(p.picker, 0x153, ^uintptr(0), uintptr(p.control()-6)) // CB_SETITEMHEIGHT of the field, without its edges
	traySend.Call(p.picker, 0x153, 0, uintptr(p.entry()))
	return true
}

// entry is the height of one entry of an open list.
func (p *statusSurface) entry() int32 { return min(255, p.tx(32)) }

// rescale follows the window to a display with another scale. The point under
// the pointer stays there, so a drag across the edge doesn't jump.
func (w *trayWindow) rescale(area trayRect) {
	p := &w.panel
	var old trayRect
	user32.NewProc("GetWindowRect").Call(p.hwnd, uintptr(unsafe.Pointer(&old)))
	var pointer trayPoint
	getTrayCursor.Call(uintptr(unsafe.Pointer(&pointer)))
	from := p.dpi
	p.dpi = w.displayDPI(p.hwnd)
	if !p.fit(area) {
		p.dpi = from
		return
	}
	if old.contains(pointer) {
		x := pointer.x - (pointer.x-old.left)*p.width/(old.right-old.left)
		y := pointer.y - (pointer.y-old.top)*p.height/(old.bottom-old.top)
		p.move(p.hwnd, trayRect{x, y, x + p.width, y + p.height})
	}
	w.updateStatus()
	p.reveal()
}

func (p *statusSurface) move(h uintptr, r trayRect) {
	trayPlace.Call(h, 0, uintptr(r.left), uintptr(r.top), uintptr(r.right-r.left), uintptr(r.bottom-r.top), 0x1c) // no z-order, activation or redraw
}

// measure returns the size of a text in one of the window's fonts, wrapped
// at width unless that is zero.
func (p *statusSurface) measure(text string, font int, width int32) (int32, int32) {
	dc, _, _ := user32.NewProc("GetDC").Call(p.hwnd)
	if dc == 0 {
		return 0, 0
	}
	defer user32.NewProc("ReleaseDC").Call(p.hwnd, dc)
	old, _, _ := statusSelect.Call(dc, p.fonts[font])
	defer statusSelect.Call(dc, old)
	r, format := trayRect{right: width}, uintptr(0x400|0x800) // DT_CALCRECT | DT_NOPREFIX
	if width > 0 {
		format |= 0x10 | 0x2000 // DT_WORDBREAK | DT_EDITCONTROL
	}
	statusText.Call(dc, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), format)
	return r.right, r.bottom
}

func windowText(h uintptr) string {
	var b [1024]uint16
	trayGetText.Call(h, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	return windows.UTF16ToString(b[:])
}

// pageParts are the controls of a page besides its texts.
type pageParts struct {
	list, form, browser bool // browser: the form can offer the link
	actions             []uintptr
	primary             uintptr // always the last one
	cancel              bool    // Back leaves something unfinished
}

// page returns what the current page shows and offers.
func (p *statusWindow) pageContent() (statusContent, pageParts) {
	if p.notice.title != "" {
		c := statusContent{title: statusPages[p.page], state: p.notice.title, summary: p.notice.text, tone: p.notice.tone}
		if p.notice.retry {
			return c, pageParts{actions: []uintptr{p.back, p.diagnostics}, primary: p.diagnostics}
		}
		return c, pageParts{actions: []uintptr{p.back}}
	}
	switch p.page {
	case statusCertificates:
		return certificatesPage(), pageParts{actions: []uintptr{p.diagnostics}, primary: p.diagnostics}
	case statusRequests:
		return p.requestContent()
	}
	var parts pageParts
	switch {
	case p.last.way == wayServices:
		parts.actions = []uintptr{p.services}
	case p.last.way == wayConsole && p.origin != "":
		parts.actions = []uintptr{p.open}
	}
	return p.last.statusPage(), parts
}

func (p *statusWindow) selectPage(page int) {
	if page != p.page {
		p.offset, p.compose = 0, false
	}
	p.page = page
	if page != p.notice.page {
		p.notice = trayNotice{}
	}
	c, parts := p.pageContent()
	another := windowText(p.heading) != c.title || windowText(p.state) != c.state
	if another {
		p.offset = 0 // Another view of the page starts at its top.
	}
	p.tone, p.primary = c.tone, parts.primary
	set := func(h uintptr, text string) {
		if windowText(h) != text {
			traySetText.Call(h, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))))
		}
	}
	for i, h := range p.nav {
		name, stop := statusPages[i], uintptr(0)
		if i == page {
			name, stop = name+", selected", 0x10000 // WS_TABSTOP: Tab enters the sidebar at the open page.
		}
		set(h, name)
		const gwlStyle = ^uintptr(15)
		style, _, _ := user32.NewProc("GetWindowLongW").Call(h, gwlStyle)
		user32.NewProc("SetWindowLongW").Call(h, gwlStyle, style&^0x10000|stop)
	}
	set(p.heading, c.title)
	set(p.state, c.state)
	set(p.summary, c.summary)
	set(p.note, c.note)
	set(p.hint, c.hint)
	for i, row := range c.rows {
		set(p.labels[i], row[0])
		set(p.values[i], row[1])
	}
	retry, back := statusDiagnostics, statusBack
	if p.notice.retry {
		retry = statusRetry
	}
	if parts.cancel {
		back = statusCancel
	}
	set(p.diagnostics, retry)
	set(p.back, back)
	other := formOther + "."
	if parts.browser {
		other = formOther + ", or"
	}
	set(p.linkText, other)
	p.layout(c, parts)

	focus, _, _ := trayFocused.Call()
	show := func(h uintptr, visible, enabled bool) {
		if focus == h && focus != 0 && !enabled {
			trayFocus.Call(p.nav[page]) // Before its control goes away.
		}
		trayEnable.Call(h, trayFlag(enabled))
		trayShow.Call(h, 8*trayFlag(visible)) // SW_SHOWNA or SW_HIDE
	}
	for h, visible := range map[uintptr]bool{
		p.state: c.state != "", p.summary: c.summary != "", p.note: c.note != "", p.hint: c.hint != "",
		p.list: parts.list, p.question: parts.form, p.picker: parts.form, p.linkText: parts.form, p.link: parts.form && parts.browser,
	} {
		show(h, visible, visible)
	}
	for i, row := range c.rows {
		show(p.labels[i], row[0] != "", row[0] != "")
		show(p.values[i], row[0] != "", row[0] != "")
	}
	for _, h := range p.actionButtons() {
		visible := slices.Contains(parts.actions, h)
		// Send stays visible without a choice. The hint names what is missing.
		show(h, visible, visible && (h != p.send || p.choice != ""))
	}
	if another {
		p.startInView()
	}
	trayRedraw.Call(p.hwnd, 0, 0, 0x85) // invalidate, erase and include children
}

func trayFlag(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}

// layout places the title from the top and the actions from the bottom. The
// rest belongs to the body. The window grows for a longer page as far as the
// display allows, then the body scrolls. Where that leaves hardly any body,
// the title and the actions scroll with it.
func (p *statusWindow) layout(c statusContent, parts pageParts) {
	left, right := p.rail+p.px(statusMargin), p.width-p.px(statusMargin)
	_, line := p.measure("Ag", fontTitle, 0)
	y := p.px(22)
	heading, state := trayRect{left, y, p.width - p.px(48), y + line}, trayRect{}
	y += line + p.px(8)
	if c.state != "" {
		start := left + p.tx(16) + p.px(8)
		_, height := p.measure(c.state, fontStrong, right-start)
		p.stateArea = trayRect{left, y, right, y + height}
		state = trayRect{start, y, right, y + height}
		y += height + p.px(10)
		if c.summary == "" {
			y += p.px(6)
		}
	}
	top := y

	// Buttons share one height. Their width follows the text.
	control, gap := p.control(), p.px(statusGap)
	type span struct{ from, to, width int32 }
	var rows []span
	sizes := make([]int32, len(parts.actions))
	for i, h := range parts.actions {
		text, _ := p.measure(windowText(h), fontStrong, 0)
		sizes[i] = min(right-left, text+2*p.px(statusPadding)+p.px(2))
		if n := len(rows) - 1; n < 0 || rows[n].width+gap+sizes[i] > right-left {
			rows = append(rows, span{int32(i), int32(i) + 1, sizes[i]})
		} else {
			rows[n].to, rows[n].width = int32(i)+1, rows[n].width+gap+sizes[i]
		}
	}
	foot := int32(0)
	if len(rows) > 0 {
		foot = int32(len(rows))*(control+gap) - gap
	}
	hint, hintHeight, beside := int32(0), int32(0), false
	if c.hint != "" {
		hint, hintHeight = p.measure(c.hint, fontSmall, 0)
		beside = len(rows) > 0 && hint+p.px(16)+rows[0].width <= right-left
		if !beside {
			_, hintHeight = p.measure(c.hint, fontSmall, right-left)
			foot += hintHeight + gap
		}
	}
	if foot > 0 {
		foot += p.px(12)
	}
	foot += p.px(statusBottom)

	inset := p.px(bodyInset)
	p.bodyArea = trayRect{left - inset, top, right + inset, max(top+1, p.height-foot)}
	p.arrange(c, parts, 0) // sets p.content
	limit := p.height
	if p.area.bottom > p.area.top {
		limit = p.area.bottom - p.area.top
	}
	if want := min(limit, top+p.content+foot); want > p.height {
		p.height = want
		var r trayRect
		user32.NewProc("GetWindowRect").Call(p.hwnd, uintptr(unsafe.Pointer(&r)))
		if p.area.bottom > p.area.top {
			r.top = max(p.area.top, min(r.top, p.area.bottom-want))
		}
		p.move(p.hwnd, trayRect{r.left, r.top, r.left + p.width, r.top + want})
		p.bodyArea.bottom = p.height - foot
		p.offset = 0
	}
	p.full = 0
	if p.bodyArea.bottom-p.bodyArea.top < min(p.content, p.tx(statusRoom)) {
		p.full = top + p.content + foot
	}
	page, total := p.extent()
	p.offset = min(p.offset, max(0, total-page))
	bottom, up, inner := p.height, int32(0), p.offset
	if p.full != 0 {
		bottom, up, inner = p.full-p.offset, p.offset, 0
		p.bodyArea.top, p.bodyArea.bottom = top-up, top-up+p.content
		p.stateArea.top, p.stateArea.bottom = p.stateArea.top-up, p.stateArea.bottom-up
	}
	raise := func(r trayRect) trayRect { return trayRect{r.left, r.top - up, r.right, r.bottom - up} }
	p.move(p.heading, raise(heading))
	p.move(p.close, raise(trayRect{p.width - p.px(40), p.px(8), p.width - p.px(8), p.px(40)}))
	if c.state != "" {
		p.move(p.state, raise(state))
	}
	p.move(p.body, p.bodyArea)
	p.arrange(c, parts, inner)

	bottom -= p.px(statusBottom)
	for n := len(rows) - 1; n >= 0; n-- {
		x := right - rows[n].width
		if n == 0 && beside {
			middle := bottom - control/2
			p.move(p.hint, trayRect{left, middle - hintHeight/2, left + hint + p.px(2), middle - hintHeight/2 + hintHeight})
		}
		for i := rows[n].from; i < rows[n].to; i++ {
			p.move(parts.actions[i], trayRect{x, bottom - control, x + sizes[i], bottom})
			x += sizes[i] + gap
		}
		bottom -= control + gap
	}
	if c.hint != "" && !beside {
		p.move(p.hint, trayRect{left, bottom - hintHeight, right, bottom})
	}
}

// arrange stacks the content of the body at a scroll position and returns its
// full height.
func (p *statusWindow) arrange(c statusContent, parts pageParts, offset int32) int32 {
	inset := p.px(bodyInset)
	left, width := inset, max(1, p.bodyArea.right-p.bodyArea.left-2*inset)
	y := -offset
	text := func(h uintptr, value string, font int, x, width int32) int32 {
		if p.texts[h] != font {
			p.texts[h] = font
			traySend.Call(h, 0x30, p.fonts[font], 0)
		}
		_, height := p.measure(value, font, width)
		p.move(h, trayRect{x, y, x + width, y + height})
		return height
	}
	p.rules, p.linkStop = p.rules[:0], trayRect{}
	if c.summary != "" {
		y += text(p.summary, c.summary, fontBody, left, width) + p.px(6)
	}
	column := p.px(statusLabel)
	for _, row := range c.rows {
		name, _ := p.measure(row[0], fontBody, 0)
		column = max(column, name+p.px(16))
	}
	for i, row := range c.rows {
		switch {
		case row[0] == "":
			continue
		case parts.form: // One question below the other, like a form in the console.
			y += p.px(6)
			y += text(p.labels[i], row[0], fontStrong, left, width) + p.px(4)
			y += text(p.values[i], row[1], fontBody, left, width) + p.px(12)
			continue
		}
		y += p.px(9)
		font := fontBody
		if row[1] != "" && row[1] == p.code {
			font = fontTitle
		}
		if width-column < p.tx(statusStack) {
			y += text(p.labels[i], row[0], fontBody, left, width) + p.px(2)
			y += text(p.values[i], row[1], font, left, width)
		} else {
			name := text(p.labels[i], row[0], fontBody, left, column-p.px(12))
			y += max(name, text(p.values[i], row[1], font, left+column, width-column))
		}
		y += p.px(9)
		p.rules = append(p.rules, y)
		y += p.px(1)
	}
	if parts.list {
		height := p.requestHeight(width)
		traySend.Call(p.list, 0x1a0, 0, uintptr(height)) // LB_SETITEMHEIGHT
		p.move(p.list, trayRect{0, y, width + 2*inset, y + int32(len(p.requests))*height})
		y += int32(len(p.requests)) * height
		if c.note != "" {
			y += p.px(12)
		}
	}
	if parts.form {
		y += text(p.question, formQuestion, fontStrong, left, width) + p.px(6)
		control := p.control()
		// The height includes the open list. Windows would give it to the
		// field itself while the list is open, so wait until it closes.
		if open, _, _ := traySend.Call(p.picker, 0x157, 0, 0); open == 0 { // CB_GETDROPPEDSTATE
			p.move(p.picker, trayRect{left, y, left + width, y + control + int32(len(trayDestinations)+1)*p.entry() + p.px(8)})
		}
		y += control + p.px(8)
	}
	if c.note != "" {
		if len(p.rules) > 0 && !parts.list {
			y += p.px(10)
		}
		y += text(p.note, c.note, fontBody, left, width) + p.px(8)
	}
	if parts.form {
		words := windowText(p.linkText)
		wide, line := p.measure(words, fontSmall, 0)
		space, _ := p.measure("a a", fontSmall, 0)
		letters, _ := p.measure("aa", fontSmall, 0)
		link, _ := p.measure(linkText, fontSmall, 0)
		stop, _ := p.measure(".", fontSmall, 0)
		x := left
		if parts.browser && wide+(space-letters)+link+stop > width || wide > width {
			y += text(p.linkText, words, fontSmall, left, width)
		} else {
			p.move(p.linkText, trayRect{left, y, left + wide, y + line})
			x += wide + space - letters
		}
		if parts.browser {
			p.move(p.link, trayRect{x, y, x + link, y + line + p.px(2)})
			p.linkStop = trayRect{x + link, y, x + link + 2*stop, y + line + p.px(2)}
		}
		y += line + p.px(6)
	}
	p.content = y + offset
	return p.content
}

// requestHeight is the height of one request in the list, and decides whether
// its state fits beside the name. Windows allows 255 pixels for an entry.
func (p *statusWindow) requestHeight(width int32) int32 {
	_, strong := p.measure("Ag", fontStrong, 0)
	_, small := p.measure("Ag", fontSmall, 0)
	name, state := int32(0), int32(0)
	for _, row := range p.requests {
		a, _ := p.measure(row.name, fontStrong, 0)
		b, _ := p.measure(row.state, fontStrong, 0)
		name, state = max(name, a), max(state, b)
	}
	p.stacked = name+p.px(12)+p.tx(16)+p.px(8)+state+p.px(14)+p.tx(12)+p.px(4) > width
	height := strong + p.px(2) + small
	if p.stacked {
		height += p.px(4) + strong
	}
	return min(255, height+p.px(23))
}

// navigate gives the sidebar the keys of a list. Moving selects the page.
func (p *statusWindow) navigate(key uintptr) bool {
	focus, _, _ := trayFocused.Call()
	at := slices.Index(p.nav[:], focus)
	if at < 0 || focus == 0 {
		return false
	}
	next := at
	switch key {
	case 0x25, 0x26: // Left, Up
		next = max(0, at-1)
	case 0x27, 0x28: // Right, Down
		next = min(len(p.nav)-1, at+1)
	case 0x24: // Home
		next = 0
	case 0x23: // End
		next = len(p.nav) - 1
	default:
		return false
	}
	traySend.Call(p.hwnd, wmChangeUIState, 1<<16|2, 0) // UIS_CLEAR, UISF_HIDEFOCUS
	if next != at {
		traySend.Call(p.hwnd, 0x111, uintptr(statusNav+next), p.nav[next])
		trayFocus.Call(p.nav[next])
	}
	return true
}

// thumb returns the part of a scroll bar that shows the units in view.
func (p *statusSurface) thumb(track trayRect, top, page, total int32) (trayRect, bool) {
	high := track.bottom - track.top
	if total <= page || high < p.px(32) {
		return trayRect{}, false
	}
	size := max(p.px(28), int32(int64(high)*int64(page)/int64(total)))
	y := track.top + int32(int64(high-size)*int64(min(top, total-page))/int64(total-page))
	middle := (track.left + track.right) / 2
	return trayRect{middle - p.px(3), y, middle + p.px(3), y + size}, true
}

// thumbTarget is the scroll position for a thumb that starts at y.
func thumbTarget(track, thumb trayRect, y, page, total int32) int32 {
	room := track.bottom - track.top - (thumb.bottom - thumb.top)
	if room < 1 {
		return 0
	}
	return int32((int64(y-track.top)*int64(total-page) + int64(room)/2) / int64(room))
}

func (p *statusWindow) scrollBar() (track, thumb trayRect, ok bool) {
	track = trayRect{p.bodyArea.right, p.bodyArea.top, p.width - p.px(2), p.bodyArea.bottom}
	if p.full != 0 {
		track.top, track.bottom = p.px(44), p.height-p.px(4) // below Close
	}
	page, total := p.extent()
	thumb, ok = p.thumb(track, p.offset, page, total)
	return track, thumb, ok
}

// extent returns the height in view and all of the height that scrolls.
func (p *statusWindow) extent() (page, total int32) {
	if p.full != 0 {
		return p.height, p.full
	}
	return p.bodyArea.bottom - p.bodyArea.top, p.content
}

func (p *statusWindow) scrollTo(top int32) {
	page, total := p.extent()
	top = min(max(0, top), max(0, total-page))
	if top == p.offset {
		return
	}
	p.offset = top
	c, parts := p.pageContent()
	if p.full != 0 {
		p.layout(c, parts)
	} else {
		p.arrange(c, parts, top)
	}
	trayRedraw.Call(p.hwnd, 0, 0, 0x85)
}

// scrollKey scrolls a page that is higher than the window.
func (p *statusWindow) scrollKey(key uintptr) bool {
	if open, _, _ := traySend.Call(p.picker, 0x157, 0, 0); open != 0 { // An open list keeps its own keys.
		return false
	}
	page, _ := p.extent()
	line := min(p.tx(20), page/2)
	switch key {
	case 0x21: // Page Up
		p.scrollTo(p.offset - page + line)
	case 0x22: // Page Down
		p.scrollTo(p.offset + page - line)
	default:
		return false
	}
	return true
}

func (p *statusWindow) dragScroll(msg uint32, at trayPoint) {
	track, thumb, ok := p.scrollBar()
	page, total := p.extent()
	switch msg {
	case 0x201: // WM_LBUTTONDOWN
		switch {
		case !ok || !track.contains(at):
			return
		case at.y < thumb.top:
			p.scrollTo(p.offset - page)
		case at.y >= thumb.bottom:
			p.scrollTo(p.offset + page)
		default:
			p.dragging, p.grab = true, at.y-thumb.top
			user32.NewProc("SetCapture").Call(p.hwnd)
		}
	case 0x200: // WM_MOUSEMOVE
		if p.dragging && ok {
			p.scrollTo(thumbTarget(track, thumb, at.y-p.grab, page, total))
		}
		return
	case 0x202: // WM_LBUTTONUP
		if p.dragging {
			user32.NewProc("ReleaseCapture").Call() // sends WM_CAPTURECHANGED
		}
		return
	case 0x215: // WM_CAPTURECHANGED
		p.dragging = false
	}
	trayRedraw.Call(p.hwnd, uintptr(unsafe.Pointer(&track)), 0, 5)
}

// reveal scrolls the control or entry with the focus into view.
func (p *statusWindow) reveal() {
	r, ok := p.focusArea()
	page, _ := p.extent()
	edge := p.px(8)
	switch {
	case !ok:
	case r.top < edge:
		p.scrollTo(p.offset + r.top - edge)
	case r.bottom > page-edge:
		p.scrollTo(p.offset + min(r.top-edge, r.bottom-page+edge))
	}
}

// startInView leaves the page at its top. A focus further down goes to the
// sidebar: nobody should press a button that they can't see.
func (p *statusWindow) startInView() {
	r, ok := p.focusArea()
	if page, _ := p.extent(); ok && (r.top < 0 || r.bottom > page) {
		trayFocus.Call(p.nav[p.page])
	}
}

// focusArea is the place of the focused control, or of the entry in the list,
// if it scrolls with the page.
func (p *statusWindow) focusArea() (r trayRect, ok bool) {
	focus, _, _ := trayFocused.Call()
	inside := p.body
	if _, own := p.texts[focus]; !own || slices.Contains(p.nav[:], focus) {
		return r, false
	} else if p.full != 0 {
		inside = p.hwnd
	} else if focus != p.list && focus != p.picker && focus != p.link {
		return r, false
	}
	r = within(inside, focus)
	if focus == p.list {
		row, _, _ := traySend.Call(p.list, 0x188, 0, 0) // LB_GETCURSEL
		var entry trayRect
		traySend.Call(p.list, 0x198, uintptr(int(int32(row))), uintptr(unsafe.Pointer(&entry)))
		r.top, r.bottom = r.top+entry.top, r.top+entry.bottom
	}
	return r, true
}

// within returns the place of a control inside a window above it.
func within(window, h uintptr) trayRect {
	var r trayRect
	user32.NewProc("GetWindowRect").Call(h, uintptr(unsafe.Pointer(&r)))
	user32.NewProc("MapWindowPoints").Call(0, window, uintptr(unsafe.Pointer(&r)), 2)
	return r
}
