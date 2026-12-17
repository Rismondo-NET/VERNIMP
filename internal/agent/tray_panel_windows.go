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
	statusOpen        = "Open console"
	statusRequest     = "Request certificate…"
	statusSetup       = "Console setup"
	statusDiagnostics = "Certificates and bindings"
	statusSend        = "Send request"
	statusBrowser     = "Open in browser"
	statusBack        = "Back"
	statusCodeHelp    = "About this code…"
	statusRetry       = "Try again"
)

// Sizes are logical pixels at 100 %. The window scales all of them with the
// display, so one set of numbers describes every screen.
const (
	statusWidth   = 784
	statusHeight  = 376
	compactWidth  = 624
	compactHeight = 340
)

type trayMetrics struct {
	width, height   int32
	rail            int32 // sidebar
	margin          int32 // from the sidebar and the right edge to the content
	top, bottom     int32 // from the window edges to the title and the actions
	row             int32 // from one detail to the next
	section         int32 // around the separator
	label           int32 // label column, with its gap
	navTop, navStep int32
}

var (
	regularMetrics = trayMetrics{statusWidth, statusHeight, 164, 28, 28, 28, 34, 16, 136, 76, 44}
	compactMetrics = trayMetrics{compactWidth, compactHeight, 160, 16, 16, 16, 29, 8, 132, 64, 42}
)

const (
	statusSymbol  = 28
	statusControl = 34 // every button, on every page
	statusGap     = 12 // between buttons
	statusPadding = 14 // beside a button's text
	statusPicker  = 28
)

// The type scale. Every text in the window uses one of these.
const (
	fontBody = iota
	fontStrong
	fontSmall
	fontTitle
	fontBrand
	fontCode
	fontCount
)

const compactTitle = 19

var statusType = [fontCount]struct{ size, weight int32 }{{15, 400}, {15, 600}, {13, 400}, {24, 600}, {16, 700}, {20, 600}}

// statusSurface is what every agent window needs to draw in the same design.
type statusSurface struct {
	hwnd     uintptr
	dpi      int32
	contrast bool
	fonts    [fontCount]uintptr
	primary  uintptr // the one main action
	hot      uintptr // under the pointer
}

type statusWindow struct {
	statusSurface
	review              draftReview
	notice              trayNotice
	reviewExpired       bool
	metrics             trayMetrics
	width, height       int32 // device pixels
	compact             bool
	brand, product      uintptr
	heading, summary    uintptr
	hint, close         uintptr
	labels, values, nav [4]uintptr

	setup, open, request, diagnostics uintptr
	send, browserButton               uintptr
	back, codeHelp                    uintptr
	picker, historyPicker             uintptr

	texts     map[uintptr]int // control to font
	separator int32
	tone      trayTone

	history        trayHistory
	historyReady   bool
	offer          string
	gap            offerGap
	choice         string   // "" until the person chooses, "auto" for an administrator
	choices        []string // keys in picker order
	latest         string
	browser        bool
	outcome        sendResult
	availability   sendResult
	icon           windows.Handle
	code, validity string
	page           int
	last           trayView
	origin         string
	canRequest     bool
	drawn          bool     // false repeats the update even without a change
	mark           []uint32 // brand mark of the last background
	markKey        [3]uint32
}

func (p *statusSurface) px(n int32) int32 {
	if p.dpi == 0 {
		return n
	}
	return (n*p.dpi + 48) / 96
}

// content returns the left edge and the width of the content column.
func (p *statusWindow) content() (int32, int32) {
	left := p.px(p.metrics.rail + p.metrics.margin)
	return left, p.width - left - p.px(p.metrics.margin)
}

func (p *statusWindow) navBounds(i int) trayRect {
	top := p.px(p.metrics.navTop + int32(i)*p.metrics.navStep)
	return trayRect{p.px(8), top, p.px(p.metrics.rail - 8), top + p.px(p.metrics.navStep-4)}
}

func (p *statusWindow) actionButtons() []uintptr {
	// The tab order follows the order on screen, the main action first.
	return []uintptr{p.diagnostics, p.setup, p.open, p.request, p.send, p.browserButton, p.codeHelp, p.back}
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

// makeFonts replaces the fonts without releasing those still in use.
func (p *statusSurface) makeFonts(title int32) bool {
	for i, f := range statusType {
		if i == fontTitle {
			f.size = title
		}
		p.fonts[i] = statusFont(-p.px(f.size), uintptr(f.weight))
		if p.fonts[i] == 0 {
			return false
		}
	}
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

func statusFont(height int32, weight uintptr) uintptr {
	f, _, _ := gdi32.NewProc("CreateFontW").Call(uintptr(height), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Segoe UI"))))
	return f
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
		w.dialog(describeTray(w.snapshot(), w.clock.Now()).detail)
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
	create := func(class, text string, style, x, y, parent, id uintptr) uintptr {
		h, _, _ := createTrayWindow.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(class))),
			uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))), style, x, y, 1, 1, parent, id, module, 0)
		return h
	}
	p.metrics, p.dpi = regularMetrics, 96
	p.hwnd = create("VERNIMPAgentTrayWindow", "VERNIMP Agent", 0x82000000, uintptr(area.left), uintptr(area.top), uintptr(w.hwnd), 0)
	if p.hwnd == 0 {
		return 0
	}
	p.dpi = w.displayDPI(p.hwnd)
	p.texts = map[uintptr]int{}
	complete := true
	add := func(class, text string, style, id uintptr, font int) uintptr {
		h := create(class, text, style, 0, 0, p.hwnd, id)
		complete = complete && h != 0
		p.texts[h] = font
		return h
	}
	const (
		static   = 0x50000080 // WS_CHILD | WS_VISIBLE | SS_NOPREFIX
		ellipsis = 0x4000     // SS_ENDELLIPSIS, a single line
		button   = 0x5001000b // WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW
		group    = 0x00020000 // WS_GROUP: arrow keys stay within the sidebar
		combo    = 0x40210213 // WS_CHILD | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS
	)
	label := func(text string, style uintptr, font int) uintptr {
		return add("STATIC", text, static|style, 0, font)
	}
	action := func(text string, id uintptr) uintptr { return add("BUTTON", text, button, id, fontStrong) }
	for i, title := range statusPages {
		style := uintptr(button)
		if i == 0 {
			style |= group
		}
		p.nav[i] = add("BUTTON", title, style, statusNav+uintptr(i), fontStrong)
	}
	p.brand = label("VERNIMP", group|ellipsis, fontBrand)
	p.product = label("Windows agent", ellipsis, fontSmall)
	p.heading = label("", ellipsis, fontTitle)
	p.summary = label("", 0, fontBody)
	for i := range p.values {
		p.labels[i] = label("", ellipsis, fontBody)
		// A native, keyboard-accessible, non-editable list immediately
		// follows its label. The static value replaces it on other pages.
		switch i {
		case 1:
			p.picker = add("COMBOBOX", "", combo, trayDestination, fontBody)
		case 3:
			p.historyPicker = add("COMBOBOX", "", combo, trayHistoryPicker, fontBody)
		}
		p.values[i] = label("", ellipsis, fontBody)
	}
	p.hint = label("", ellipsis, fontSmall)
	p.diagnostics = action(statusDiagnostics, trayDiagnostics)
	p.setup = action(statusSetup, traySetup)
	p.open = action(statusOpen, trayOpen)
	p.request = action(statusRequest, trayRequest)
	p.send = action(statusSend, traySendRequest)
	p.browserButton = action(statusBrowser, trayBrowser)
	p.codeHelp = action(statusCodeHelp, trayCodeHelp)
	p.back = action(statusBack, trayBack)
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

// fit chooses the layout for the work area, creates the fonts and places the
// controls that keep their position on every page.
func (p *statusWindow) fit(area trayRect) bool {
	p.metrics, p.compact = regularMetrics, false
	if area.right > area.left && (area.right-area.left < p.px(statusWidth) || area.bottom-area.top < p.px(statusHeight)) {
		p.metrics, p.compact = compactMetrics, true
	}
	p.width, p.height = p.px(p.metrics.width), p.px(p.metrics.height)
	p.drawn = false
	previous := p.statusSurface
	title := statusType[fontTitle].size
	if p.compact {
		title = compactTitle
	}
	if !p.makeFonts(title) {
		previous.freeFonts()
		return false
	}
	for h, font := range p.texts {
		traySend.Call(h, 0x30, p.fonts[font], 0) // WM_SETFONT
	}
	previous.freeFonts()
	for _, h := range []uintptr{p.picker, p.historyPicker} {
		traySend.Call(h, 0x153, ^uintptr(0), uintptr(p.px(statusPicker)-6)) // CB_SETITEMHEIGHT of the field, without its edges
		traySend.Call(h, 0x153, 0, uintptr(p.px(28)))
	}
	x, y := area.left+max(0, (area.right-area.left-p.width)/2), area.top+max(0, (area.bottom-area.top-p.height)/2)
	p.move(p.hwnd, trayRect{x, y, x + p.width, y + p.height})
	for i, h := range p.nav {
		p.move(h, p.navBounds(i))
	}
	// Both names stand centred beside the mark.
	left, right := p.px(54), p.px(p.metrics.rail-8)
	_, brand := p.measure("Ag", fontBrand, 0)
	_, product := p.measure("Ag", fontSmall, 0)
	top := max(p.px(2), p.px(p.metrics.top-8+statusSymbol/2)-(brand+product)/2)
	p.move(p.brand, trayRect{left, top, right, top + brand})
	p.move(p.product, trayRect{left, top + brand, right, top + brand + product})
	p.move(p.close, trayRect{p.width - p.px(40), p.px(8), p.width - p.px(8), p.px(40)})
	content, width := p.content()
	_, line := p.measure("Ag", fontTitle, 0)
	top = p.px(p.metrics.top+statusSymbol/2) - line/2
	p.move(p.heading, trayRect{content + p.px(statusSymbol+10), top, min(content+width, p.width-p.px(48)), top + line})
	return true
}

// rescale follows the window to a display with another scale. The point under
// the pointer stays there, so a drag across the edge doesn't jump.
func (w *trayWindow) rescale() {
	p := &w.panel
	var old trayRect
	user32.NewProc("GetWindowRect").Call(p.hwnd, uintptr(unsafe.Pointer(&old)))
	var pointer trayPoint
	user32.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&pointer)))
	p.dpi = w.displayDPI(p.hwnd)
	if !p.fit(monitorArea(p.hwnd)) {
		return
	}
	if pointer.x >= old.left && pointer.x < old.right && pointer.y >= old.top && pointer.y < old.bottom {
		x := pointer.x - (pointer.x-old.left)*p.width/(old.right-old.left)
		y := pointer.y - (pointer.y-old.top)*p.height/(old.bottom-old.top)
		p.move(p.hwnd, trayRect{x, y, x + p.width, y + p.height})
	}
	w.updateStatus()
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
		format |= 0x10 // DT_WORDBREAK
	}
	statusText.Call(dc, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(text))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), format)
	return r.right, r.bottom
}

func windowText(h uintptr) string {
	var b [512]uint16
	trayGetText.Call(h, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	return windows.UTF16ToString(b[:])
}

// pageActions returns the buttons of the current page in order, and the one
// main action where the page has one.
func (p *statusWindow) pageActions() (actions []uintptr, primary uintptr) {
	if p.notice.title != "" {
		if p.notice.retry {
			return []uintptr{p.diagnostics, p.back}, p.diagnostics
		}
		return []uintptr{p.back}, 0
	}
	add := func(h uintptr, ok bool) {
		if ok {
			actions = append(actions, h)
		}
	}
	switch {
	case p.page == statusOverview:
		add(p.diagnostics, true)
		add(p.setup, p.origin == "")
		add(p.open, p.origin != "")
		add(p.request, p.canRequest || p.availability == sendReady)
	case p.page == statusConnection:
		add(p.open, p.origin != "")
	case p.page == statusSystem:
		// Nothing here needs the person. The console stays a side step.
		add(p.open, p.origin != "")
		return actions, 0
	case p.browser:
		add(p.codeHelp, p.code != "")
		add(p.back, true)
		return actions, 0
	case p.outcome == sendPending:
	case p.review.draft == 0 && (p.outcome != sendReady || p.withdrawn()):
		add(p.back, true)
		return actions, 0
	default:
		add(p.send, p.availability == sendReady && !p.withdrawn())
		add(p.browserButton, p.canRequest && p.review.draft == 0)
		add(p.back, p.review.draft != 0)
	}
	if len(actions) > 0 && actions[0] != p.back {
		primary = actions[0]
	}
	return actions, primary
}

func (p *statusWindow) selectPage(page int) {
	p.page = page
	if page != p.notice.page {
		p.notice = trayNotice{}
	}
	notice, requests := p.notice.title != "", page == statusRequests
	c := p.last.contentWithCode(page, p.origin, p.canRequest, p.code, p.validity)
	switch {
	case notice:
		c = statusContent{title: p.notice.title, summary: p.notice.text, tone: p.notice.tone}
	case requests && !p.browser:
		c = p.directContent()
	case requests && p.code != "" && p.latest != "":
		c.rows[3] = p.latestRow()
	}
	p.tone = c.tone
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
	set(p.summary, c.summary)
	set(p.hint, c.hint)
	for i, row := range c.rows {
		set(p.labels[i], row[0])
		set(p.values[i], row[1])
	}
	retry := statusDiagnostics
	if p.notice.retry {
		retry = statusRetry
	}
	set(p.diagnostics, retry)
	actions, primary := p.pageActions()
	p.primary = primary
	review := p.review.draft != 0
	pick := requests && !notice && !p.browser && p.outcome == sendReady && p.availability == sendReady && !p.withdrawn() && !review
	history := requests && !notice && !p.browser && p.historyReady && p.outcome != sendPending && !review
	p.arrange(c, actions, pick, history)

	focus, _, _ := trayFocused.Call()
	show := func(h uintptr, visible, enabled bool) {
		if focus == h && focus != 0 && !enabled {
			trayFocus.Call(p.nav[page]) // Before its control goes away.
		}
		trayEnable.Call(h, trayFlag(enabled))
		trayShow.Call(h, 8*trayFlag(visible)) // SW_SHOWNA or SW_HIDE
	}
	show(p.hint, c.hint != "", c.hint != "")
	for i, row := range c.rows {
		visible := row[0] != ""
		show(p.labels[i], visible, visible)
		visible = visible && !(i == 1 && pick) && !(i == 3 && history)
		show(p.values[i], visible, visible)
	}
	show(p.picker, pick, pick)
	show(p.historyPicker, history, history)
	for _, h := range p.actionButtons() {
		visible := slices.Contains(actions, h)
		// Send stays visible without a choice. The hint names what is missing.
		show(h, visible, visible && (h != p.send || p.choice != ""))
	}
	trayRedraw.Call(p.hwnd, 0, 0, 0x85) // invalidate, erase and include children
}

func trayFlag(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}

// arrange places the content from the title down and the actions from the
// bottom up. Only details that the page has take up space.
func (p *statusWindow) arrange(c statusContent, actions []uintptr, pick, history bool) {
	m := p.metrics
	left, width := p.content()
	y := p.px(m.top + 36)
	_, height := p.measure(c.summary, fontBody, width)
	p.move(p.summary, trayRect{left, y, left + width, y + height})
	p.separator = y + height + p.px(m.section)
	y = p.separator + p.px(m.section/2+1)
	_, line := p.measure("Ag", fontBody, 0)
	step, value := p.px(m.row), left+p.px(m.label)
	for i, row := range c.rows {
		if row[0] == "" {
			continue
		}
		p.move(p.labels[i], trayRect{left, y + (step-line)/2, value - p.px(8), y + (step-line)/2 + line})
		font, high := fontBody, line
		if i == 1 && row[1] != "" && row[1] == p.code {
			font = fontCode
			_, high = p.measure("Ag", fontCode, 0)
		}
		if p.texts[p.values[i]] != font {
			p.texts[p.values[i]] = font
			traySend.Call(p.values[i], 0x30, p.fonts[font], 0)
		}
		p.move(p.values[i], trayRect{value, y + (step-high)/2, left + width, y + (step-high)/2 + high})
		if i == 1 && pick || i == 3 && history {
			h := p.picker
			if i == 3 {
				h = p.historyPicker
			}
			top := y + (step-p.px(statusPicker))/2
			// The height includes the open list. Windows would give it to the
			// field itself while the list is open, so wait until it closes.
			if open, _, _ := traySend.Call(h, 0x157, 0, 0); open == 0 { // CB_GETDROPPEDSTATE
				p.move(h, trayRect{value, top, left + width, top + p.px(330)})
			}
		}
		y += step
	}
	// Buttons share one height. Their width follows the text.
	type span struct{ from, to int }
	var rows []span
	sizes := make([]int32, len(actions))
	used := int32(0)
	for i, h := range actions {
		text, _ := p.measure(windowText(h), fontStrong, 0)
		sizes[i] = min(width, max(p.px(96), text+2*p.px(statusPadding)))
		if len(rows) == 0 || used+p.px(statusGap)+sizes[i] > width {
			rows, used = append(rows, span{i, i + 1}), sizes[i]
		} else {
			rows[len(rows)-1].to, used = i+1, used+p.px(statusGap)+sizes[i]
		}
	}
	bottom := p.height - p.px(m.bottom)
	if c.rows == ([4][2]string{}) {
		// Nothing to look up below the text, so the actions belong right to it.
		p.separator = 0
		bottom = min(bottom, y+p.px(statusControl)+int32(max(0, len(rows)-1))*p.px(statusControl+8))
	}
	for n := len(rows) - 1; n >= 0; n-- {
		x := left
		for i := rows[n].from; i < rows[n].to; i++ {
			p.move(actions[i], trayRect{x, bottom - p.px(statusControl), x + sizes[i], bottom})
			x += sizes[i] + p.px(statusGap)
		}
		bottom -= p.px(statusControl + 8)
	}
	_, small := p.measure("Ag", fontSmall, 0)
	p.move(p.hint, trayRect{left, bottom - small, left + width, bottom})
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
