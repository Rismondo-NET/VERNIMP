package agent

import (
	"strings"
	"unicode"
	"unicode/utf16"
	"unsafe"
)

// trayMenuItem is one entry of the menu of the taskbar symbol. Windows draws
// a menu of its own only in the colours of its window themes, so the tray
// draws these. The menu, its keys and its place stay native.
type trayMenuItem struct {
	id            uintptr // 0 for the state on top and for the lines
	label, second string
	tone          trayTone
}

// Mirrors MEASUREITEMSTRUCT.
type trayMenuMeasure struct {
	kind, id, item, width, height uint32
	data                          uintptr
}

// Mirrors MSAAMENUINFO. It gives a screen reader the text of a drawn entry.
type trayMenuName struct {
	signature, length uint32
	text              *uint16
}

func trayMenu(v trayView, consent string, page, busy bool) []trayMenuItem {
	state, action := consentWords(consent)
	change := trayMenuItem{id: trayConsent, label: action}
	switch {
	case busy:
		change = trayMenuItem{label: "The AD CS setting is open."}
	case !page:
		change = trayMenuItem{label: consentFallback}
	}
	return []trayMenuItem{
		{label: v.state, second: v.host, tone: v.tone},
		{},
		{id: trayDetails, label: "Status"},
		{id: trayCertificates, label: "Certificates"},
		{id: trayRequests, label: "Requests"},
		{id: trayOpen, label: statusOpen},
		{},
		{label: consentLabel + ": " + state},
		change,
		{},
		{id: trayExit, label: "Exit"},
	}
}

func (w *trayWindow) menu(x, y int32) {
	if w.menuHandle != 0 {
		return
	}
	if x == -1 && y == -1 {
		x, y = w.menuAnchor()
	}
	s := w.snapshot()
	_, err := w.installedConsent(false)
	w.menuConsent = s.ADCSConsent
	items := trayMenu(describeTray(s, w.trayVersion, w.clock.Now()), s.ADCSConsent, err == nil, w.consentDone != nil)
	if !w.openMenu(items, consoleOrigin(s.ConsoleURL) != "", w.look(), w.displayDPI(uintptr(w.hwnd))) {
		return
	}
	foregroundTrayWindow.Call(uintptr(w.hwnd))
	action, _, _ := trackTrayMenu.Call(w.menuHandle, 0x100|0x2, uintptr(x), uintptr(y), 0, uintptr(w.hwnd), 0)
	postTrayMessage.Call(uintptr(w.hwnd), 0, 0, 0)
	w.closeMenu() // An action can show a window of its own and take long.
	switch action {
	case trayOpen:
		w.launch(action)
	case trayDetails:
		w.openPage(statusOverview)
	case trayCertificates:
		w.openPage(statusCertificates)
	case trayRequests:
		w.openPage(statusRequests)
	case trayConsent:
		if !w.staleConsentMenu() && err == nil {
			w.startConsent(w.installedConsent)
		}
	case trayExit:
		postTrayQuit.Call(0)
	}
}

func (w *trayWindow) staleConsentMenu() bool {
	return w.menuConsent != w.snapshot().ADCSConsent
}

// openMenu makes the native menu and everything that Windows reads from this
// process while the menu exists: the texts, the fonts and the background. A
// menu that can't be made completely leaves nothing behind.
func (w *trayWindow) openMenu(items []trayMenuItem, console bool, look trayLook, dpi int32) bool {
	if w.menuHandle != 0 {
		return false // Windows shows one menu at a time, and that one still needs its texts.
	}
	w.menuItems, w.menuNames = items, make([]trayMenuName, len(items))
	w.menuSurface = statusSurface{hwnd: uintptr(w.hwnd), dpi: dpi, look: look}
	w.menuHandle, _, _ = createTrayMenu.Call()
	complete := w.menuHandle != 0 && w.menuSurface.makeFonts()
	for i, item := range items {
		// MF_OWNERDRAW, and MF_DISABLED | MF_GRAYED for the state on top.
		flags := uintptr(0x100)
		switch {
		case item.label == "":
			flags |= 0x800 // MF_SEPARATOR
		case item.id == 0, item.id == trayOpen && !console:
			flags |= 3
		}
		text := item.label
		if item.id == trayConsent {
			text += " " + consentLabel
		}
		if item.second != "" {
			text += ", " + item.second
		}
		encoded := utf16.Encode([]rune(text + "\x00"))
		w.menuNames[i] = trayMenuName{0xAA0DF00D, uint32(len(encoded) - 1), &encoded[0]}
		if complete {
			// Windows keeps this address until the menu is destroyed.
			ok, _, _ := appendTrayMenu.Call(w.menuHandle, flags, item.id, uintptr(unsafe.Pointer(&w.menuNames[i])))
			complete = ok != 0
		}
	}
	if !complete {
		w.closeMenu()
		return false
	}
	info := struct {
		size, mask, style, max uint32
		brush                  uintptr
		help                   uint32
		data                   uintptr
	}{mask: 2} // MIM_BACKGROUND
	info.size = uint32(unsafe.Sizeof(info))
	w.menuBrush, _, _ = gdi32.NewProc("CreateSolidBrush").Call(statusBGR(statusColors(look.theme).surface))
	info.brush = w.menuBrush
	user32.NewProc("SetMenuInfo").Call(w.menuHandle, uintptr(unsafe.Pointer(&info)))
	return true
}

// closeMenu destroys the menu first. Until then Windows and a screen reader
// may still use everything else.
func (w *trayWindow) closeMenu() {
	if w.menuHandle != 0 {
		destroyTrayMenu.Call(w.menuHandle)
	}
	if w.menuBrush != 0 {
		deleteTrayBitmap.Call(w.menuBrush)
	}
	w.menuSurface.freeFonts()
	w.menuHandle, w.menuBrush, w.menuItems, w.menuNames = 0, 0, nil, nil
}

// menuIndex finds the entry that a message names. It compares the address
// with those handed out and never reads through it.
func (w *trayWindow) menuIndex(data uintptr) int {
	for i := range w.menuNames {
		if data == uintptr(unsafe.Pointer(&w.menuNames[i])) {
			return i
		}
	}
	return -1
}

// menuKey returns the entry whose name starts with a typed letter.
func (w *trayWindow) menuKey(char uint16) int {
	typed := string(unicode.ToLower(rune(char)))
	for i, item := range w.menuItems {
		if item.id != 0 && strings.HasPrefix(strings.ToLower(item.label), typed) {
			return i
		}
	}
	return -1
}

func (w *trayWindow) measureMenu(m *trayMenuMeasure) {
	s := &w.menuSurface
	at := w.menuIndex(m.data)
	if m.kind != 1 || at < 0 { // ODT_MENU
		return
	}
	width, height := s.menuSize(w.menuItems[at])
	check, _, _ := traySystemMetrics.Call(71) // SM_CXMENUCHECK, which Windows adds
	m.width, m.height = uint32(max(1, width-int32(check))), uint32(height)
}

func (s *statusSurface) menuSize(item trayMenuItem) (int32, int32) {
	if item.label == "" {
		return 1, s.px(11)
	}
	width, line := s.measure(item.label, fontBody, 0)
	width += s.px(36)
	if item.second == "" {
		return max(s.tx(238), width), line + s.px(17)
	}
	head, strong := s.measure(item.label, fontStrong, 0)
	second, small := s.measure(item.second, fontSmall, 0)
	return max(s.tx(238), max(head, second)+s.tx(16)+s.px(8+36)), strong + small + s.px(18)
}

func (w *trayWindow) drawMenu(d *statusDrawItem) {
	at := w.menuIndex(d.data)
	if d.kind == 1 && at >= 0 {
		w.menuSurface.drawMenuItem(d.dc, d.rect, w.menuItems[at], d.state&1 != 0, d.state&6 != 0)
	}
}

func (s *statusSurface) drawMenuItem(dc uintptr, r trayRect, item trayMenuItem, selected, disabled bool) {
	t := statusColors(s.look.theme)
	statusRect(dc, r, t.surface)
	if item.label == "" {
		y := (r.top + r.bottom) / 2
		statusRect(dc, trayRect{r.left + s.px(4), y, r.right - s.px(4), y + s.px(1)}, t.line)
		return
	}
	left := r.left + s.px(18)
	if item.second != "" {
		size := s.tx(16)
		_, strong := s.measure("Ag", fontStrong, 0)
		_, small := s.measure("Ag", fontSmall, 0)
		y := (r.top + r.bottom - strong - small) / 2
		statusSquare(dc, left, y+(strong-size)/2, size, toneSymbol(item.tone, int(size), t.surface, t.tone(item.tone)))
		left += size + s.px(8)
		s.write(dc, item.label, trayRect{left, y, r.right, y + strong}, fontStrong, t.tone(item.tone), false)
		s.write(dc, item.second, trayRect{left, y + strong, r.right - s.px(8), y + strong + small}, fontSmall, t.muted, false)
		return
	}
	ink := t.ink
	if item.id == 0 {
		ink = t.muted // Readable information, not an unavailable action.
	} else if disabled {
		ink = s.disabled(ink)
	}
	if selected && !disabled {
		fill := t.hover
		switch s.look.theme {
		case themeContrast:
			ink = t.onAccent
		case themeDark:
			fill = t.soft // The usual hover hardly shows on a menu.
		}
		statusRound(dc, trayRect{r.left + s.px(6), r.top, r.right - s.px(6), r.bottom}, s.px(4), t.surface, fill)
	}
	s.write(dc, item.label, trayRect{left, r.top, r.right, r.bottom}, fontBody, ink, false)
}
