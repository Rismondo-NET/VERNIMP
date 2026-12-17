//go:build windows

package agent

import (
	"encoding/json"
	"strconv"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/web"
	"golang.org/x/sys/windows"
)

var (
	gdi32             = windows.NewLazySystemDLL("gdi32.dll")
	createTrayDIB     = gdi32.NewProc("CreateDIBSection")
	createTrayBitmap  = gdi32.NewProc("CreateBitmap")
	deleteTrayBitmap  = gdi32.NewProc("DeleteObject")
	createTrayIcon    = user32.NewProc("CreateIconIndirect")
	freeTrayIcon      = user32.NewProc("DestroyIcon")
	traySystemMetrics = user32.NewProc("GetSystemMetrics")
	traySystemColor   = user32.NewProc("GetSysColor")
	traySystemParams  = user32.NewProc("SystemParametersInfoW")
)

type trayContrast struct {
	size, flags uint32
	scheme      *uint16
}

func trayHighContrast() bool {
	h := trayContrast{}
	h.size = uint32(unsafe.Sizeof(h))
	const getHighContrast = 0x0042
	result, _, _ := traySystemParams.Call(getHighContrast, uintptr(h.size), uintptr(unsafe.Pointer(&h)), 0)
	return result != 0 && h.flags&1 != 0
}

type trayBitmapHeader struct {
	size                     uint32
	width, height            int32
	planes, bitCount         uint16
	compression, bytes       uint32
	xResolution, yResolution int32
	colors, important        uint32
}

type trayIconInfo struct {
	icon       int32
	x, y       uint32
	mask, rgba windows.Handle
}

func makeTrayIcon(glyph trayGlyph, highContrast bool) windows.Handle {
	rawSize, _, _ := traySystemMetrics.Call(49) // SM_CXSMICON
	return sizedTrayIcon(glyph, highContrast, min(max(int(rawSize), 16), 128))
}

func sizedTrayIcon(glyph trayGlyph, highContrast bool, size int) windows.Handle {
	art, ok := trayArtwork(glyph, highContrast)
	if !ok {
		return 0
	}
	return artIcon(art, size)
}

// brandIcon is the mark alone, for a window that shows no agent status.
func brandIcon(highContrast bool, size int) windows.Handle {
	art, ok := trayArtwork(trayOffline, highContrast)
	if !ok {
		return 0
	}
	art.plain = true
	return artIcon(art, size)
}

func artIcon(art trayArt, size int) windows.Handle {
	if size < 16 || size > 128 {
		return 0
	}
	header := trayBitmapHeader{width: int32(size), height: -int32(size), planes: 1, bitCount: 32}
	header.size = uint32(unsafe.Sizeof(header))
	var pixels unsafe.Pointer
	bitmap, _, _ := createTrayDIB.Call(0, uintptr(unsafe.Pointer(&header)), 0, uintptr(unsafe.Pointer(&pixels)), 0, 0)
	if bitmap == 0 {
		return 0
	}
	defer deleteTrayBitmap.Call(bitmap)
	if pixels == nil {
		return 0
	}

	stride := ((size + 15) / 16) * 2 // CreateBitmap pads monochrome rows to a WORD.
	andMask := make([]byte, stride*size)
	rgba := unsafe.Slice((*uint32)(pixels), size*size)
	for y := range size {
		for x := range size {
			color := art.pixel(x, y, size)
			rgba[y*size+x] = color
			if color == 0 {
				andMask[(size-1-y)*stride+x/8] |= 0x80 >> (x % 8)
			}
		}
	}
	mask, _, _ := createTrayBitmap.Call(uintptr(size), uintptr(size), 1, 1, uintptr(unsafe.Pointer(&andMask[0])))
	if mask == 0 {
		return 0
	}
	defer deleteTrayBitmap.Call(mask)
	info := trayIconInfo{icon: 1, mask: windows.Handle(mask), rgba: windows.Handle(bitmap)}
	icon, _, _ := createTrayIcon.Call(uintptr(unsafe.Pointer(&info)))
	return windows.Handle(icon)
}

func destroyTrayIcon(icon windows.Handle) {
	if icon != 0 {
		freeTrayIcon.Call(uintptr(icon))
	}
}

type trayVertex [2]float64

type trayArt struct {
	glyph                   trayGlyph
	tile, mark, eyes, badge uint32
	brow                    [5]trayVertex
	jaw, eye                [4]trayVertex
	// plain omits the status badge, for the Installed apps icon.
	plain bool
}

func trayArtwork(glyph trayGlyph, highContrast bool) (trayArt, bool) {
	var brand struct {
		Colours   struct{ Graphite, White, Accent string }
		MarkSmall struct {
			Horn, BrowInner, Temple, JawTop, JawInner trayVertex
			BrowNotch, BrowPoint, JawNotch, Chin      float64
			Eye                                       [4]trayVertex
		}
	}
	if json.Unmarshal([]byte(web.TrayIdentity()), &brand) != nil {
		return trayArt{}, false
	}
	// The small mark is symmetric about x=64. Mirror each sample instead of
	// maintaining a second set of paths. Leave room at the right for the badge.
	m := brand.MarkSmall
	art := trayArt{
		glyph: glyph,
		brow:  [5]trayVertex{m.Horn, m.BrowInner, {64, m.BrowNotch}, {64, m.BrowPoint}, m.Temple},
		jaw:   [4]trayVertex{m.JawTop, m.JawInner, {64, m.JawNotch}, {64, m.Chin}},
		eye:   m.Eye,
	}
	if highContrast {
		background, _, _ := traySystemColor.Call(5) // COLOR_WINDOW
		foreground, _, _ := traySystemColor.Call(8) // COLOR_WINDOWTEXT
		art.tile, art.mark = trayRGB(background), trayRGB(foreground)
		art.eyes, art.badge = art.tile, art.mark
	} else {
		c := brand.Colours
		var colors [3]uint32
		for i, value := range []string{c.Graphite, c.White, c.Accent} {
			if len(value) != 7 || value[0] != '#' {
				return trayArt{}, false
			}
			rgb, err := strconv.ParseUint(value[1:], 16, 24)
			if err != nil {
				return trayArt{}, false
			}
			colors[i] = 0xff000000 | uint32(rgb)
		}
		art.tile, art.mark, art.eyes = colors[0], colors[1], colors[2]
		// Dark console palette: muted, info, success, red.
		art.badge = [...]uint32{0xff98a2ad, 0xff93c0ff, 0xff51e286, 0xffff8f8f}[glyph]
	}
	return art, true
}

func trayRGB(color uintptr) uint32 {
	bgr := uint32(color)
	return 0xff000000 | (bgr&0xff)<<16 | bgr&0xff00 | (bgr>>16)&0xff
}

// Average opaque and transparent samples together, yielding premultiplied
// BGRA for the DIB. Draw at the requested size to retain the fine jaw line.
func (art *trayArt) pixel(x, y, size int) uint32 {
	const n = 4
	scale := 16.0 / float64(size*n)
	var a, r, g, b uint32
	for sy := range n {
		for sx := range n {
			c := art.sample((float64(x*n+sx)+0.5)*scale, (float64(y*n+sy)+0.5)*scale)
			a += c >> 24
			r += (c >> 16) & 255
			g += (c >> 8) & 255
			b += c & 255
		}
	}
	return (a/(n*n))<<24 | (r/(n*n))<<16 | (g/(n*n))<<8 | b/(n*n)
}

func (art *trayArt) sample(x, y float64) uint32 {
	if art.plain {
		return art.appSample(x, y)
	}
	dx, dy := x-12.5, y-12.5
	if dx*dx+dy*dy <= 3.5*3.5 {
		if traySymbol(art.glyph, dx, dy) {
			return art.tile
		}
		return art.badge
	}
	// Rounded graphite tile, with a clear keyline separating mark and badge.
	cx, cy := max(3-x, x-12, 0), max(3-y, y-12, 0)
	if cx*cx+cy*cy > 9 {
		return 0
	}
	if dx*dx+dy*dy <= 4.1*4.1 {
		return art.tile
	}
	mx, my := (min(x, 15-x)-0.75)*128/13.5, (y-0.65)*128/13.5
	if trayContains(art.brow[:], mx, my) || trayContains(art.jaw[:], mx, my) {
		return art.mark
	}
	if trayContains(art.eye[:], mx, my) {
		return art.eyes
	}
	return art.tile
}

// appSample draws the Installed apps icon with the installer icon's
// geometry: a full rounded tile and the mark centred with even padding.
func (art *trayArt) appSample(x, y float64) uint32 {
	cx, cy := max(2.5-x, x-13.5, 0), max(2.5-y, y-13.5, 0)
	if cx*cx+cy*cy > 2.5*2.5 {
		return 0
	}
	mx, my := (min(x, 16-x)-2.25)*128/11.5, (y-2)*128/11.6
	if trayContains(art.brow[:], mx, my) || trayContains(art.jaw[:], mx, my) {
		return art.mark
	}
	if trayContains(art.eye[:], mx, my) {
		return art.eyes
	}
	return art.tile
}

// Use the notification icon's same mark and status symbol in the window.
func statusArtwork(glyph trayGlyph, contrast bool, size int, canvas uint32) []uint32 {
	art, ok := trayArtwork(glyph, contrast)
	if !ok {
		return nil
	}
	return artPixels(art, size, canvas)
}

func brandArtwork(contrast bool, size int, canvas uint32) []uint32 {
	art, ok := trayArtwork(trayOffline, contrast)
	if !ok {
		return nil
	}
	art.plain = true
	return artPixels(art, size, canvas)
}

func artPixels(art trayArt, size int, canvas uint32) []uint32 {
	pixels := make([]uint32, size*size)
	for y := range size {
		for x := range size {
			c := art.pixel(x, y, size)
			// art.pixel returns premultiplied components.
			for _, shift := range []uint{0, 8, 16} {
				base := (canvas >> shift & 255) * (255 - c>>24) / 255
				pixels[y*size+x] |= min(255, base+(c>>shift&255)) << shift
			}
		}
	}
	return pixels
}

func statusBlend(a, b uint32, amount float64) uint32 {
	var c uint32
	for _, shift := range []uint{0, 8, 16} {
		c |= uint32(float64(a>>shift&255)*(1-amount)+float64(b>>shift&255)*amount+0.5) << shift
	}
	return c
}

// drawSymbol renders a shape from a 24-point space, so that symbols keep
// their proportions at every size and scale.
func drawSymbol(size int, bg, ink uint32, on func(x, y float64) bool) []uint32 {
	pixels := make([]uint32, size*size)
	for y := range size {
		for x := range size {
			var hits int
			for i := range 4 {
				for j := range 4 {
					px, py := float64(x)+float64(i)/4+0.125, float64(y)+float64(j)/4+0.125
					if on(px*24/float64(size)-12, py*24/float64(size)-12) {
						hits++
					}
				}
			}
			pixels[y*size+x] = statusBlend(bg, ink, float64(hits)/16)
		}
	}
	return pixels
}

// symbolLine reports a point on a line through points with round ends.
func symbolLine(x, y, half float64, points ...float64) bool {
	for i := 0; i+3 < len(points); i += 2 {
		ax, ay := points[i], points[i+1]
		dx, dy := points[i+2]-ax, points[i+3]-ay
		at := 0.0
		if length := dx*dx + dy*dy; length > 0 {
			at = min(max(((x-ax)*dx+(y-ay)*dy)/length, 0), 1)
		}
		if ex, ey := x-ax-at*dx, y-ay-at*dy; ex*ex+ey*ey <= half*half {
			return true
		}
	}
	return false
}

// toneSymbol is a filled disc with a shape of its own for each tone, so the
// meaning does not depend on the colour.
func toneSymbol(tone trayTone, size int, bg, ink uint32) []uint32 {
	return drawSymbol(size, bg, ink, func(x, y float64) bool {
		if x*x+y*y > 11*11 {
			return false
		}
		const half, dot = 1.25, 1.6
		switch tone {
		case toneSuccess: // check mark
			return !symbolLine(x, y, half, -4.6, 0.4, -1.6, 3.6, 4.8, -3.4)
		case toneWaiting: // clock
			return !symbolLine(x, y, half, 0, -5.6, 0, 0.6, 3.8, 3.2)
		case toneRefused: // exclamation mark
			return !symbolLine(x, y, half, 0, -5.4, 0, 1.2) && !symbolLine(x, y, dot, 0, 5.2, 0, 5.2)
		case toneOffline: // stroke, as on the tray icon
			return !symbolLine(x, y, half, -4.4, 4.4, 4.4, -4.4)
		}
		return !symbolLine(x, y, half, -3, -3.2, -2.1, -5.1, 0, -5.9, 2.1, -5.1, 3, -3.2, 2.1, -1.4, 0.4, 0, 0, 1.6) && // question mark
			!symbolLine(x, y, dot, 0, 5.4, 0, 5.4)
	})
}

func chevronSymbol(size int, bg, ink uint32) []uint32 {
	return drawSymbol(size, bg, ink, func(x, y float64) bool { return symbolLine(x, y, 1.6, -8, -4, 0, 4, 8, -4) })
}

// statusGlyph draws a page of the sidebar, or the close button for any other
// number, with the line weight of the text.
func statusGlyph(page, size int, bg, ink uint32) []uint32 {
	const half = 0.9
	ring := func(x, y, r float64) bool {
		d := x*x + y*y
		return d >= (r-half)*(r-half) && d <= (r+half)*(r+half)
	}
	return drawSymbol(size, bg, ink, func(x, y float64) bool {
		switch page {
		case statusOverview:
			return ring(x, y, 10) || symbolLine(x, y, half, -9, 0, -4, 0, -2, -5, 2, 5, 4, 0, 9, 0)
		case statusConnection:
			return ring(x+7, y+7, 2.7) || ring(x-7, y+7, 2.7) || ring(x+7, y-7, 2.7) || ring(x-7, y-7, 2.7) ||
				symbolLine(x, y, half, -4, -4, 4, -4, 4, 4, -4, 4, -4, -4)
		case statusRequests:
			return ring(x-3.5, y-4, 2.8) || symbolLine(x, y, half, 0, 5, -7, 5, -7, -8, 7, -8, 7, 1) ||
				symbolLine(x, y, half, -4, -4, 4, -4) || symbolLine(x, y, half, -4, -1, -1, -1) ||
				symbolLine(x, y, half, 2, 7, 2, 10) || symbolLine(x, y, half, 5, 7, 5, 10)
		case statusSystem:
			return symbolLine(x, y, half, -8, -7, 8, -7, 8, 4, -8, 4, -8, -7) || symbolLine(x, y, half, 0, 4, 0, 8) || symbolLine(x, y, half, -4, 8, 4, 8)
		}
		return symbolLine(x, y, half, -6, -6, 6, 6) || symbolLine(x, y, half, 6, -6, -6, 6)
	})
}

func trayContains(path []trayVertex, x, y float64) bool {
	inside := false
	p := path[len(path)-1]
	for _, q := range path {
		// Cast to the left so the mirrored halves include their shared edge.
		if (p[1] > y) != (q[1] > y) && x > p[0]+(y-p[1])*(q[0]-p[0])/(q[1]-p[1]) {
			inside = !inside
		}
		p = q
	}
	return inside
}

func traySymbol(glyph trayGlyph, x, y float64) bool {
	switch glyph {
	case trayDelivery:
		return trayStroke(x, y, -1.8, 0, -0.5, 1.3) || trayStroke(x, y, -0.5, 1.3, 1.8, -1.3)
	case trayInspect:
		return trayStroke(x, y, -1.8, 0, 1.8, 0)
	case trayOffline:
		return trayStroke(x, y, -1.4, 1.4, 1.4, -1.4)
	case trayAttention:
		return trayStroke(x, y, 0, -2, 0, 0) || x*x+(y-2)*(y-2) <= 0.7*0.7
	}
	return false
}

func trayStroke(x, y, ax, ay, bx, by float64) bool {
	dx, dy := bx-ax, by-ay
	position := min(max(((x-ax)*dx+(y-ay)*dy)/(dx*dx+dy*dy), 0), 1)
	dx, dy = x-(ax+position*dx), y-(ay+position*dy)
	return dx*dx+dy*dy <= 0.7*0.7
}
