package mailframe

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "web", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var declaration = regexp.MustCompile(`(--[\w-]+):\s*([^;]+);`)

// block reads the declarations of the first rule with this selector.
func block(t *testing.T, sheet, selector string) map[string]string {
	t.Helper()
	_, rest, found := strings.Cut(sheet, "\n"+selector+" {\n")
	body, _, closed := strings.Cut(rest, "\n}")
	if !found || !closed {
		t.Fatalf("no rule %s", selector)
	}
	out := map[string]string{}
	for _, d := range declaration.FindAllStringSubmatch(body, -1) {
		out[d[1]] = d[2]
	}
	return out
}

// console is what the console shows in light and in dark.
func console(t *testing.T) (light, dark func(string) string) {
	theme, brand := read(t, "static/theme.css"), block(t, "\n"+read(t, "static/brand.css"), ":root")
	base, day := block(t, "\n"+theme, ":root"), block(t, "\n"+theme, ":root[data-theme='light']")
	resolver := func(sheets ...map[string]string) func(string) string {
		return func(name string) string {
			value := "var(" + name + ")"
			for range 5 {
				inner, isVar := strings.CutPrefix(value, "var(")
				if !isVar {
					return value
				}
				name := strings.TrimSuffix(inner, ")")
				value = ""
				for _, s := range sheets {
					if value = s[name]; value != "" {
						break
					}
				}
			}
			return value
		}
	}
	return resolver(day, base, brand), resolver(base, brand)
}

// A mail cannot load the stylesheet of the console, so it repeats the values.
// Whoever changes one there changes it here.
func TestMailHasTheColoursOfTheConsole(t *testing.T) {
	light, dark := console(t)
	have := tokens()
	want := map[string]string{"radius": light("--card-radius"), "accent": light("--accent"), "accent ink": light("--accent-ink"),
		"graphite": light("--brand-graphite"), "white": light("--brand-white")}
	for _, name := range []string{"paper", "surface", "line", "ink", "muted", "link", "success", "orange", "red", "info"} {
		want[name], want["dark "+name] = light("--"+name), dark("--"+name)
	}
	// The button is the same in both.
	if dark("--accent") != want["accent"] || dark("--accent-ink") != want["accent ink"] {
		t.Error("the button of the console has another colour in dark")
	}
	fonts := map[string]bool{"title": true, "section": true, "body": true, "detail": true, "small": true}
	for name, value := range have {
		if !fonts[name] && (want[name] == "" || value != want[name]) {
			t.Errorf("%s is %s in the mail and %q in the console", name, value, want[name])
		}
	}
	for name := range want {
		if have[name] == "" {
			t.Errorf("the mail has no %s", name)
		}
	}
	// The console names the variable font of Windows 11 first and falls back to the font of the system.
	// Word shows the mails of Outlook and needs font names it knows.
	family := strings.Replace(strings.TrimPrefix(light("--font-ui"), "'Segoe UI Variable', "), "system-ui", "Arial", 1)
	for name := range fonts {
		if !strings.Contains(have[name], "font-family:"+strings.ReplaceAll(family, ", ", ",")+";") {
			t.Errorf("%s has another font than %s", name, family)
		}
	}
	// A colour outside the list would drift unseen.
	if loose := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|rgba?\(|gradient|url\(|@import|https?:`).FindAllString(strings.ReplaceAll(source, "&#9679;", ""), -1); loose != nil {
		t.Errorf("frame.html has %q", loose)
	}
	if left := regexp.MustCompile(`\[[a-z ]+\]`).FindString(dressed(source)); left != "" {
		t.Errorf("%s has no value", left)
	}
}

func luminance(t *testing.T, hex string) float64 {
	t.Helper()
	var rgb [3]uint8
	if _, err := fmt.Sscanf(hex, "#%02x%02x%02x", &rgb[0], &rgb[1], &rgb[2]); err != nil {
		t.Fatalf("%q: %v", hex, err)
	}
	sum := 0.0
	for i, weight := range []float64{0.2126, 0.7152, 0.0722} {
		c := float64(rgb[i]) / 255
		if c <= 0.03928 {
			c /= 12.92
		} else {
			c = math.Pow((c+0.055)/1.055, 2.4)
		}
		sum += weight * c
	}
	return sum
}

func TestMailContrast(t *testing.T) {
	have := tokens()
	check := func(ink, ground string, least float64) {
		a, b := luminance(t, have[ink]), luminance(t, have[ground])
		ratio := (max(a, b) + 0.05) / (min(a, b) + 0.05)
		t.Logf("| %s %s | %s %s | %.2f |", ink, have[ink], ground, have[ground], ratio)
		if ratio < least {
			t.Errorf("%s on %s has %.2f, needs %.1f", ink, ground, ratio, least)
		}
	}
	for _, mode := range []string{"", "dark "} {
		for _, ink := range []string{"ink", "muted", "link", "success", "orange", "red", "info"} {
			check(mode+ink, mode+"surface", 4.5)
		}
	}
	check("accent ink", "accent", 4.5)
	check("white", "graphite", 4.5)
	// Half of the word mark. A logo has no minimum; as large bold text it would be 3.
	check("accent", "graphite", 3)
}

// The mark is the one of web/brand, small and on the colour of the header.
func TestMarkIsTheOneOfTheBrand(t *testing.T) {
	large, err := png.Decode(strings.NewReader(read(t, "brand/mark-dark-512.png")))
	if err != nil {
		t.Fatal(err)
	}
	small, err := png.Decode(bytes.NewReader(mark))
	if err != nil {
		t.Fatal(err)
	}
	if small.Bounds().Dx() != 64 || small.Bounds().Dy() != 64 || len(mark) > 5<<10 {
		t.Fatalf("%v, %d bytes", small.Bounds(), len(mark))
	}
	ground := color.NRGBA{0x08, 0x0f, 0x14, 0xff}
	total := 0.0
	for y := range 64 {
		for x := range 64 {
			var sum [3]float64
			for i := range 64 {
				c := color.NRGBAModel.Convert(large.At(x*8+i%8, y*8+i/8)).(color.NRGBA)
				a := float64(c.A) / 255
				for k, v := range [3][2]uint8{{c.R, ground.R}, {c.G, ground.G}, {c.B, ground.B}} {
					sum[k] += (float64(v[0])*a + float64(v[1])*(1-a)) / 64
				}
			}
			c := color.NRGBAModel.Convert(small.At(x, y)).(color.NRGBA)
			total += (math.Abs(sum[0]-float64(c.R)) + math.Abs(sum[1]-float64(c.G)) + math.Abs(sum[2]-float64(c.B))) / 3
		}
	}
	if mean := total / (64 * 64); mean > 4 {
		t.Errorf("mark.png differs from mark-dark-512.png by %.1f of 255 on average", mean)
	}
}

func TestPartsTakesOnlyThePictureOfTheFrame(t *testing.T) {
	text := `<img src="data:image/png;base64,AAAA"`
	html, err := Page{Title: []string{text}, Lead: []string{text}, Foot: []Foot{{Text: text}}}.HTML()
	if err != nil {
		t.Fatal(err)
	}
	got, picture := Parts(html, "logo.1@example.test")
	if !bytes.Equal(picture, mark) || strings.Count(got, "<img") != 1 || !strings.Contains(got, `<img src="cid:logo.1@example.test" width="32" height="32" alt="Logo"`) || strings.Contains(got, base64.StdEncoding.EncodeToString(mark)) {
		t.Fatal(got)
	}
	for _, old := range []string{"", "<p>A mail of an older version</p>", `<img src="data:image/png;base64,A"`} {
		if got, picture := Parts(old, "x"); got != old || picture != nil {
			t.Errorf("%q became %q", old, got)
		}
	}
}

func TestSenderReplacesTheBrand(t *testing.T) {
	for name, sender := range map[string]*Sender{"without a logo": {Name: "Example Services"}, "with a logo": {Name: "Example Services", Logo: mark, Width: 34, Height: 34}} {
		html, err := Page{Title: []string{"x"}, Sender: sender}.HTML()
		if err != nil {
			t.Fatal(err)
		}
		_, picture := Parts(html, "x")
		if strings.Contains(html, "VERN") || !strings.Contains(html, "Example Services") || (picture != nil) != (sender.Logo != nil) {
			t.Errorf("%s:\n%s", name, html)
		}
	}
}

func TestLinksNeedTheAddressOfTheServer(t *testing.T) {
	for url, linked := range map[string]bool{"https://vernimp.example.test/#alerts": true, "/#alerts": false, "": false, "javascript:alert(1)": false, "http://vernimp.example.test/": false} {
		html, err := Page{Title: []string{"x"}, Button: "Open alerts", URL: url, Sections: []Section{{Rows: []Row{{Title: "row", URL: url}}}}}.HTML()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(html, "<a ") != linked || strings.Contains(html, "This mail has no links") == linked || strings.Contains(html, "javascript") {
			t.Errorf("%q:\n%s", url, html)
		}
	}
}

// A detailed logo takes no rows away, because it is not in the HTML that is sent.
func TestFitCountsWhatIsSent(t *testing.T) {
	for name, tc := range map[string]struct{ logo, text, rows int }{"large logo": {2 * Size, 10, 20}, "long rows": {10, Size / 12, 10}} {
		html, err := Fit(20, func(rows int) Page {
			s := Section{}
			for range rows {
				s.Rows = append(s.Rows, Row{Title: "row", Text: strings.Repeat("a", tc.text)})
			}
			return Page{Sender: &Sender{Name: "Example", Logo: make([]byte, tc.logo), Width: 10, Height: 10}, Sections: []Section{s}}
		})
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(html, "<strong>row</strong>"); n != tc.rows {
			t.Errorf("%s: %d rows", name, n)
		}
	}
}
