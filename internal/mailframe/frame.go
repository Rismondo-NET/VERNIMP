// Package mailframe draws every email of VERNIMP in the look of the console.
// It knows no message: whoever sends one fills a Page.
package mailframe

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"html/template"
	"regexp"
	"strings"
)

// Page is one mail. What is empty is left out. The order is the one on screen.
type Page struct {
	Language, Subject string
	// Sender replaces the name and the mark of VERNIMP, for a mail that a
	// service provider sends to a customer.
	Sender *Sender
	Notice string // before everything else, for a test
	Status *Status
	Title  []string
	About  string // the object that the title is about
	Lead   []string
	// Button leads to URL. Without the address of the server the mail says so.
	Button, URL string
	Facts       [][2]string
	Sections    []Section
	Closing     []string
	Said        []string
	Foot        []Foot
}

// Sender is a service provider. Its logo is a PNG, or nil.
type Sender struct {
	Name          string
	Logo          []byte
	Width, Height int
}

// Tones of a status. The word says the same, so the colour is never alone.
const (
	Error   = "error"
	Warning = "warning"
	Success = "success"
	Info    = "info"
)

type Status struct{ Word, Tone string }

type Section struct {
	Title string
	Rows  []Row
	Note  string // what the rows leave out, or that there are none
}

// Row is one object. With a Label the link has a line of its own, otherwise the
// title is the link. Inline continues the title as one sentence.
type Row struct {
	Title, Text, URL, Label string
	Inline                  bool
	More                    []string
}

type Foot struct{ Text, URL, Label string }

var (
	//go:embed frame.html
	source string
	//go:embed mark.png
	mark []byte
)

// tokens are those of the console: web/static/theme.css and brand.css. The
// tests compare them, because a mail cannot load a stylesheet.
func tokens() map[string]string {
	// Word can fall back to a serif font if it does not know the first name, so
	// the list starts with the font that every Windows has.
	font := func(size, line string) string {
		return "font-family:'Segoe UI',Arial,sans-serif;font-size:" + size + ";line-height:" + line
	}
	return map[string]string{
		"paper": "#e7ecf0", "surface": "#ffffff", "line": "#bdc9d5", "ink": "#293540", "muted": "#596875", "link": "#285691",
		"success": "#16713e", "orange": "#8a5900", "red": "#b42336", "info": "#235cba",
		"dark paper": "#0b0e12", "dark surface": "#12161b", "dark line": "#20262e", "dark ink": "#eceff2", "dark muted": "#98a2ad", "dark link": "#a9c4ec",
		"dark success": "#51e286", "dark orange": "#ffc32c", "dark red": "#ff8f8f", "dark info": "#93c0ff",
		"accent": "#b9474f", "accent ink": "#ffffff", "graphite": "#080f14", "white": "#f5f7fa", "radius": "6px",
		"title": font("20px", "1.3"), "section": font("16px", "1.35"), "body": font("15px", "1.5"), "detail": font("14px", "1.45"), "small": font("13px", "1.5"),
	}
}

func dressed(source string) string {
	var pairs []string
	for name, value := range tokens() {
		pairs = append(pairs, "["+name+"]", value)
	}
	return strings.NewReplacer(pairs...).Replace(source)
}

var frame = template.Must(template.New("mail").Funcs(template.FuncMap{"link": link}).Parse(dressed(source)))

// link leaves out what leads nowhere from a mail: without the address of the
// server a link of the console has no host.
func link(url string) string {
	if strings.HasPrefix(url, "https://") {
		return url
	}
	return ""
}

func picture(png []byte) template.URL {
	return template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png))
}

type senderView struct {
	Name          string
	Image         template.URL
	Width, Height int
}

type pageView struct {
	Page
	Sender *senderView
	Mark   template.URL
}

// Size is what the HTML of a mail may have without its picture, which travels as
// a part of its own. Gmail cuts one at 102 KB, and the reader would lose the end.
const Size = 60 << 10

// Fit writes the mail with as many rows of its lists as Size allows. The page
// function gets the most rows that a list may show, and says what it left out.
func Fit(rows int, page func(rows int) Page) (string, error) {
	for ; ; rows /= 2 {
		html, err := page(rows).HTML()
		if sent, _ := Parts(html, ""); err != nil || len(sent) <= Size || rows <= 5 {
			return html, err
		}
	}
}

// HTML writes the mail. It is complete in itself, so a stored copy stays what
// it was. Parts takes the picture out again for the message.
func (p Page) HTML() (string, error) {
	v := pageView{Page: p, Mark: picture(mark)}
	if p.Sender != nil {
		v.Sender = &senderView{Name: p.Sender.Name, Width: p.Sender.Width, Height: p.Sender.Height}
		if len(p.Sender.Logo) > 0 {
			v.Sender.Image = picture(p.Sender.Logo)
		}
	}
	var b bytes.Buffer
	err := frame.Execute(&b, v)
	return b.String(), err
}

// In a text the quotation mark is escaped, so only the frame can write this.
var inline = regexp.MustCompile(`<img src="data:image/png;base64,((?:[A-Za-z0-9+/=]|&#43;)+)"`)

// Parts returns the HTML that refers to its picture by the Content-ID, and the
// picture. Mail programs do not show one that is written into the HTML. A mail
// of an older version has none and stays as it is.
func Parts(html, contentID string) (string, []byte) {
	at := inline.FindStringSubmatchIndex(html)
	if at == nil {
		return html, nil
	}
	png, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(html[at[2]:at[3]], "&#43;", "+")) // the template escapes it
	if err != nil {
		return html, nil
	}
	return html[:at[0]] + `<img src="cid:` + contentID + `"` + html[at[1]:], png
}
