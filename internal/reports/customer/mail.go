package customer

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"slices"
	"strings"

	"golang.org/x/image/draw"

	"github.com/Rismondo-NET/VERNIMP/internal/mailframe"
)

// Mail is page 1 in words. The graphic is in the attached PDF.
type Mail struct{ Subject, Text, HTML string }

type mailView struct {
	Language, Subject, Test   string
	Head, Lead, Message, Said []string
	AsksTitle                 string
	Asks                      [][2]string
	Sender, Contact           string
}

func (r *Report) Mail(test bool) (Mail, error) {
	say := r.say()
	states, asked := r.head()
	v := mailView{Language: r.Language, Head: []string{strings.Join(states, " ")}, AsksTitle: say.asksTitle(), Sender: r.sender(), Contact: r.contact(),
		Said: []string{r.T("mail.attached")}, Message: strings.FieldsFunc(r.Note.Message, func(c rune) bool { return c == '\n' })}
	if r.Provider.Email != "" {
		v.Said = append(v.Said, r.T("mail.reply"))
	}
	about := states[0]
	if asked != "" {
		v.Head = append(v.Head, asked)
	}
	if len(r.Asks) > 0 {
		about = asked
	}
	v.Subject = say.document() + " " + say.label(r.Period) + ": " + strings.TrimSuffix(about, ".")
	if test {
		v.Test, v.Subject = r.T("mail.test"), "TEST: "+v.Subject
	}
	// The first paragraph explains an interruption. In a good month the
	// headline has said everything.
	if lead := r.lead(); len(r.Down) > 0 && len(lead) > 0 {
		var b strings.Builder
		for _, s := range lead[0] {
			b.WriteString(s.Text)
		}
		v.Lead = append(v.Lead, b.String())
	}
	if r.Devices.Total > 0 {
		v.Lead = append(v.Lead, r.deviceLine())
	}
	for _, a := range r.Asks {
		v.Asks = append(v.Asks, [2]string{up(say.by(a.By)) + ": " + a.What, a.Why})
	}
	html, err := mailframe.Fit(len(v.Asks), func(rows int) mailframe.Page { return r.mailPage(v, rows) })
	if err != nil {
		return Mail{}, err
	}
	var text strings.Builder
	paragraph := func(lines ...string) {
		if len(lines) > 0 {
			text.WriteString(strings.Join(lines, "\n") + "\n\n")
		}
	}
	if test {
		paragraph(v.Test)
	}
	paragraph(v.Head...)
	paragraph(v.Lead...)
	paragraph(v.Message...)
	if len(v.Asks) > 0 {
		lines := []string{strings.ToUpper(v.AsksTitle)}
		for _, a := range v.Asks {
			lines = append(lines, "* "+a[0], "  "+a[1])
		}
		paragraph(lines...)
	}
	paragraph(v.Said...)
	text.WriteString(v.Sender + "\n")
	if v.Contact != "" {
		text.WriteString(v.Contact + "\n")
	}
	return Mail{Subject: v.Subject, Text: text.String(), HTML: html}, nil
}

// mailPage is the mail in the frame that every mail has, with the name and the
// logo of the provider in place of those of VERNIMP. The text and the report have every ask.
func (r *Report) mailPage(v mailView, rows int) mailframe.Page {
	p := mailframe.Page{Language: v.Language, Subject: v.Subject, Sender: r.mailSender(), Notice: v.Test, Title: v.Head, Lead: slices.Concat(v.Lead, v.Message), Said: v.Said, Foot: []mailframe.Foot{{Text: v.Sender}}}
	if len(v.Asks) > 0 {
		s := mailframe.Section{Title: v.AsksTitle}
		if n := len(v.Asks) - rows; n > 0 {
			s.Note = r.T("mail.more", n)
			v.Asks = v.Asks[:rows]
		}
		for _, a := range v.Asks {
			s.Rows = append(s.Rows, mailframe.Row{Title: a[0], Text: a[1]})
		}
		p.Sections = []mailframe.Section{s}
	}
	if v.Contact != "" {
		p.Foot = append(p.Foot, mailframe.Foot{Text: v.Contact})
	}
	return p
}

// The logo has the size that it has in the report, with twice the pixels.
const mailLogoScale = 2

// mailSender leaves out a logo that a mail cannot show: common mail programs
// draw no SVG. The name is always there.
func (r *Report) mailSender() *mailframe.Sender {
	out := &mailframe.Sender{Name: r.sender()}
	if r.Provider.LogoType != "image/png" {
		return out
	}
	raw, err := base64.StdEncoding.DecodeString(r.Provider.Logo)
	if err != nil {
		return out
	}
	logo, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		return out
	}
	width, height := logoSize(float64(logo.Bounds().Dx()), float64(logo.Bounds().Dy()))
	small := image.NewNRGBA(image.Rect(0, 0, width*mailLogoScale, height*mailLogoScale))
	draw.CatmullRom.Scale(small, small.Bounds(), logo, logo.Bounds(), draw.Src, nil)
	var b bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&b, small); err != nil {
		return out
	}
	out.Logo, out.Width, out.Height = b.Bytes(), width, height
	return out
}

func (r *Report) sender() string {
	if r.Provider.Name == "" && r.Own {
		return "VERNIMP"
	}
	if r.Provider.Name == "" {
		return r.Customer
	}
	return r.Provider.Name
}
