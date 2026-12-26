package customer

import (
	_ "embed"
	"html/template"
	"strings"
)

//go:embed mail.html
var mailSource string

var mailPage = template.Must(template.New("mail").Parse(mailSource))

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
	var html, text strings.Builder
	if err := mailPage.Execute(&html, v); err != nil {
		return Mail{}, err
	}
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
	return Mail{Subject: v.Subject, Text: text.String(), HTML: html.String()}, nil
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
