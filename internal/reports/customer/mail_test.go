package customer

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/mailframe"
)

func wideLogo(t *testing.T) string {
	t.Helper()
	logo := image.NewNRGBA(image.Rect(0, 0, 600, 120))
	for y := range 120 {
		for x := range 600 {
			if x < 120 || y > 40 && y < 80 {
				logo.SetNRGBA(x, y, color.NRGBA{0x1f, 0x5a, 0x48, 0xff})
			}
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, logo); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

// The mail to a customer has the common frame and is the provider's own.
func TestMailIsTheOneOfTheProvider(t *testing.T) {
	t.Parallel()
	svg := base64.StdEncoding.EncodeToString([]byte(`<svg viewBox="0 0 200 40"></svg>`))
	for name, tc := range map[string]struct {
		language, kind, logo string
		test, shown          bool
	}{
		"customer-en":      {language: "en"},
		"customer-de":      {language: "de"},
		"customer-logo-en": {language: "en", kind: "image/png", logo: wideLogo(t), shown: true},
		"customer-test-de": {language: "de", kind: "image/png", logo: wideLogo(t), shown: true, test: true},
		"customer-svg":     {language: "en", kind: "image/svg+xml", logo: svg}, // mail programs draw none
		"customer-damaged": {language: "en", kind: "image/png", logo: "bm8="},
	} {
		r := sample(t, tc.language, "a4", 3).broken("portal.example.test", "The agent had stopped.")
		r.Provider.LogoType, r.Provider.Logo = tc.kind, tc.logo
		r.Note.Message = "We wish you a quiet start into the new year."
		m, err := r.Mail(tc.test)
		if err != nil {
			t.Fatal(err)
		}
		// For a person to look at: go test -artifacts.
		if err := os.WriteFile(filepath.Join(t.ArtifactDir(), name+".html"), []byte(m.HTML), 0o644); err != nil {
			t.Fatal(err)
		}
		html, logo := mailframe.Parts(m.HTML, "logo@example.test")
		if (logo != nil) != tc.shown || strings.Contains(html, `width="150" height="30"`) != tc.shown {
			t.Errorf("%s: a logo of %d bytes", name, len(logo))
		}
		if tc.shown {
			if c, err := png.DecodeConfig(bytes.NewReader(logo)); err != nil || c.Width != 300 || c.Height != 60 {
				t.Errorf("%s: %+v, %v", name, c, err)
			}
		}
		if !strings.Contains(html, `<html lang="`+tc.language+`">`) || !strings.Contains(html, "<strong>Alpenblick IT Services</strong>") {
			t.Errorf("%s:\n%s", name, html)
		}
		for _, never := range []string{"VERN", "IMP<", "#080f14", "https://", "http://", "This mail has no links"} {
			if strings.Contains(html, never) {
				t.Errorf("%s has %s", name, never)
			}
		}
	}
}

// Gmail cuts a long mail. The text keeps every ask, as the attached report does.
func TestMailWithManyAsksIsNotCut(t *testing.T) {
	t.Parallel()
	for language, more := range map[string]string{"en": "And %d more. The attached report has all of them.", "de": "Und %d weitere. Im beigefügten Bericht stehen alle."} {
		r := sample(t, language, "a4", 3)
		r.Provider.LogoType, r.Provider.Logo = "image/png", wideLogo(t)
		r.Asks = nil
		for i := range 280 {
			r.Asks = append(r.Asks, Ask{What: fmt.Sprintf("Renew the certificate of service-%03d.example.test", i), Why: strings.Repeat("The certificate is yours. ", 4), Name: "x"})
		}
		m, err := r.Mail(false)
		if err != nil {
			t.Fatal(err)
		}
		shown := strings.Count(m.HTML, "Renew the certificate of service-")
		if sent, _ := mailframe.Parts(m.HTML, "x"); len(sent) > mailframe.Size || shown < 5 || !strings.Contains(m.HTML, fmt.Sprintf(more, 280-shown)) || !strings.Contains(m.HTML, r.T("mail.attached")) {
			t.Errorf("%s: %d bytes with %d asks", language, len(m.HTML), shown)
		}
		if n := strings.Count(m.Text, "Renew the certificate of service-"); n != 280 {
			t.Errorf("%s: the text has %d asks", language, n)
		}
	}
}
