package document

import (
	"io/fs"
	"strings"
	"unicode"

	"golang.org/x/image/font/sfnt"
)

// textFont stands for all weights. They have the same characters.
const textFont = "fonts/Lato-Regular.ttf"

// Missing returns the characters of a text that the font of the reports does not
// have. The PDF writer would leave them out without a word.
func Missing(fonts fs.FS, text string) (string, error) {
	var out strings.Builder
	_, err := replace(fonts, text, func(r rune) { out.WriteRune(r) })
	return out.String(), err
}

// replace writes a question mark for every character without a shape.
func replace(fonts fs.FS, text string, missing func(rune)) (string, error) {
	// Every text font has these.
	if !strings.ContainsFunc(text, func(r rune) bool { return r > unicode.MaxASCII }) {
		return text, nil
	}
	raw, err := fs.ReadFile(fonts, textFont)
	if err != nil {
		return "", err
	}
	font, err := sfnt.Parse(raw)
	if err != nil {
		return "", err
	}
	var buffer sfnt.Buffer
	known := map[rune]bool{}
	return strings.Map(func(r rune) rune {
		if r <= unicode.MaxASCII || !unicode.IsGraphic(r) || unicode.IsSpace(r) {
			return r
		}
		has, seen := known[r]
		if !seen {
			index, glyphErr := font.GlyphIndex(&buffer, r)
			if glyphErr != nil && err == nil {
				err = glyphErr
			}
			has = index != 0
			if known[r] = has; !has {
				missing(r)
			}
		}
		if has {
			return r
		}
		return '?'
	}, text), err
}
