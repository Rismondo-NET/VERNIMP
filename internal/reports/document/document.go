// Package document turns a finished report page into a PDF file. It fetches
// nothing: the fonts are part of the program and every address is refused.
package document

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/carlos7ags/folio/document"
	"github.com/carlos7ags/folio/html"
	"github.com/carlos7ags/folio/layout"
)

// Limits for one document. The largest list, 10,000 certificates, stays below.
const (
	Timeout     = 30 * time.Second // For all attempts together.
	maxElements = 500_000
	maxDepth    = 40
	maxAssets   = 8 << 20
)

// The page tree of the file says how many sheets it has.
var pages = regexp.MustCompile(`/Type /Pages[^>]*/Count (\d+)`)

// ErrTimeout says that the document took too long.
var ErrTimeout = errors.New("the PDF file could not be written in time")

// Page describes the sheet around the page.
type Page struct {
	Paper string // a4 or letter
	Title string
	// Left and the page number form the last line of every sheet.
	Left, Page, Of string
	Created        time.Time
}

const sheet = `@page{margin:%dpx 64px %dpx;` +
	`@bottom-left{content:"left";font-size:12px;color:#52616e;white-space:nowrap}` +
	`@bottom-right{content:"right";font-size:12px;color:#52616e;white-space:nowrap}}`

// Style is what the style element of the page needs besides the stylesheet.
func Style(paper string) string {
	top, bottom := 40, 60
	if paper == "letter" {
		top, bottom = 32, 52
	}
	return fmt.Sprintf(sheet, top, bottom)
}

func refuse(string) error { return errors.New("a report does not fetch anything") }

// Write returns the PDF and its number of sheets. The page must be complete
// HTML whose texts are escaped. fonts holds the files that its stylesheet names.
// The caller sets the deadline.
func Write(ctx context.Context, page string, fonts fs.FS, p Page) ([]byte, int, error) {
	page, err := replace(fonts, page, func(rune) {})
	if err != nil {
		return nil, 0, err
	}
	if p.Left, err = replace(fonts, p.Left, func(rune) {}); err != nil {
		return nil, 0, err
	}
	size := document.PageSizeA4
	if p.Paper == "letter" {
		size = document.PageSizeLetter
	}
	result, err := html.ConvertFullWithContext(ctx, page, &html.Options{
		BaseFS: fonts, PageWidth: size.Width, PageHeight: size.Height, NoSystemFonts: true, StrictAssets: true, URLPolicy: refuse,
		MaxElements: maxElements, MaxDepth: maxDepth, MaxTotalAssetBytes: maxAssets, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		return nil, 0, late(ctx, err)
	}
	if result.PageConfig == nil {
		return nil, 0, errors.New("the page has no sheet")
	}
	// The texts are set here and not in the stylesheet, where a quotation mark
	// in an address could end them.
	for name, text := range map[string]string{"bottom-left": plain(p.Left), "bottom-right": plain(p.Page) + layout.CounterPlaceholder("page", "") + plain(p.Of) + layout.CounterPlaceholder("pages", "")} {
		box, ok := result.PageConfig.MarginBoxes[name]
		if !ok {
			return nil, 0, errors.New("the page has no last line")
		}
		box.Content = text
		result.PageConfig.MarginBoxes[name] = box
	}
	doc := document.NewDocument(size)
	doc.SetTagged(true)
	doc.Info.Title, doc.Info.Producer, doc.Info.CreationDate, doc.Info.ModDate = p.Title, "VERNIMP", p.Created, p.Created
	if err := doc.AddConvertResult(result); err != nil {
		return nil, 0, err
	}
	var out bytes.Buffer
	if _, err := doc.WriteToWithContext(ctx, &out, document.WriteOptions{}); err != nil {
		return nil, 0, late(ctx, err)
	}
	count := pages.FindSubmatch(out.Bytes())
	if count == nil {
		return nil, 0, errors.New("the PDF file has no pages")
	}
	n, err := strconv.Atoi(string(count[1]))
	return out.Bytes(), n, err
}

func late(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrTimeout
	}
	return err
}

// plain keeps the writer from reading an address as one of its placeholders.
func plain(s string) string { return strings.NewReplacer("{", "(", "}", ")").Replace(s) }
