package customer

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"image"
	_ "image/jpeg"
	"image/png"
	"io"
	"regexp"
	"slices"
	"strings"
)

const (
	logoUploadLimit = 512 << 10
	logoStoreLimit  = 1 << 20
	logoMaxWidth    = 1600
	logoMaxHeight   = 1600
)

// cleanLogo turns an upload into bytes this server wrote. Nothing of the
// original file is kept: a raster image is decoded and encoded again, an SVG
// is rebuilt from known drawing elements.
func cleanLogo(upload string) (kind, data string, err error) {
	if upload == "" {
		return "", "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(upload)
	if err != nil {
		return "", "", invalid("the logo could not be read. Choose a PNG, JPEG or SVG file")
	}
	if len(raw) > logoUploadLimit {
		return "", "", invalid("the logo file must be at most 512 KB")
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil || format != "png" && format != "jpeg" {
		out, err := cleanSVG(raw)
		if err != nil {
			return "", "", err
		}
		return "image/svg+xml", base64.StdEncoding.EncodeToString(out), nil
	}
	if config.Width < 1 || config.Height < 1 || config.Width > logoMaxWidth || config.Height > logoMaxHeight {
		return "", "", invalid("the logo must be at most %d × %d pixels", logoMaxWidth, logoMaxHeight)
	}
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return "", "", invalid("the logo file is damaged. Export it again as PNG, JPEG or SVG")
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return "", "", err
	}
	if out.Len() > logoStoreLimit {
		return "", "", invalid("the logo is too detailed. Use a smaller image or an SVG file")
	}
	return "image/png", base64.StdEncoding.EncodeToString(out.Bytes()), nil
}

const svgSpace = "http://www.w3.org/2000/svg"

var (
	svgElements = strings.Fields(`svg g path rect circle ellipse line polyline polygon title desc defs linearGradient radialGradient stop clipPath`)
	svgPaint    = strings.Fields(`fill fill-opacity fill-rule stroke stroke-width stroke-linecap stroke-linejoin stroke-miterlimit stroke-dasharray
		stroke-dashoffset stroke-opacity opacity stop-color stop-opacity clip-path clip-rule`)
	svgGeometry = strings.Fields(`id viewBox preserveAspectRatio transform d x y x1 y1 x2 y2 cx cy r rx ry fx fy width height points offset
		gradientUnits gradientTransform spreadMethod clipPathUnits`)
	svgKnown     = slices.Concat(svgGeometry, svgPaint)
	svgValue     = regexp.MustCompile(`^[-\w#%.,+() \t\r\n]*$`)
	svgID        = regexp.MustCompile(`^[A-Za-z][-\w.]*$`)
	svgReference = regexp.MustCompile(`^url\(#([A-Za-z][-\w.]*)\)$`)
	svgLength    = regexp.MustCompile(`^(\d+(?:\.\d+)?)(?:px)?$`)
)

// cleanSVG rejects what could run code or load a resource and leaves out what
// it does not know, such as an editor's metadata.
func cleanSVG(raw []byte) ([]byte, error) {
	unreadable := invalid("the logo could not be read. Choose a PNG, JPEG or SVG file")
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	var out bytes.Buffer
	var open []string
	elements, drawn := 0, false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, unreadable
		}
		switch t := token.(type) {
		case xml.Directive:
			return nil, invalid("the SVG logo must not contain a document type or entities")
		case xml.StartElement:
			if len(open) == 0 && (elements > 0 || t.Name.Local != "svg") || len(open) > 32 {
				return nil, unreadable
			}
			if elements++; elements > 5000 {
				return nil, invalid("the SVG logo is too detailed")
			}
			foreign := t.Name.Space != svgSpace && t.Name.Space != ""
			if foreign && len(open) > 0 || t.Name.Local == "metadata" {
				if err := decoder.Skip(); err != nil {
					return nil, unreadable
				}
				continue
			}
			if foreign || !slices.Contains(svgElements, t.Name.Local) {
				return nil, invalid("the SVG logo contains <%s>. Export it as plain shapes without scripts, styles, text or embedded images", clip(t.Name.Local))
			}
			attrs, err := svgAttributes(t, len(open) == 0)
			if err != nil {
				return nil, err
			}
			out.WriteString("<" + t.Name.Local + attrs + ">")
			open = append(open, t.Name.Local)
			drawn = drawn || slices.Contains([]string{"path", "rect", "circle", "ellipse", "line", "polyline", "polygon"}, t.Name.Local)
		case xml.EndElement:
			// The decoder has already matched the pair.
			out.WriteString("</" + t.Name.Local + ">")
			open = open[:len(open)-1]
		case xml.CharData:
			if n := len(open); n > 0 && (open[n-1] == "title" || open[n-1] == "desc") {
				if err := xml.EscapeText(&out, t); err != nil {
					return nil, err
				}
			}
		}
	}
	if !drawn || len(open) > 0 {
		return nil, unreadable
	}
	return out.Bytes(), nil
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40]
	}
	return s
}

func svgAttributes(t xml.StartElement, root bool) (string, error) {
	values := map[string]string{}
	set := func(name, value string, known []string) error {
		if !slices.Contains(known, name) {
			return nil
		}
		value = strings.TrimSpace(value)
		if ref := svgReference.FindStringSubmatch(value); ref != nil {
			values[name] = "url(#logo-" + ref[1] + ")"
			return nil
		}
		if strings.Contains(strings.ToLower(value), "url") || !svgValue.MatchString(value) {
			return invalid("the SVG logo must not refer to other files")
		}
		if name == "id" {
			if !svgID.MatchString(value) {
				return nil
			}
			value = "logo-" + value
		}
		values[name] = value
		return nil
	}
	var style string
	for _, a := range t.Attr {
		name := a.Name.Local
		if strings.HasPrefix(strings.ToLower(name), "on") || name == "href" || name == "src" {
			return "", invalid("the SVG logo must not contain links or event handlers")
		}
		if a.Name.Space != "" {
			continue
		}
		if name == "style" {
			style = a.Value
			continue
		}
		if err := set(name, a.Value, svgKnown); err != nil {
			return "", err
		}
	}
	for declaration := range strings.SplitSeq(style, ";") {
		name, value, _ := strings.Cut(declaration, ":")
		if err := set(strings.TrimSpace(name), value, svgPaint); err != nil {
			return "", err
		}
	}
	prefix := ""
	if root {
		prefix = ` xmlns="` + svgSpace + `"`
		if values["viewBox"] == "" {
			w, h := svgLength.FindStringSubmatch(values["width"]), svgLength.FindStringSubmatch(values["height"])
			if w == nil || h == nil {
				return "", invalid("the SVG logo needs a viewBox")
			}
			values["viewBox"] = "0 0 " + w[1] + " " + h[1]
		}
		// The report decides the size.
		delete(values, "width")
		delete(values, "height")
	}
	var out strings.Builder
	out.WriteString(prefix)
	for _, name := range svgKnown {
		if value, ok := values[name]; ok {
			// svgValue admits no character that could end the attribute.
			out.WriteString(` ` + name + `="` + value + `"`)
		}
	}
	return out.String(), nil
}
