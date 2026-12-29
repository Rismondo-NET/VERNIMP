package archtest

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image/png"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func pictureProblems(root fs.FS, used map[string]bool) []string {
	entries, err := fs.ReadDir(root, "docs/images")
	if err != nil {
		return []string{err.Error()}
	}
	var problems []string
	for _, entry := range entries {
		file := "docs/images/" + entry.Name()
		if !used[file] {
			problems = append(problems, file+": unused picture")
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			problems = append(problems, file+": expected a regular PNG of at most 1 MiB")
			continue
		}
		data, err := fs.ReadFile(root, file)
		if err == nil {
			err = checkPicture(data)
		}
		if err != nil {
			problems = append(problems, file+": "+err.Error())
		}
	}
	return problems
}

// The screenshot tool writes truecolour PNGs without ancillary chunks.
// Bound memory before decoding. The decoder checks pixel data and CRCs.
func checkPicture(data []byte) error {
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return err
	}
	// DecodeConfig proved that the file starts with a complete IHDR chunk.
	depth, colour, interlace := data[24], data[25], data[28]
	channels, known := map[byte]int64{2: 3, 6: 4}[colour]
	if depth != 8 || !known || interlace != 0 {
		return fmt.Errorf("expected 8 bit truecolour without interlacing")
	}
	if cfg.Width > 4096 || cfg.Height > 4096 {
		return fmt.Errorf("picture exceeds 4096 pixels per side")
	}
	var pixels []byte
	for rest := data[8:]; len(rest) > 0; {
		if len(rest) < 12 {
			return fmt.Errorf("truncated PNG chunk")
		}
		size := uint64(binary.BigEndian.Uint32(rest)) + 12
		if size > uint64(len(rest)) {
			return fmt.Errorf("invalid PNG chunk length")
		}
		switch string(rest[4:8]) {
		case "IHDR":
		case "IDAT":
			pixels = append(pixels, rest[8:size-4]...)
		case "IEND":
			if size != uint64(len(rest)) {
				return fmt.Errorf("data after IEND")
			}
		default:
			return fmt.Errorf("unexpected PNG chunk %q", rest[4:8])
		}
		rest = rest[size:]
	}
	if _, err = png.Decode(bytes.NewReader(data)); err != nil {
		return err
	}
	// The decoder stops at the last pixel and ignores what follows in IDAT.
	compressed := bytes.NewReader(pixels)
	z, err := zlib.NewReader(compressed)
	if err != nil {
		return err
	}
	size, err := io.Copy(io.Discard, io.LimitReader(z, 1<<28))
	if err != nil {
		return err
	}
	if compressed.Len() != 0 || size != int64(cfg.Height)*(1+int64(cfg.Width)*channels) {
		return fmt.Errorf("data after the last pixel")
	}
	return nil
}

func pngChunk(kind string, data []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	out = append(append(out, kind...), data...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out[4:]))
}

func TestPublicDocsPictures(t *testing.T) {
	const file = "docs/images/one.png"
	data, err := fs.ReadFile(os.DirFS("../.."), "docs/images/overview.png")
	if err == nil {
		err = checkPicture(data)
	}
	if err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Clone(data)
	corrupt[len(data)-1] ^= 1
	metadata := slices.Concat(data[:33], []byte("\x00\x00\x00\x00tEXt\x96B\xc5\x85"), data[33:])
	end := len(data) - 12 // IEND
	hidden := slices.Concat(data[:end], pngChunk("IDAT", []byte("hidden")), data[end:])
	// One pixel, so that an interlaced picture has the same size as a plain one.
	pixel := func(depth, colour, interlace byte, raw int, more ...byte) []byte {
		var packed bytes.Buffer
		z := zlib.NewWriter(&packed)
		if _, err := z.Write(make([]byte, raw)); err != nil || z.Close() != nil {
			t.Fatal(err)
		}
		return slices.Concat(data[:8], pngChunk("IHDR", []byte{0, 0, 0, 1, 0, 0, 0, 1, depth, colour, 0, 0, interlace}),
			pngChunk("IDAT", append(packed.Bytes(), more...)), data[end:])
	}
	const format = "expected 8 bit truecolour"
	for _, tc := range []struct {
		name string
		data []byte
		used bool
		want string
	}{
		{"valid", data, true, ""},
		{"orphan", data, false, "unused picture"},
		{"not a PNG", []byte("GIF89a, not a PNG"), true, "not a PNG file"},
		{"limit", make([]byte, 1<<20+1), true, "at most 1 MiB"},
		{"metadata", metadata, true, "unexpected PNG chunk"},
		{"checksum", corrupt, true, "invalid checksum"},
		{"hidden chunk", hidden, true, "data after the last pixel"},
		{"hidden in the last chunk", pixel(8, 2, 0, 4, 1), true, "data after the last pixel"},
		{"hidden rows", pixel(8, 2, 0, 5), true, "too much pixel data"},
		{"one pixel", pixel(8, 2, 0, 4), true, ""},
		{"one pixel with alpha", pixel(8, 6, 0, 5), true, ""},
		{"interlaced", pixel(8, 2, 1, 4), true, format},
		{"interlaced with alpha", pixel(8, 6, 1, 5), true, format},
		{"grey", pixel(8, 0, 0, 2), true, format},
		{"16 bit", pixel(16, 2, 0, 7), true, format},
		{"trailing", append(bytes.Clone(data), 0), true, "data after IEND"},
	} {
		root := fstest.MapFS{file: {Data: tc.data}}
		problems := pictureProblems(root, map[string]bool{file: tc.used})
		if tc.want == "" && len(problems) != 0 || tc.want != "" && (len(problems) != 1 || !strings.Contains(problems[0], tc.want)) {
			t.Errorf("%s: %v", tc.name, problems)
		}
	}
}
