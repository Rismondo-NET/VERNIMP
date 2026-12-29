package archtest

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image/png"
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
	if cfg.Width > 4096 || cfg.Height > 4096 {
		return fmt.Errorf("picture exceeds 4096 pixels per side")
	}
	for rest := data[8:]; len(rest) > 0; {
		if len(rest) < 12 {
			return fmt.Errorf("truncated PNG chunk")
		}
		size := uint64(binary.BigEndian.Uint32(rest)) + 12
		if size > uint64(len(rest)) {
			return fmt.Errorf("invalid PNG chunk length")
		}
		switch string(rest[4:8]) {
		case "IHDR", "IDAT":
		case "IEND":
			if size != uint64(len(rest)) {
				return fmt.Errorf("data after IEND")
			}
		default:
			return fmt.Errorf("unexpected PNG chunk %q", rest[4:8])
		}
		rest = rest[size:]
	}
	_, err = png.Decode(bytes.NewReader(data))
	return err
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
		{"trailing", append(bytes.Clone(data), 0), true, "data after IEND"},
	} {
		root := fstest.MapFS{file: {Data: tc.data}}
		problems := pictureProblems(root, map[string]bool{file: tc.used})
		if tc.want == "" && len(problems) != 0 || tc.want != "" && (len(problems) != 1 || !strings.Contains(problems[0], tc.want)) {
			t.Errorf("%s: %v", tc.name, problems)
		}
	}
}
