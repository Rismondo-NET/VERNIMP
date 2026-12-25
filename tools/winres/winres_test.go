package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"
)

const iconPath = "../../worker/windows/setup/installer.ico"

func readIcon(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(iconPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseVersion(t *testing.T) {
	for _, c := range []struct {
		in   string
		want [4]uint16
		pre  bool
	}{
		{"1.4.2", [4]uint16{1, 4, 2, 0}, false},
		{"0.9.17", [4]uint16{0, 9, 17, 0}, false},
		{"65535.65535.65535", [4]uint16{65535, 65535, 65535, 0}, false},
		{"0.0.0-dev.0123456789ab", [4]uint16{}, true},
		{"0.0.0-dev", [4]uint16{}, true},
	} {
		v, err := ParseVersion(c.in)
		if err != nil || v.Numeric != c.want || v.Prerelease != c.pre || v.Text != c.in {
			t.Errorf("ParseVersion(%q) = %+v, %v", c.in, v, err)
		}
	}
	for _, bad := range []string{"", "1.2", "v1.2.3", "01.2.3", "1.2.3.4", "1.2.3-rc1", "65536.0.0", "1.2.999999999",
		"0.0.0-dev.", "0.0.0-dev.a/b", "1.2.3\n"} {
		if _, err := ParseVersion(bad); err == nil {
			t.Errorf("ParseVersion(%q) accepted", bad)
		}
	}
}

// The identity strings follow their sources: the Installed apps entry the
// agent writes and the copyright line of NOTICE.
func TestIdentityMatchesSources(t *testing.T) {
	programs, err := os.ReadFile("../../internal/agent/programs_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"programPublisher": companyName, "programDisplayName": productName, "programComments": comments} {
		m := regexp.MustCompile(name + `\s*=\s*"([^"]*)"`).FindSubmatch(programs)
		if m == nil || string(m[1]) != want {
			t.Errorf("%s in programs_windows.go is %q, resources say %q", name, m, want)
		}
	}
	notice, err := os.ReadFile("../../NOTICE")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(notice, []byte("\n"+legalCopyright+"\n")) {
		t.Errorf("NOTICE does not contain %q", legalCopyright)
	}
}

// resourceTree walks a .rsrc section. rva maps an OffsetToData value at a
// data entry to an offset in sec.
type found struct {
	typ, id, lang uint32
	data          []byte
}

func resourceTree(t *testing.T, sec []byte, rva func(entry int, value uint32) int) []found {
	t.Helper()
	u16 := func(o int) int { return int(binary.LittleEndian.Uint16(sec[o:])) }
	u32 := func(o int) uint32 { return binary.LittleEndian.Uint32(sec[o:]) }
	var out []found
	var walk func(dir, depth int, path []uint32)
	walk = func(dir, depth int, path []uint32) {
		if u16(dir+12) != 0 {
			t.Fatalf("named entries at %d", dir)
		}
		n := u16(dir + 14)
		for i := range n {
			e := dir + 16 + 8*i
			id, off := u32(e), u32(e+4)
			p := append(append([]uint32{}, path...), id)
			if depth < 2 {
				if off&0x80000000 == 0 {
					t.Fatalf("level %d entry is not a directory", depth)
				}
				walk(int(off&^0x80000000), depth+1, p)
				continue
			}
			entry := int(off)
			start := rva(entry, u32(entry))
			size := int(u32(entry + 4))
			out = append(out, found{p[0], p[1], p[2], sec[start : start+size]})
		}
	}
	walk(0, 0, nil)
	return out
}

func decodeUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return strings.TrimRight(string(utf16.Decode(u)), "\x00")
}

type versionBlock struct {
	key      string
	value    []byte
	children []versionBlock
}

func parseVersionBlock(t *testing.T, b []byte) versionBlock {
	t.Helper()
	length := int(binary.LittleEndian.Uint16(b))
	valueLength := int(binary.LittleEndian.Uint16(b[2:]))
	text := binary.LittleEndian.Uint16(b[4:]) == 1
	if length > len(b) || length < 6 {
		t.Fatalf("bad block length %d of %d", length, len(b))
	}
	b = b[:length]
	o := 6
	for binary.LittleEndian.Uint16(b[o:]) != 0 {
		o += 2
	}
	key := decodeUTF16(b[6:o])
	o = (o + 2 + 3) &^ 3
	if text {
		valueLength *= 2
	}
	blk := versionBlock{key: key, value: b[o : o+valueLength]}
	o = (o + valueLength + 3) &^ 3
	for o < length {
		c := parseVersionBlock(t, b[o:])
		blk.children = append(blk.children, c)
		o = (o + int(binary.LittleEndian.Uint16(b[o:])) + 3) &^ 3
	}
	return blk
}

// checkResources verifies the icon group and version information as Windows
// reads them: every icon image byte-identical to the .ico, the group naming
// each image, the fixed version numbers and every string.
func checkResources(t *testing.T, res []found, ico []byte, v Version) {
	t.Helper()
	icons, err := parseICO(ico)
	if err != nil {
		t.Fatal(err)
	}
	var group, ver []byte
	got := map[uint32][]byte{}
	for _, r := range res {
		if r.lang != langID {
			t.Errorf("resource %d/%d has language %#x", r.typ, r.id, r.lang)
		}
		switch r.typ {
		case rtIcon:
			got[r.id] = r.data
		case rtGroupIcon:
			group = r.data
		case rtVersion:
			ver = r.data
		default:
			t.Errorf("unexpected resource type %d", r.typ)
		}
	}
	if len(got) != len(icons) || len(icons) < 6 {
		t.Fatalf("%d icon images, want %d (at least 6)", len(got), len(icons))
	}
	if binary.LittleEndian.Uint16(group[2:]) != 1 || int(binary.LittleEndian.Uint16(group[4:])) != len(icons) {
		t.Fatalf("bad icon group header % x", group[:6])
	}
	sizes := map[int]bool{}
	for i, ic := range icons {
		e := group[6+14*i:]
		id := uint32(binary.LittleEndian.Uint16(e[12:]))
		if !bytes.Equal(got[id], ic.data) || int(binary.LittleEndian.Uint32(e[8:])) != len(ic.data) || e[0] != ic.width {
			t.Errorf("icon %d differs from the .ico image", i)
		}
		w := int(ic.width)
		if w == 0 {
			w = 256
		}
		sizes[w] = true
	}
	for _, s := range []int{16, 24, 32, 48, 64, 256} {
		if !sizes[s] {
			t.Errorf("no %dx%d icon", s, s)
		}
	}

	root := parseVersionBlock(t, ver)
	if root.key != "VS_VERSION_INFO" || len(root.value) != 52 {
		t.Fatalf("bad VS_VERSION_INFO %q %d", root.key, len(root.value))
	}
	f := make([]uint32, 13)
	_ = binary.Read(bytes.NewReader(root.value), binary.LittleEndian, f)
	ms := uint32(v.Numeric[0])<<16 | uint32(v.Numeric[1])
	ls := uint32(v.Numeric[2])<<16 | uint32(v.Numeric[3])
	wantFlags := uint32(0)
	if v.Prerelease {
		wantFlags = 2
	}
	if f[0] != 0xFEEF04BD || f[2] != ms || f[3] != ls || f[4] != ms || f[5] != ls || f[7] != wantFlags || f[8] != 0x40004 || f[9] != 1 || f[11] != 0 || f[12] != 0 {
		t.Errorf("fixed file info %x", f)
	}
	strs := map[string]string{}
	var translation []byte
	for _, c := range root.children {
		switch c.key {
		case "StringFileInfo":
			if len(c.children) != 1 || c.children[0].key != "040904B0" {
				t.Fatalf("string tables %+v", c.children)
			}
			for _, s := range c.children[0].children {
				strs[s.key] = decodeUTF16(s.value)
			}
		case "VarFileInfo":
			translation = c.children[0].value
		}
	}
	if !bytes.Equal(translation, []byte{0x09, 0x04, 0xB0, 0x04}) {
		t.Errorf("translation % x", translation)
	}
	want := map[string]string{
		"CompanyName": "Rismondo NET", "FileDescription": "VERNIMP Agent", "ProductName": "VERNIMP Agent",
		"FileVersion": v.Text, "ProductVersion": v.Text, "InternalName": "vernimp-agent",
		"OriginalFilename": "vernimp-agent.exe", "LegalCopyright": "Copyright 2026 the VERNIMP authors",
		"Comments": "VERNIMP certificate operations for this Windows host",
	}
	if len(strs) != len(want) {
		t.Errorf("strings %v", strs)
	}
	for k, w := range want {
		if strs[k] != w {
			t.Errorf("%s = %q, want %q", k, strs[k], w)
		}
	}
}

func objectResources(t *testing.T, obj []byte) []found {
	t.Helper()
	f, err := pe.NewFile(bytes.NewReader(obj))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Sections) != 1 || f.Sections[0].Name != ".rsrc" || f.TimeDateStamp != 0 {
		t.Fatalf("sections %v timestamp %d", f.Sections, f.TimeDateStamp)
	}
	sec, err := f.Sections[0].Data()
	if err != nil {
		t.Fatal(err)
	}
	relocated := map[int]bool{}
	for _, r := range f.Sections[0].Relocs {
		relocated[int(r.VirtualAddress)] = true
		if r.SymbolTableIndex != 0 {
			t.Errorf("relocation against symbol %d", r.SymbolTableIndex)
		}
	}
	if len(f.COFFSymbols) != 1 || f.COFFSymbols[0].StorageClass != 3 || f.COFFSymbols[0].SectionNumber != 1 {
		t.Fatalf("symbols %+v", f.COFFSymbols)
	}
	return resourceTree(t, sec, func(entry int, value uint32) int {
		if !relocated[entry] {
			t.Fatalf("data entry %d has no relocation", entry)
		}
		return int(value)
	})
}

func TestBuildObject(t *testing.T) {
	ico := readIcon(t)
	for _, text := range []string{"1.4.2", "2.0.17", "0.0.0-dev.0123456789ab"} {
		v, err := ParseVersion(text)
		if err != nil {
			t.Fatal(err)
		}
		for arch, m := range machines {
			obj, err := Build(arch, v, ico)
			if err != nil {
				t.Fatal(err)
			}
			if binary.LittleEndian.Uint16(obj) != m.machine {
				t.Errorf("%s: machine %#x", arch, binary.LittleEndian.Uint16(obj))
			}
			checkResources(t, objectResources(t, obj), ico, v)
			again, _ := Build(arch, v, ico)
			if !bytes.Equal(obj, again) {
				t.Errorf("%s %s: output is not reproducible", arch, text)
			}
		}
	}
	a, _ := Build("amd64", Version{Text: "1.4.2", Numeric: [4]uint16{1, 4, 2}}, ico)
	b, _ := Build("amd64", Version{Text: "1.4.3", Numeric: [4]uint16{1, 4, 3}}, ico)
	if bytes.Equal(a, b) {
		t.Error("the version does not change the object")
	}
}

func TestBuildRefusesBadInput(t *testing.T) {
	ico := readIcon(t)
	v, _ := ParseVersion("1.0.0")
	if _, err := Build("riscv64", v, ico); err == nil {
		t.Error("unknown architecture accepted")
	}
	broken := map[string][]byte{
		"empty":       nil,
		"not an icon": []byte("\x89PNG\r\n\x1a\n...."),
		"cursor type": append([]byte{0, 0, 2, 0}, ico[4:]...),
		"no images":   {0, 0, 1, 0, 0, 0},
		"truncated":   ico[:len(ico)-1],
		"directory":   ico[:6+16*2],
	}
	out := append([]byte{}, ico...)
	binary.LittleEndian.PutUint32(out[6+12:], 2) // first image starts inside the directory
	broken["overlap"] = out
	junk := append([]byte{}, ico...)
	off := binary.LittleEndian.Uint32(junk[6+16+12:])
	copy(junk[off:], "JUNKJUNK")
	broken["unknown image"] = junk
	broken["oversize"] = append(append([]byte{}, ico...), make([]byte, maxIconFile)...)
	for name, b := range broken {
		if _, err := Build("amd64", v, b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRunWritesOnceAndRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "rsrc_windows_amd64.syso")
	if err := run([]string{"-version", "1.4.2", "-icon", iconPath, "-out", out}); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-version", "9.9.9", "-icon", iconPath, "-out", out}); !errors.Is(err, os.ErrExist) {
		t.Errorf("overwrite: %v", err)
	}
	if now, _ := os.ReadFile(out); !bytes.Equal(now, first) {
		t.Error("existing output was changed")
	}
	for _, args := range [][]string{
		{"-version", "1.4", "-icon", iconPath, "-out", filepath.Join(dir, "a.syso")},
		{"-version", "70000.0.0", "-icon", iconPath, "-out", filepath.Join(dir, "b.syso")},
		{"-version", "1.4.2", "-icon", filepath.Join(dir, "missing.ico"), "-out", filepath.Join(dir, "c.syso")},
		{"-version", "1.4.2", "-icon", dir, "-out", filepath.Join(dir, "d.syso")},
		{"-version", "1.4.2", "-icon", iconPath, "-arch", "mips", "-out", filepath.Join(dir, "e.syso")},
		{"-version", "1.4.2", "-icon", iconPath},
	} {
		if err := run(args); err == nil {
			t.Errorf("run %v succeeded", args)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("failed runs left files: %v", entries)
	}
}

// TestLinkedExecutable links the object into a Windows executable with the
// Go toolchain running this test and reads the resources back from the PE
// image, through the section address the linker assigned.
func TestLinkedExecutable(t *testing.T) {
	// go test puts its own toolchain first in PATH. runtime.GOROOT is empty with -trimpath.
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"CGO_ENABLED": "0", "GOFLAGS": "", "GOWORK": "off", "GOPROXY": "off", "GOTOOLCHAIN": "local", "GOOS": "windows"} {
		t.Setenv(k, v)
	}
	ico := readIcon(t)
	for _, c := range []struct{ arch, version string }{{"amd64", "3.1.4"}, {"arm64", "0.0.0-dev.0123456789ab"}} {
		v, _ := ParseVersion(c.version)
		obj, err := Build(c.arch, v, ico)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		files := map[string][]byte{
			"go.mod":                           []byte("module example.invalid/winrestest\n\ngo 1.21\n"),
			"main.go":                          []byte("package main\n\nfunc main() {}\n"),
			"rsrc_windows_" + c.arch + ".syso": obj,
		}
		for name, b := range files {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		exe := filepath.Join(dir, "test.exe")
		t.Setenv("GOARCH", c.arch)
		cmd := exec.CommandContext(t.Context(), goTool, "build", "-trimpath", "-buildvcs=false", "-o", exe, ".")
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: go build: %v\n%s", c.arch, err, out)
		}
		f, err := pe.Open(exe)
		if err != nil {
			t.Fatal(err)
		}
		s := f.Section(".rsrc")
		if s == nil {
			f.Close()
			t.Fatalf("%s: no .rsrc section in the linked executable", c.arch)
		}
		var dirRVA uint32
		switch h := f.OptionalHeader.(type) {
		case *pe.OptionalHeader64:
			dirRVA = h.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress
		case *pe.OptionalHeader32:
			dirRVA = h.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress
		}
		if dirRVA != s.VirtualAddress {
			t.Errorf("%s: resource directory at %#x, section at %#x", c.arch, dirRVA, s.VirtualAddress)
		}
		sec, err := s.Data()
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		checkResources(t, resourceTree(t, sec, func(_ int, value uint32) int { return int(value - s.VirtualAddress) }), ico, v)
	}
}
