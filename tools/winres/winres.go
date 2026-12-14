package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"unicode/utf16"
)

// The identity the Windows agent shows in Explorer, Task Manager and the
// installer payload. CompanyName and ProductName match the Installed apps
// entry the agent writes (Publisher and DisplayName); LegalCopyright matches
// NOTICE. Tests hold these to their sources.
const (
	companyName      = "Rismondo NET"
	productName      = "VERNIMP Agent"
	fileDescription  = "VERNIMP Agent"
	comments         = "VERNIMP certificate operations for this Windows host"
	legalCopyright   = "Copyright 2026 the VERNIMP authors"
	internalName     = "vernimp-agent"
	originalFilename = "vernimp-agent.exe"

	// en-US, Unicode (UTF-16LE) string table.
	langID   = 0x0409
	codePage = 0x04B0

	maxIconFile = 1 << 20
)

// Resource types (winuser.h).
const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
)

// COFF machine types and the image-relative 32-bit relocation of each.
var machines = map[string]struct {
	machine uint16
	reloc   uint16
}{
	"amd64": {0x8664, 0x0003}, // IMAGE_REL_AMD64_ADDR32NB
	"arm64": {0xAA64, 0x0002}, // IMAGE_REL_ARM64_ADDR32NB
	"386":   {0x014C, 0x0007}, // IMAGE_REL_I386_DIR32NB
}

// Version is the numeric and textual version of one agent build.
type Version struct {
	Text       string    // as the agent reports it, e.g. 1.4.2 or 0.0.0-dev.0123456789ab
	Numeric    [4]uint16 // FILEVERSION and PRODUCTVERSION
	Prerelease bool
}

var (
	releaseVersion = regexp.MustCompile(`\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\z`)
	devVersion     = regexp.MustCompile(`\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})-dev(\.[0-9A-Za-z]{1,40})?\z`)
)

// ParseVersion accepts the agent versions tools/package.ps1 produces: a
// release X.Y.Z, or a development build X.Y.Z-dev.<id>. Each part must fit
// the 16-bit fields of VS_FIXEDFILEINFO; the fourth field is always 0.
// A development build carries VS_FF_PRERELEASE and its full text.
func ParseVersion(text string) (Version, error) {
	m := releaseVersion.FindStringSubmatch(text)
	pre := false
	if m == nil {
		m = devVersion.FindStringSubmatch(text)
		pre = true
	}
	if m == nil {
		return Version{}, fmt.Errorf("agent version %q is neither X.Y.Z nor X.Y.Z-dev.<id>", text)
	}
	v := Version{Text: text, Prerelease: pre}
	for i := range 3 {
		n, err := strconv.ParseUint(m[i+1], 10, 32)
		if err != nil || n > 0xFFFF {
			return Version{}, fmt.Errorf("agent version %q: part %s does not fit a Windows version field (0-65535)", text, m[i+1])
		}
		v.Numeric[i] = uint16(n)
	}
	return v, nil
}

// Icon is one image of an .ico file.
type icon struct {
	width, height, colors uint8
	planes, bitCount      uint16
	data                  []byte
}

// parseICO reads an .ico file without changing its images. Every entry must
// lie inside the file; PNG and DIB images are both kept as they are.
func parseICO(b []byte) ([]icon, error) {
	if len(b) > maxIconFile {
		return nil, errors.New("icon file is larger than 1 MiB")
	}
	if len(b) < 6 || binary.LittleEndian.Uint16(b[0:]) != 0 || binary.LittleEndian.Uint16(b[2:]) != 1 {
		return nil, errors.New("not an .ico file")
	}
	n := int(binary.LittleEndian.Uint16(b[4:]))
	if n == 0 || n > 64 || len(b) < 6+16*n {
		return nil, errors.New("icon directory is empty or truncated")
	}
	out := make([]icon, 0, n)
	for i := range n {
		e := b[6+16*i:]
		size := binary.LittleEndian.Uint32(e[8:])
		off := binary.LittleEndian.Uint32(e[12:])
		if size < 8 || uint64(off)+uint64(size) > uint64(len(b)) || off < uint32(6+16*n) {
			return nil, fmt.Errorf("icon image %d lies outside the file", i+1)
		}
		img := b[off : off+size]
		isPNG := bytes.HasPrefix(img, []byte("\x89PNG\r\n\x1a\n"))
		if !isPNG && binary.LittleEndian.Uint32(img) != 40 {
			return nil, fmt.Errorf("icon image %d is neither PNG nor a DIB", i+1)
		}
		out = append(out, icon{
			width: e[0], height: e[1], colors: e[2],
			planes: binary.LittleEndian.Uint16(e[4:]), bitCount: binary.LittleEndian.Uint16(e[6:]),
			data: img,
		})
	}
	return out, nil
}

func utf16z(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u)+2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

func pad4(b *bytes.Buffer) {
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
}

// versionNode writes one VS_VERSIONINFO-family block: wLength, wValueLength,
// wType, the key, the value and the children, each 32-bit aligned.
func versionNode(key string, value []byte, valueLength uint16, text bool, children ...[]byte) []byte {
	var b bytes.Buffer
	b.Write([]byte{0, 0})
	_ = binary.Write(&b, binary.LittleEndian, valueLength)
	typ := uint16(0)
	if text {
		typ = 1
	}
	_ = binary.Write(&b, binary.LittleEndian, typ)
	b.Write(utf16z(key))
	pad4(&b)
	b.Write(value)
	for _, c := range children {
		pad4(&b)
		b.Write(c)
	}
	out := b.Bytes()
	binary.LittleEndian.PutUint16(out, uint16(len(out)))
	return out
}

func stringNode(key, value string) []byte {
	v := utf16z(value)
	return versionNode(key, v, uint16(len(v)/2), true)
}

// VersionStrings are the StringFileInfo values, in the order they are written.
func VersionStrings(v Version) [][2]string {
	return [][2]string{
		{"Comments", comments},
		{"CompanyName", companyName},
		{"FileDescription", fileDescription},
		{"FileVersion", v.Text},
		{"InternalName", internalName},
		{"LegalCopyright", legalCopyright},
		{"OriginalFilename", originalFilename},
		{"ProductName", productName},
		{"ProductVersion", v.Text},
	}
}

func versionInfo(v Version) ([]byte, error) {
	var strs [][]byte
	for _, kv := range VersionStrings(v) {
		strs = append(strs, stringNode(kv[0], kv[1]))
	}
	table := versionNode(fmt.Sprintf("%04X%04X", langID, codePage), nil, 0, true, strs...)
	sfi := versionNode("StringFileInfo", nil, 0, true, table)
	var tr [4]byte
	binary.LittleEndian.PutUint16(tr[0:], langID)
	binary.LittleEndian.PutUint16(tr[2:], codePage)
	vfi := versionNode("VarFileInfo", nil, 0, true, versionNode("Translation", tr[:], 4, false))

	ms := uint32(v.Numeric[0])<<16 | uint32(v.Numeric[1])
	ls := uint32(v.Numeric[2])<<16 | uint32(v.Numeric[3])
	flags := uint32(0)
	if v.Prerelease {
		flags = 0x2 // VS_FF_PRERELEASE
	}
	fixed := []uint32{
		0xFEEF04BD, 0x00010000, // signature, structure version
		ms, ls, ms, ls, // file and product version
		0x3F, flags, // flags mask, flags
		0x00040004, // VOS_NT_WINDOWS32
		0x1, 0,     // VFT_APP, no subtype
		0, 0, // no file date: the build stays reproducible
	}
	var fb bytes.Buffer
	_ = binary.Write(&fb, binary.LittleEndian, fixed)
	out := versionNode("VS_VERSION_INFO", fb.Bytes(), uint16(fb.Len()), false, sfi, vfi)
	if len(out) > 0xFFFF {
		return nil, errors.New("version resource too large")
	}
	return out, nil
}

type resource struct {
	typ, id uint16
	data    []byte
}

// resources returns the agent's resources sorted by type, then id.
func resources(v Version, ico []byte) ([]resource, error) {
	icons, err := parseICO(ico)
	if err != nil {
		return nil, err
	}
	vi, err := versionInfo(v)
	if err != nil {
		return nil, err
	}
	var out []resource
	var group bytes.Buffer
	_ = binary.Write(&group, binary.LittleEndian, []uint16{0, 1, uint16(len(icons))})
	for i, ic := range icons {
		id := uint16(i + 1)
		out = append(out, resource{rtIcon, id, ic.data})
		group.Write([]byte{ic.width, ic.height, ic.colors, 0})
		_ = binary.Write(&group, binary.LittleEndian, ic.planes)
		_ = binary.Write(&group, binary.LittleEndian, ic.bitCount)
		_ = binary.Write(&group, binary.LittleEndian, uint32(len(ic.data)))
		_ = binary.Write(&group, binary.LittleEndian, id)
	}
	out = append(out, resource{rtGroupIcon, 1, group.Bytes()}, resource{rtVersion, 1, vi})
	return out, nil
}

// Build returns a COFF object (.syso) with one .rsrc section holding the
// agent's icon group and VERSIONINFO. The Go linker merges it into the PE
// resource directory. The output depends only on its inputs: no timestamps.
func Build(arch string, v Version, ico []byte) ([]byte, error) {
	m, ok := machines[arch]
	if !ok {
		return nil, fmt.Errorf("unsupported Windows architecture %q", arch)
	}
	res, err := resources(v, ico)
	if err != nil {
		return nil, err
	}

	// Three directory levels (type, name, language), then data entries, then data.
	var types []uint16
	byType := map[uint16][]resource{}
	for _, r := range res {
		if len(byType[r.typ]) == 0 {
			types = append(types, r.typ)
		}
		byType[r.typ] = append(byType[r.typ], r)
	}
	const dirHeader, dirEntry, dataEntry = 16, 8, 16
	rootSize := dirHeader + dirEntry*len(types)
	nameDirs := 0
	for _, t := range types {
		nameDirs += dirHeader + dirEntry*len(byType[t])
	}
	langDirs := len(res) * (dirHeader + dirEntry)
	entriesAt := rootSize + nameDirs + langDirs
	dataAt := entriesAt + dataEntry*len(res)

	sec := make([]byte, dataAt)
	dataOffsets := make([]uint32, len(res))
	var blobs bytes.Buffer
	for i, r := range res {
		for (dataAt+blobs.Len())%8 != 0 {
			blobs.WriteByte(0)
		}
		dataOffsets[i] = uint32(dataAt + blobs.Len())
		blobs.Write(r.data)
	}
	put16 := func(off int, v uint16) { binary.LittleEndian.PutUint16(sec[off:], v) }
	put32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(sec[off:], v) }
	const subdir = 0x80000000

	put16(12+2, uint16(len(types))) // root: id entries
	nameAt := rootSize
	langAt := rootSize + nameDirs
	idx := 0
	var relocs []uint32
	for ti, t := range types {
		put32(dirHeader+dirEntry*ti, uint32(t))
		put32(dirHeader+dirEntry*ti+4, subdir|uint32(nameAt))
		items := byType[t]
		put16(nameAt+14, uint16(len(items)))
		for ni, r := range items {
			put32(nameAt+dirHeader+dirEntry*ni, uint32(r.id))
			put32(nameAt+dirHeader+dirEntry*ni+4, subdir|uint32(langAt))
			put16(langAt+14, 1)
			entry := entriesAt + dataEntry*idx
			put32(langAt+dirHeader, langID)
			put32(langAt+dirHeader+4, uint32(entry))
			// OffsetToData is an RVA: the linker adds the section's address
			// to this offset through an image-relative relocation.
			put32(entry, dataOffsets[idx])
			put32(entry+4, uint32(len(r.data)))
			relocs = append(relocs, uint32(entry))
			langAt += dirHeader + dirEntry
			idx++
		}
		nameAt += dirHeader + dirEntry*len(items)
	}
	sec = append(sec, blobs.Bytes()...)

	const fileHeader, sectionHeader, relocSize, symSize = 20, 40, 10, 18
	rawAt := fileHeader + sectionHeader
	relocAt := rawAt + len(sec)
	symAt := relocAt + relocSize*len(relocs)
	if len(relocs) > 0xFFFF {
		return nil, errors.New("too many resources")
	}

	var o bytes.Buffer
	w := func(v any) { _ = binary.Write(&o, binary.LittleEndian, v) }
	// IMAGE_FILE_HEADER
	w(m.machine)
	w(uint16(1))     // sections
	w(uint32(0))     // timestamp
	w(uint32(symAt)) // symbol table
	w(uint32(1))     // symbols
	w(uint16(0))     // optional header
	w(uint16(0))     // characteristics
	// IMAGE_SECTION_HEADER
	o.WriteString(".rsrc\x00\x00\x00")
	w(uint32(0)) // virtual size
	w(uint32(0)) // virtual address
	w(uint32(len(sec)))
	w(uint32(rawAt))
	w(uint32(relocAt))
	w(uint32(0)) // line numbers
	w(uint16(len(relocs)))
	w(uint16(0))
	w(uint32(0x40000040)) // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
	o.Write(sec)
	for _, r := range relocs {
		w(r)
		w(uint32(0)) // the .rsrc section symbol
		w(m.reloc)
	}
	// The section symbol the relocations refer to.
	o.WriteString(".rsrc\x00\x00\x00")
	w(uint32(0))   // value
	w(uint16(1))   // section number
	w(uint16(0))   // type
	o.WriteByte(3) // IMAGE_SYM_CLASS_STATIC
	o.WriteByte(0) // aux symbols
	w(uint32(4))   // empty string table
	return o.Bytes(), nil
}
