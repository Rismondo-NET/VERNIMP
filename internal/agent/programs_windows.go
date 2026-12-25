package agent

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The Installed apps entry. Its UninstallString marks the key as ours: a
// key under this name that points elsewhere is never changed or removed.
const (
	programKeyPath     = `Software\Microsoft\Windows\CurrentVersion\Uninstall\VERNIMPAgent`
	programDisplayName = "VERNIMP Agent"
	programPublisher   = "Rismondo NET"
	programComments    = "VERNIMP certificate operations for this Windows host"
	programIconName    = "vernimp-agent.ico"
	// The Installed apps entry runs this command. It asks for elevation,
	// confirms, and reports the outcome in a dialog.
	uninstallInteractiveCommand = "uninstall-interactive"
	programIconLimit            = 1 << 20
)

func (p agentPaths) programIcon() string { return filepath.Join(p.program, programIconName) }

type programStrings struct{ name, value string }
type programDWords struct {
	name  string
	value uint32
}

// programEntry lists the values in write order. DisplayName comes last, so
// a partly written new key stays hidden from Installed apps.
func programEntry(p agentPaths, version string, size int64) ([]programStrings, []programDWords, error) {
	if version == "" || len(version) > 64 || strings.ContainsFunc(version, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return nil, nil, errors.New("the agent version cannot be shown in Installed apps")
	}
	values := []programStrings{
		{"UninstallString", programUninstallCommand(p)},
		{"QuietUninstallString", programQuietUninstallCommand(p)},
		{"InstallLocation", p.program},
		{"DisplayIcon", p.programIcon()},
		{"DisplayVersion", version},
		{"Publisher", programPublisher},
		{"Comments", programComments},
		{"DisplayName", programDisplayName},
	}
	dwords := []programDWords{{"NoModify", 1}, {"NoRepair", 1}}
	if size > 0 {
		dwords = append(dwords, programDWords{"EstimatedSize", uint32(min((size+1023)/1024, 1<<31))})
	}
	if major, minor, ok := programVersionParts(version); ok {
		dwords = append(dwords, programDWords{"VersionMajor", major}, programDWords{"VersionMinor", minor})
	}
	return values, dwords, nil
}

// Both commands run the tray copy. The service image grants only SYSTEM
// and Administrators, so a non-elevated Installed apps launch could not
// start it; the tray copy is readable and executable by signed-in users.
func programUninstallCommand(p agentPaths) string {
	return `"` + p.trayExecutable() + `" ` + uninstallInteractiveCommand
}

func programQuietUninstallCommand(p agentPaths) string {
	return `"` + p.trayExecutable() + `" uninstall`
}

func programVersionParts(version string) (uint32, uint32, bool) {
	parts := strings.SplitN(strings.SplitN(version, "-", 2)[0], ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, errMajor := strconv.ParseUint(parts[0], 10, 16)
	minor, errMinor := strconv.ParseUint(parts[1], 10, 16)
	if errMajor != nil || errMinor != nil {
		return 0, 0, false
	}
	return uint32(major), uint32(minor), true
}

type programKey interface {
	GetStringValue(name string) (string, uint32, error)
	SetStringValue(name, value string) error
	SetDWordValue(name string, value uint32) error
	Close() error
}

// programRegistry reaches the entry's key. Tests replace it.
type programRegistry struct {
	create func() (programKey, error)
	open   func() (programKey, error)
	remove func() error
}

func machinePrograms() programRegistry {
	const access = registry.QUERY_VALUE | registry.SET_VALUE | registry.WOW64_64KEY
	return programRegistry{
		create: func() (programKey, error) {
			key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, programKeyPath, access)
			return key, err
		},
		open: func() (programKey, error) {
			key, err := registry.OpenKey(registry.LOCAL_MACHINE, programKeyPath, registry.QUERY_VALUE|registry.WOW64_64KEY)
			return key, err
		},
		remove: func() error {
			return registry.DeleteKey(registry.LOCAL_MACHINE, programKeyPath)
		},
	}
}

func checkProgramOwner(key programKey, p agentPaths) (bool, error) {
	current, kind, err := key.GetStringValue("UninstallString")
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read the VERNIMP Agent Installed apps entry: %w", err)
	}
	if kind != registry.SZ || current != programUninstallCommand(p) {
		return false, errors.New("the VERNIMPAgent Installed apps entry belongs to another program")
	}
	return true, nil
}

// programVersion is the installed version, "" for an agent without an entry.
func programVersion(r programRegistry, p agentPaths) (string, error) {
	key, err := r.open()
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer key.Close()
	if owned, err := checkProgramOwner(key, p); err != nil || !owned {
		return "", err
	}
	version, _, err := key.GetStringValue("DisplayVersion")
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	return version, err
}

// registerProgram creates or refreshes the Installed apps entry. The
// install date is set once and kept when a later version refreshes it.
func registerProgram(r programRegistry, p agentPaths, version string, size int64, now time.Time) error {
	values, dwords, err := programEntry(p, version, size)
	if err != nil {
		return err
	}
	key, err := r.create()
	if err != nil {
		return err
	}
	defer key.Close()
	if _, err := checkProgramOwner(key, p); err != nil {
		return err
	}
	if _, _, err := key.GetStringValue("InstallDate"); errors.Is(err, registry.ErrNotExist) {
		values = append([]programStrings{{"InstallDate", now.Local().Format("20060102")}}, values...)
	} else if err != nil {
		return err
	}
	for _, v := range dwords {
		if err := key.SetDWordValue(v.name, v.value); err != nil {
			return err
		}
	}
	for _, v := range values {
		if err := key.SetStringValue(v.name, v.value); err != nil {
			return err
		}
	}
	return nil
}

func unregisterProgram(r programRegistry, p agentPaths) error {
	key, err := r.open()
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, ownerErr := checkProgramOwner(key, p)
	if err := errors.Join(ownerErr, key.Close()); err != nil {
		return err
	}
	if err := r.remove(); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

// programIconImage renders the tray's brand tile without a status badge.
// PNG entries in an ICO are read by every supported Windows release.
func programIconImage() ([]byte, error) {
	art, ok := plainArtwork(false)
	if !ok {
		return nil, errors.New("the VERNIMP brand mark is unavailable")
	}
	sizes := []int{16, 24, 32, 48, 64, 256}
	images := make([][]byte, 0, len(sizes))
	for _, size := range sizes {
		img := image.NewRGBA(image.Rect(0, 0, size, size))
		for y := range size {
			for x := range size {
				c := art.pixel(x, y, size) // premultiplied ARGB, as image.RGBA stores it
				i := img.PixOffset(x, y)
				img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = byte(c>>16), byte(c>>8), byte(c), byte(c>>24)
			}
		}
		var out bytes.Buffer
		if err := png.Encode(&out, img); err != nil {
			return nil, err
		}
		images = append(images, out.Bytes())
	}
	var ico bytes.Buffer
	header := []uint16{0, 1, uint16(len(sizes))}
	if err := binary.Write(&ico, binary.LittleEndian, header); err != nil {
		return nil, err
	}
	offset := 6 + 16*len(sizes)
	for i, size := range sizes {
		entry := struct {
			Width, Height, Colors, Reserved uint8
			Planes, Bits                    uint16
			Bytes, Offset                   uint32
		}{uint8(size % 256), uint8(size % 256), 0, 0, 1, 32, uint32(len(images[i])), uint32(offset)}
		if err := binary.Write(&ico, binary.LittleEndian, entry); err != nil {
			return nil, err
		}
		offset += len(images[i])
	}
	for _, raw := range images {
		ico.Write(raw)
	}
	return ico.Bytes(), nil
}

// writeProgramIcon places the icon beside the installed agent. It inherits
// the program folder's rights, which let signed-in users read it.
func writeProgramIcon(p agentPaths) error {
	raw, err := programIconImage()
	if err != nil {
		return err
	}
	current, err := protectedUpdateFile(p.programIcon(), true, programIconLimit)
	if err == nil && bytes.Equal(current, raw) {
		return nil
	}
	if err != nil && !updateMissing(err) {
		return err
	}
	return writeUpdateFile(p.programIcon(), raw)
}

func installedImageSize(p agentPaths) int64 {
	var size int64
	for _, path := range []string{p.executable(), p.trayExecutable(), p.programIcon()} {
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
			size += info.Size()
		}
	}
	return size
}

// publishProgram writes the icon, then the entry pointing at it and at
// the tray copy, which must already be in place.
func publishProgram(p agentPaths, version string, now time.Time) error {
	if err := checkPath(p.trayExecutable(), false, false, true, false); err != nil {
		return fmt.Errorf("the tray copy that Installed apps runs is unavailable: %w", err)
	}
	if err := writeProgramIcon(p); err != nil {
		return err
	}
	return registerProgram(machinePrograms(), p, version, installedImageSize(p), now)
}

// fileDisposal removes known agent files. Windows refuses to delete a
// mapped image, such as this process or a signed-in user's tray, but allows
// renaming it. Such a file gets a unique name in its own protected folder,
// which no later install uses, and Windows deletes it at the next restart.
type fileDisposal struct {
	ancestors      func(path string) error
	check          func(path string, directory, interactive bool) error
	remove         func(path string) error
	reserve        func(dir string) (string, error)
	rename         func(from, to string) error
	removeAtReboot func(path string) error
	pending        []string
}

func newFileDisposal() *fileDisposal {
	return &fileDisposal{
		ancestors: checkAncestors,
		check: func(path string, directory, interactive bool) error {
			return checkPath(path, directory, directory, interactive, false)
		},
		remove: os.Remove,
		reserve: func(dir string) (string, error) {
			f, err := os.CreateTemp(dir, ".vernimp-removed-*.tmp")
			if err != nil {
				return "", err
			}
			return f.Name(), errors.Join(f.Close(), os.Remove(f.Name()))
		},
		rename: func(from, to string) error { return moveUpdateFile(from, to, 0) },
		removeAtReboot: func(path string) error {
			name, err := windows.UTF16PtrFromString(path)
			if err != nil {
				return err
			}
			return windows.MoveFileEx(name, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
		},
	}
}

func fileInUse(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}

func (d *fileDisposal) file(path string, interactive bool) error {
	if err := d.check(path, false, interactive); err != nil {
		if updateMissing(err) {
			return nil
		}
		return err
	}
	err := d.remove(path)
	if err == nil || updateMissing(err) {
		return nil
	}
	if !fileInUse(err) {
		return err
	}
	aside, err := d.reserve(filepath.Dir(path))
	if err != nil {
		return err
	}
	if err := d.rename(path, aside); err != nil {
		return fmt.Errorf("%s is in use and could not be moved aside: %w", path, err)
	}
	if err := d.removeAtReboot(aside); err != nil {
		return fmt.Errorf("%s was moved aside; delete it after the next restart: %w", aside, err)
	}
	d.pending = append(d.pending, aside)
	return nil
}

// folder removes an empty agent folder. One that still holds a file
// waiting for the restart is queued after that file, and so is one that a
// program has as its current folder: the restart ends that program. Windows
// then deletes a folder only if it is empty.
func (d *fileDisposal) folder(path string) error {
	if err := d.check(path, true, true); err != nil {
		if updateMissing(err) {
			return nil
		}
		return err
	}
	err := d.remove(path)
	if err == nil || updateMissing(err) {
		return nil
	}
	held := errors.Is(err, windows.ERROR_SHARING_VIOLATION)
	if !held && !errors.Is(err, windows.ERROR_DIR_NOT_EMPTY) {
		return err
	}
	prefix := strings.ToLower(path + string(filepath.Separator))
	if !held && !slices.ContainsFunc(d.pending, func(file string) bool { return strings.HasPrefix(strings.ToLower(file), prefix) }) {
		// Other content, such as update images still mapped by a tray, stays.
		return nil
	}
	if err := d.removeAtReboot(path); err != nil {
		return err
	}
	d.pending = append(d.pending, path)
	return nil
}
