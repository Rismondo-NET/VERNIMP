package agent

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unsafe"

	worker "github.com/Rismondo-NET/VERNIMP/worker/windows"
	"github.com/Rismondo-NET/VERNIMP/worker/windows/setup"
	"golang.org/x/sys/windows"
)

var errConsentPage = errors.New("the installed consent page is unavailable")

// Use the same raw machine registry locations and restricted expansion as
// the SYSTEM bridge. Never accept a path supplied by the invoking session.
// Windows' own lookup of the known folders also needs SystemDrive in the
// environment, which a tray started by an update of an earlier release lacks.
func programPaths() (agentPaths, error) {
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return agentPaths{}, err
	}
	env, err := bridgeLocationEnv(win)
	if err != nil {
		return agentPaths{}, err
	}
	for _, entry := range env {
		if root, ok := strings.CutPrefix(entry, "ProgramFiles="); ok {
			return agentPaths{program: filepath.Join(root, "VERNIMP Agent")}, nil
		}
	}
	return agentPaths{}, errConsentPage
}

// Deny rename/removal while resolving and running a checked program. Also
// deny writes to every file, including the XAML and dot-sourced scripts.
// The directory handles allow child creation, never directory replacement.
type pagePins []*os.File

func (pins *pagePins) close() {
	for _, f := range *pins {
		f.Close()
	}
	*pins = nil
}

func (pins *pagePins) pin(path string, directory bool) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	access, share, flags := uint32(windows.GENERIC_READ), uint32(windows.FILE_SHARE_READ), uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if directory {
		access = windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
		share |= windows.FILE_SHARE_WRITE
	}
	h, err := windows.CreateFile(name, access, share, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	*pins = append(*pins, f)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return nil, errConsentPage
	}
	return f, nil
}

func (pins *pagePins) installed(p agentPaths, check agentPathCheck) error {
	if err := checkAncestorPaths(p.program, check); err != nil {
		return err
	}
	for _, path := range []string{p.program, p.trayDir(), p.trayExecutable()} {
		dir := path != p.trayExecutable()
		if _, err := pins.pin(path, dir); err != nil {
			return err
		}
		if err := check(path, dir, dir, true, false); err != nil {
			return err
		}
	}
	return nil
}

// Windows owns PowerShell. Like checkPathDescriptor for an ancestor, allow
// TrustedInstaller. Here even adding or writing files must be restricted.
func (pins *pagePins) systemProgram(exe string) error {
	system, err := windows.GetSystemDirectory()
	if err != nil || exe != filepath.Join(system, `WindowsPowerShell\v1.0\powershell.exe`) {
		return errConsentPage
	}
	if err := checkAncestors(system); err != nil {
		return err
	}
	for _, path := range []string{system, filepath.Join(system, "WindowsPowerShell"), filepath.Dir(exe), exe} {
		f, err := pins.pin(path, path != exe)
		if err != nil {
			return err
		}
		sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil || checkPathDescriptor(sd, false, false, true) != nil {
			return errConsentPage
		}
		acl, _, err := sd.DACL()
		if err != nil || acl == nil {
			return errConsentPage
		}
		for i := uint16(0); i < acl.AceCount; i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(acl, uint32(i), &ace); err != nil {
				return err
			}
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
				continue
			}
			switch (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String() {
			case adminSID, systemSID, installerSID:
			default:
				const readOnly = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE | windows.GENERIC_READ | windows.GENERIC_EXECUTE
				if ace.Mask&^readOnly != 0 {
					return errConsentPage
				}
			}
		}
	}
	return nil
}

// One private, short-lived copy per window. It has no setup program,
// installer or unattended entry point. Never reuse an earlier directory.
func newPageDirectory(program string) (string, error) {
	path := filepath.Join(program, ".consent-"+rand.Text())
	sd, err := windows.SecurityDescriptorFromString(privateACL)
	if err != nil {
		return "", err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreateDirectory(windows.StringToUTF16Ptr(path), &sa); err != nil {
		return "", err
	}
	return path, nil
}

func runInstalledPage(dir string, check agentPathCheck, run func(*exec.Cmd) error) error {
	var pins pagePins
	var written []string
	defer func() {
		pins.close()
		for _, path := range written {
			_ = os.Remove(path)
		}
	}()
	if _, err := pins.pin(dir, true); err != nil {
		return err
	}
	if err := check(dir, true, true, false, false); err != nil {
		return err
	}
	cmd, err := newBridgeCommand(dir)
	if err != nil {
		return err
	}
	if err := pins.systemProgram(cmd.Path); err != nil {
		return err
	}
	for _, name := range []string{
		"Wizard.ps1", "Wizard.xaml", "Steps.ps1", "installer.ico",
		"Windows.ps1", "Bootstrap-Worker.ps1", "Wire.ps1", "State.ps1", "Clock.ps1",
		"RolesDirectory.ps1", "RolesRemote.ps1", "Services.ps1", "ServiceTargets.ps1", "Dns.ps1",
		"TlsValidation.cs", "Secrets.cs", "HttpSys.cs", "WindowsTargets.cs",
	} {
		data, err := setup.Page.ReadFile(name)
		if errors.Is(err, os.ErrNotExist) {
			data, err = worker.Files.ReadFile(name)
		}
		if err != nil {
			return err
		}
		path := filepath.Join(dir, name)
		out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		written = append(written, path)
		_, err = out.Write(data)
		if err := errors.Join(err, out.Close()); err != nil {
			return err
		}
		f, err := pins.pin(path, false)
		if err != nil || check(path, false, false, false, false) != nil {
			return errConsentPage
		}
		got, err := io.ReadAll(io.LimitReader(f, int64(len(data))+1))
		if err != nil || !bytes.Equal(data, got) {
			return errConsentPage
		}
	}
	cmd.Args = []string{cmd.Path, "-NoLogo", "-NoProfile", "-NonInteractive", "-STA", "-File", filepath.Join(dir, "Wizard.ps1"), "-InstalledAdcs"}
	err = run(cmd)
	var exit *exec.ExitError
	if errors.As(err, &exit) && (exit.ExitCode() == 2 || exit.ExitCode() == 1602) {
		return nil // The wizard already explained a failure, or the person closed it.
	}
	return err
}

// ADCSWindow runs only from the installed image, already elevated by
// Windows. Like interactive setup it never takes a decision on the command line.
func ADCSWindow() error {
	freeTrayConsole.Call()
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errConsentPage
	}
	p, err := programPaths()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil || !strings.EqualFold(exe, p.trayExecutable()) {
		return errConsentPage
	}
	var pins pagePins
	defer pins.close()
	if err := pins.installed(p, checkPath); err != nil {
		return err
	}
	dir, err := newPageDirectory(p.program)
	if err != nil {
		return err
	}
	defer os.Remove(dir)
	return runInstalledPage(dir, checkPath, func(cmd *exec.Cmd) error {
		if err := cmd.Start(); err != nil {
			return err
		}
		// The elevated image is running and the wizard now has its own
		// pinned files. Let an update replace the tray during a long review.
		pins.close()
		return cmd.Wait()
	})
}
