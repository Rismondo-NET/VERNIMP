//go:build windows

package agent

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	worker "github.com/Rismondo-NET/VERNIMP/worker/windows"
	"golang.org/x/sys/windows"
)

const (
	privateACL     = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	programACL     = privateACL + "(A;OICI;GRGX;;;IU)"
	adminSID       = "S-1-5-32-544"
	systemSID      = "S-1-5-18"
	interactiveSID = "S-1-5-4"
	installerSID   = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	agentCode      = "agent-code"
	agentActive    = "agent-active"
	agentHistory   = "agent-request-history.json"
)

type agentPaths struct {
	state, program string
}

func windowsPaths() (agentPaths, error) {
	state, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return agentPaths{}, err
	}
	program, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if err != nil {
		return agentPaths{}, err
	}
	return agentPaths{filepath.Join(state, "VERNIMP-Worker"), filepath.Join(program, "VERNIMP Agent")}, nil
}

func (p agentPaths) executable() string     { return filepath.Join(p.program, "vernimp-agent.exe") }
func (p agentPaths) code() string           { return filepath.Join(p.state, agentCode) }
func (p agentPaths) active() string         { return filepath.Join(p.state, agentActive) }
func (p agentPaths) requestHistory() string { return filepath.Join(p.state, agentHistory) }
func (p agentPaths) updateDir() string      { return filepath.Join(p.program, "update") }
func (p agentPaths) trayDir() string        { return filepath.Join(p.program, "tray") }
func (p agentPaths) trayExecutable() string { return filepath.Join(p.trayDir(), "vernimp-agent.exe") }

func protectServiceImage(path string) error {
	if err := checkPath(path, false, false, true, false); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(privateACL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func createProtectedDirectory(path, acl string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(acl)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreateDirectory(name, &sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	return checkPath(path, true, true, acl == programACL, false)
}

func checkAncestors(path string) error {
	return checkAncestorPaths(path, checkPath)
}

type agentPathCheck func(path string, directory, protected, interactive, ancestor bool) error

func checkAncestorPaths(path string, check agentPathCheck) error {
	var ancestors []string
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		ancestors = append(ancestors, dir)
		if dir == filepath.Dir(dir) {
			break
		}
	}
	for i := len(ancestors) - 1; i >= 0; i-- {
		dir := ancestors[i]
		if err := check(dir, true, false, false, true); err != nil {
			return err
		}
	}
	return nil
}

func checkPath(path string, directory, protected, interactive, ancestor bool) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attr, err := windows.GetFileAttributes(name)
	if err != nil {
		return err
	}
	if attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (attr&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return errors.New("unexpected file type or reparse point in agent path")
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	return checkPathDescriptor(sd, protected, interactive, ancestor)
}

func checkPathDescriptor(sd *windows.SECURITY_DESCRIPTOR, protected, interactive, ancestor bool) error {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return errors.New("agent path owner is unavailable")
	}
	ownerID := owner.String()
	if ownerID != systemSID && ownerID != adminSID && (!ancestor || ownerID != installerSID) {
		return errors.New("agent path is owned by an unexpected account")
	}
	control, _, err := sd.Control()
	if err != nil || (protected && control&windows.SE_DACL_PROTECTED == 0) {
		return errors.New("agent directory inherits permissions")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("agent path has no restrictive DACL")
	}
	const (
		fullFile     = 0x1f01ff
		deleteChild  = 0x40
		unsafeParent = windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | deleteChild | windows.GENERIC_ALL
		executeRead  = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE | windows.GENERIC_READ | windows.GENERIC_EXECUTE
	)
	var system, admins windows.ACCESS_MASK
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return err
		}
		if ancestor && (ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0) {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("unexpected access rule in agent path")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if ancestor {
			if sid != systemSID && sid != adminSID && sid != installerSID && ace.Mask&unsafeParent != 0 {
				return errors.New("agent path ancestor can be replaced by an untrusted account")
			}
			continue
		}
		switch sid {
		case systemSID:
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 {
				system |= ace.Mask
			}
		case adminSID:
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 {
				admins |= ace.Mask
			}
		case interactiveSID:
			if interactive && ace.Mask&^executeRead == 0 {
				continue
			}
			fallthrough
		default:
			return errors.New("agent path grants access to an unexpected account")
		}
	}
	if !ancestor && ((system&fullFile != fullFile && system&windows.GENERIC_ALL == 0) ||
		(admins&fullFile != fullFile && admins&windows.GENERIC_ALL == 0)) {
		return errors.New("agent path needs SYSTEM and Administrators full access")
	}
	return nil
}

func checkState(paths agentPaths) error {
	return checkStatePaths(paths, checkPath)
}

func checkStatePaths(paths agentPaths, check agentPathCheck) error {
	if err := checkAncestorPaths(paths.state, check); err != nil {
		return err
	}
	if err := check(paths.state, true, true, false, false); err != nil {
		return err
	}
	entries, err := os.ReadDir(paths.state)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		subdir := entry.Name() == agentCode
		if err := check(filepath.Join(paths.state, entry.Name()), subdir, subdir, false, false); err != nil {
			return err
		}
	}
	return nil
}

func prepareCode(paths agentPaths) error {
	if err := createProtectedDirectory(paths.code(), privateACL); err != nil {
		return err
	}
	if _, err := codeEntries(paths); err != nil {
		return err
	}
	return extractWorkerFiles(paths.code())
}

// refreshSetupCopies brings the scripts that setup left in the state directory to
// the version of this agent. An old copy does not know the records of a newer
// agent. Before activation the legacy task may still run from these files, so they
// stay as they are. Each file is replaced in one step, and the service runs none of
// them: what a stopped refresh leaves is completed at the next start.
func refreshSetupCopies(paths agentPaths) error {
	if _, err := os.Stat(paths.active()); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	refresh := func(name string, data []byte) error {
		target := filepath.Join(paths.state, name)
		if old, err := os.ReadFile(target); name == bridgeEntry || err == nil && bytes.Equal(old, data) {
			return nil
		}
		return writeUpdateFileFrom(paths.state, target, data)
	}
	if err := workerFiles(refresh); err != nil {
		return err
	}
	const taskStart = "Start-Worker.ps1" // of the same set, and not part of the service
	data, err := worker.SetupFiles.ReadFile(taskStart)
	if err != nil {
		return err
	}
	return refresh(taskStart, data)
}

func codeEntries(paths agentPaths) ([]os.DirEntry, error) {
	dir := paths.code()
	if err := checkPath(dir, true, true, false, false); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if err := checkPath(filepath.Join(dir, entry.Name()), false, false, false, false); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

// Pin the entire installed set before stopping the service. No writer or
// replacement can intervene between this review and the disposition calls.
type codeRemoval map[string]windows.Handle

func (files codeRemoval) close() {
	for _, h := range files {
		_ = windows.CloseHandle(h)
	}
}

func reviewCode(dir string, check agentPathCheck) (codeRemoval, error) {
	if err := check(dir, true, true, false, false); updateMissing(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := make(codeRemoval)
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(dir, name)
		if _, err := fs.Stat(worker.Files, name); err != nil && !agentTempName(name, ".agent-") {
			files.close()
			return nil, fmt.Errorf("move %s to a protected backup before uninstalling", path)
		}
		if err := check(path, false, false, false, false); err != nil {
			files.close()
			return nil, fmt.Errorf("check %s: %w", path, err)
		}
		h, err := openRemovalFile(path, 0)
		if err != nil {
			files.close()
			return nil, fmt.Errorf("cannot open %s: %w", path, err)
		}
		files[name] = h
	}
	return files, nil
}

func (files codeRemoval) removeCode(dir string) error {
	entries, err := os.ReadDir(dir)
	if files == nil && updateMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if _, ok := files[entry.Name()]; !ok {
			return fmt.Errorf("move %s to a protected backup before uninstalling", filepath.Join(dir, entry.Name()))
		}
	}
	if files == nil {
		return fmt.Errorf("check the new folder %s before uninstalling", dir)
	}
	if len(entries) != len(files) {
		return fmt.Errorf("the contents of %s changed during uninstall", dir)
	}
	for name, h := range files {
		if err := deleteRemovalFile(h); err != nil {
			return fmt.Errorf("cannot remove %s: %w", filepath.Join(dir, name), err)
		}
		_ = windows.CloseHandle(h)
		delete(files, name)
	}
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	return windows.RemoveDirectory(name)
}

func openMigrationLock(path string) (func(), error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	return func() { _ = windows.CloseHandle(h) }, nil
}
