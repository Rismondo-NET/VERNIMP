//go:build windows

package agent

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"syscall"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	trayRunKey   = `Software\Microsoft\Windows\CurrentVersion\Run`
	trayRunValue = "VERNIMP Agent"
)

func trayRunCommand(p agentPaths) string {
	return syscall.EscapeArg(p.trayExecutable()) + " tray"
}

// Refresh from the installed service image. A tray user can hold this copy,
// so its replacement is independent of the service image and watchdog.
func refreshTrayImage(p agentPaths) error {
	if err := createProtectedDirectory(p.trayDir(), programACL); err != nil {
		return err
	}
	source, err := protectedUpdateFile(p.executable(), true, agentrelease.MaxBinary)
	if err != nil {
		return err
	}
	target := p.trayExecutable()
	current, err := protectedUpdateFile(target, true, agentrelease.MaxBinary)
	if updateMissing(err) {
		return writeUpdateFile(target, source)
	}
	if err != nil || bytes.Equal(current, source) {
		return err
	}
	backup, err := os.CreateTemp(p.trayDir(), "previous-tray-*.exe")
	if err != nil {
		return err
	}
	path := backup.Name()
	if err := errors.Join(backup.Close(), os.Remove(path)); err != nil {
		return err
	}
	if err := moveUpdateFile(target, path, 0); err != nil {
		return err
	}
	if err := writeUpdateFile(target, source); err != nil {
		return errors.Join(err, moveUpdateFile(path, target, 0))
	}
	if err := os.Remove(path); err != nil {
		// An existing tray session can keep its own read-only copy mapped.
		name, convErr := windows.UTF16PtrFromString(path)
		if convErr != nil {
			return convErr
		}
		return windows.MoveFileEx(name, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
	return nil
}

func setTrayRegistration(p agentPaths, enable bool) error {
	const access = registry.QUERY_VALUE | registry.SET_VALUE | registry.WOW64_64KEY
	var key registry.Key
	var err error
	if enable {
		key, _, err = registry.CreateKey(registry.LOCAL_MACHINE, trayRunKey, access)
	} else {
		key, err = registry.OpenKey(registry.LOCAL_MACHINE, trayRunKey, access)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
	}
	if err != nil {
		return err
	}
	defer key.Close()
	return setTrayRunValue(key, trayRunCommand(p), syscall.EscapeArg(p.executable())+" tray", enable)
}

func setTrayRunValue(key registry.Key, expected, legacy string, enable bool) error {
	current, kind, err := key.GetStringValue(trayRunValue)
	if err == nil {
		if (current != expected && current != legacy) || kind != registry.SZ {
			return errors.New("the VERNIMP Agent logon entry has an unexpected value")
		}
		if !enable {
			return key.DeleteValue(trayRunValue)
		}
		if current != expected {
			return key.SetStringValue(trayRunValue, expected)
		}
		return nil
	}
	if !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("read the VERNIMP Agent logon entry: %w", err)
	}
	if enable {
		return key.SetStringValue(trayRunValue, expected)
	}
	return nil
}
