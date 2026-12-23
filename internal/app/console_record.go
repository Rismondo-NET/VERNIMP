package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
)

// ConsoleRecordFile lies beside the database while there are settings saved in
// the console. The installer and the
// updater find the running console with it and can say which values of the file
// do not apply. They trust nothing in it: whatever answers there still has to
// present a certificate of the installed CA.
const ConsoleRecordFile = "server-settings-in-use.json"

// ConsoleRecord is what the server listens with, and the keys of the
// configuration file whose value comes from the console.
type ConsoleRecord struct {
	// Version is the one of the server that wrote the record.
	Version string `json:"version"`
	Listen  string `json:"listen"`
	// StartListen is the address in the configuration file this server started
	// with. Once the file names another one, this record is an old one.
	StartListen  string   `json:"start_listen"`
	AllowedHosts []string `json:"allowed_hosts"`
	Settings     []string `json:"settings"`
	// NotUsed are the values this server could not use, with the reason.
	NotUsed map[string]string `json:"not_used,omitempty"`
	// Saved are the values of the console this start found, and Used those in
	// use that differ from the file. With Saved a reader sees whether the record
	// belongs to the database beside it: after a save the restart can still be
	// due, and an older database can have been restored.
	Saved map[string]json.RawMessage `json:"saved,omitempty"`
	Used  map[string]json.RawMessage `json:"used,omitempty"`
	// Listener counts the restarts that closed listeners caused.
	Listener *listenerTries `json:"listener,omitempty"`
}

// consoleRecordLimit is the size up to which the installer reads the record.
const consoleRecordLimit = 1 << 16

func consoleRecordPath(cfg Config) string {
	return filepath.Join(filepath.Dir(cfg.Database), ConsoleRecordFile)
}

func readConsoleRecord(cfg Config) (record ConsoleRecord, err error) {
	raw, err := readOwnFile(consoleRecordPath(cfg), consoleRecordLimit)
	if err != nil {
		return record, err
	}
	return record, json.Unmarshal(raw, &record)
}

// recordConsole writes what this process uses. It runs when the server serves,
// and again before a restart for a listener.
func (a *App) recordConsole() error {
	path := consoleRecordPath(a.Config)
	var keys []string
	used := map[string]json.RawMessage{}
	start := configValues(a.fileConfig)
	for _, key := range slices.Sorted(maps.Keys(a.settingsPlan.Values)) {
		if bytes.Equal(a.settingsPlan.Values[key], start[key]) {
			continue
		}
		used[key] = a.settingsPlan.Values[key]
		if _, off := a.settingsPlan.Held[key]; !off {
			keys = append(keys, key)
		}
	}
	if len(keys)+len(a.settingsPlan.Held) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	record := ConsoleRecord{Version: a.settingsOptions.Version, Listen: a.Config.Listen, StartListen: a.fileConfig.Listen, AllowedHosts: a.Config.AllowedHosts, Settings: keys, NotUsed: a.settingsPlan.Held, Saved: a.settingsSaved, Used: used}
	if len(a.closedListeners) != 0 && a.listenerTries.Restarts != 0 {
		record.Listener = &a.listenerTries
	}
	data, err := json.MarshalIndent(serversettings.Hidden(record), "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+ConsoleRecordFile+"-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
