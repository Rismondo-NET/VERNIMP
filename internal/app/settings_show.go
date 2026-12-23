package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// wantedSettings are the values the console asks for, with those on trial. A
// trial that is kept does not change them.
func wantedSettings(row store.ServerSettings) serversettings.Values {
	out := serversettings.Values{}
	for key, saved := range row.Saved {
		out[key] = saved.Value
	}
	if row.Trial != nil {
		for key, tried := range row.Trial.Values {
			if delete(out, key); tried != nil {
				out[key] = tried.Value
			}
		}
	}
	return out
}

func sameValues(a, b serversettings.Values) bool {
	return maps.EqualFunc(a, b, func(x, y json.RawMessage) bool {
		var left, right bytes.Buffer
		return json.Compact(&left, x) == nil && json.Compact(&right, y) == nil && bytes.Equal(left.Bytes(), right.Bytes())
	})
}

// ShowSettings prints which value applies for every setting and where it comes
// from. It only reads, and as the service user, so it can run beside the
// service. What that user can write is printed quoted.
func ShowSettings(ctx context.Context, cfg Config, clk clock.Clock, out io.Writer) error {
	if err := becomeService(cfg); err != nil {
		return err
	}
	row, address, addressStart, running, err := savedSettings(ctx, cfg)
	if err != nil {
		return fmt.Errorf("the settings saved in the console cannot be read: %w", err)
	}
	next, err := chooser{file: cfg, opt: Options{Offline: true}, unavailable: unavailableSettings(fileExists(platformFile(cfg)))}.choose(ctx, row, clk.Now())
	if err != nil {
		return err
	}
	plan := next.plan
	start := configValues(cfg)
	// Only the service knows an address it could not open, and what it uses
	// while a restart is due. Its record counts for the values it was written
	// for: an older database can have been restored since.
	record, err := readConsoleRecord(cfg)
	if err != nil {
		record = ConsoleRecord{} // nothing was saved when the service started
	}
	belongs := sameValues(record.Saved, serversettings.Hidden(wantedSettings(row)))
	due := running && !belongs
	if belongs {
		for key, reason := range record.NotUsed {
			if _, applies := plan.Values[key]; applies {
				plan = plan.Hold(key, reason)
			}
			if value, off := record.Used[key]; off {
				plan = plan.TurnOff(key, reason)
				plan.Values[key] = value
			}
		}
	}
	var b strings.Builder
	switch {
	case due:
		b.WriteString("Changes are saved that the service does not use yet. It uses them after its next restart. Where that changes a value, both are listed.\n\n")
	case !running:
		b.WriteString("The service is not running. These are the values of its next start.\n\n")
	}
	for _, def := range serversettings.Definitions {
		value, origin := start[def.Key], "configuration file"
		if saved, applies := plan.Values[def.Key]; applies {
			value = saved
			if string(saved) != string(start[def.Key]) {
				origin = "console"
			}
		}
		reason, held := plan.Held[def.Key]
		if held {
			origin = "configuration file"
			if _, off := plan.Values[def.Key]; off {
				origin = "left out"
			}
		}
		if plan.Trial {
			if _, tried := row.Trial.Values[def.Key]; tried {
				origin = "console, waiting for a confirmation"
			}
		}
		if public := effectiveConsoleURL(next.cfg, next.derived.defaultURL, address, addressStart); def.Key == "public_url" && public != next.derived.defaultURL {
			value, _ = json.Marshal(public)
			origin = "console"
		}
		if now, changes := serversettings.Hidden(start[def.Key]), false; due {
			from := "configuration file"
			if used, differs := record.Used[def.Key]; differs {
				if now, from = used, "console"; record.NotUsed[def.Key] != "" {
					from = "left out"
				}
			}
			if changes = !bytes.Equal(now, serversettings.Hidden(value)); changes {
				fmt.Fprintf(&b, "%s = %s\n  from: %s\n  after the restart: %s\n  from: %s\n", def.Key,
					printable(shownSetting(def.Key, now)), from, printable(shownSetting(def.Key, value)), origin)
			}
			if changes {
				b.WriteString(notUsed(row, def.Key, reason, held))
				continue
			}
		}
		fmt.Fprintf(&b, "%s = %s\n  from: %s\n", def.Key, printable(shownSetting(def.Key, value)), origin)
		b.WriteString(notUsed(row, def.Key, reason, held))
	}
	_, err = io.WriteString(out, b.String())
	return err
}

func notUsed(row store.ServerSettings, key, reason string, held bool) string {
	if !held {
		return ""
	}
	if saved, ok := row.Saved[key]; ok {
		return fmt.Sprintf("  saved in the console but not used: %s\n  reason: %q\n", printable(saved.Value), reason)
	}
	return fmt.Sprintf("  the value of the configuration file is not used\n  reason: %q\n", reason)
}

// printable is a value on one line that cannot control a terminal.
func printable(value json.RawMessage) string {
	var line bytes.Buffer
	if json.Compact(&line, serversettings.Hidden(value)) != nil || line.String() == "null" || line.String() == `""` {
		return "(empty)"
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return unicode.ReplacementChar
	}, line.String())
}

// platformFile exists beside the database in an installation with tenants.
func platformFile(cfg Config) string { return filepath.Join(filepath.Dir(cfg.Database), "platform.db") }

// savedSettings reads the database the service uses: with tenants the one of
// the platform. A database of an earlier version has no saved settings.
func savedSettings(ctx context.Context, cfg Config) (row store.ServerSettings, address, addressStart string, running bool, err error) {
	if platform := platformFile(cfg); fileExists(platform) {
		cfg.Database = platform
	}
	if !fileExists(cfg.Database) {
		return row, "", "", false, errors.New("there is no database at " + cfg.Database)
	}
	// The file of a stopped service is complete by itself. Reading it that way
	// leaves nothing beside it: the next start of a tenant installation refuses
	// files it did not leave there.
	var db *store.DB
	if running = fileExists(cfg.Database + "-wal"); running {
		db, err = store.OpenReadOnly(ctx, cfg.Database)
	} else {
		db, err = store.OpenSnapshot(ctx, cfg.Database)
	}
	if err != nil {
		return row, "", "", running, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	var known int
	if err = db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='server_settings'`).Scan(&known); err != nil || known == 0 {
		return row, "", "", running, err
	}
	if row, err = store.GetServerSettings(ctx, db.SQL()); err != nil {
		return row, "", "", running, err
	}
	address, addressStart, err = store.GetServerConsoleAddress(ctx, db.SQL())
	return row, address, addressStart, running, err
}

func fileExists(path string) bool {
	info, err := os.Lstat(path)
	return !errors.Is(err, fs.ErrNotExist) && (err != nil || info.Mode().IsRegular())
}
