package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func localOperator() lifecycle.Acting {
	// Authorization is filesystem access as the service user (or root offline).
	return (&lifecycle.Service{}).As(lifecycle.Actor{ID: "cli", Role: authz.Admin})
}

func runBackup(ctx context.Context, args []string, stdout, stderr io.Writer, clk clock.Clock) error {
	flags := flag.NewFlagSet("vernimpd backup", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path of the configuration file (JSON)")
	out := flags.String("out", "", "directory for the verified backup")
	keep := flags.Int("keep", 0, "retain the newest N backups of this instance (zero keeps all)")
	external := flags.Bool("external-hook", false, "refuse to back up during update hold or recovery")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" || *out == "" || *keep < 0 || flags.NArg() != 0 {
		return fmt.Errorf("usage: vernimpd backup -config FILE -out DIR [-keep N] [-external-hook]")
	}
	cfg, err := app.LoadConfig(*path)
	if err != nil {
		return err
	}
	if *external {
		if err := checkExternalBackup(ctx, updates.Directory, cfg.Database); err != nil {
			return err
		}
	}
	// systemd provides a private credential directory for each unit. The
	// server's configured path does not name the backup unit's copy.
	key := cfg.KEKFile
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); filepath.IsAbs(dir) {
		key = filepath.Join(dir, "kek")
	}
	_, err = localOperator().BackUp(ctx, backup.CreateOptions{Database: cfg.Database, Out: *out, Keep: *keep, Clock: clk, ServerVersion: version,
		KEKFile: key, KEKVersion: cfg.KEKVersion,
		Progress: func(line string) { fmt.Fprintln(stdout, line) }})
	if err != nil {
		return err
	}
	if *external {
		if err := checkExternalBackup(ctx, updates.Directory, cfg.Database); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintln(stdout, "The archive cannot recover sealed secrets without the original key-encryption key; keep that key in a separate, secure offline location.")
	return err
}

func checkExternalBackup(ctx context.Context, updateDir, database string) error {
	if held, err := updates.Hold(updateDir); held || err != nil {
		return errors.New("external backup cannot run during an update hold or when the hold cannot be checked")
	}
	status, err := updates.ReadStatus(updateDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("external backup could not read updater status")
	}
	if status.State == updates.Recovery {
		return errors.New("external backup cannot run during update recovery")
	}
	db, err := store.OpenReadOnly(ctx, database)
	if err != nil {
		return errors.New("external backup could not open the database to check restore quarantine")
	}
	defer db.Close()
	paused, err := backup.Quarantined(ctx, db.SQL())
	if err != nil {
		return errors.New("external backup could not check restore quarantine")
	}
	if paused {
		return errors.New("external backup cannot run during restore quarantine")
	}
	return nil
}
