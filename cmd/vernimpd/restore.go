package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func runRestore(ctx context.Context, args []string, stdout, stderr io.Writer, clk clock.Clock) error {
	flags := flag.NewFlagSet("vernimpd restore", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path of the configuration file (JSON)")
	from := flags.String("from", "", "verified backup file")
	unauthenticated := flags.Bool("unauthenticated-archive", false, "allow a legacy archive whose origin and contents are not authenticated")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" || *from == "" || flags.NArg() != 0 {
		return fmt.Errorf("usage: vernimpd restore -config FILE -from ARCHIVE [-unauthenticated-archive]")
	}
	cfg, err := app.LoadConfig(*path)
	if err != nil {
		return err
	}
	key := cfg.KEKSourceFile
	if key == "" {
		key = cfg.KEKFile
	}
	own, err := restoreOwner(cfg.ServiceUser)
	if err != nil {
		return err
	}
	_, err = localOperator().Restore(ctx, backup.RestoreOptions{Database: cfg.Database, From: *from, KEKFile: key, KEKVersion: cfg.KEKVersion,
		Clock: clk, Own: own, AllowUnauthenticated: *unauthenticated, Progress: func(line string) { fmt.Fprintln(stdout, line) }})
	return err
}

// Like init, root reads the credential source and hands only the state files
// to the fixed service account, never the key source.
func restoreOwner(serviceUser string) (func(*os.File) error, error) {
	if os.Geteuid() != 0 {
		return nil, nil
	}
	if serviceUser == "" {
		return nil, errors.New("restore needs service_user in the configuration when run as root")
	}
	u, err := user.Lookup(serviceUser)
	if err != nil {
		return nil, errors.New("the configured service account does not exist")
	}
	uid, uerr := strconv.Atoi(u.Uid)
	gid, gerr := strconv.Atoi(u.Gid)
	if uerr != nil || gerr != nil || uid <= 0 || gid < 0 {
		return nil, errors.New("the configured service account must have a non-root numeric identity")
	}
	return func(f *os.File) error { return f.Chown(uid, gid) }, nil
}
