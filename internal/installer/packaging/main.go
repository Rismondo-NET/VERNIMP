// Command packaging writes the release archive for tools/package.ps1.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/installer"
)

func main() {
	args := os.Args[1:]
	bridge := len(args) == 4 && args[3] == "--bridge"
	if len(args) != 3 && !bridge {
		fmt.Fprintln(os.Stderr, "usage: packaging RELEASE_DIR ARCH OUTPUT [--bridge]")
		os.Exit(2)
	}
	if err := archive(args[0], args[1], args[2], bridge); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func archive(dir, arch, out string, bridge bool) error {
	b, err := installer.VerifyRelease(dir, arch)
	if err != nil {
		return err
	}
	defer b.Close()
	if bridge {
		if err := b.CheckV0117Bridge(); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	return errors.Join(b.Archive(f), f.Close())
}
