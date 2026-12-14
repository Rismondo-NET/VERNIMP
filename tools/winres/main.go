// Command winres writes the Windows resources of vernimp-agent.exe (version
// information and the multi-resolution VERNIMP icon) as a COFF object for the
// Go linker. It needs no Windows SDK and runs on every build host.
//
//	go run ./tools/winres -version 1.4.2 -icon worker/windows/setup/installer.ico \
//	    -arch amd64 -out <build dir>/cmd/vernimp-agent/rsrc_windows_amd64.syso
//
// The output file must not exist: the tool never overwrites. Write it into a
// build snapshot or name it in a go build -overlay; never leave it in the
// checkout. See docs/WINDOWS-AGENT-RESOURCES.md.
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "winres:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("winres", flag.ContinueOnError)
	version := fs.String("version", "", "agent version: X.Y.Z or X.Y.Z-dev.<id>")
	iconPath := fs.String("icon", "", "path of the .ico file")
	arch := fs.String("arch", "amd64", "Windows architecture: amd64, arm64 or 386")
	out := fs.String("out", "", "path of the .syso to create")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *version == "" || *iconPath == "" || *out == "" {
		return fmt.Errorf("usage: winres -version V -icon FILE [-arch amd64] -out FILE.syso")
	}
	v, err := ParseVersion(*version)
	if err != nil {
		return err
	}
	ico, err := readLimited(*iconPath)
	if err != nil {
		return err
	}
	obj, err := Build(*arch, v, ico)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(obj); err != nil {
		f.Close()
		os.Remove(*out)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(*out)
		return err
	}
	return nil
}

func readLimited(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxIconFile {
		return nil, fmt.Errorf("%s is not a regular file of at most 1 MiB", path)
	}
	return os.ReadFile(path)
}
