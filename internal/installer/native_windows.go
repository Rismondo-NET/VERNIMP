package installer

import (
	"context"
	"errors"
	"io"
	"io/fs"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"os"
	"runtime"

	"golang.org/x/sys/windows"
)

// Run allows only release verification/help on Windows. Host-command tests use
// their fake independently of GOOS.
type unsupportedHost struct{ Host }

func newHost() platformHost { return unsupportedHost{} }

func (h unsupportedHost) withTrust(string, int) platformHost      { return h }
func (h unsupportedHost) tune(func(*hostTuning)) platformHost     { return h }
func (unsupportedHost) tuning() hostTuning                        { return hostTuning{} }
func (unsupportedHost) writeMarkerViaTemp(*os.File, string) error { return errors.ErrUnsupported }
func (unsupportedHost) trustPolicy() (string, int)                { return "", -1 }
func (unsupportedHost) prepareInit(app.Config, io.Writer, clock.Clock) error {
	return errors.ErrUnsupported
}
func (unsupportedHost) writeWithRename(string, []byte, fs.FileMode, owner, func(string, string) error) error {
	return errors.ErrUnsupported
}
func (unsupportedHost) info(context.Context) systemInfo {
	return systemInfo{os: runtime.GOOS, arch: runtime.GOARCH}
}

func openReleaseFile(root *os.Root, name string) (*os.File, error) { return root.Open(name) }

func singleLink(file *os.File) bool {
	var info windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &info) == nil && info.NumberOfLinks == 1
}
